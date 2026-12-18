#![cfg(feature = "transcoder")]

use std::ffi::c_void;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use dashmap::DashMap;
use httparse;
use tokio::io::AsyncReadExt;
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::OnceCell;
use tokio_util::task::TaskTracker;

use ffmpeg_next::codec::Context;
use ffmpeg_next::media::Type as MediaType;
use ffmpeg_next::packet::Mut;
use ffmpeg_next::{self as ffmpeg, Codec, Rescale};
use pyo3::prelude::*;

const CACHE_LIMIT: usize = 10;

fn parse_stream_target(url: &str) -> Option<(String, Option<usize>)> {
    let path = url.split('?').next()?;
    let segs: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    let pos = segs.iter().position(|s| s.len() == 40 && s.chars().all(|c| c.is_ascii_hexdigit()))?;
    let file_index = segs.get(pos + 2).and_then(|s| s.parse().ok());
    Some((segs[pos].to_lowercase(), file_index))
}

fn http_status_for(e: &ffmpeg::Error) -> (u16, &'static str) {
    match e {
        ffmpeg::Error::HttpBadRequest => (400, "Bad Request"),
        ffmpeg::Error::HttpUnauthorized => (401, "Unauthorized"),
        ffmpeg::Error::HttpForbidden => (403, "Forbidden"),
        ffmpeg::Error::HttpNotFound => (404, "Not Found"),
        _ => (502, "Bad Gateway"),
    }
}

async fn write_error_response(stream: &mut TcpStream, code: u16, reason: &str) {
    let resp = format!(
        "HTTP/1.1 {code} {reason}\r\n\
         Access-Control-Allow-Origin: *\r\n\
         Content-Length: 0\r\n\
         Connection: close\r\n\r\n"
    );
    let _ = stream.write_all(resp.as_bytes()).await;
}

fn cancel_matching(
    map: &DashMap<(String, Option<usize>), StreamEntry>,
    infohash: &str,
    file_index: Option<usize>,
) -> Vec<StreamEntry> {
    map.iter()
        .filter(|e| {
            let (hash, idx) = e.key();
            hash == infohash && file_index.map_or(true, |i| *idx == Some(i))
        })
        .map(|e| {
            e.value().cancel();
            e.value().clone()
        })
        .collect()
}

struct RequestInfo {
    pub method: String,
    pub url: String,
    pub cookie: Option<String>,
}

impl RequestInfo {
    pub async fn from_stream(stream: &mut TcpStream) -> Option<Self> {
        let mut buffer = vec![0; 4096];
        let bytes_read = stream.read(&mut buffer).await.ok()?;

        let mut headers = [httparse::EMPTY_HEADER; 32];
        let mut req = httparse::Request::new(&mut headers);

        if let Ok(httparse::Status::Complete(header_bytes)) = req.parse(&buffer[..bytes_read]) {
            let method = req.method?.to_string();
            let url = req.path?.to_string();

            let cookie = req
                .headers
                .iter()
                .find(|h| h.name.eq_ignore_ascii_case("cookie"))
                .and_then(|h| String::from_utf8(h.value.to_vec()).ok());

            let content_length = req
                .headers
                .iter()
                .find(|h| h.name.eq_ignore_ascii_case("content-length"))
                .and_then(|h| std::str::from_utf8(h.value).ok())
                .and_then(|s| s.trim().parse::<usize>().ok())
                .unwrap_or(0);

            let mut body = buffer[header_bytes..bytes_read].to_vec();

            if body.len() < content_length {
                let remaining = content_length - body.len();
                let mut rest_buffer = vec![0; remaining];
                if stream.read_exact(&mut rest_buffer).await.is_ok() {
                    body.extend(rest_buffer);
                } else {
                    return None;
                }
            }

            return Some(Self { method, url, cookie });
        }

        None
    }
}

#[derive(Clone)]
pub struct StreamEntry {
    shutdown: Arc<AtomicBool>,
    tasks: TaskTracker,
}

impl StreamEntry {
    pub fn new() -> Self {
        Self { shutdown: Arc::new(AtomicBool::new(false)), tasks: TaskTracker::new() }
    }

    pub fn shutdown(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.shutdown)
    }

    pub fn cancel(&self) {
        self.shutdown.store(true, Ordering::Relaxed);
    }

    pub async fn wait(&self) {
        self.tasks.wait().await
    }

    pub fn same_as(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.shutdown, &other.shutdown)
    }
}

#[pyclass(from_py_object)]
pub struct TranscodeServer {
    api_url: String,
    cache: Arc<DashMap<String, MediaMetadata>>,
    local_addr: Arc<OnceCell<std::net::SocketAddr>>,
    runtime: Arc<OnceCell<tokio::runtime::Handle>>,
    lookups: Arc<DashMap<(String, Option<usize>), StreamEntry>>,
    streams: Arc<DashMap<(String, Option<usize>), StreamEntry>>,
}

impl Clone for TranscodeServer {
    fn clone(&self) -> Self {
        TranscodeServer {
            api_url: self.api_url.clone(),
            cache: Arc::clone(&self.cache),
            local_addr: Arc::clone(&self.local_addr),
            runtime: Arc::clone(&self.runtime),
            lookups: Arc::clone(&self.lookups),
            streams: Arc::clone(&self.streams),
        }
    }
}

impl TranscodeServer {
    pub fn get_metadata_inner(
        cache: &Arc<DashMap<String, MediaMetadata>>,
        stream_url: &str,
        shutdown: Arc<AtomicBool>,
    ) -> Result<MediaMetadata, String> {
        if let Some(meta) = cache.get(stream_url) {
            return Ok(meta.clone());
        }
        if shutdown.load(Ordering::Relaxed) {
            return Err("Cancelled".to_string());
        }

        let shutdown_clone = Arc::clone(&shutdown);
        let input = ffmpeg_next::format::input_with_interrupt(&stream_url, move || {
            shutdown_clone.load(Ordering::Relaxed)
        })
        .map_err(|e| {
            if shutdown.load(Ordering::Relaxed) {
                "Cancelled".to_string()
            } else {
                format!("Can't open URL: {}", e)
            }
        })?;
        let metadata = MediaMetadata::from_input(&input).map_err(|e| format!("Can't get metadata: {}", e))?;

        if cache.len() >= CACHE_LIMIT {
            let key_to_remove = cache.iter().next().map(|r| r.key().clone());
            if let Some(key) = key_to_remove {
                cache.remove(&key);
            }
        }
        cache.insert(stream_url.to_owned(), metadata.clone());

        Ok(metadata)
    }

    async fn handle_cors(&self, stream: &mut TcpStream) {
        let options_response = "HTTP/1.1 204 No Content\r\n\
            Access-Control-Allow-Origin: *\r\n\
            Access-Control-Allow-Methods: POST, GET, OPTIONS\r\n\
            Access-Control-Allow-Headers: Content-Type, Authorization, X-Requested-With\r\n\
            Access-Control-Max-Age: 86400\r\n\
            Content-Length: 0\r\n\r\n";

        let _ = stream.write_all(options_response.as_bytes()).await;
    }

    async fn handle_video_stream(&self, request: RequestInfo, mut stream: TcpStream) {
        let mut api_key = String::new();
        if let Some(ref cookie_header) = request.cookie {
            for cookie in cookie_header.split(';') {
                if let Some((key, val)) = cookie.split_once('=') {
                    if key.trim() == "api_key" {
                        api_key = val.trim().to_string();
                        break;
                    }
                }
            }
        }

        let start_ms =
            extract_query_param(&request.url, "start").and_then(|s| s.parse::<i64>().ok()).unwrap_or(0);
        let stop_ms =
            extract_query_param(&request.url, "stop").and_then(|s| s.parse::<i64>().ok()).unwrap_or(0);

        let separator = if request.url.contains('?') { "&" } else { "?" };
        let stream_url = format!("{}{}{}key={}", self.api_url, request.url, separator, api_key);

        if stream_url.is_empty() {
            return;
        }

        let entry = StreamEntry::new();
        let shutdown = entry.shutdown();
        let key = if request.method == "HEAD" { None } else { parse_stream_target(&request.url) };
        if let Some(ref key) = key {
            if let Some(old) = self.streams.insert(key.clone(), entry.clone()) {
                old.shutdown.store(true, Ordering::Relaxed);
            }
        }

        let input = if request.method == "HEAD" {
            None
        } else {
            // Open the stream URL immediately, so that we can error early.
            let url = stream_url.clone();
            let sd = Arc::clone(&shutdown);
            let opened = tokio::task::spawn_blocking(move || {
                ffmpeg::format::input_with_interrupt(&url, move || sd.load(Ordering::Relaxed))
            })
            .await;

            match opened {
                Ok(Ok(input)) => Some(input),
                Ok(Err(e)) => {
                    info!("Failed to open stream {}: {:?}", request.url, e);
                    let (code, reason) = if shutdown.load(Ordering::Relaxed) {
                        (503, "Service Unavailable")
                    } else {
                        http_status_for(&e)
                    };
                    self.remove_stream(&key, &entry);
                    write_error_response(&mut stream, code, reason).await;
                    return;
                }
                Err(e) => {
                    error!("Open task panicked: {:?}", e);
                    self.remove_stream(&key, &entry);
                    write_error_response(&mut stream, 500, "Internal Server Error").await;
                    return;
                }
            }
        };

        let metadata = match Self::get_metadata_inner(&self.cache, &stream_url, Arc::clone(&shutdown)) {
            Ok(m) => m,
            Err(e) => {
                info!("Metadata lookup failed for {}: {}", request.url, e);
                self.remove_stream(&key, &entry);
                let (code, reason) = if e == "Cancelled" {
                    (503, "Service Unavailable")
                } else {
                    (502, "Bad Gateway")
                };
                write_error_response(&mut stream, code, reason).await;
                return;
            }
        };

        let response_headers = format!(
            "HTTP/1.1 200 OK\r\n\
            Content-Type: video/mp4\r\n\
            Access-Control-Allow-Origin: *\r\n\
            Access-Control-Expose-Headers: X-Media-Metadata\r\n\
            X-Media-Metadata: {}\r\n\
            Connection: keep-alive\r\n\
            Transfer-Encoding: chunked\r\n\r\n",
            metadata.to_json()
        );

        if stream.write_all(response_headers.as_bytes()).await.is_err() {
            self.remove_stream(&key, &entry);
            return;
        }

        // HEAD requests stop here.
        let Some(input) = input else {
            return;
        };

        let (transcode_tx, transcode_rx) = flume::bounded::<Vec<u8>>(100);

        let metadata_clone = metadata.clone();
        let shutdown_clone = Arc::clone(&shutdown);

        entry.tasks.spawn_blocking(move || {
            let session = TranscodeSession::new(start_ms, stop_ms, transcode_tx, shutdown_clone);
            if let Err(e) = session.run(input, metadata_clone) {
                error!("Transcoding failed: {:?}", e);
            }
        });

        loop {
            let bytes = match transcode_rx.recv_async().await {
                Ok(b) => b,
                Err(e) => {
                    error!("Error receiving transcoded bytes: {:?}", e);
                    break;
                }
            };

            if shutdown.load(Ordering::Relaxed) {
                break;
            }

            let chunk_header = format!("{:X}\r\n", bytes.len());

            if stream.write_all(chunk_header.as_bytes()).await.is_err()
                || stream.write_all(&bytes).await.is_err()
                || stream.write_all(b"\r\n").await.is_err()
            {
                break;
            }
        }
        let _ = stream.write_all(b"0\r\n\r\n").await;
        self.remove_stream(&key, &entry);
    }

    async fn handle_connection(&self, mut stream: TcpStream) {
        let request = match RequestInfo::from_stream(&mut stream).await {
            Some(info) => info,
            None => return,
        };

        if request.url.contains("/stream") || request.url.contains("/video") {
            info!("Got request for video stream {}", request.url);
            return self.handle_video_stream(request, stream).await;
        } else if request.method == "OPTIONS" {
            info!("Got OPTIONS request");
            return self.handle_cors(&mut stream).await;
        }

        info!("Got unsupported request");
        let not_found = "HTTP/1.1 404 Not Found\r\n\
            Access-Control-Allow-Origin: *\r\n\
            Content-Length: 0\r\n\r\n";
        let _ = stream.write_all(not_found.as_bytes()).await;
    }

    fn remove_stream(&self, key: &Option<(String, Option<usize>)>, entry: &StreamEntry) {
        entry.tasks.close();
        if let Some(key) = key {
            self.streams.remove_if(key, |_, v| v.same_as(entry));
        }
    }
}

#[pymethods]
impl TranscodeServer {
    #[new]
    pub fn new(api_url: String) -> Self {
        let _ = ffmpeg::init();
        ffmpeg::util::log::set_level(ffmpeg::util::log::Level::Info);
        TranscodeServer {
            api_url,
            cache: Arc::new(DashMap::new()),
            local_addr: Arc::new(OnceCell::new()),
            runtime: Arc::new(OnceCell::new()),
            lookups: Arc::new(DashMap::new()),
            streams: Arc::new(DashMap::new()),
        }
    }

    pub fn get_metadata(&self, py: Python<'_>, stream_url: String) -> PyResult<MediaMetadata> {
        let Some(key) = parse_stream_target(&stream_url) else {
            // Bad request
            let result = py.detach(|| {
                Self::get_metadata_inner(&self.cache, &stream_url, Arc::new(AtomicBool::new(false)))
            });
            return result.map_err(pyo3::exceptions::PyRuntimeError::new_err);
        };

        // Concurrent lookups for the same key share one entry. We request a token to keep track of them.
        let (entry, token) = {
            let e = self.lookups.entry(key.clone()).or_insert_with(StreamEntry::new);
            (e.clone(), e.tasks.token())
        };

        let shutdown = entry.shutdown();
        let result = py.detach(|| Self::get_metadata_inner(&self.cache, &stream_url, shutdown));
        drop(token);

        // The last lookup removes the entry and closes the tracker.
        if self.lookups.remove_if(&key, |_, v| v.same_as(&entry) && v.tasks.is_empty()).is_some() {
            entry.tasks.close();
        }

        result.map_err(pyo3::exceptions::PyRuntimeError::new_err)
    }

    pub fn get_port(&self) -> Option<u16> {
        self.local_addr.get().map(|addr| addr.port())
    }

    /// Starts the transcode server on the specified port.
    ///
    /// Note: This function blocks until the socket is bound.
    pub fn start_server(&self, port: u16, py: Python) -> PyResult<()> {
        let this = self.clone();
        let (tx, rx) = std::sync::mpsc::channel::<Result<std::net::SocketAddr, String>>();

        py.detach(move || {
            std::thread::spawn(move || {
                let rt = tokio::runtime::Runtime::new().unwrap();
                let _ = this.runtime.set(rt.handle().clone());
                rt.block_on(async {
                    let listener = match TcpListener::bind(format!("127.0.0.1:{}", port)).await {
                        Ok(l) => l,
                        Err(e) => {
                            let _ = tx.send(Err(e.to_string()));
                            return;
                        }
                    };

                    let local_addr = listener.local_addr().unwrap();
                    let _ = this.local_addr.set(local_addr);
                    let _ = tx.send(Ok(local_addr));
                    info!("Streaming server started at port {}", local_addr.port());

                    while let Ok((stream, _)) = listener.accept().await {
                        let server_task = this.clone();
                        tokio::spawn(async move {
                            server_task.handle_connection(stream).await;
                        });
                    }
                });
            });

            match rx.recv().unwrap() {
                Ok(_) => Ok(()),
                Err(e) => Err(pyo3::exceptions::PyRuntimeError::new_err(e)),
            }
        })
    }

    /// Closes active streams for `infohash`. If `file_index` is None, all file
    /// indices of that infohash are closed. Returns the number of streams closed.
    #[pyo3(signature = (infohash, file_index=None, timeout_ms=10_000))]
    pub fn close_streams(
        &self,
        py: Python<'_>,
        infohash: &[u8],
        file_index: Option<usize>,
        timeout_ms: u64,
    ) -> PyResult<usize> {
        let infohash: String = infohash.iter().map(|b| format!("{:02x}", b)).collect();

        let mut entries = cancel_matching(&self.streams, &infohash, file_index);
        entries.extend(cancel_matching(&self.lookups, &infohash, file_index));
        let closed = entries.len();

        let handle = self
            .runtime
            .get()
            .ok_or_else(|| pyo3::exceptions::PyRuntimeError::new_err("server not started"))?;

        let all_done = py.detach(|| {
            handle.block_on(async {
                tokio::time::timeout(Duration::from_millis(timeout_ms), async {
                    for e in &entries {
                        e.wait().await;
                    }
                })
                .await
            })
        });

        match all_done {
            Ok(_) => Ok(closed),
            Err(_) => Err(pyo3::exceptions::PyTimeoutError::new_err("streams did not close in time")),
        }
    }
}

struct TranscodeSession {
    start_ms: i64,
    stop_ms: i64,
    tx: flume::Sender<Vec<u8>>,
    shutdown: Arc<AtomicBool>,
}

impl TranscodeSession {
    pub fn new(start_ms: i64, stop_ms: i64, tx: flume::Sender<Vec<u8>>, shutdown: Arc<AtomicBool>) -> Self {
        TranscodeSession { start_ms, stop_ms, tx, shutdown }
    }

    unsafe extern "C" fn write_packet_callback(opaque: *mut c_void, buf: *const u8, buf_size: i32) -> i32 {
        let session = &*(opaque as *const TranscodeSession);
        if session.shutdown.load(Ordering::Relaxed) {
            return -1;
        }

        let slice = std::slice::from_raw_parts(buf, buf_size as usize);
        if session.tx.send(slice.to_vec()).is_ok() {
            buf_size
        } else {
            // We assume the browser has dropped the connection, so we should shutdown the session.
            session.shutdown.store(true, Ordering::Relaxed);
            -1
        }
    }

    pub fn run(
        self,
        mut input: ffmpeg::format::context::Input,
        metadata: MediaMetadata,
    ) -> Result<(), ffmpeg::Error> {
        let mut video_stream = VideoStream::from_input(&input)?;
        let mut audio_stream_opt = AudioStream::from_input(&input)?;

        info!("Start transcoding {} video, offset={}", self.start_ms, video_stream.name());
        if let Some(ref stream) = audio_stream_opt {
            info!("Start transcoding {} audio", stream.name());
        }

        if self.start_ms > 0 {
            video_stream.seek(&mut input, self.start_ms);
        }

        let mut video_enc = video_stream.create_encoder(&metadata)?;
        let mut audio_enc_opt = match audio_stream_opt {
            Some(ref stream) => Some(stream.create_encoder()?),
            _ => None,
        };

        let mut output_ctx = ffmpeg::format::output_as(&"stream.mp4", "mp4")?;
        video_stream.to_output(&mut output_ctx, &video_enc)?;
        if let (Some(audio_stream), Some(ref audio_enc)) = (audio_stream_opt.as_ref(), audio_enc_opt.as_ref())
        {
            audio_stream.to_output(&mut output_ctx, audio_enc)?;
        }

        let io_buffer_size = 4096;
        let io_buffer = unsafe { ffmpeg::ffi::av_malloc(io_buffer_size) as *mut u8 };
        if io_buffer.is_null() {
            return Err(ffmpeg::Error::Bug);
        }
        let mut avio = unsafe {
            ffmpeg::ffi::avio_alloc_context(
                io_buffer,
                io_buffer_size as i32,
                1,
                &self as *const TranscodeSession as *mut c_void,
                None,
                Some(Self::write_packet_callback),
                None,
            )
        };
        unsafe {
            (*output_ctx.as_mut_ptr()).pb = avio;
        }

        let mut output_opts = ffmpeg::Dictionary::new();
        output_opts.set("movflags", "frag_keyframe+empty_moov+default_base_moof");
        output_ctx.write_header_with(output_opts)?;

        let mut scaler = None;
        let mut packet_encoder = ffmpeg::Packet::empty();
        let mut packet = ffmpeg::Packet::empty();

        let mut audio_resampler: Option<ffmpeg::software::resampling::Context> = None;
        let mut next_audio_pts: i64 = 0;
        let mut next_video_pts: i64 = 0;

        let mut seek_video_offset: Option<i64> = None;

        let mut video_stop_reached = false;
        let mut audio_stop_reached = false;

        let mut video_frames_encoded: i64 = 0;

        let target_duration_ms = self.stop_ms - self.start_ms;

        let mut video_frame = ffmpeg::util::frame::Video::empty();
        let mut audio_frame = audio_enc_opt.as_ref().map_or_else(
            || ffmpeg::util::frame::Audio::empty(),
            |enc| {
                let samples = enc.frame_size() as usize;
                let mut f = ffmpeg::util::frame::Audio::new(enc.format(), samples, enc.channel_layout());
                unsafe {
                    f.alloc(enc.format(), samples, enc.channel_layout());
                }
                f.set_rate(enc.rate() as u32);
                f
            },
        );

        let video_enc_name =
            video_enc.codec().map(|c| c.name().to_owned()).unwrap_or_else(|| "unknown".to_owned());

        loop {
            if video_stop_reached && (audio_stream_opt.is_none() || audio_stop_reached) {
                info!("Finished transcoding requested range");
                break;
            }

            if self.shutdown.load(Ordering::Relaxed) {
                info!("Shutting down ffmpeg loop...");
                break;
            }

            // Note that packet.read does not clear it first. If we don't clear manually, it will leak.
            unsafe {
                ffmpeg::ffi::av_packet_unref(packet.as_mut_ptr());
            }

            if let Err(e) = packet.read(&mut input) {
                if e == ffmpeg::Error::Eof {
                    info!("End of input stream, stopping loop..");
                } else {
                    error!("Failed to read packet: {:?}", e);
                }
                break;
            }

            let stream_index = packet.stream();
            let in_tb = input.stream(stream_index as usize).unwrap().time_base();

            if stream_index == video_stream.index {
                if video_stop_reached {
                    continue;
                }

                let video_dec = &mut video_stream.decoder;
                if let Err(e) = video_dec.send_packet(&packet) {
                    error!("Failed to decode video: {:?}", e);
                    continue;
                }

                while let Ok(true) = fetch_frame(video_dec, &mut scaler, &mut video_frame, &video_enc_name) {
                    // Note the we also feed frames from before the start time into the decoder
                    let video_pts = video_frame.pts().unwrap_or(0);
                    let video_ms = (video_pts as f64
                        * (in_tb.numerator() as f64 / in_tb.denominator() as f64)
                        * 1000.0) as i64;
                    if video_ms < self.start_ms {
                        continue;
                    }

                    let elapsed_video_ms = ((video_frames_encoded as f64 / metadata.fps) * 1000.0) as i64;
                    if elapsed_video_ms >= target_duration_ms {
                        video_stop_reached = true;
                        continue;
                    }

                    let video_frame_duration = (video_enc.time_base().denominator() as i64)
                        / (metadata.fps as i64 * video_enc.time_base().numerator() as i64);

                    let assigned_pts = match video_frame.pts() {
                        Some(f_pts) => {
                            let rescaled = f_pts.rescale(in_tb, video_enc.time_base());

                            if seek_video_offset.is_none() {
                                seek_video_offset = Some(rescaled);
                            }

                            let relative_pts = rescaled - seek_video_offset.unwrap_or(0);
                            let safe_pts = relative_pts.max(next_video_pts);

                            next_video_pts = safe_pts + video_frame_duration;
                            safe_pts
                        }
                        None => {
                            let safe_pts = next_video_pts;
                            next_video_pts += video_frame_duration;
                            safe_pts
                        }
                    };
                    video_frame.set_pts(Some(assigned_pts));

                    if let Err(e) = video_enc.send_frame(&video_frame) {
                        error!("Failed to encode video: {:?}", e);
                        continue;
                    }

                    video_frames_encoded += 1;

                    while video_enc.receive_packet(&mut packet_encoder).is_ok() {
                        write_stream_packet(&mut output_ctx, &mut packet_encoder, 0, video_enc.time_base());
                    }
                }
                continue;
            }

            if let Some(ref mut stream) = audio_stream_opt {
                if stream_index == stream.index {
                    if audio_stop_reached {
                        continue;
                    }

                    let input_audio_pts = packet.pts().unwrap_or(0);
                    let input_audio_ms = (input_audio_pts as f64
                        * (in_tb.numerator() as f64 / in_tb.denominator() as f64)
                        * 1000.0) as i64;
                    if input_audio_ms < self.start_ms {
                        next_audio_pts = 0;
                        continue;
                    }

                    let audio_dec = &mut stream.decoder;
                    let audio_enc = match audio_enc_opt.as_mut() {
                        Some(e) => e,
                        None => continue,
                    };

                    if let Err(e) = audio_dec.send_packet(&packet) {
                        error!("Failed to decode audio: {:?}", e);
                        continue;
                    }

                    while let Ok(true) = fetch_audio_frame(
                        audio_dec,
                        audio_enc,
                        &mut audio_resampler,
                        &mut audio_frame,
                        &mut next_audio_pts,
                    ) {
                        // The pts represents how many audio samples have been compiled since start
                        let current_audio_pts = audio_frame.pts().unwrap_or(0);
                        let sample_rate = audio_enc.rate() as f64;
                        let elapsed_audio_ms = ((current_audio_pts as f64 / sample_rate) * 1000.0) as i64;

                        if elapsed_audio_ms >= target_duration_ms {
                            audio_stop_reached = true;
                            break;
                        }

                        if let Err(_) = audio_enc.send_frame(&audio_frame) {
                            continue;
                        }

                        while audio_enc.receive_packet(&mut packet_encoder).is_ok() {
                            write_stream_packet(
                                &mut output_ctx,
                                &mut packet_encoder,
                                1,
                                audio_enc.time_base(),
                            );
                        }
                    }
                    continue;
                }
            }
        }

        info!("Flushing encoders");
        let _ = video_enc.send_frame(&ffmpeg::util::frame::Video::empty());
        while video_enc.receive_packet(&mut packet_encoder).is_ok() {
            write_stream_packet(&mut output_ctx, &mut packet_encoder, 0, video_enc.time_base());
        }
        if let Some(ref mut audio_enc) = audio_enc_opt {
            let _ = audio_enc.send_frame(&ffmpeg::util::frame::Audio::empty());
            while audio_enc.receive_packet(&mut packet_encoder).is_ok() {
                write_stream_packet(&mut output_ctx, &mut packet_encoder, 1, audio_enc.time_base());
            }
        }

        let _ = output_ctx.write_trailer();

        unsafe {
            // Needed to prevent segfaults
            let output_ptr = output_ctx.as_mut_ptr();
            (*output_ptr).pb = std::ptr::null_mut();

            // Needed to prevent memory leaks
            ffmpeg::ffi::av_free(io_buffer as *mut c_void);

            ffmpeg::ffi::avio_context_free(&mut avio);
        }
        info!("Transcoding completed");

        Ok(())
    }
}

#[pyclass(from_py_object)]
#[derive(Clone)]
pub struct MediaMetadata {
    #[pyo3(get, set)]
    pub duration: f64,
    #[pyo3(get, set)]
    pub container: String,
    #[pyo3(get, set)]
    pub has_video: bool,
    #[pyo3(get, set)]
    pub video_codec: String,
    #[pyo3(get, set)]
    pub video_tag: String,
    #[pyo3(get, set)]
    pub width: usize,
    #[pyo3(get, set)]
    pub height: usize,
    #[pyo3(get, set)]
    pub video_bitrate: usize,
    #[pyo3(get, set)]
    pub fps: f64,
    #[pyo3(get, set)]
    pub has_audio: bool,
    #[pyo3(get, set)]
    pub audio_codec: String,
    #[pyo3(get, set)]
    pub audio_tag: String,
    #[pyo3(get, set)]
    pub audio_sample_rate: i32,
    #[pyo3(get, set)]
    pub audio_channels: u16,
    #[pyo3(get, set)]
    pub pix_fmt: String,
}

#[pymethods]
impl MediaMetadata {
    #[pyo3(name = "to_json")]
    pub fn py_to_json(&self) -> String {
        self.to_json()
    }
}

impl MediaMetadata {
    pub fn from_input(ictx: &ffmpeg::format::context::Input) -> Result<Self, String> {
        let video_stream =
            ictx.streams().best(MediaType::Video).ok_or_else(|| "No video stream found".to_string())?;

        let video_ctx = ffmpeg_next::codec::context::Context::from_parameters(video_stream.parameters())
            .map_err(|e| e.to_string())?;

        let video_decoder =
            video_ctx.decoder().video().map_err(|e| format!("Failed to open video decoder: {}", e))?;

        let mut fps = 0.0;
        let frame_rate = video_stream.rate();
        if frame_rate.numerator() > 0 && frame_rate.denominator() > 0 {
            fps = frame_rate.numerator() as f64 / frame_rate.denominator() as f64;
        }

        let video_tag = unsafe {
            String::from_utf8_lossy(&u32::to_le_bytes((*video_stream.parameters().as_ptr()).codec_tag))
                .chars()
                .filter(|c| c.is_alphanumeric())
                .collect::<String>()
        };

        let mut has_audio = false;
        let mut audio_codec = "unknown".to_string();
        let mut audio_tag = "unknown".to_string();
        let mut audio_sample_rate = 0;
        let mut audio_channels = 0;

        if let Some(a_stream) = ictx.streams().best(MediaType::Audio) {
            if let Ok(audio_ctx) = Context::from_parameters(a_stream.parameters()) {
                if let Ok(a_dec) = audio_ctx.decoder().audio() {
                    has_audio = true;
                    audio_codec = codec_name(a_dec.codec());
                    audio_sample_rate = a_dec.rate() as i32;
                    audio_channels = a_dec.channels();
                    audio_tag = unsafe {
                        String::from_utf8_lossy(&u32::to_le_bytes(
                            (*a_stream.parameters().as_ptr()).codec_tag,
                        ))
                        .chars()
                        .filter(|c| c.is_alphanumeric())
                        .collect::<String>()
                    };
                }
            }
        }

        Ok(MediaMetadata {
            duration: ictx.duration() as f64 / f64::from(ffmpeg::ffi::AV_TIME_BASE),
            container: ictx.format().name().to_owned(),
            has_video: true,
            video_codec: codec_name(video_decoder.codec()),
            video_tag,
            width: video_decoder.width() as usize,
            height: video_decoder.height() as usize,
            video_bitrate: video_decoder.bit_rate(),
            fps,
            has_audio,
            audio_codec,
            audio_tag,
            audio_sample_rate,
            audio_channels,
            pix_fmt: format!("{:?}", video_decoder.format()),
        })
    }

    pub fn to_json(&self) -> String {
        format!(
            "{{\
                \"duration\":{},\
                \"container\":\"{}\",\
                \"has_video\":{},\
                \"video_codec\":\"{}\",\
                \"video_tag\":\"{}\",\
                \"width\":{},\
                \"height\":{},\
                \"video_bitrate\":{},\
                \"fps\":{},\
                \"has_audio\":{},\
                \"audio_codec\":\"{}\",\
                \"audio_tag\":\"{}\",\
                \"audio_sample_rate\":{},\
                \"audio_channels\":{},\
                \"pix_fmt\":\"{}\"\
            }}",
            self.duration,
            self.container.replace('"', "\\\""),
            self.has_video,
            self.video_codec.replace('"', "\\\""),
            self.video_tag.replace('"', "\\\""),
            self.width,
            self.height,
            self.video_bitrate,
            self.fps,
            self.has_audio,
            self.audio_codec.replace('"', "\\\""),
            self.audio_tag.replace('"', "\\\""),
            self.audio_sample_rate,
            self.audio_channels,
            self.pix_fmt
        )
    }
}

pub struct VideoStream {
    pub index: usize,
    pub time_base: ffmpeg::Rational,
    pub params: ffmpeg::codec::Parameters,
    pub codec_id: ffmpeg::codec::Id,
    pub decoder: ffmpeg::decoder::Video,
}

impl VideoStream {
    pub fn from_input(input: &ffmpeg::format::context::Input) -> Result<Self, ffmpeg::Error> {
        trace!("Searching input for video stream");
        let v_stream = input.streams().best(MediaType::Video).ok_or_else(|| {
            error!("No video stream found");
            ffmpeg::Error::StreamNotFound
        })?;

        let codec_id = v_stream.parameters().id();
        let index = v_stream.index();
        let params = v_stream.parameters().clone();
        let ctx = ffmpeg::codec::context::Context::from_parameters(params.clone())?;
        let decoder = ctx.decoder().video()?;

        Ok(Self { index, time_base: v_stream.time_base(), params, codec_id, decoder })
    }

    pub fn name(&self) -> String {
        format!("{:?}", self.codec_id).to_lowercase()
    }

    pub fn seek(&mut self, input: &mut ffmpeg::format::context::Input, start_ms: i64) {
        let seek_target = start_ms.rescale((1, 1000), self.time_base);
        unsafe {
            let _ = ffmpeg::ffi::avformat_seek_file(
                input.as_mut_ptr(),
                self.index as i32,
                i64::MIN,
                seek_target,
                i64::MAX,
                1, // AVSEEK_FLAG_BACKWARD
            );
        }
    }

    pub fn create_encoder(&self, metadata: &MediaMetadata) -> Result<ffmpeg::encoder::Video, ffmpeg::Error> {
        // Ordered list of encoders we'd like to use
        let encoder_candidates = vec![
            "h264_nvenc",        // NVIDIA
            "h264_vaapi",        // VAAPI Intel/AMD
            "h264_videotoolbox", // Apple
            "h264_mf",           // Windows Media Foundation
            "libvpx-vp9",        // Software fallback (VP9) for Linux
        ];

        let target_fps = if metadata.fps > 0.0 { metadata.fps.round() as u32 } else { 30 };

        for enc_name in encoder_candidates {
            if let Some(codec) = ffmpeg::encoder::find_by_name(enc_name) {
                if let Ok(mut ctx) = ffmpeg::codec::context::Context::new_with_codec(codec).encoder().video()
                {
                    ctx.set_width(metadata.width as u32);
                    ctx.set_height(metadata.height as u32);
                    ctx.set_time_base(ffmpeg::Rational::new(1, target_fps as i32));
                    ctx.set_frame_rate(Some(ffmpeg::Rational::new(target_fps as i32, 1)));
                    ctx.set_gop(target_fps);

                    if enc_name == "h264_vaapi" {
                        ctx.set_format(ffmpeg::util::format::Pixel::VAAPI);
                    } else {
                        ctx.set_format(ffmpeg::util::format::Pixel::YUV420P);
                    }

                    let mut opts = ffmpeg::Dictionary::new();
                    match enc_name {
                        "h264_mf" | "h264_videotoolbox" => {
                            opts.set("rate_control", "3");
                            opts.set("quality", "75");
                        }
                        "h264_nvenc" => {
                            opts.set("preset", "p1");
                            opts.set("rc", "constqp");
                            opts.set("cq", "23");
                        }
                        "h264_vaapi" => {
                            opts.set("qp", "23");
                        }
                        "libvpx-vp9" => {
                            opts.set("deadline", "realtime");
                            opts.set("cpu-used", "5");
                            opts.set("crf", "30");
                            opts.set("b", "0");
                        }
                        _ => {}
                    }

                    if let Ok(encoder) = ctx.open_with(opts) {
                        debug!("Created encoder {}", enc_name);
                        return Ok(encoder);
                    }
                }
            }
        }

        error!("Failed to find supported encoder");
        Err(ffmpeg::Error::EncoderNotFound)
    }

    pub fn to_output(
        &self,
        output_ctx: &mut ffmpeg::format::context::Output,
        video_enc: &ffmpeg::encoder::Video,
    ) -> Result<(), ffmpeg::Error> {
        debug!("Creating video stream");
        let mut video_out_stream = output_ctx.add_stream(None)?;

        let fps_rat = self.decoder.frame_rate().unwrap_or(ffmpeg::Rational::new(30, 1));
        let fps_f64 = if fps_rat.numerator() > 0 && fps_rat.denominator() > 0 {
            fps_rat.numerator() as f64 / fps_rat.denominator() as f64
        } else {
            30.0
        };

        let avg_fps = ffmpeg::Rational::new((fps_f64 * 1000.0).round() as i32, 1000);
        video_out_stream.set_avg_frame_rate(avg_fps);
        video_out_stream.set_parameters(video_enc);
        video_out_stream.set_time_base(video_enc.time_base());

        Ok(())
    }
}
pub struct AudioStream {
    pub index: usize,
    pub time_base: ffmpeg::Rational,
    pub params: ffmpeg::codec::Parameters,
    pub codec_id: ffmpeg::codec::Id,
    pub decoder: ffmpeg::decoder::Audio,
}

impl AudioStream {
    pub fn from_input(input: &ffmpeg::format::context::Input) -> Result<Option<Self>, ffmpeg::Error> {
        trace!("Searching input for audio stream");
        match input.streams().best(MediaType::Audio) {
            Some(a_stream) => {
                let codec_id = a_stream.parameters().id();
                let index = a_stream.index();
                let params = a_stream.parameters().clone();
                let ctx = ffmpeg::codec::context::Context::from_parameters(params.clone())?;
                let decoder = ctx.decoder().audio()?;

                Ok(Some(Self { index, time_base: a_stream.time_base(), params, codec_id, decoder }))
            }
            None => {
                warn!("No audio stream found");
                Ok(None)
            }
        }
    }

    pub fn name(&self) -> String {
        format!("{:?}", self.codec_id).to_lowercase()
    }

    pub fn create_encoder(&self) -> Result<ffmpeg::encoder::Audio, ffmpeg::Error> {
        debug!("Creating audio encoder");
        let codec = ffmpeg::encoder::find(ffmpeg::codec::Id::AAC).ok_or(ffmpeg::Error::EncoderNotFound)?;

        let mut ctx = ffmpeg::codec::context::Context::new_with_codec(codec).encoder().audio()?;
        ctx.set_format(ffmpeg::util::format::Sample::F32(ffmpeg::util::format::sample::Type::Planar));
        ctx.set_rate(self.decoder.rate() as i32);
        ctx.set_channel_layout(ffmpeg::channel_layout::ChannelLayout::STEREO);

        match ctx.open() {
            Ok(enc) => Ok(enc),
            Err(e) => {
                error!("Failed to create audio encoder: {:?}", e);
                Err(e)
            }
        }
    }

    pub fn to_output(
        &self,
        output_ctx: &mut ffmpeg::format::context::Output,
        audio_enc: &ffmpeg::encoder::Audio,
    ) -> Result<(), ffmpeg::Error> {
        debug!("Creating audio stream");
        let mut audio_out_stream = output_ctx.add_stream(None)?;
        audio_out_stream.set_parameters(audio_enc);
        audio_out_stream.set_time_base(audio_enc.time_base());
        Ok(())
    }
}

fn codec_name(codec: Option<Codec>) -> String {
    codec.map(|c| c.name().to_owned()).unwrap_or_else(|| "unknown".to_owned())
}

fn extract_query_param(request: &str, param: &str) -> Option<String> {
    let search_token = format!("{}=", param);
    if let Some(pos) = request.find(&search_token) {
        let remainder = &request[pos + search_token.len()..];
        let end_pos = remainder
            .find(|c: char| c == ' ' || c == '&' || c == '\r' || c == '\n')
            .unwrap_or(remainder.len());
        return Some(remainder[..end_pos].to_string());
    }
    None
}

fn write_stream_packet(
    output_ctx: &mut ffmpeg::format::context::Output,
    pkt: &mut ffmpeg::Packet,
    stream_idx: usize,
    src_time_base: ffmpeg::Rational,
) {
    pkt.set_stream(stream_idx);

    if let Some(out_stream) = output_ctx.stream(stream_idx) {
        pkt.rescale_ts(src_time_base, out_stream.time_base());
    }
    let _ = pkt.write(output_ctx);
}

pub fn fetch_frame(
    decoder: &mut ffmpeg::decoder::Video,
    scaler: &mut Option<ffmpeg::software::scaling::Context>,
    dest_frame: &mut ffmpeg::util::frame::Video,
    encoder_name: &str,
) -> Result<bool, ffmpeg::Error> {
    let mut frame = ffmpeg::util::frame::Video::empty();

    let target_format = if encoder_name.contains("vaapi") {
        ffmpeg::util::format::Pixel::NV12
    } else {
        ffmpeg::util::format::Pixel::YUV420P
    };

    if decoder.receive_frame(&mut frame).is_ok() {
        // Ensure the frame is 8-bits
        if frame.format() != target_format {
            let s = scaler.get_or_insert_with(|| {
                ffmpeg::software::scaling::Context::get(
                    frame.format(),
                    frame.width(),
                    frame.height(),
                    target_format,
                    frame.width(),
                    frame.height(),
                    ffmpeg::software::scaling::Flags::BILINEAR,
                )
                .unwrap()
            });
            s.run(&frame, dest_frame)?;
            dest_frame.set_pts(frame.pts());
            return Ok(true);
        } else {
            *dest_frame = frame.clone();
            return Ok(true);
        }
    }

    Ok(false)
}

pub fn fetch_audio_frame(
    decoder: &mut ffmpeg::decoder::Audio,
    encoder: &ffmpeg::encoder::Audio,
    resampler: &mut Option<ffmpeg::software::resampling::Context>,
    dest_frame: &mut ffmpeg::util::frame::Audio,
    next_pts: &mut i64,
) -> Result<bool, ffmpeg::Error> {
    let mut frame = ffmpeg::util::frame::Audio::empty();

    if decoder.receive_frame(&mut frame).is_ok() {
        let r = resampler.get_or_insert_with(|| {
            ffmpeg::software::resampling::Context::get(
                frame.format(),
                frame.channel_layout(),
                frame.rate(),
                encoder.format(),
                encoder.channel_layout(),
                encoder.rate(),
            )
            .unwrap()
        });

        let required_samples = encoder.frame_size() as usize;
        if r.run(&frame, dest_frame).is_ok() {
            dest_frame.set_pts(Some(*next_pts));
            *next_pts += required_samples as i64;
            return Ok(true);
        }
    }

    Ok(false)
}
