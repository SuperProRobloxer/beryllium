use std::{
    io::{Read, Write},
    net::{Shutdown, SocketAddr, TcpListener, TcpStream},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread::{self, JoinHandle},
    time::Duration,
};

use flume::{Receiver, RecvTimeoutError, Sender, TrySendError};

use crate::{
    error::{PlugError, PlugResult},
    frame::{BufPool, PooledBuf},
    transport::{TransportAcceptor, TransportLink, WIRE_OVERHEAD_BYTES},
};

const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;
const MAX_HTTP_WORKERS: usize = 32;
const HTTP_CHANNEL_CAP: usize = 256;
const WS_MAGIC_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

// ============================================================================
// HTTP/1.1 Studio Long-Poll Plug (`http://127.0.0.1:port`)
// ============================================================================

/// Zero-tokio HTTP/1.1 endpoint tailored for Roblox Studio `HttpService`.
///
/// Endpoints:
/// - `POST /push` (or `POST /`) with raw `application/octet-stream` body -> delivers to `read_wire`
/// - `GET /poll` (or `GET /`) -> long-polls up to 200ms (or instant with `?wait=0`) for outbound bytes
/// - `GET /health` -> returns `200 OK` (`beryllium-plug/1`)
pub struct HttpStudioLink {
    rx_from_http: Receiver<PooledBuf>,
    tx_to_http: Sender<PooledBuf>,
    closed: Arc<AtomicBool>,
    label: String,
    server_thread: Option<JoinHandle<()>>,
}

impl HttpStudioLink {
    /// Starts an HTTP/1.1 listener bound to `addr`.
    ///
    /// # Errors
    /// Returns [`PlugError::Io`] if binding the TCP listener fails.
    pub fn bind(addr: &str, max_frame_bytes: usize, pool: Arc<BufPool>) -> PlugResult<Self> {
        let listener = TcpListener::bind(addr)?;
        listener.set_nonblocking(true)?;
        let local_label = listener
            .local_addr()
            .map_or_else(|_| format!("http://{addr}"), |a| format!("http://{a}"));

        let (in_tx, in_rx) = flume::bounded(HTTP_CHANNEL_CAP);
        let (out_tx, out_rx) = flume::bounded(HTTP_CHANNEL_CAP);
        let closed = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&closed);
        let active_workers = Arc::new(AtomicUsize::new(0));
        let max_body = max_frame_bytes.saturating_add(WIRE_OVERHEAD_BYTES);

        let handle = thread::Builder::new()
            .name("be-http-plug".to_owned())
            .spawn(move || {
                while !stop_flag.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((stream, _peer)) => {
                            if active_workers.load(Ordering::Acquire) >= MAX_HTTP_WORKERS {
                                drop(stream);
                                continue;
                            }
                            active_workers.fetch_add(1, Ordering::AcqRel);
                            let workers = Arc::clone(&active_workers);
                            let stop = Arc::clone(&stop_flag);
                            let in_tx_c = in_tx.clone();
                            let out_rx_c = out_rx.clone();
                            let pool_c = Arc::clone(&pool);
                            let _ = thread::Builder::new()
                                .name("be-http-conn".to_owned())
                                .spawn(move || {
                                    handle_http_conn(
                                        stream, max_body, &in_tx_c, &out_rx_c, &pool_c, &stop,
                                    );
                                    workers.fetch_sub(1, Ordering::AcqRel);
                                });
                        }
                        Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(15));
                        }
                        Err(err) if err.kind() == std::io::ErrorKind::Interrupted => {}
                        Err(_) => break,
                    }
                }
            })?;

        Ok(Self {
            rx_from_http: in_rx,
            tx_to_http: out_tx,
            closed,
            label: local_label,
            server_thread: Some(handle),
        })
    }
}

impl Drop for HttpStudioLink {
    fn drop(&mut self) {
        self.closed.store(true, Ordering::Release);
        if let Some(h) = self.server_thread.take() {
            let _ = h.join();
        }
    }
}

impl TransportLink for HttpStudioLink {
    fn write_wire(&mut self, wire_bytes: &[u8], pool: &Arc<BufPool>) -> PlugResult<()> {
        if self.closed.load(Ordering::Acquire) {
            return Err(PlugError::Closed);
        }
        let mut buf = pool.acquire(wire_bytes.len());
        buf.as_mut_vec().extend_from_slice(wire_bytes);
        match self.tx_to_http.try_send(buf) {
            Ok(()) => Ok(()),
            Err(TrySendError::Full(_)) => Err(PlugError::WouldBlock),
            Err(TrySendError::Disconnected(_)) => Err(PlugError::Closed),
        }
    }

    fn read_wire(&mut self, timeout: Duration, _pool: &Arc<BufPool>) -> PlugResult<Option<PooledBuf>> {
        if self.closed.load(Ordering::Acquire) {
            return Ok(None);
        }
        match self.rx_from_http.recv_timeout(timeout) {
            Ok(buf) => Ok(Some(buf)),
            Err(RecvTimeoutError::Timeout) => Err(PlugError::WouldBlock),
            Err(RecvTimeoutError::Disconnected) => Ok(None),
        }
    }

    fn shutdown(&self) {
        self.closed.store(true, Ordering::Release);
    }

    fn peer_label(&self) -> &str {
        &self.label
    }
}

fn handle_http_conn(
    mut stream: TcpStream,
    max_body: usize,
    in_tx: &Sender<PooledBuf>,
    out_rx: &Receiver<PooledBuf>,
    pool: &Arc<BufPool>,
    stop: &AtomicBool,
) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));

    let mut raw_buf = Vec::with_capacity(4096);
    while !stop.load(Ordering::Acquire) {
        let Some((head_end, content_len, method, target, close_after)) =
            read_http_head(&mut stream, &mut raw_buf)
        else {
            break;
        };

        if content_len > max_body {
            let _ = write_http_response(&mut stream, 413, "Payload Too Large", b"", true);
            break;
        }

        let body_start = head_end;
        let total_needed = body_start + content_len;
        if !read_exact_into(&mut stream, &mut raw_buf, total_needed) {
            break;
        }

        let path_only = target.split('?').next().unwrap_or(target.as_str());
        let no_wait = target.contains("wait=0");

        if method.eq_ignore_ascii_case("GET") && path_only == "/health" {
            if write_http_response(&mut stream, 200, "OK", b"beryllium-plug/1", close_after).is_err()
            {
                break;
            }
        } else if method.eq_ignore_ascii_case("POST") && (path_only == "/push" || path_only == "/")
        {
            let mut pooled = pool.acquire(content_len);
            pooled
                .as_mut_vec()
                .extend_from_slice(&raw_buf[body_start..total_needed]);
            let resp = match in_tx.try_send(pooled) {
                Ok(()) => write_http_response(&mut stream, 200, "OK", b"", close_after),
                Err(TrySendError::Full(_)) => {
                    write_http_response(&mut stream, 429, "Too Many Requests", b"", close_after)
                }
                Err(TrySendError::Disconnected(_)) => {
                    let _ = write_http_response(&mut stream, 503, "Service Unavailable", b"", true);
                    break;
                }
            };
            if resp.is_err() {
                break;
            }
        } else if method.eq_ignore_ascii_case("GET") && (path_only == "/poll" || path_only == "/")
        {
            let frame_opt = if no_wait {
                out_rx.try_recv().ok()
            } else {
                wait_for_outbound(out_rx, stop, Duration::from_millis(200))
            };
            let resp = match frame_opt {
                Some(frame) => write_http_response(&mut stream, 200, "OK", &frame, close_after),
                None => write_http_response(&mut stream, 204, "No Content", b"", close_after),
            };
            if resp.is_err() {
                break;
            }
        } else if write_http_response(&mut stream, 404, "Not Found", b"", close_after).is_err() {
            break;
        }

        raw_buf.drain(..total_needed);
        if close_after {
            break;
        }
    }
}

fn wait_for_outbound(
    out_rx: &Receiver<PooledBuf>,
    stop: &AtomicBool,
    max_wait: Duration,
) -> Option<PooledBuf> {
    let step = Duration::from_millis(20);
    let mut waited = Duration::ZERO;
    while waited < max_wait && !stop.load(Ordering::Acquire) {
        match out_rx.recv_timeout(step) {
            Ok(buf) => return Some(buf),
            Err(RecvTimeoutError::Timeout) => waited += step,
            Err(RecvTimeoutError::Disconnected) => return None,
        }
    }
    None
}

fn read_http_head(
    stream: &mut TcpStream,
    buf: &mut Vec<u8>,
) -> Option<(usize, usize, String, String, bool)> {
    let mut chunk = [0_u8; 2048];
    loop {
        if let Some(pos) = find_header_end(buf) {
            let head_str = std::str::from_utf8(&buf[..pos]).ok()?;
            let mut lines = head_str.split("\r\n");
            let req_line = lines.next()?;
            let mut parts = req_line.split_whitespace();
            let method = parts.next()?.to_owned();
            let target = parts.next()?.to_owned();

            let mut content_len = 0_usize;
            let mut close_after = false;
            for line in lines {
                if let Some((name, val)) = line.split_once(':') {
                    let name_t = name.trim();
                    let val_t = val.trim();
                    if name_t.eq_ignore_ascii_case("content-length") {
                        content_len = val_t.parse::<usize>().ok()?;
                    } else if name_t.eq_ignore_ascii_case("connection")
                        && val_t.eq_ignore_ascii_case("close")
                    {
                        close_after = true;
                    }
                }
            }
            return Some((pos + 4, content_len, method, target, close_after));
        }

        if buf.len() >= MAX_HTTP_HEADER_BYTES {
            return None;
        }
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => return None,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    }
}

fn read_exact_into(stream: &mut TcpStream, buf: &mut Vec<u8>, needed: usize) -> bool {
    let mut chunk = [0_u8; 8192];
    while buf.len() < needed {
        let to_read = (needed - buf.len()).min(chunk.len());
        match stream.read(&mut chunk[..to_read]) {
            Ok(0) | Err(_) => return false,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    }
    true
}

fn write_http_response(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    body: &[u8],
    close_conn: bool,
) -> std::io::Result<()> {
    let conn_hdr = if close_conn { "close" } else { "keep-alive" };
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: {conn_hdr}\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes())?;
    if !body.is_empty() {
        stream.write_all(body)?;
    }
    stream.flush()
}

#[must_use]
fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

// ============================================================================
// WebSocket RFC 6455 Binary Plug (`ws://127.0.0.1:port`)
// ============================================================================

/// WebSocket (RFC 6455) listener for Studio `WebSocketClient` or external WS bridges.
pub struct WsAcceptor {
    listener: TcpListener,
    local_label: String,
    max_frame_bytes: usize,
}

impl WsAcceptor {
    /// Binds a WebSocket TCP listener at `addr`.
    ///
    /// # Errors
    /// Returns [`PlugError::Io`] on bind failure.
    pub fn bind(addr: &str, max_frame_bytes: usize) -> PlugResult<Self> {
        let listener = TcpListener::bind(addr)?;
        listener.set_nonblocking(true)?;
        let local_label = listener
            .local_addr()
            .map_or_else(|_| format!("ws://{addr}"), |a| format!("ws://{a}"));
        Ok(Self {
            listener,
            local_label,
            max_frame_bytes,
        })
    }
}

impl TransportAcceptor for WsAcceptor {
    fn accept(&mut self, stop: &AtomicBool) -> PlugResult<Option<Box<dyn TransportLink>>> {
        while !stop.load(Ordering::Acquire) {
            match self.listener.accept() {
                Ok((stream, peer)) => {
                    if let Ok(link) = WsLink::accept_handshake(stream, peer, self.max_frame_bytes) {
                        return Ok(Some(Box::new(link)));
                    }
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(20));
                }
                Err(err) if err.kind() == std::io::ErrorKind::Interrupted => {}
                Err(err) => return Err(PlugError::Io(err)),
            }
        }
        Ok(None)
    }

    fn local_label(&self) -> &str {
        &self.local_label
    }
}

/// Bidirectional RFC 6455 binary WebSocket link.
pub struct WsLink {
    stream: TcpStream,
    max_wire_bytes: usize,
    frag_buf: Vec<u8>,
    label: String,
    closed: Arc<AtomicBool>,
}

impl WsLink {
    fn accept_handshake(
        mut stream: TcpStream,
        peer: SocketAddr,
        max_frame_bytes: usize,
    ) -> PlugResult<Self> {
        stream.set_nonblocking(false)?;
        stream.set_nodelay(true)?;
        stream.set_read_timeout(Some(Duration::from_secs(3)))?;
        stream.set_write_timeout(Some(Duration::from_secs(5)))?;

        let mut req_buf = Vec::with_capacity(2048);
        let mut chunk = [0_u8; 1024];
        let head_end = loop {
            if let Some(pos) = find_header_end(&req_buf) {
                break pos;
            }
            if req_buf.len() >= MAX_HTTP_HEADER_BYTES {
                return Err(PlugError::MalformedFrame("WebSocket upgrade header too large"));
            }
            let n = stream.read(&mut chunk)?;
            if n == 0 {
                return Err(PlugError::Closed);
            }
            req_buf.extend_from_slice(&chunk[..n]);
        };

        let head_str = std::str::from_utf8(&req_buf[..head_end])
            .map_err(|_| PlugError::MalformedFrame("non-UTF8 WebSocket upgrade request"))?;
        let mut ws_key: Option<&str> = None;
        for line in head_str.split("\r\n").skip(1) {
            if let Some((name, val)) = line.split_once(':')
                && name.trim().eq_ignore_ascii_case("sec-websocket-key")
            {
                ws_key = Some(val.trim());
            }
        }
        let Some(key) = ws_key else {
            let _ = stream.write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n");
            return Err(PlugError::MalformedFrame("missing Sec-WebSocket-Key"));
        };

        let accept_token = compute_ws_accept(key);
        let resp = format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept_token}\r\n\r\n"
        );
        stream.write_all(resp.as_bytes())?;
        stream.flush()?;
        stream.set_read_timeout(Some(Duration::from_millis(50)))?;

        Ok(Self {
            stream,
            max_wire_bytes: max_frame_bytes.saturating_add(WIRE_OVERHEAD_BYTES),
            frag_buf: Vec::new(),
            label: format!("ws://{peer}"),
            closed: Arc::new(AtomicBool::new(false)),
        })
    }

    fn write_ws_frame(&mut self, opcode: u8, payload: &[u8]) -> PlugResult<()> {
        let mut hdr = [0_u8; 10];
        hdr[0] = 0x80 | (opcode & 0x0F);
        let hdr_len = if payload.len() <= 125 {
            hdr[1] = u8::try_from(payload.len()).unwrap_or(125);
            2
        } else if payload.len() <= usize::from(u16::MAX) {
            hdr[1] = 126;
            let len16 = u16::try_from(payload.len()).unwrap_or(u16::MAX).to_be_bytes();
            hdr[2..4].copy_from_slice(&len16);
            4
        } else {
            hdr[1] = 127;
            let len64 = u64::try_from(payload.len()).unwrap_or(u64::MAX).to_be_bytes();
            hdr[2..10].copy_from_slice(&len64);
            10
        };

        self.stream.write_all(&hdr[..hdr_len])?;
        if !payload.is_empty() {
            self.stream.write_all(payload)?;
        }
        self.stream.flush()?;
        Ok(())
    }

    fn read_exact_timeout(&mut self, dst: &mut [u8], allow_would_block: bool) -> PlugResult<bool> {
        let mut offset = 0_usize;
        while offset < dst.len() {
            match self.stream.read(&mut dst[offset..]) {
                Ok(0) => return Ok(false),
                Ok(n) => offset += n,
                Err(err)
                    if matches!(
                        err.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    if offset == 0 && allow_would_block {
                        return Err(PlugError::WouldBlock);
                    }
                    if self.closed.load(Ordering::Acquire) {
                        return Ok(false);
                    }
                }
                Err(err) if err.kind() == std::io::ErrorKind::Interrupted => {}
                Err(err) => return Err(PlugError::Io(err)),
            }
        }
        Ok(true)
    }
}

impl TransportLink for WsLink {
    fn write_wire(&mut self, wire_bytes: &[u8], _pool: &Arc<BufPool>) -> PlugResult<()> {
        if self.closed.load(Ordering::Acquire) {
            return Err(PlugError::Closed);
        }
        if wire_bytes.len() > self.max_wire_bytes {
            return Err(PlugError::FrameTooLarge {
                size: wire_bytes.len(),
                limit: self.max_wire_bytes,
            });
        }
        self.write_ws_frame(0x02, wire_bytes)
    }

    fn read_wire(&mut self, _timeout: Duration, pool: &Arc<BufPool>) -> PlugResult<Option<PooledBuf>> {
        loop {
            if self.closed.load(Ordering::Acquire) {
                return Ok(None);
            }

            let mut hdr2 = [0_u8; 2];
            if !self.read_exact_timeout(&mut hdr2, true)? {
                return Ok(None);
            }

            let fin = (hdr2[0] & 0x80) != 0;
            let opcode = hdr2[0] & 0x0F;
            let masked = (hdr2[1] & 0x80) != 0;
            let len7 = hdr2[1] & 0x7F;

            if !masked {
                // RFC 6455 Section 5.1: client-to-server frames MUST be masked.
                return Err(PlugError::MalformedFrame("unmasked client WebSocket frame"));
            }

            let payload_len = match len7 {
                126 => {
                    let mut ext = [0_u8; 2];
                    if !self.read_exact_timeout(&mut ext, false)? {
                        return Ok(None);
                    }
                    usize::from(u16::from_be_bytes(ext))
                }
                127 => {
                    let mut ext = [0_u8; 8];
                    if !self.read_exact_timeout(&mut ext, false)? {
                        return Ok(None);
                    }
                    usize::try_from(u64::from_be_bytes(ext)).map_err(|_| {
                        PlugError::FrameTooLarge {
                            size: usize::MAX,
                            limit: self.max_wire_bytes,
                        }
                    })?
                }
                n => usize::from(n),
            };

            if payload_len > self.max_wire_bytes {
                return Err(PlugError::FrameTooLarge {
                    size: payload_len,
                    limit: self.max_wire_bytes,
                });
            }

            let mut mask_key = [0_u8; 4];
            if !self.read_exact_timeout(&mut mask_key, false)? {
                return Ok(None);
            }

            let mut buf = pool.acquire(payload_len);
            let vec = buf.as_mut_vec();
            vec.resize(payload_len, 0);
            if payload_len > 0 && !self.read_exact_timeout(vec, false)? {
                return Ok(None);
            }
            for (idx, byte) in vec.iter_mut().enumerate() {
                *byte ^= mask_key[idx & 3];
            }

            match opcode {
                0x08 => {
                    // Close frame
                    let _ = self.write_ws_frame(0x08, &[]);
                    return Ok(None);
                }
                0x09 => {
                    // Ping -> Pong
                    let pong_data = vec.clone();
                    let _ = self.write_ws_frame(0x0A, &pong_data);
                }
                0x0A => {
                    // Pong -> ignore
                }
                0x01 | 0x02 => {
                    if fin && self.frag_buf.is_empty() {
                        return Ok(Some(buf));
                    }
                    if self.frag_buf.len() + vec.len() > self.max_wire_bytes {
                        self.frag_buf.clear();
                        return Err(PlugError::FrameTooLarge {
                            size: self.frag_buf.len() + vec.len(),
                            limit: self.max_wire_bytes,
                        });
                    }
                    self.frag_buf.extend_from_slice(vec);
                }
                0x00 => {
                    if self.frag_buf.len() + vec.len() > self.max_wire_bytes {
                        self.frag_buf.clear();
                        return Err(PlugError::FrameTooLarge {
                            size: self.frag_buf.len() + vec.len(),
                            limit: self.max_wire_bytes,
                        });
                    }
                    self.frag_buf.extend_from_slice(vec);
                    if fin {
                        let mut out = pool.acquire(self.frag_buf.len());
                        out.as_mut_vec().extend_from_slice(&self.frag_buf);
                        self.frag_buf.clear();
                        return Ok(Some(out));
                    }
                }
                _ => return Err(PlugError::MalformedFrame("unsupported WebSocket opcode")),
            }
        }
    }

    fn shutdown(&self) {
        self.closed.store(true, Ordering::Release);
        let _ = self.stream.shutdown(Shutdown::Both);
    }

    fn peer_label(&self) -> &str {
        &self.label
    }
}

// ============================================================================
// Zero-Dependency RFC 3174 SHA-1 & Base64 (for RFC 6455 Sec-WebSocket-Accept)
// ============================================================================

fn compute_ws_accept(client_key: &str) -> String {
    let mut combined = Vec::with_capacity(client_key.len() + WS_MAGIC_GUID.len());
    combined.extend_from_slice(client_key.as_bytes());
    combined.extend_from_slice(WS_MAGIC_GUID.as_bytes());
    let digest = sha1_digest(&combined);
    base64_encode(&digest)
}

fn sha1_digest(input: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [
        0x6745_2301,
        0xEFCD_AB89,
        0x98BA_DCFE,
        0x1032_5476,
        0xC3D2_E1F0,
    ];

    let bit_len = (input.len() as u64).wrapping_mul(8);
    let mut msg = Vec::with_capacity(input.len() + 72);
    msg.extend_from_slice(input);
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for block in msg.chunks_exact(64) {
        let mut w = [0_u32; 80];
        for (idx, word) in w[..16].iter_mut().enumerate() {
            let off = idx * 4;
            *word = u32::from_be_bytes([block[off], block[off + 1], block[off + 2], block[off + 3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }

        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999_u32),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1_u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC_u32),
                _ => (b ^ c ^ d, 0xCA62_C1D6_u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }

    let mut out = [0_u8; 20];
    for (idx, word) in h.iter().enumerate() {
        out[idx * 4..idx * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

fn base64_encode(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = u32::from(*chunk.get(1).unwrap_or(&0));
        let b2 = u32::from(*chunk.get(2).unwrap_or(&0));
        let triple = (b0 << 16) | (b1 << 8) | b2;

        out.push(char::from(TABLE[((triple >> 18) & 0x3F) as usize]));
        out.push(char::from(TABLE[((triple >> 12) & 0x3F) as usize]));
        out.push(if chunk.len() > 1 {
            char::from(TABLE[((triple >> 6) & 0x3F) as usize])
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            char::from(TABLE[(triple & 0x3F) as usize])
        } else {
            '='
        });
    }
    out
}