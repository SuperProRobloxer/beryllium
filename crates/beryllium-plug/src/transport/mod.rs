pub mod stdio_mem;
pub mod tcp_udp;
pub mod unix_pipe;
pub mod http_ws;
pub mod shm;

use std::{
    io::{Read, Write},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use crate::{
    error::{PlugError, PlugResult},
    frame::{BufPool, PooledBuf, StreamFramer, pack_stream_frame},
};

/// Maximum overhead allowed on top of `max_frame_bytes` for stream framing.
const WIRE_OVERHEAD_BYTES: usize = 32;

/// Parsed transport endpoint scheme and target address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EndpointSpec {
    TcpListen { addr: String },
    TcpConnect { addr: String },
    Udp { bind: String, peer: Option<String> },
    PipeListen { name: String },
    PipeConnect { name: String },
    UnixListen { path: String },
    UnixConnect { path: String },
    Stdio,
    Mem { name: String },
    Shm { name: String, capacity: usize },
    ShmConnect { name: String, capacity: usize },
    HttpListen { addr: String },
    WsListen { addr: String },
}

impl EndpointSpec {
    /// Parses a connection URI into a typed [`EndpointSpec`].
    ///
    /// Supported schemes:
    /// - `tcp://127.0.0.1:7777` (listen) / `tcp+connect://127.0.0.1:7777` (dial)
    /// - `udp://127.0.0.1:7778` or `udp://127.0.0.1:7778?peer=127.0.0.1:7779`
    /// - `pipe://beryllium` or `pipe://\\.\pipe\beryllium` / `pipe+connect://beryllium`
    /// - `unix:///tmp/be.sock` / `unix+connect:///tmp/be.sock`
    /// - `stdio://`
    /// - `mem://channel_name`
    /// - `shm://name?cap=65536` (Batch 3)
    /// - `http://127.0.0.1:7780` (Batch 3)
    /// - `ws://127.0.0.1:7781` (Batch 3)
    ///
    /// # Errors
    /// Returns [`PlugError::InvalidUri`] or [`PlugError::UnsupportedTransport`].
    pub fn parse(uri: &str) -> PlugResult<Self> {
        let Some((scheme, rest)) = uri.split_once("://") else {
            return Err(PlugError::InvalidUri {
                uri: uri.to_owned(),
                reason: "missing '://' scheme separator",
            });
        };

        let (target, query) = rest.split_once('?').unwrap_or((rest, ""));

        match scheme {
            "tcp" => require_non_empty(uri, target).map(|addr| Self::TcpListen { addr }),
            "tcp+connect" => require_non_empty(uri, target).map(|addr| Self::TcpConnect { addr }),
            "udp" => {
                let bind = require_non_empty(uri, target)?;
                let peer = parse_query_param(query, "peer").map(str::to_owned);
                Ok(Self::Udp { bind, peer })
            }
            "pipe" => require_non_empty(uri, target).map(|name| Self::PipeListen { name }),
            "pipe+connect" => {
                require_non_empty(uri, target).map(|name| Self::PipeConnect { name })
            }
            "unix" => require_non_empty(uri, target).map(|path| Self::UnixListen { path }),
            "unix+connect" => {
                require_non_empty(uri, target).map(|path| Self::UnixConnect { path })
            }
            "stdio" => Ok(Self::Stdio),
            "mem" => {
                let name = if target.is_empty() {
                    "default".to_owned()
                } else {
                    target.to_owned()
                };
                Ok(Self::Mem { name })
            }
            "shm" => {
                let name = require_non_empty(uri, target)?;
                let capacity = parse_query_param(query, "cap")
                    .and_then(|v| v.parse::<usize>().ok())
                    .unwrap_or(1024 * 1024);
                Ok(Self::Shm { name, capacity })
            }
            "shm+connect" => {
                let name = require_non_empty(uri, target)?;
                let capacity = parse_query_param(query, "cap")
                    .and_then(|v| v.parse::<usize>().ok())
                    .unwrap_or(1024 * 1024);
                Ok(Self::ShmConnect { name, capacity })
            }
            
            "http" => require_non_empty(uri, target).map(|addr| Self::HttpListen { addr }),
            "ws" => require_non_empty(uri, target).map(|addr| Self::WsListen { addr }),
            other => Err(PlugError::UnsupportedTransport {
                scheme: other.to_owned(),
            }),
        }
    }
}

fn require_non_empty(full_uri: &str, value: &str) -> PlugResult<String> {
    if value.trim().is_empty() {
        return Err(PlugError::InvalidUri {
            uri: full_uri.to_owned(),
            reason: "empty endpoint target",
        });
    }
    Ok(value.to_owned())
}

#[must_use]
fn parse_query_param<'a>(query: &'a str, key: &str) -> Option<&'a str> {
    query.split('&').find_map(|pair| {
        let (k, v) = pair.split_once('=')?;
        if k == key && !v.is_empty() {
            Some(v)
        } else {
            None
        }
    })
}

/// Active bidirectional byte-frame transport link.
pub trait TransportLink: Send {
    /// Sends a single encoded wire payload to the peer.
    ///
    /// # Errors
    /// Returns [`PlugError`] if the link is closed or I/O fails.
    fn write_wire(&mut self, wire_bytes: &[u8], pool: &Arc<BufPool>) -> PlugResult<()>;

    /// Reads the next complete wire payload from the peer.
    ///
    /// Returns `Ok(None)` on clean EOF/disconnect, `Err(PlugError::WouldBlock)` or
    /// `Err(PlugError::TimedOut)` if no complete frame arrived before `timeout`.
    ///
    /// # Errors
    /// Returns [`PlugError`] on framing, bounds, or OS I/O errors.
    fn read_wire(&mut self, timeout: Duration, pool: &Arc<BufPool>) -> PlugResult<Option<PooledBuf>>;

    /// Signals any blocked read/write to abort promptly.
    fn shutdown(&self);

    /// Human-readable peer identifier for `bridge_inspector` and logs.
    fn peer_label(&self) -> &str;
}

/// Listener/server-side transport that accepts incoming [`TransportLink`]s.
pub trait TransportAcceptor: Send {
    /// Polls/waits for the next incoming link until `stop` becomes `true`.
    ///
    /// Returns `Ok(None)` when `stop` is triggered.
    ///
    /// # Errors
    /// Returns [`PlugError`] on fatal listener failure.
    fn accept(&mut self, stop: &AtomicBool) -> PlugResult<Option<Box<dyn TransportLink>>>;

    /// Local bound endpoint label.
    fn local_label(&self) -> &str;
}

/// Either a single pre-connected link or an acceptor yielding incoming links.
pub enum TransportEntry {
    Link(Box<dyn TransportLink>),
    Acceptor(Box<dyn TransportAcceptor>),
}

/// Shared stream-framing adapter for `Read`/`Write` byte streams (`TCP`, `AF_UNIX`, `Stdio`, Pipes).
pub struct FramedStream<R, W> {
    reader: R,
    writer: W,
    framer: StreamFramer,
    scratch: Vec<u8>,
    label: String,
    closed: Arc<AtomicBool>,
}

impl<R: Read + Send, W: Write + Send> FramedStream<R, W> {
    /// Wraps a reader/writer pair with incremental length-prefixed framing.
    #[must_use]
    pub fn new(
        reader: R,
        writer: W,
        max_frame_bytes: usize,
        label: String,
        closed: Arc<AtomicBool>,
    ) -> Self {
        Self {
            reader,
            writer,
            framer: StreamFramer::new(max_frame_bytes.saturating_add(WIRE_OVERHEAD_BYTES)),
            scratch: vec![0_u8; 64 * 1024],
            label,
            closed,
        }
    }

    /// Reads the next framed payload, draining already-buffered frames before reading from OS.
    ///
    /// # Errors
    /// Returns [`PlugError`] on I/O, framing, or size-limit errors.
    pub fn read_framed(&mut self, pool: &Arc<BufPool>) -> PlugResult<Option<PooledBuf>> {
        loop {
            if let Some(wire_slice) = self.framer.next_frame()? {
                let mut buf = pool.acquire(wire_slice.len());
                buf.as_mut_vec().extend_from_slice(wire_slice);
                return Ok(Some(buf));
            }

            if self.closed.load(Ordering::Acquire) {
                return Ok(None);
            }

            match self.reader.read(&mut self.scratch) {
                Ok(0) => return Ok(None),
                Ok(n) => self.framer.push_bytes(&self.scratch[..n]),
                Err(err)
                    if matches!(
                        err.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    return Err(PlugError::WouldBlock);
                }
                Err(err) if err.kind() == std::io::ErrorKind::Interrupted => {},
                Err(err) => return Err(PlugError::Io(err)),
            }
        }
    }

    /// Writes a length-prefixed wire payload in a single contiguous write when possible.
    ///
    /// # Errors
    /// Returns [`PlugError`] on write failure or closed stream.
    pub fn write_framed(&mut self, wire_bytes: &[u8], pool: &Arc<BufPool>) -> PlugResult<()> {
        if self.closed.load(Ordering::Acquire) {
            return Err(PlugError::Closed);
        }
        let packed = pack_stream_frame(wire_bytes, pool)?;
        self.writer.write_all(&packed)?;
        self.writer.flush()?;
        Ok(())
    }

    /// Marks the stream as shut down.
    pub fn mark_closed(&self) {
        self.closed.store(true, Ordering::Release);
    }

    /// Returns the peer label.
    #[must_use]
    pub fn label(&self) -> &str {
        &self.label
    }
}