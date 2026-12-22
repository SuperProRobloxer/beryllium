use std::{
    net::{Shutdown, SocketAddr, TcpListener, TcpStream, UdpSocket},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::Duration,
};

use parking_lot::Mutex;

use crate::{
    error::{PlugError, PlugResult},
    frame::{BufPool, PooledBuf},
    transport::{FramedStream, TransportAcceptor, TransportLink},
};

const ACCEPT_POLL_INTERVAL: Duration = Duration::from_millis(20);
const IO_POLL_TIMEOUT: Duration = Duration::from_millis(50);

/// TCP listener accepting incoming Studio/C++ bridge connections.
pub struct TcpAcceptor {
    listener: TcpListener,
    local_label: String,
    max_frame_bytes: usize,
}

impl TcpAcceptor {
    /// Binds a non-blocking TCP listener at `addr` (e.g. `"127.0.0.1:7777"`).
    ///
    /// # Errors
    /// Returns [`PlugError::Io`] if binding fails.
    pub fn bind(addr: &str, max_frame_bytes: usize) -> PlugResult<Self> {
        let listener = TcpListener::bind(addr)?;
        listener.set_nonblocking(true)?;
        let local_label = listener
            .local_addr()
            .map_or_else(|_| addr.to_owned(), |a| format!("tcp://{a}"));
        Ok(Self {
            listener,
            local_label,
            max_frame_bytes,
        })
    }
}

impl TransportAcceptor for TcpAcceptor {
    fn accept(&mut self, stop: &AtomicBool) -> PlugResult<Option<Box<dyn TransportLink>>> {
        while !stop.load(Ordering::Acquire) {
            match self.listener.accept() {
                Ok((stream, peer)) => {
                    let link = TcpLink::from_stream(stream, peer, self.max_frame_bytes)?;
                    return Ok(Some(Box::new(link)));
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(ACCEPT_POLL_INTERVAL);
                }
                Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(err) => return Err(PlugError::Io(err)),
            }
        }
        Ok(None)
    }

    fn local_label(&self) -> &str {
        &self.local_label
    }
}

/// Bidirectional framed TCP link.
pub struct TcpLink {
    inner: FramedStream<TcpStream, TcpStream>,
    shutdown_stream: TcpStream,
    closed: Arc<AtomicBool>,
}

impl TcpLink {
    /// Connects to a remote TCP plug endpoint.
    ///
    /// # Errors
    /// Returns [`PlugError::Io`] if connecting or configuring the socket fails.
    pub fn connect(addr: &str, max_frame_bytes: usize) -> PlugResult<Self> {
        let stream = TcpStream::connect(addr)?;
        let peer = stream.peer_addr()?;
        Self::from_stream(stream, peer, max_frame_bytes)
    }

    fn from_stream(
        stream: TcpStream,
        peer: SocketAddr,
        max_frame_bytes: usize,
    ) -> PlugResult<Self> {
        stream.set_nonblocking(false)?;
        stream.set_nodelay(true)?;
        stream.set_read_timeout(Some(IO_POLL_TIMEOUT))?;
        stream.set_write_timeout(Some(Duration::from_secs(5)))?;

        let writer = stream.try_clone()?;
        let shutdown_stream = stream.try_clone()?;
        let closed = Arc::new(AtomicBool::new(false));
        let label = format!("tcp://{peer}");

        Ok(Self {
            inner: FramedStream::new(stream, writer, max_frame_bytes, label, Arc::clone(&closed)),
            shutdown_stream,
            closed,
        })
    }
}

impl TransportLink for TcpLink {
    fn write_wire(&mut self, wire_bytes: &[u8], pool: &Arc<BufPool>) -> PlugResult<()> {
        self.inner.write_framed(wire_bytes, pool)
    }

    fn read_wire(&mut self, _timeout: Duration, pool: &Arc<BufPool>) -> PlugResult<Option<PooledBuf>> {
        self.inner.read_framed(pool)
    }

    fn shutdown(&self) {
        self.closed.store(true, Ordering::Release);
        let _ = self.shutdown_stream.shutdown(Shutdown::Both);
    }

    fn peer_label(&self) -> &str {
        self.inner.label()
    }
}

/// Datagram UDP link (one datagram = one byte frame, no extra stream length prefix).
pub struct UdpLink {
    socket: UdpSocket,
    peer_addr: Mutex<Option<SocketAddr>>,
    label: String,
    scratch: Vec<u8>,
    closed: Arc<AtomicBool>,
}

impl UdpLink {
    /// Binds a UDP socket at `bind_addr`, optionally targeting `peer_addr`.
    /// If `peer_addr` is `None`, the link automatically latches onto the first sender's address.
    ///
    /// # Errors
    /// Returns [`PlugError::Io`] or [`PlugError::InvalidUri`] on invalid addresses.
    pub fn bind(bind_addr: &str, peer_addr: Option<&str>, max_frame_bytes: usize) -> PlugResult<Self> {
        let socket = UdpSocket::bind(bind_addr)?;
        socket.set_read_timeout(Some(IO_POLL_TIMEOUT))?;

        let parsed_peer = match peer_addr {
            Some(p) => {
                let addr: SocketAddr = p.parse().map_err(|_| PlugError::InvalidUri {
                    uri: p.to_owned(),
                    reason: "invalid UDP peer SocketAddr",
                })?;
                Some(addr)
            }
            None => None,
        };

        let local = socket
            .local_addr()
            .map_or_else(|_| bind_addr.to_owned(), |a| a.to_string());
        let label = match parsed_peer {
            Some(p) => format!("udp://{local}->{p}"),
            None => format!("udp://{local}"),
        };

        // Cap UDP datagram scratch buffer to 64 KiB (max IPv4/IPv6 UDP payload)
        let cap = max_frame_bytes.clamp(2048, 65_535);
        Ok(Self {
            socket,
            peer_addr: Mutex::new(parsed_peer),
            label,
            scratch: vec![0_u8; cap],
            closed: Arc::new(AtomicBool::new(false)),
        })
    }
}

impl TransportLink for UdpLink {
    fn write_wire(&mut self, wire_bytes: &[u8], _pool: &Arc<BufPool>) -> PlugResult<()> {
        if self.closed.load(Ordering::Acquire) {
            return Err(PlugError::Closed);
        }
        let target = *self.peer_addr.lock();
        let Some(addr) = target else {
            return Err(PlugError::WouldBlock);
        };
        let sent = self.socket.send_to(wire_bytes, addr)?;
        if sent != wire_bytes.len() {
            return Err(PlugError::FrameTooLarge {
                size: wire_bytes.len(),
                limit: sent,
            });
        }
        Ok(())
    }

    fn read_wire(&mut self, _timeout: Duration, pool: &Arc<BufPool>) -> PlugResult<Option<PooledBuf>> {
        if self.closed.load(Ordering::Acquire) {
            return Ok(None);
        }
        match self.socket.recv_from(&mut self.scratch) {
            Ok((n, src)) => {
                let mut peer_guard = self.peer_addr.lock();
                if peer_guard.is_none() {
                    *peer_guard = Some(src);
                }
                drop(peer_guard);

                let mut buf = pool.acquire(n);
                buf.as_mut_vec().extend_from_slice(&self.scratch[..n]);
                Ok(Some(buf))
            }
            Err(err)
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                Err(PlugError::WouldBlock)
            }
            Err(err) => Err(PlugError::Io(err)),
        }
    }

    fn shutdown(&self) {
        self.closed.store(true, Ordering::Release);
    }

    fn peer_label(&self) -> &str {
        &self.label
    }
}