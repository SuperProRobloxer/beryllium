use std::{
    io::{self, Stdin, Stdout},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use flume::{Receiver, RecvTimeoutError, Sender, TrySendError};

use crate::{
    error::{PlugError, PlugResult},
    frame::{BufPool, PooledBuf},
    transport::{FramedStream, TransportLink},
};

/// Length-prefixed byte-frame transport over process `stdin`/`stdout`.
///
/// Ideal for out-of-process sandboxed workers launched by `kernel_sandbox.rs`.
pub struct StdioLink {
    inner: FramedStream<Stdin, Stdout>,
    closed: Arc<AtomicBool>,
}

impl StdioLink {
    /// Creates a `StdioLink` using the current process's standard input and output.
    #[must_use]
    pub fn current_process(max_frame_bytes: usize) -> Self {
        let closed = Arc::new(AtomicBool::new(false));
        Self {
            inner: FramedStream::new(
                io::stdin(),
                io::stdout(),
                max_frame_bytes,
                "stdio://".to_owned(),
                Arc::clone(&closed),
            ),
            closed,
        }
    }
}

impl TransportLink for StdioLink {
    fn write_wire(&mut self, wire_bytes: &[u8], pool: &Arc<BufPool>) -> PlugResult<()> {
        self.inner.write_framed(wire_bytes, pool)
    }

    fn read_wire(&mut self, _timeout: Duration, pool: &Arc<BufPool>) -> PlugResult<Option<PooledBuf>> {
        self.inner.read_framed(pool)
    }

    fn shutdown(&self) {
        self.closed.store(true, Ordering::Release);
    }

    fn peer_label(&self) -> &str {
        self.inner.label()
    }
}

/// Zero-I/O in-memory bidirectional byte-frame transport backed by bounded `flume` channels.
pub struct MemLink {
    tx: Sender<PooledBuf>,
    rx: Receiver<PooledBuf>,
    label: String,
    closed: Arc<AtomicBool>,
}

impl MemLink {
    /// Creates a connected pair of [`MemLink`] endpoints with bounded backpressure.
    #[must_use]
    pub fn pair(name: &str, channel_capacity: usize) -> (Self, Self) {
        let (a_tx, b_rx) = flume::bounded(channel_capacity);
        let (b_tx, a_rx) = flume::bounded(channel_capacity);
        let closed_a = Arc::new(AtomicBool::new(false));
        let closed_b = Arc::new(AtomicBool::new(false));
        let label = format!("mem://{name}");
        (
            Self {
                tx: a_tx,
                rx: a_rx,
                label: label.clone(),
                closed: closed_a,
            },
            Self {
                tx: b_tx,
                rx: b_rx,
                label,
                closed: closed_b,
            },
        )
    }
}

impl TransportLink for MemLink {
    fn write_wire(&mut self, wire_bytes: &[u8], pool: &Arc<BufPool>) -> PlugResult<()> {
        if self.closed.load(Ordering::Acquire) {
            return Err(PlugError::Closed);
        }
        let mut buf = pool.acquire(wire_bytes.len());
        buf.as_mut_vec().extend_from_slice(wire_bytes);
        match self.tx.try_send(buf) {
            Ok(()) => Ok(()),
            Err(TrySendError::Full(_)) => Err(PlugError::WouldBlock),
            Err(TrySendError::Disconnected(_)) => Err(PlugError::Closed),
        }
    }

    fn read_wire(&mut self, timeout: Duration, _pool: &Arc<BufPool>) -> PlugResult<Option<PooledBuf>> {
        if self.closed.load(Ordering::Acquire) {
            return Ok(None);
        }
        match self.rx.recv_timeout(timeout) {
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