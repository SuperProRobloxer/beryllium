use std::{
    ffi::c_void,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    thread::{self, JoinHandle},
    time::Duration,
};

use flume::{Receiver, RecvTimeoutError, Sender, TryRecvError, TrySendError};
use parking_lot::Mutex;

use crate::{
    error::{BeStatus, PlugError, PlugResult},
    frame::{
        BufPool, CompactHeader, FrameCodecConfig, PlugFrame, PooledBuf, decode_wire_payload,
        encode_wire_payload,
    },
    transport::{
        EndpointSpec, TransportEntry, TransportLink,
        http_ws::{HttpStudioLink, WsAcceptor},
        shm::{ShmLink, ShmRole},
        stdio_mem::{MemLink, StdioLink},
        tcp_udp::{TcpAcceptor, TcpLink, UdpLink},
        unix_pipe::{UnixAcceptor, UnixLink, open_pipe_connect, open_pipe_listen},
    },
};

const DEFAULT_CHANNEL_CAP: usize = 512;
const DEFAULT_SHM_CAP: usize = 1024 * 1024;
const TX_BURST_LIMIT: usize = 16;

/// Decision returned by a [`PlugGate`] for connections and frames.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GateVerdict {
    Allow,
    Deny(String),
}

/// Optional host hook for trust verification, friction gating, and live inspection.
pub trait PlugGate: Send + Sync {
    /// Called when a peer link is established or accepted.
    fn on_connect(&self, _peer_label: &str) -> GateVerdict {
        GateVerdict::Allow
    }

    /// Called for each decoded inbound frame before delivery to the consumer.
    fn on_rx(&self, _peer_label: &str, _frame: &PlugFrame) -> GateVerdict {
        GateVerdict::Allow
    }

    /// Called for each outbound frame before wire encoding and transmission.
    fn on_tx(&self, _header: CompactHeader, _payload: &[u8]) -> GateVerdict {
        GateVerdict::Allow
    }

    /// Called when a peer disconnects or fails.
    fn on_disconnect(&self, _peer_label: &str, _reason: Option<&str>) {}
}

/// Default permissive gate used when no host trust policy is attached.
#[derive(Debug, Default)]
pub struct AllowAllGate;

impl PlugGate for AllowAllGate {}

/// Lifecycle and diagnostic events emitted for UI / `bridge_inspector`.
#[derive(Debug, Clone)]
pub enum PlugEvent {
    Listening { endpoint: String },
    Connected { peer: String },
    Disconnected { peer: String, reason: Option<String> },
    Rejected { peer: String, reason: String },
    FrameDropped { direction: &'static str, reason: String },
    IoError { detail: String },
}

/// Configuration for opening a [`Plug`].
#[derive(Debug, Clone)]
pub struct PlugConfig {
    pub frame: FrameCodecConfig,
    pub inbound_capacity: usize,
    pub outbound_capacity: usize,
    pub shm_capacity: usize,
    pub poll_timeout: Duration,
    /// When `true` (default), listener plugs keep accepting new peers after a peer disconnects.
    pub auto_reaccept: bool,
}

impl Default for PlugConfig {
    fn default() -> Self {
        Self {
            frame: FrameCodecConfig::default(),
            inbound_capacity: DEFAULT_CHANNEL_CAP,
            outbound_capacity: DEFAULT_CHANNEL_CAP,
            shm_capacity: DEFAULT_SHM_CAP,
            poll_timeout: Duration::from_millis(20),
            auto_reaccept: true,
        }
    }
}

/// Point-in-time atomic snapshot of plug throughput and state.
#[derive(Debug, Clone, Copy, Default)]
pub struct PlugStatsSnapshot {
    pub rx_frames: u64,
    pub tx_frames: u64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub dropped_frames: u64,
    pub connected: bool,
    pub closed: bool,
}

struct PlugCounters {
    rx_frames: AtomicU64,
    tx_frames: AtomicU64,
    rx_bytes: AtomicU64,
    tx_bytes: AtomicU64,
    dropped_frames: AtomicU64,
    connected: AtomicBool,
    closed: AtomicBool,
}

impl PlugCounters {
    fn new() -> Self {
        Self {
            rx_frames: AtomicU64::new(0),
            tx_frames: AtomicU64::new(0),
            rx_bytes: AtomicU64::new(0),
            tx_bytes: AtomicU64::new(0),
            dropped_frames: AtomicU64::new(0),
            connected: AtomicBool::new(false),
            closed: AtomicBool::new(false),
        }
    }

    fn snapshot(&self) -> PlugStatsSnapshot {
        PlugStatsSnapshot {
            rx_frames: self.rx_frames.load(Ordering::Relaxed),
            tx_frames: self.tx_frames.load(Ordering::Relaxed),
            rx_bytes: self.rx_bytes.load(Ordering::Relaxed),
            tx_bytes: self.tx_bytes.load(Ordering::Relaxed),
            dropped_frames: self.dropped_frames.load(Ordering::Relaxed),
            connected: self.connected.load(Ordering::Acquire),
            closed: self.closed.load(Ordering::Acquire),
        }
    }
}

/// C-ABI callback invoked on inbound frames when push-mode is active.
pub type RawRxCallback = unsafe extern "C" fn(
    user_data: *mut c_void,
    channel: u16,
    flags: u8,
    meta: u16,
    data: *const u8,
    len: usize,
);

#[derive(Clone, Copy)]
pub(crate) struct RxCallbackSlot {
    pub cb: RawRxCallback,
    pub user_data: *mut c_void,
}

// SAFETY: C/C++ callers registering a callback contractually guarantee `user_data` and `cb`
// are thread-safe to invoke from the plug's background I/O thread.
unsafe impl Send for RxCallbackSlot {}
// SAFETY: Protected by `Mutex` and safe to invoke across threads per C-ABI contract.
unsafe impl Sync for RxCallbackSlot {}

/// C-ABI vtable allowing community C/C++ bridges to supply any custom byte transport.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct BeTransportVTable {
    pub user_data: *mut c_void,
    pub send_fn: Option<
        unsafe extern "C" fn(user_data: *mut c_void, data: *const u8, len: usize) -> i32,
    >,
    pub recv_fn: Option<
        unsafe extern "C" fn(
            user_data: *mut c_void,
            out_buf: *mut u8,
            out_cap: usize,
            out_len: *mut usize,
            timeout_ms: u32,
        ) -> i32,
    >,
    pub shutdown_fn: Option<unsafe extern "C" fn(user_data: *mut c_void)>,
    pub destroy_fn: Option<unsafe extern "C" fn(user_data: *mut c_void)>,
}

// SAFETY: Custom vtable `user_data` is exclusively owned by `FfiTransportLink` on the I/O thread
// (except `shutdown_fn` if invoked).
unsafe impl Send for BeTransportVTable {}

struct FfiTransportLink {
    vtable: BeTransportVTable,
    label: String,
    max_wire_bytes: usize,
    closed: Arc<AtomicBool>,
}

impl FfiTransportLink {
    fn new(label: String, vtable: BeTransportVTable, max_frame_bytes: usize) -> PlugResult<Self> {
        if vtable.send_fn.is_none() || vtable.recv_fn.is_none() {
            return Err(PlugError::InvalidArg(
                "custom transport vtable requires both send_fn and recv_fn",
            ));
        }
        Ok(Self {
            vtable,
            label,
            max_wire_bytes: max_frame_bytes.saturating_add(32),
            closed: Arc::new(AtomicBool::new(false)),
        })
    }
}

impl Drop for FfiTransportLink {
    fn drop(&mut self) {
        if let Some(destroy) = self.vtable.destroy_fn {
            // SAFETY: Calling community-provided cleanup once on `FfiTransportLink` drop.
            unsafe {
                destroy(self.vtable.user_data);
            }
        }
    }
}

impl TransportLink for FfiTransportLink {
    fn write_wire(&mut self, wire_bytes: &[u8], _pool: &Arc<BufPool>) -> PlugResult<()> {
        if self.closed.load(Ordering::Acquire) {
            return Err(PlugError::Closed);
        }
        let Some(send_fn) = self.vtable.send_fn else {
            return Err(PlugError::InvalidArg("missing send_fn"));
        };
        let ptr = if wire_bytes.is_empty() {
            std::ptr::NonNull::<u8>::dangling().as_ptr()
        } else {
            wire_bytes.as_ptr()
        };
        // SAFETY: `ptr` is valid for `wire_bytes.len()` bytes for the duration of the call.
        let rc = unsafe { send_fn(self.vtable.user_data, ptr, wire_bytes.len()) };
        map_ffi_rc(rc)
    }

    fn read_wire(&mut self, timeout: Duration, pool: &Arc<BufPool>) -> PlugResult<Option<PooledBuf>> {
        if self.closed.load(Ordering::Acquire) {
            return Ok(None);
        }
        let Some(recv_fn) = self.vtable.recv_fn else {
            return Err(PlugError::InvalidArg("missing recv_fn"));
        };
        let timeout_ms = u32::try_from(timeout.as_millis()).unwrap_or(20);

        let mut buf = pool.acquire(4096);
        let vec = buf.as_mut_vec();
        vec.resize(vec.capacity().max(4096), 0);
        let mut out_len = 0_usize;

        // SAFETY: `vec` is valid writable storage of `vec.len()` bytes and `out_len` is a valid stack pointer.
        let rc = unsafe {
            recv_fn(
                self.vtable.user_data,
                vec.as_mut_ptr(),
                vec.len(),
                &raw mut out_len,
                timeout_ms,
            )
        };

        if rc == BeStatus::BufferTooSmall.as_i32() {
            if out_len > self.max_wire_bytes {
                return Err(PlugError::FrameTooLarge {
                    size: out_len,
                    limit: self.max_wire_bytes,
                });
            }
            vec.resize(out_len, 0);
            let mut retry_len = 0_usize;
            // SAFETY: Resized `vec` now has `out_len` writable bytes.
            let retry_rc = unsafe {
                recv_fn(
                    self.vtable.user_data,
                    vec.as_mut_ptr(),
                    vec.len(),
                    &raw mut retry_len,
                    timeout_ms,
                )
            };
            return finish_ffi_recv(retry_rc, retry_len, buf);
        }

        finish_ffi_recv(rc, out_len, buf)
    }

    fn shutdown(&self) {
        self.closed.store(true, Ordering::Release);
        if let Some(shut) = self.vtable.shutdown_fn {
            // SAFETY: Community-provided shutdown callback.
            unsafe {
                shut(self.vtable.user_data);
            }
        }
    }

    fn peer_label(&self) -> &str {
        &self.label
    }
}

fn finish_ffi_recv(rc: i32, out_len: usize, mut buf: PooledBuf) -> PlugResult<Option<PooledBuf>> {
    if rc == BeStatus::Ok.as_i32() {
        let vec = buf.as_mut_vec();
        if out_len > vec.len() {
            return Err(PlugError::MalformedFrame(
                "custom transport reported out_len > buffer capacity",
            ));
        }
        vec.truncate(out_len);
        Ok(Some(buf))
    } else if rc == BeStatus::Closed.as_i32() {
        Ok(None)
    } else {
        Err(rc_to_plug_error(rc))
    }
}

fn map_ffi_rc(rc: i32) -> PlugResult<()> {
    if rc == BeStatus::Ok.as_i32() {
        Ok(())
    } else {
        Err(rc_to_plug_error(rc))
    }
}

fn rc_to_plug_error(rc: i32) -> PlugError {
    if rc == BeStatus::WouldBlock.as_i32() {
        PlugError::WouldBlock
    } else if rc == BeStatus::TimedOut.as_i32() {
        PlugError::TimedOut
    } else if rc == BeStatus::Closed.as_i32() {
        PlugError::Closed
    } else if rc == BeStatus::FrameTooLarge.as_i32() {
        PlugError::FrameTooLarge { size: 0, limit: 0 }
    } else if rc == BeStatus::TrustDenied.as_i32() {
        PlugError::TrustDenied("denied by custom transport".to_owned())
    } else {
        PlugError::Io(std::io::Error::other(format!(
            "custom transport error code {rc}"
        )))
    }
}

/// Universal, transport-agnostic byte-frame endpoint ("The Plug").
pub struct Plug {
    tx_out: Sender<PooledBuf>,
    rx_in: Receiver<PlugFrame>,
    pool: Arc<BufPool>,
    config: PlugConfig,
    gate: Arc<dyn PlugGate>,
    counters: Arc<PlugCounters>,
    stop: Arc<AtomicBool>,
    rx_callback: Arc<Mutex<Option<RxCallbackSlot>>>,
    worker: Option<JoinHandle<()>>,
}

impl Plug {
    /// Opens a plug bound to or connected to `uri`.
    ///
    /// Examples:
    /// - `"tcp://127.0.0.1:7777"` / `"tcp+connect://127.0.0.1:7777"`
    /// - `"udp://127.0.0.1:7778"` / `"udp://127.0.0.1:7778?peer=127.0.0.1:7779"`
    /// - `"pipe://beryllium"` / `"pipe+connect://beryllium"`
    /// - `"unix:///tmp/be.sock"` / `"unix+connect:///tmp/be.sock"`
    /// - `"shm://beryllium_shm?cap=1048576"` / `"shm+connect://beryllium_shm?cap=1048576"`
    /// - `"http://127.0.0.1:7780"` (Studio `HttpService` long-poll)
    /// - `"ws://127.0.0.1:7781"` (WebSocket RFC 6455)
    /// - `"stdio://"`
    ///
    /// # Errors
    /// Returns [`PlugError`] if the URI is invalid or binding/connecting fails.
    pub fn open(uri: &str, config: PlugConfig) -> PlugResult<Self> {
        Self::open_with_hooks(uri, config, Arc::new(AllowAllGate), None)
    }

    /// Opens a plug with an attached [`PlugGate`] and optional [`PlugEvent`] stream for UI inspection.
    ///
    /// # Errors
    /// Returns [`PlugError`] if the URI is invalid or binding/connecting fails.
    pub fn open_with_hooks(
        uri: &str,
        config: PlugConfig,
        gate: Arc<dyn PlugGate>,
        events: Option<Sender<PlugEvent>>,
    ) -> PlugResult<Self> {
        let pool = BufPool::new(64, 256 * 1024);
        let spec = EndpointSpec::parse(uri)?;
        let entry = build_transport(&spec, &config, &pool)?;
        Self::spawn_from_entry(entry, config, pool, gate, events)
    }

    /// Creates an in-memory connected pair of plugs (`mem://name`) for testing or `ghost_run`.
    #[must_use]
    pub fn pair(name: &str, config: PlugConfig) -> (Self, Self) {
        let pool_a = BufPool::new(64, 256 * 1024);
        let pool_b = BufPool::new(64, 256 * 1024);
        let (link_a, link_b) = MemLink::pair(name, config.inbound_capacity.max(32));
        let gate_a: Arc<dyn PlugGate> = Arc::new(AllowAllGate);
        let gate_b: Arc<dyn PlugGate> = Arc::new(AllowAllGate);

        // `spawn_from_entry` only fails if `thread::Builder::spawn` fails at OS thread limit.
        let plug_a = Self::spawn_from_entry(
            TransportEntry::Link(Box::new(link_a)),
            config.clone(),
            pool_a,
            gate_a,
            None,
        )
        .unwrap_or_else(|_| Self::closed_stub(config.clone()));
        let plug_b = Self::spawn_from_entry(
            TransportEntry::Link(Box::new(link_b)),
            config,
            pool_b,
            gate_b,
            None,
        )
        .unwrap_or_else(|_| Self::closed_stub(PlugConfig::default()));

        (plug_a, plug_b)
    }

    /// Opens a plug backed by a community C/C++ [`BeTransportVTable`].
    ///
    /// # Errors
    /// Returns [`PlugError`] if the vtable is missing required callbacks or spawning the I/O thread fails.
    pub fn open_custom(
        label: &str,
        vtable: BeTransportVTable,
        config: PlugConfig,
        gate: Arc<dyn PlugGate>,
        events: Option<Sender<PlugEvent>>,
    ) -> PlugResult<Self> {
        let pool = BufPool::new(64, 256 * 1024);
        let link = FfiTransportLink::new(label.to_owned(), vtable, config.frame.max_frame_bytes)?;
        Self::spawn_from_entry(
            TransportEntry::Link(Box::new(link)),
            config,
            pool,
            gate,
            events,
        )
    }

    fn closed_stub(config: PlugConfig) -> Self {
        let (tx_out, _) = flume::bounded(1);
        let (_, rx_in) = flume::bounded(1);
        let counters = Arc::new(PlugCounters::new());
        counters.closed.store(true, Ordering::Release);
        Self {
            tx_out,
            rx_in,
            pool: BufPool::new(4, 4096),
            config,
            gate: Arc::new(AllowAllGate),
            counters,
            stop: Arc::new(AtomicBool::new(true)),
            rx_callback: Arc::new(Mutex::new(None)),
            worker: None,
        }
    }

    fn spawn_from_entry(
        entry: TransportEntry,
        config: PlugConfig,
        pool: Arc<BufPool>,
        gate: Arc<dyn PlugGate>,
        events: Option<Sender<PlugEvent>>,
    ) -> PlugResult<Self> {
        let (tx_out, rx_out) = flume::bounded(config.outbound_capacity.max(16));
        let (tx_in, rx_in) = flume::bounded(config.inbound_capacity.max(16));
        let counters = Arc::new(PlugCounters::new());
        let stop = Arc::new(AtomicBool::new(false));
        let rx_callback = Arc::new(Mutex::new(None));

        let worker_cfg = config.clone();
        let worker_pool = Arc::clone(&pool);
        let worker_gate = Arc::clone(&gate);
        let worker_counters = Arc::clone(&counters);
        let worker_stop = Arc::clone(&stop);
        let worker_cb = Arc::clone(&rx_callback);

        let handle = thread::Builder::new()
            .name("be-plug-io".to_owned())
            .spawn(move || {
                run_io_loop(
                    entry,
                    &worker_cfg,
                    &worker_pool,
                    worker_gate.as_ref(),
                    events.as_ref(),
                    &worker_counters,
                    &worker_stop,
                    &rx_out,
                    &tx_in,
                    &worker_cb,
                );
                worker_counters.connected.store(false, Ordering::Release);
                worker_counters.closed.store(true, Ordering::Release);
            })?;

        Ok(Self {
            tx_out,
            rx_in,
            pool,
            config,
            gate,
            counters,
            stop,
            rx_callback,
            worker: Some(handle),
        })
    }

    /// Sends a byte slice over the default channel (`channel = 1`).
    ///
    /// # Errors
    /// Returns [`PlugError`] if gated, oversized, closed, or outbound queue is full (`WouldBlock`).
    pub fn send(&self, bytes: &[u8]) -> PlugResult<()> {
        self.send_ex(CompactHeader::default(), bytes)
    }

    /// Sends a byte slice with explicit [`CompactHeader`] metadata (channel, flags, meta tag).
    ///
    /// # Errors
    /// Returns [`PlugError`] if gated, oversized, closed, or outbound queue is full (`WouldBlock`).
    pub fn send_ex(&self, header: CompactHeader, bytes: &[u8]) -> PlugResult<()> {
        if self.stop.load(Ordering::Acquire) || self.counters.closed.load(Ordering::Acquire) {
            return Err(PlugError::Closed);
        }

        if let GateVerdict::Deny(reason) = self.gate.on_tx(header, bytes) {
            return Err(PlugError::TrustDenied(reason));
        }

        let wire = encode_wire_payload(self.config.frame, header, bytes, &self.pool)?;
        match self.tx_out.try_send(wire) {
            Ok(()) => {
                self.counters.tx_frames.fetch_add(1, Ordering::Relaxed);
                self.counters
                    .tx_bytes
                    .fetch_add(u64::try_from(bytes.len()).unwrap_or(u64::MAX), Ordering::Relaxed);
                Ok(())
            }
            Err(TrySendError::Full(_)) => {
                self.counters.dropped_frames.fetch_add(1, Ordering::Relaxed);
                Err(PlugError::WouldBlock)
            }
            Err(TrySendError::Disconnected(_)) => Err(PlugError::Closed),
        }
    }

    /// Non-blocking poll for the next decoded inbound [`PlugFrame`].
    #[must_use]
    pub fn try_recv(&self) -> Option<PlugFrame> {
        match self.rx_in.try_recv() {
            Ok(frame) => Some(frame),
            Err(TryRecvError::Empty | TryRecvError::Disconnected) => None,
        }
    }

    /// Waits up to `timeout` for the next decoded inbound [`PlugFrame`].
    ///
    /// # Errors
    /// Returns [`PlugError::TimedOut`] or [`PlugError::Closed`].
    pub fn recv_timeout(&self, timeout: Duration) -> PlugResult<PlugFrame> {
        match self.rx_in.recv_timeout(timeout) {
            Ok(frame) => Ok(frame),
            Err(RecvTimeoutError::Timeout) => Err(PlugError::TimedOut),
            Err(RecvTimeoutError::Disconnected) => Err(PlugError::Closed),
        }
    }

    /// Registers or clears an optional push callback invoked directly from the I/O thread.
    pub(crate) fn set_rx_callback(&self, slot: Option<RxCallbackSlot>) {
        *self.rx_callback.lock() = slot;
    }

    /// Returns a snapshot of atomic connection and throughput counters.
    #[must_use]
    pub fn stats(&self) -> PlugStatsSnapshot {
        self.counters.snapshot()
    }

    /// Returns `true` if a peer link is currently active.
    #[must_use]
    pub fn is_connected(&self) -> bool {
        self.counters.connected.load(Ordering::Acquire)
    }

    /// Signals the background I/O worker to stop cleanly.
    pub fn close(&self) {
        self.stop.store(true, Ordering::Release);
    }
}

impl Drop for Plug {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(handle) = self.worker.take() {
            let _ = handle.join();
        }
    }
}

fn build_transport(
    spec: &EndpointSpec,
    config: &PlugConfig,
    pool: &Arc<BufPool>,
) -> PlugResult<TransportEntry> {
    let max_bytes = config.frame.max_frame_bytes;
    match spec {
        EndpointSpec::TcpListen { addr } => Ok(TransportEntry::Acceptor(Box::new(
            TcpAcceptor::bind(addr, max_bytes)?,
        ))),
        EndpointSpec::TcpConnect { addr } => {
            Ok(TransportEntry::Link(Box::new(TcpLink::connect(addr, max_bytes)?)))
        }
        EndpointSpec::Udp { bind, peer } => Ok(TransportEntry::Link(Box::new(UdpLink::bind(
            bind,
            peer.as_deref(),
            max_bytes,
        )?))),
        EndpointSpec::PipeListen { name } => {
            Ok(TransportEntry::Acceptor(open_pipe_listen(name, max_bytes)?))
        }
        EndpointSpec::PipeConnect { name } => {
            Ok(TransportEntry::Link(open_pipe_connect(name, max_bytes)?))
        }
        EndpointSpec::UnixListen { path } => Ok(TransportEntry::Acceptor(Box::new(
            UnixAcceptor::bind(path, max_bytes)?,
        ))),
        EndpointSpec::UnixConnect { path } => Ok(TransportEntry::Link(Box::new(
            UnixLink::connect(path, max_bytes)?,
        ))),
        EndpointSpec::Stdio => Ok(TransportEntry::Link(Box::new(StdioLink::current_process(
            max_bytes,
        )))),
        EndpointSpec::Mem { name } => {
            let (link, _orphan) = MemLink::pair(name, config.inbound_capacity.max(32));
            Ok(TransportEntry::Link(Box::new(link)))
        }
        EndpointSpec::Shm { name, capacity } => Ok(TransportEntry::Link(Box::new(ShmLink::open(
            name,
            ShmRole::Host,
            (*capacity).max(config.shm_capacity),
            max_bytes,
        )?))),
        EndpointSpec::ShmConnect { name, capacity } => Ok(TransportEntry::Link(Box::new(
            ShmLink::open(
                name,
                ShmRole::Peer,
                (*capacity).max(config.shm_capacity),
                max_bytes,
            )?,
        ))),
        EndpointSpec::HttpListen { addr } => Ok(TransportEntry::Link(Box::new(
            HttpStudioLink::bind(addr, max_bytes, Arc::clone(pool))?,
        ))),
        EndpointSpec::WsListen { addr } => Ok(TransportEntry::Acceptor(Box::new(
            WsAcceptor::bind(addr, max_bytes)?,
        ))),
    }
}

#[allow(clippy::too_many_arguments)]
fn run_io_loop(
    entry: TransportEntry,
    config: &PlugConfig,
    pool: &Arc<BufPool>,
    gate: &dyn PlugGate,
    events: Option<&Sender<PlugEvent>>,
    counters: &PlugCounters,
    stop: &AtomicBool,
    rx_out: &Receiver<PooledBuf>,
    tx_in: &Sender<PlugFrame>,
    rx_callback: &Mutex<Option<RxCallbackSlot>>,
) {
    match entry {
        TransportEntry::Link(mut link) => {
            let label = link.peer_label().to_owned();
            if let GateVerdict::Deny(reason) = gate.on_connect(&label) {
                emit_event(events, PlugEvent::Rejected { peer: label, reason });
                link.shutdown();
                return;
            }
            counters.connected.store(true, Ordering::Release);
            emit_event(events, PlugEvent::Connected { peer: label.clone() });
            let disconnect_reason = pump_link(
                link.as_mut(),
                &label,
                config,
                pool,
                gate,
                events,
                counters,
                stop,
                rx_out,
                tx_in,
                rx_callback,
            );
            link.shutdown();
            counters.connected.store(false, Ordering::Release);
            gate.on_disconnect(&label, disconnect_reason.as_deref());
            emit_event(
                events,
                PlugEvent::Disconnected {
                    peer: label,
                    reason: disconnect_reason,
                },
            );
        }
        TransportEntry::Acceptor(mut acceptor) => {
            emit_event(
                events,
                PlugEvent::Listening {
                    endpoint: acceptor.local_label().to_owned(),
                },
            );
            while !stop.load(Ordering::Acquire) {
                match acceptor.accept(stop) {
                    Ok(Some(mut link)) => {
                        let label = link.peer_label().to_owned();
                        if let GateVerdict::Deny(reason) = gate.on_connect(&label) {
                            emit_event(events, PlugEvent::Rejected { peer: label, reason });
                            link.shutdown();
                            continue;
                        }
                        counters.connected.store(true, Ordering::Release);
                        emit_event(events, PlugEvent::Connected { peer: label.clone() });

                        let reason = pump_link(
                            link.as_mut(),
                            &label,
                            config,
                            pool,
                            gate,
                            events,
                            counters,
                            stop,
                            rx_out,
                            tx_in,
                            rx_callback,
                        );
                        link.shutdown();
                        counters.connected.store(false, Ordering::Release);
                        gate.on_disconnect(&label, reason.as_deref());
                        emit_event(
                            events,
                            PlugEvent::Disconnected {
                                peer: label,
                                reason,
                            },
                        );

                        if !config.auto_reaccept {
                            break;
                        }
                    }
                    Ok(None) => break,
                    Err(err) => {
                        emit_event(
                            events,
                            PlugEvent::IoError {
                                detail: err.to_string(),
                            },
                        );
                        thread::sleep(Duration::from_millis(50));
                    }
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn pump_link(
    link: &mut dyn TransportLink,
    peer_label: &str,
    config: &PlugConfig,
    pool: &Arc<BufPool>,
    gate: &dyn PlugGate,
    events: Option<&Sender<PlugEvent>>,
    counters: &PlugCounters,
    stop: &AtomicBool,
    rx_out: &Receiver<PooledBuf>,
    tx_in: &Sender<PlugFrame>,
    rx_callback: &Mutex<Option<RxCallbackSlot>>,
) -> Option<String> {
    let mut pending_tx: Option<PooledBuf> = None;

    while !stop.load(Ordering::Acquire) {
        // 1. Flush pending or queued outbound frames (bounded burst per tick).
        for _ in 0..TX_BURST_LIMIT {
            let buf = match pending_tx.take() {
                Some(b) => b,
                None => match rx_out.try_recv() {
                    Ok(b) => b,
                    Err(TryRecvError::Empty) => break,
                    Err(TryRecvError::Disconnected) => return None,
                },
            };

            match link.write_wire(&buf, pool) {
                Ok(()) => {}
                Err(PlugError::WouldBlock) => {
                    pending_tx = Some(buf);
                    break;
                }
                Err(PlugError::Closed) => return None,
                Err(err) => return Some(err.to_string()),
            }
        }

        // 2. Poll inbound wire frame.
        match link.read_wire(config.poll_timeout, pool) {
            Ok(Some(wire)) => match decode_wire_payload(config.frame, &wire, pool) {
                Ok(frame) => {
                    if let GateVerdict::Deny(reason) = gate.on_rx(peer_label, &frame) {
                        counters.dropped_frames.fetch_add(1, Ordering::Relaxed);
                        emit_event(
                            events,
                            PlugEvent::FrameDropped {
                                direction: "rx",
                                reason,
                            },
                        );
                        continue;
                    }

                    counters.rx_frames.fetch_add(1, Ordering::Relaxed);
                    counters.rx_bytes.fetch_add(
                        u64::try_from(frame.payload.len()).unwrap_or(u64::MAX),
                        Ordering::Relaxed,
                    );

                    let cb_opt = *rx_callback.lock();
                    if let Some(slot) = cb_opt {
                        let data = frame.as_bytes();
                        let ptr = if data.is_empty() {
                            std::ptr::NonNull::<u8>::dangling().as_ptr()
                        } else {
                            data.as_ptr()
                        };
                        // SAFETY: `ptr` is valid for `data.len()` bytes during the synchronous callback.
                        unsafe {
                            (slot.cb)(
                                slot.user_data,
                                frame.header.channel,
                                frame.header.flags,
                                frame.header.meta,
                                ptr,
                                data.len(),
                            );
                        }
                    } else if let Err(err) = deliver_with_backpressure(tx_in, frame, stop) {
                        counters.dropped_frames.fetch_add(1, Ordering::Relaxed);
                        emit_event(
                            events,
                            PlugEvent::FrameDropped {
                                direction: "rx",
                                reason: err,
                            },
                        );
                    }
                }
                Err(err) => return Some(err.to_string()),
            },
            Ok(None) => return None,
            Err(PlugError::WouldBlock | PlugError::TimedOut) => {}
            Err(PlugError::Closed) => return None,
            Err(err) => return Some(err.to_string()),
        }
    }
    None
}

fn deliver_with_backpressure(
    tx_in: &Sender<PlugFrame>,
    mut frame: PlugFrame,
    stop: &AtomicBool,
) -> Result<(), String> {
    while !stop.load(Ordering::Acquire) {
        match tx_in.try_send(frame) {
            Ok(()) => return Ok(()),
            Err(TrySendError::Disconnected(_)) => return Err("consumer disconnected".to_owned()),
            Err(TrySendError::Full(returned)) => {
                frame = returned;
                thread::sleep(Duration::from_millis(2));
            }
        }
    }
    Err("plug stopped".to_owned())
}

fn emit_event(events: Option<&Sender<PlugEvent>>, ev: PlugEvent) {
    if let Some(tx) = events {
        let _ = tx.try_send(ev);
    }
}