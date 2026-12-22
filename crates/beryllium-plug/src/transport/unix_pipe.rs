use crate::{
    error::PlugResult,
    transport::{TransportAcceptor, TransportLink},
};

// ============================================================================
// Windows Named Pipes (Win32 Overlapped I/O)
// ============================================================================

#[cfg(windows)]
mod win_pipe {
    use std::{
        io,
        ptr::{null, null_mut},
        sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        },
        time::Duration,
    };

    use windows_sys::Win32::{
        Foundation::{
            CloseHandle, ERROR_BROKEN_PIPE, ERROR_IO_PENDING, ERROR_MORE_DATA,
            ERROR_NO_DATA, ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED, GetLastError, HANDLE,
            INVALID_HANDLE_VALUE, WAIT_OBJECT_0,
        },
        Storage::FileSystem::{
            CreateFileW, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, FILE_GENERIC_READ,
            FILE_GENERIC_WRITE, OPEN_EXISTING, ReadFile, WriteFile,
        },
        System::{
            IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED},
            Pipes::{
                ConnectNamedPipe, DisconnectNamedPipe, PIPE_READMODE_BYTE,
                PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES,
                PIPE_WAIT, WaitNamedPipeW, CreateNamedPipeW,
            },
            Threading::{CreateEventW, INFINITE, ResetEvent, SetEvent, WaitForMultipleObjects},
        },
    };

    use crate::{
        error::{PlugError, PlugResult},
        frame::{BufPool, PooledBuf, StreamFramer, pack_stream_frame},
        transport::{TransportAcceptor, TransportLink, WIRE_OVERHEAD_BYTES},
    };

    const PIPE_ACCESS_DUPLEX_U32: u32 = 0x0000_0003;
    const PIPE_BUF_SIZE: u32 = 64 * 1024;

    struct OwnedHandle(HANDLE);

    // SAFETY: Win32 HANDLEs for pipes and manual-reset events are safe to send/share across threads
    // when access is synchronized by the owning struct.
    unsafe impl Send for OwnedHandle {}
    unsafe impl Sync for OwnedHandle {}

    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
                // SAFETY: `self.0` is an owned valid Win32 handle.
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    fn normalize_pipe_name(name: &str) -> String {
        if name.starts_with(r"\\.\pipe\") {
            name.to_owned()
        } else {
            format!(r"\\.\pipe\{name}")
        }
    }

    fn to_wide_null(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn create_manual_event() -> PlugResult<OwnedHandle> {
        // SAFETY: Valid parameters for an unnamed manual-reset initially non-signaled event.
        let ev = unsafe { CreateEventW(null(), 1, 0, null()) };
        if ev.is_null() {
            return Err(PlugError::Io(io::Error::last_os_error()));
        }
        Ok(OwnedHandle(ev))
    }

    fn create_pipe_instance(wide_name: &[u16], first_instance: bool) -> PlugResult<OwnedHandle> {
        let mut open_mode = PIPE_ACCESS_DUPLEX_U32 | FILE_FLAG_OVERLAPPED;
        if first_instance {
            open_mode |= FILE_FLAG_FIRST_PIPE_INSTANCE;
        }
        let pipe_mode = PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS;

        // SAFETY: `wide_name` is null-terminated UTF-16. Default process DACL + `PIPE_REJECT_REMOTE_CLIENTS`
        // prevents network access, and `FILE_FLAG_FIRST_PIPE_INSTANCE` prevents pipe squatting on bind.
        let handle = unsafe {
            CreateNamedPipeW(
                wide_name.as_ptr(),
                open_mode,
                pipe_mode,
                PIPE_UNLIMITED_INSTANCES,
                PIPE_BUF_SIZE,
                PIPE_BUF_SIZE,
                0,
                null(),
            )
        };
        if handle == INVALID_HANDLE_VALUE || handle.is_null() {
            return Err(PlugError::Io(io::Error::last_os_error()));
        }
        Ok(OwnedHandle(handle))
    }

    /// Windows Named Pipe server acceptor.
    pub struct NamedPipeAcceptor {
        pipe_name: String,
        wide_name: Vec<u16>,
        first_pending: Option<OwnedHandle>,
        max_frame_bytes: usize,
        stop_event: Arc<OwnedHandle>,
    }

    impl NamedPipeAcceptor {
        /// Creates the initial Named Pipe instance on `\\.\pipe\<name>`.
        ///
        /// # Errors
        /// Returns [`PlugError::Io`] if pipe creation fails or the name is already squatted.
        pub fn bind(name: &str, max_frame_bytes: usize) -> PlugResult<Self> {
            let pipe_name = normalize_pipe_name(name);
            let wide_name = to_wide_null(&pipe_name);
            let first = create_pipe_instance(&wide_name, true)?;
            let stop_event = Arc::new(create_manual_event()?);
            Ok(Self {
                pipe_name,
                wide_name,
                first_pending: Some(first),
                max_frame_bytes,
                stop_event,
            })
        }
    }

    impl TransportAcceptor for NamedPipeAcceptor {
        fn accept(&mut self, stop: &AtomicBool) -> PlugResult<Option<Box<dyn TransportLink>>> {
            let pipe_handle = match self.first_pending.take() {
                Some(h) => h,
                None => create_pipe_instance(&self.wide_name, false)?,
            };

            let connect_ev = create_manual_event()?;
            // SAFETY: Zeroed `OVERLAPPED` with valid manual-reset event handle.
            let mut ov: OVERLAPPED = unsafe { std::mem::zeroed() };
            ov.hEvent = connect_ev.0;

            // SAFETY: `pipe_handle` is a valid overlapped server pipe handle and `ov` outlives the wait.
            let ok = unsafe { ConnectNamedPipe(pipe_handle.0, &raw mut ov) };
            if ok == 0 {
                // SAFETY: Reading thread-local Win32 error code immediately after failed call.
                let err = unsafe { GetLastError() };
                match err {
                    ERROR_PIPE_CONNECTED => {}
                    ERROR_IO_PENDING => loop {
                        if stop.load(Ordering::Acquire) {
                            // SAFETY: Cancel pending overlapped accept before `ov` drops.
                            unsafe {
                                CancelIoEx(pipe_handle.0, &raw const ov);
                            }
                            return Ok(None);
                        }
                        let handles = [connect_ev.0, self.stop_event.0];
                        // SAFETY: Both handles are valid waitable Win32 event handles.
                        let wait = unsafe { WaitForMultipleObjects(2, handles.as_ptr(), 0, 50) };
                        if wait == WAIT_OBJECT_0 {
                            let mut transferred = 0_u32;
                            // SAFETY: `ov` completed because `connect_ev` was signaled.
                            let res = unsafe {
                                GetOverlappedResult(pipe_handle.0, &raw const ov, &raw mut transferred, 0)
                            };
                            if res == 0 {
                                return Err(PlugError::Io(io::Error::last_os_error()));
                            }
                            break;
                        } else if wait == WAIT_OBJECT_0 + 1 {
                            // SAFETY: Cancel pending overlapped accept before `ov` drops.
                            unsafe {
                                CancelIoEx(pipe_handle.0, &raw const ov);
                            }
                            return Ok(None);
                        }
                    },
                    _ => return Err(PlugError::Io(io::Error::from_raw_os_error(err.cast_signed()))),
                }
            }

            let link = NamedPipeLink::new(
                pipe_handle,
                true,
                self.max_frame_bytes,
                self.pipe_name.clone(),
            )?;
            Ok(Some(Box::new(link)))
        }

        fn local_label(&self) -> &str {
            &self.pipe_name
        }
    }

    /// Bidirectional overlapped Windows Named Pipe link.
    pub struct NamedPipeLink {
        handle: OwnedHandle,
        is_server: bool,
        read_ev: OwnedHandle,
        write_ev: OwnedHandle,
        stop_ev: Arc<OwnedHandle>,
        framer: StreamFramer,
        scratch: Vec<u8>,
        label: String,
        closed: Arc<AtomicBool>,
    }

    impl NamedPipeLink {
        /// Connects as a client to an existing Named Pipe (`\\.\pipe\<name>`).
        ///
        /// # Errors
        /// Returns [`PlugError::Io`] if connecting fails.
        pub fn connect(name: &str, max_frame_bytes: usize) -> PlugResult<Self> {
            let pipe_name = normalize_pipe_name(name);
            let wide_name = to_wide_null(&pipe_name);

            let handle = loop {
                // SAFETY: `wide_name` is null-terminated UTF-16.
                let h = unsafe {
                    CreateFileW(
                        wide_name.as_ptr(),
                        FILE_GENERIC_READ | FILE_GENERIC_WRITE,
                        0,
                        null(),
                        OPEN_EXISTING,
                        FILE_FLAG_OVERLAPPED,
                        null_mut(),
                    )
                };
                if h != INVALID_HANDLE_VALUE && !h.is_null() {
                    break OwnedHandle(h);
                }
                // SAFETY: Reading last OS error immediately.
                let err = unsafe { GetLastError() };
                if err == ERROR_PIPE_BUSY {
                    // SAFETY: `wide_name` is null-terminated UTF-16.
                    let waited = unsafe { WaitNamedPipeW(wide_name.as_ptr(), 2000) };
                    if waited == 0 {
                        return Err(PlugError::Io(io::Error::last_os_error()));
                    }
                    continue;
                }
                return Err(PlugError::Io(io::Error::from_raw_os_error(err.cast_signed())));
            };

            Self::new(handle, false, max_frame_bytes, pipe_name)
        }

        fn new(
            handle: OwnedHandle,
            is_server: bool,
            max_frame_bytes: usize,
            label: String,
        ) -> PlugResult<Self> {
            Ok(Self {
                handle,
                is_server,
                read_ev: create_manual_event()?,
                write_ev: create_manual_event()?,
                stop_ev: Arc::new(create_manual_event()?),
                framer: StreamFramer::new(max_frame_bytes.saturating_add(WIRE_OVERHEAD_BYTES)),
                scratch: vec![0_u8; 64 * 1024],
                label,
                closed: Arc::new(AtomicBool::new(false)),
            })
        }

        fn wait_overlapped(&self, ev: &OwnedHandle, ov: &OVERLAPPED, timeout_ms: u32) -> PlugResult<u32> {
            let handles = [ev.0, self.stop_ev.0];
            // SAFETY: Both event handles are valid.
            let wait = unsafe { WaitForMultipleObjects(2, handles.as_ptr(), 0, timeout_ms) };
            if wait == WAIT_OBJECT_0 {
                let mut transferred = 0_u32;
                // SAFETY: `ov` completed because `ev` was signaled.
                let res = unsafe { GetOverlappedResult(self.handle.0, ov, &raw mut transferred, 0) };
                if res == 0 {
                    // SAFETY: Reading last error code immediately.
                    let err = unsafe { GetLastError() };
                    if matches!(err, ERROR_BROKEN_PIPE | ERROR_NO_DATA) {
                        return Err(PlugError::Closed);
                    }
                    if err == ERROR_MORE_DATA {
                        return Ok(transferred);
                    }
                    return Err(PlugError::Io(io::Error::from_raw_os_error(err.cast_signed())));
                }
                Ok(transferred)
            } else if wait == WAIT_OBJECT_0 + 1 {
                // SAFETY: Cancel in-flight overlapped operation before `ov` leaves stack frame.
                unsafe {
                    CancelIoEx(self.handle.0, ov);
                }
                Err(PlugError::Closed)
            } else {
                // Timeout: cancel in-flight overlapped operation so `scratch` / `ov` are no longer referenced by kernel.
                // SAFETY: `self.handle.0` and `ov` are valid; wait with `bWait = 1` ensures kernel finishes using buffers.
                unsafe {
                    CancelIoEx(self.handle.0, ov);
                    let mut dummy = 0_u32;
                    let _ = GetOverlappedResult(self.handle.0, ov, &raw mut dummy, 1);
                }
                Err(PlugError::WouldBlock)
            }
        }
    }

    impl Drop for NamedPipeLink {
        fn drop(&mut self) {
            if self.is_server {
                // SAFETY: Disconnecting server pipe handle prior to `CloseHandle` in `OwnedHandle::drop`.
                unsafe {
                    DisconnectNamedPipe(self.handle.0);
                }
            }
        }
    }

    impl TransportLink for NamedPipeLink {
        fn write_wire(&mut self, wire_bytes: &[u8], pool: &Arc<BufPool>) -> PlugResult<()> {
            if self.closed.load(Ordering::Acquire) {
                return Err(PlugError::Closed);
            }
            let packed = pack_stream_frame(wire_bytes, pool)?;
            let mut written_total = 0_usize;

            while written_total < packed.len() {
                let chunk = &packed[written_total..];
                let chunk_u32 = u32::try_from(chunk.len()).unwrap_or(u32::MAX);

                // SAFETY: `write_ev` is a valid manual-reset event.
                unsafe {
                    ResetEvent(self.write_ev.0);
                }
                // SAFETY: Zeroed `OVERLAPPED` initialized with `write_ev`.
                let mut ov: OVERLAPPED = unsafe { std::mem::zeroed() };
                ov.hEvent = self.write_ev.0;

                let mut written = 0_u32;
                // SAFETY: `chunk` remains valid on stack until `wait_overlapped` completes or cancels.
                let ok = unsafe {
                    WriteFile(
                        self.handle.0,
                        chunk.as_ptr(),
                        chunk_u32,
                        &raw mut written,
                        &raw mut ov,
                    )
                };

                if ok != 0 {
                    written_total += written as usize;
                } else {
                    // SAFETY: Reading last OS error immediately.
                    let err = unsafe { GetLastError() };
                    if err == ERROR_IO_PENDING {
                        let done = self.wait_overlapped(&self.write_ev, &ov, INFINITE)?;
                        written_total += done as usize;
                    } else if matches!(err, ERROR_BROKEN_PIPE | ERROR_NO_DATA) {
                        return Err(PlugError::Closed);
                    } else {
                        return Err(PlugError::Io(io::Error::from_raw_os_error(err.cast_signed())));
                    }
                }
            }
            Ok(())
        }

        fn read_wire(
            &mut self,
            timeout: Duration,
            pool: &Arc<BufPool>,
        ) -> PlugResult<Option<PooledBuf>> {
            let timeout_ms = u32::try_from(timeout.as_millis()).unwrap_or(50).clamp(1, 500);

            loop {
                if let Some(wire_slice) = self.framer.next_frame()? {
                    let mut buf = pool.acquire(wire_slice.len());
                    buf.as_mut_vec().extend_from_slice(wire_slice);
                    return Ok(Some(buf));
                }

                if self.closed.load(Ordering::Acquire) {
                    return Ok(None);
                }

                // SAFETY: `read_ev` is a valid manual-reset event.
                unsafe {
                    ResetEvent(self.read_ev.0);
                }
                // SAFETY: Zeroed `OVERLAPPED` initialized with `read_ev`.
                let mut ov: OVERLAPPED = unsafe { std::mem::zeroed() };
                ov.hEvent = self.read_ev.0;

                let cap_u32 = u32::try_from(self.scratch.len()).unwrap_or(65_536);
                let mut read_bytes = 0_u32;
                // SAFETY: `self.scratch` remains valid until `wait_overlapped` completes or cancels.
                let ok = unsafe {
                    ReadFile(
                        self.handle.0,
                        self.scratch.as_mut_ptr(),
                        cap_u32,
                        &raw mut read_bytes,
                        &raw mut ov,
                    )
                };

                let n = if ok != 0 {
                    read_bytes as usize
                } else {
                    // SAFETY: Reading last OS error immediately.
                    let err = unsafe { GetLastError() };
                    match err {
                        ERROR_IO_PENDING => match self.wait_overlapped(&self.read_ev, &ov, timeout_ms) {
                            Ok(transferred) => transferred as usize,
                            Err(PlugError::Closed) => return Ok(None),
                            Err(e) => return Err(e),
                        },
                        ERROR_BROKEN_PIPE | ERROR_NO_DATA => return Ok(None),
                        _ => {
                            return Err(PlugError::Io(io::Error::from_raw_os_error(
                                err.cast_signed(),
                            )));
                        }
                    }
                };

                if n == 0 {
                    return Ok(None);
                }
                self.framer.push_bytes(&self.scratch[..n]);
            }
        }

        fn shutdown(&self) {
            self.closed.store(true, Ordering::Release);
            // SAFETY: `stop_ev` is a valid Win32 event handle.
            unsafe {
                SetEvent(self.stop_ev.0);
                CancelIoEx(self.handle.0, null());
            }
        }

        fn peer_label(&self) -> &str {
            &self.label
        }
    }
}

#[cfg(windows)]
pub use win_pipe::{NamedPipeAcceptor, NamedPipeLink};

// ============================================================================
// Unix Domain Sockets (Native std on Unix, WinSock AF_UNIX on Windows 10+)
// ============================================================================

#[cfg(unix)]
mod unix_sock {
    use std::{
        fs,
        os::unix::net::{UnixListener, UnixStream},
        path::Path,
        sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        },
        thread,
        time::Duration,
    };

    use crate::{
        error::{PlugError, PlugResult},
        frame::{BufPool, PooledBuf},
        transport::{FramedStream, TransportAcceptor, TransportLink},
    };

    const ACCEPT_POLL_INTERVAL: Duration = Duration::from_millis(20);
    const IO_POLL_TIMEOUT: Duration = Duration::from_millis(50);

    pub struct UnixAcceptor {
        listener: UnixListener,
        path: String,
        max_frame_bytes: usize,
    }

    impl UnixAcceptor {
        /// Binds an `AF_UNIX` stream listener at `path`, removing stale socket files if present.
        ///
        /// # Errors
        /// Returns [`PlugError::Io`] on bind failure.
        pub fn bind(path: &str, max_frame_bytes: usize) -> PlugResult<Self> {
            let p = Path::new(path);
            if p.exists() {
                let _ = fs::remove_file(p);
            }
            let listener = UnixListener::bind(p)?;
            listener.set_nonblocking(true)?;
            Ok(Self {
                listener,
                path: format!("unix://{path}"),
                max_frame_bytes,
            })
        }
    }

    impl Drop for UnixAcceptor {
        fn drop(&mut self) {
            if let Some(raw_path) = self.path.strip_prefix("unix://") {
                let _ = fs::remove_file(raw_path);
            }
        }
    }

    impl TransportAcceptor for UnixAcceptor {
        fn accept(&mut self, stop: &AtomicBool) -> PlugResult<Option<Box<dyn TransportLink>>> {
            while !stop.load(Ordering::Acquire) {
                match self.listener.accept() {
                    Ok((stream, _addr)) => {
                        let link = UnixLink::from_stream(stream, self.path.clone(), self.max_frame_bytes)?;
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
            &self.path
        }
    }

    pub struct UnixLink {
        inner: FramedStream<UnixStream, UnixStream>,
        shutdown_stream: UnixStream,
        closed: Arc<AtomicBool>,
    }

    impl UnixLink {
        /// Connects to an existing `AF_UNIX` socket at `path`.
        ///
        /// # Errors
        /// Returns [`PlugError::Io`] if connecting fails.
        pub fn connect(path: &str, max_frame_bytes: usize) -> PlugResult<Self> {
            let stream = UnixStream::connect(path)?;
            Self::from_stream(stream, format!("unix://{path}"), max_frame_bytes)
        }

        fn from_stream(
            stream: UnixStream,
            label: String,
            max_frame_bytes: usize,
        ) -> PlugResult<Self> {
            stream.set_nonblocking(false)?;
            stream.set_read_timeout(Some(IO_POLL_TIMEOUT))?;
            stream.set_write_timeout(Some(Duration::from_secs(5)))?;

            let writer = stream.try_clone()?;
            let shutdown_stream = stream.try_clone()?;
            let closed = Arc::new(AtomicBool::new(false));
            Ok(Self {
                inner: FramedStream::new(stream, writer, max_frame_bytes, label, Arc::clone(&closed)),
                shutdown_stream,
                closed,
            })
        }
    }

    impl TransportLink for UnixLink {
        fn write_wire(&mut self, wire_bytes: &[u8], pool: &Arc<BufPool>) -> PlugResult<()> {
            self.inner.write_framed(wire_bytes, pool)
        }

        fn read_wire(
            &mut self,
            _timeout: Duration,
            pool: &Arc<BufPool>,
        ) -> PlugResult<Option<PooledBuf>> {
            self.inner.read_framed(pool)
        }

        fn shutdown(&self) {
            self.closed.store(true, Ordering::Release);
            let _ = self.shutdown_stream.shutdown(std::net::Shutdown::Both);
        }

        fn peer_label(&self) -> &str {
            self.inner.label()
        }
    }
}

#[cfg(windows)]
mod unix_sock {
    use std::{
        fs, io,
        path::Path,
        ptr::null_mut,
        sync::{
            Arc, Once,
            atomic::{AtomicBool, Ordering},
        },
        time::Duration,
    };

    use windows_sys::Win32::Networking::WinSock::{
        AF_UNIX, INVALID_SOCKET, POLLIN, SD_BOTH, SOCK_STREAM, SOCKADDR, SOCKADDR_UN, SOCKET,
        SOCKET_ERROR, SOMAXCONN, WSADATA, WSAPOLLFD, WSAPoll, WSAStartup, accept, bind,
        closesocket, connect, listen, recv, send, shutdown, socket,
    };

    use crate::{
        error::{PlugError, PlugResult},
        frame::{BufPool, PooledBuf, StreamFramer, pack_stream_frame},
        transport::{TransportAcceptor, TransportLink, WIRE_OVERHEAD_BYTES},
    };

    static WINSOCK_INIT: Once = Once::new();

    fn ensure_winsock() -> PlugResult<()> {
        let mut init_err = 0_i32;
        WINSOCK_INIT.call_once(|| {
            // SAFETY: Zeroed WSADATA passed to WSAStartup(2.2).
            let mut data: WSADATA = unsafe { std::mem::zeroed() };
            // SAFETY: Valid pointer to `data`.
            init_err = unsafe { WSAStartup(0x0202, &raw mut data) };
        });
        if init_err != 0 {
            return Err(PlugError::Io(io::Error::from_raw_os_error(init_err)));
        }
        Ok(())
    }

    fn build_sockaddr_un(path: &str) -> PlugResult<(SOCKADDR_UN, i32)> {
        let bytes = path.as_bytes();
        // Leave 1 byte for NUL terminator inside `sun_path[108]`.
        if bytes.is_empty() || bytes.len() >= 108 {
            return Err(PlugError::InvalidUri {
                uri: path.to_owned(),
                reason: "AF_UNIX socket path must be 1..=107 bytes",
            });
        }
        // SAFETY: Zeroed `SOCKADDR_UN`.
        let mut addr: SOCKADDR_UN = unsafe { std::mem::zeroed() };
        addr.sun_family = AF_UNIX;
        // SAFETY: `bytes.len() < 108`, within `addr.sun_path` bounds, and NUL terminated by zeroing.
        unsafe {
            std::ptr::copy_nonoverlapping(
                bytes.as_ptr(),
                addr.sun_path.as_mut_ptr().cast::<u8>(),
                bytes.len(),
            );
        }
        let len = i32::try_from(std::mem::size_of::<SOCKADDR_UN>())
            .map_err(|_| PlugError::InvalidArg("sockaddr size overflow"))?;
        Ok((addr, len))
    }

    struct OwnedSocket(SOCKET);

    impl Drop for OwnedSocket {
        fn drop(&mut self) {
            if self.0 != INVALID_SOCKET {
                // SAFETY: `self.0` is an owned WinSock SOCKET.
                unsafe {
                    closesocket(self.0);
                }
            }
        }
    }

    /// Windows 10/11 `AF_UNIX` stream listener.
    pub struct UnixAcceptor {
        sock: OwnedSocket,
        path: String,
        max_frame_bytes: usize,
    }

    impl UnixAcceptor {
        /// Binds a Windows `AF_UNIX` stream socket at `path`.
        ///
        /// # Errors
        /// Returns [`PlugError::Io`] or [`PlugError::InvalidUri`] on invalid path or socket error.
        pub fn bind(path: &str, max_frame_bytes: usize) -> PlugResult<Self> {
            ensure_winsock()?;
            let p = Path::new(path);
            if p.exists() {
                let _ = fs::remove_file(p);
            }
            let (addr, addr_len) = build_sockaddr_un(path)?;

            // SAFETY: WinSock initialized via `ensure_winsock`.
            let raw = unsafe { socket(i32::from(AF_UNIX), SOCK_STREAM, 0) };
            if raw == INVALID_SOCKET {
                return Err(PlugError::Io(io::Error::last_os_error()));
            }
            let sock = OwnedSocket(raw);

            // SAFETY: `addr` is a valid `SOCKADDR_UN` of size `addr_len`.
            let bound = unsafe {
                bind(
                    sock.0,
                    (&raw const addr).cast::<SOCKADDR>(),
                    addr_len,
                )
            };
            if bound == SOCKET_ERROR {
                return Err(PlugError::Io(io::Error::last_os_error()));
            }
            let max_conn = i32::try_from(SOMAXCONN).unwrap_or(128);
            // SAFETY: Valid bound socket.
            if unsafe { listen(sock.0, max_conn) } == SOCKET_ERROR {
                return Err(PlugError::Io(io::Error::last_os_error()));
            }

            Ok(Self {
                sock,
                path: format!("unix://{path}"),
                max_frame_bytes,
            })
        }
    }

    impl Drop for UnixAcceptor {
        fn drop(&mut self) {
            if let Some(raw_path) = self.path.strip_prefix("unix://") {
                let _ = fs::remove_file(raw_path);
            }
        }
    }

    impl TransportAcceptor for UnixAcceptor {
        fn accept(&mut self, stop: &AtomicBool) -> PlugResult<Option<Box<dyn TransportLink>>> {
            while !stop.load(Ordering::Acquire) {
                let mut poll_fd = WSAPOLLFD {
                    fd: self.sock.0,
                    events: POLLIN,
                    revents: 0,
                };
                // SAFETY: Single valid `WSAPOLLFD` entry.
                let ready = unsafe { WSAPoll(&raw mut poll_fd, 1, 25) };
                if ready < 0 {
                    return Err(PlugError::Io(io::Error::last_os_error()));
                }
                if ready == 0 {
                    continue;
                }
                // SAFETY: Listener is readable; accept client socket.
                let client = unsafe { accept(self.sock.0, null_mut(), null_mut()) };
                if client == INVALID_SOCKET {
                    return Err(PlugError::Io(io::Error::last_os_error()));
                }
                return Ok(Some(Box::new(UnixLink::from_socket(
                    OwnedSocket(client),
                    self.path.clone(),
                    self.max_frame_bytes,
                ))));
            }
            Ok(None)
        }

        fn local_label(&self) -> &str {
            &self.path
        }
    }

    /// Windows 10/11 `AF_UNIX` stream link.
    pub struct UnixLink {
        sock: OwnedSocket,
        framer: StreamFramer,
        scratch: Vec<u8>,
        label: String,
        closed: Arc<AtomicBool>,
    }

    impl UnixLink {
        /// Connects to a Windows `AF_UNIX` socket at `path`.
        ///
        /// # Errors
        /// Returns [`PlugError::Io`] or [`PlugError::InvalidUri`] on error.
        pub fn connect(path: &str, max_frame_bytes: usize) -> PlugResult<Self> {
            ensure_winsock()?;
            let (addr, addr_len) = build_sockaddr_un(path)?;
            // SAFETY: WinSock initialized via `ensure_winsock`.
            let raw = unsafe { socket(i32::from(AF_UNIX), SOCK_STREAM, 0) };
            if raw == INVALID_SOCKET {
                return Err(PlugError::Io(io::Error::last_os_error()));
            }
            let sock = OwnedSocket(raw);
            // SAFETY: Valid socket and `SOCKADDR_UN`.
            if unsafe { connect(sock.0, (&raw const addr).cast::<SOCKADDR>(), addr_len) }
                == SOCKET_ERROR
            {
                return Err(PlugError::Io(io::Error::last_os_error()));
            }
            Ok(Self::from_socket(
                sock,
                format!("unix://{path}"),
                max_frame_bytes,
            ))
        }

        fn from_socket(sock: OwnedSocket, label: String, max_frame_bytes: usize) -> Self {
            Self {
                sock,
                framer: StreamFramer::new(max_frame_bytes.saturating_add(WIRE_OVERHEAD_BYTES)),
                scratch: vec![0_u8; 64 * 1024],
                label,
                closed: Arc::new(AtomicBool::new(false)),
            }
        }
    }

    impl TransportLink for UnixLink {
        fn write_wire(&mut self, wire_bytes: &[u8], pool: &Arc<BufPool>) -> PlugResult<()> {
            if self.closed.load(Ordering::Acquire) {
                return Err(PlugError::Closed);
            }
            let packed = pack_stream_frame(wire_bytes, pool)?;
            let mut sent_total = 0_usize;
            while sent_total < packed.len() {
                let chunk = &packed[sent_total..];
                let chunk_len = i32::try_from(chunk.len()).unwrap_or(i32::MAX);
                // SAFETY: `chunk` slice is valid for `chunk_len` bytes.
                let n = unsafe { send(self.sock.0, chunk.as_ptr().cast(), chunk_len, 0) };
                if n == SOCKET_ERROR {
                    return Err(PlugError::Io(io::Error::last_os_error()));
                }
                if n == 0 {
                    return Err(PlugError::Closed);
                }
                sent_total += usize::try_from(n).unwrap_or(0);
            }
            Ok(())
        }

        fn read_wire(
            &mut self,
            timeout: Duration,
            pool: &Arc<BufPool>,
        ) -> PlugResult<Option<PooledBuf>> {
            let timeout_ms = i32::try_from(timeout.as_millis()).unwrap_or(50).clamp(1, 500);
            loop {
                if let Some(wire_slice) = self.framer.next_frame()? {
                    let mut buf = pool.acquire(wire_slice.len());
                    buf.as_mut_vec().extend_from_slice(wire_slice);
                    return Ok(Some(buf));
                }
                if self.closed.load(Ordering::Acquire) {
                    return Ok(None);
                }

                let mut poll_fd = WSAPOLLFD {
                    fd: self.sock.0,
                    events: POLLIN,
                    revents: 0,
                };
                // SAFETY: Valid single `WSAPOLLFD` struct.
                let ready = unsafe { WSAPoll(&raw mut poll_fd, 1, timeout_ms) };
                if ready < 0 {
                    return Err(PlugError::Io(io::Error::last_os_error()));
                }
                if ready == 0 {
                    return Err(PlugError::WouldBlock);
                }

                let cap = i32::try_from(self.scratch.len()).unwrap_or(65_536);
                // SAFETY: `self.scratch` is valid for `cap` bytes.
                let n = unsafe { recv(self.sock.0, self.scratch.as_mut_ptr().cast(), cap, 0) };
                if n == 0 {
                    return Ok(None);
                }
                if n == SOCKET_ERROR {
                    return Err(PlugError::Io(io::Error::last_os_error()));
                }
                let count = usize::try_from(n).unwrap_or(0);
                self.framer.push_bytes(&self.scratch[..count]);
            }
        }

        fn shutdown(&self) {
            self.closed.store(true, Ordering::Release);
            // SAFETY: Valid WinSock SOCKET handle.
            unsafe {
                shutdown(self.sock.0, SD_BOTH);
            }
        }

        fn peer_label(&self) -> &str {
            &self.label
        }
    }
}

pub use unix_sock::{UnixAcceptor, UnixLink};

/// Helper to construct the appropriate OS pipe/socket acceptor from a [`crate::transport::EndpointSpec`].
///
/// # Errors
/// Returns [`PlugError::UnsupportedTransport`] on non-Windows for `pipe://` if requested.
pub fn open_pipe_listen(name: &str, max_frame_bytes: usize) -> PlugResult<Box<dyn TransportAcceptor>> {
    #[cfg(windows)]
    {
        Ok(Box::new(NamedPipeAcceptor::bind(name, max_frame_bytes)?))
    }
    #[cfg(unix)]
    {
        let path = if name.starts_with('/') {
            name.to_owned()
        } else {
            format!("/tmp/beryllium_pipe_{name}.sock")
        };
        Ok(Box::new(UnixAcceptor::bind(&path, max_frame_bytes)?))
    }
}

/// Connects to a Named Pipe on Windows or its mapped local `AF_UNIX` path on Unix.
///
/// # Errors
/// Returns [`PlugError`] if connection fails.
pub fn open_pipe_connect(name: &str, max_frame_bytes: usize) -> PlugResult<Box<dyn TransportLink>> {
    #[cfg(windows)]
    {
        Ok(Box::new(NamedPipeLink::connect(name, max_frame_bytes)?))
    }
    #[cfg(unix)]
    {
        let path = if name.starts_with('/') {
            name.to_owned()
        } else {
            format!("/tmp/beryllium_pipe_{name}.sock")
        };
        Ok(Box::new(UnixLink::connect(&path, max_frame_bytes)?))
    }
}