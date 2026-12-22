use std::{
    ptr::NonNull,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use crate::{
    error::{PlugError, PlugResult},
    frame::{BufPool, PooledBuf},
    transport::{TransportLink, WIRE_OVERHEAD_BYTES},
};

const SHM_MAGIC: u32 = 0x4245_534D; // "BESM"
const SHM_VERSION: u32 = 1;
const MIN_RING_CAP: usize = 4096;
const MAX_RING_CAP: usize = 64 * 1024 * 1024;
const CTRL_HEADER_SIZE: usize = std::mem::size_of::<ShmControlBlock>();

/// Role in a full-duplex Shared Memory pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShmRole {
    /// Creates and initializes the shared memory mapping (`shm://name`).
    Host,
    /// Attaches to an existing shared memory mapping (`shm+connect://name`).
    Peer,
}

#[repr(C, align(64))]
struct CachePaddedAtomicU64 {
    val: AtomicU64,
    _pad: [u8; 56],
}

#[repr(C)]
struct RingCtrl {
    write_idx: CachePaddedAtomicU64,
    read_idx: CachePaddedAtomicU64,
}

/// C-compatible shared-memory control block placed at offset `0` of the mapping.
///
/// Followed immediately by `ring_cap` bytes for `host_to_peer`, then `ring_cap` bytes for `peer_to_host`.
#[repr(C, align(64))]
struct ShmControlBlock {
    magic: u32,
    version: u32,
    ring_cap: u64,
    host_alive: AtomicU32,
    peer_alive: AtomicU32,
    _reserved: [u8; 40],
    host_to_peer: RingCtrl,
    peer_to_host: RingCtrl,
}

// ============================================================================
// OS Mapping Backends
// ============================================================================

#[cfg(windows)]
mod os_shm {
    use std::{
        io,
        os::raw::c_void,
        ptr::{NonNull, null},
    };

    use windows_sys::Win32::{
        Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE},
        System::Memory::{
            CreateFileMappingW, FILE_MAP_ALL_ACCESS, MEMORY_MAPPED_VIEW_ADDRESS, MapViewOfFile,
            OpenFileMappingW, PAGE_READWRITE, UnmapViewOfFile,
        },
    };

    use crate::error::{PlugError, PlugResult};

    pub struct Mapping {
        handle: HANDLE,
        view: MEMORY_MAPPED_VIEW_ADDRESS,
        len: usize,
    }

    // SAFETY: The mapped virtual address stays valid until `Mapping::drop` runs after all
    // accesses have ceased.
    unsafe impl Send for Mapping {}
    unsafe impl Sync for Mapping {}

    impl Mapping {
        pub fn create(name: &str, total_bytes: usize) -> PlugResult<Self> {
            let wide = to_wide_local(name);
            let high = u32::try_from((total_bytes as u64) >> 32).unwrap_or(0);
            let low = u32::try_from((total_bytes as u64) & 0xFFFF_FFFF).unwrap_or(u32::MAX);

            // SAFETY: `wide` is NUL-terminated UTF-16. `Local\<name>` scopes mapping to current session.
            let handle = unsafe {
                CreateFileMappingW(
                    INVALID_HANDLE_VALUE,
                    null(),
                    PAGE_READWRITE,
                    high,
                    low,
                    wide.as_ptr(),
                )
            };
            if handle.is_null() {
                return Err(PlugError::Io(io::Error::last_os_error()));
            }
            Self::map_handle(handle, total_bytes)
        }

        pub fn open(name: &str, total_bytes: usize) -> PlugResult<Self> {
            let wide = to_wide_local(name);
            // SAFETY: `wide` is NUL-terminated UTF-16.
            let handle = unsafe { OpenFileMappingW(FILE_MAP_ALL_ACCESS, 0, wide.as_ptr()) };
            if handle.is_null() {
                return Err(PlugError::Io(io::Error::last_os_error()));
            }
            Self::map_handle(handle, total_bytes)
        }

        fn map_handle(handle: HANDLE, total_bytes: usize) -> PlugResult<Self> {
            // SAFETY: `handle` is a valid file mapping handle.
            let view = unsafe { MapViewOfFile(handle, FILE_MAP_ALL_ACCESS, 0, 0, total_bytes) };
            if view.Value.is_null() {
                let err = io::Error::last_os_error();
                // SAFETY: Closing valid handle on mapping failure.
                unsafe {
                    CloseHandle(handle);
                }
                return Err(PlugError::Io(err));
            }
            Ok(Self {
                handle,
                view,
                len: total_bytes,
            })
        }

        #[must_use]
        pub fn base_ptr(&self) -> NonNull<u8> {
            // SAFETY: `MapViewOfFile` failure (`null`) was already rejected in `map_handle`.
            unsafe { NonNull::new_unchecked(self.view.Value.cast::<u8>()) }
        }

        #[must_use]
        pub const fn len(&self) -> usize {
            self.len
        }
    }

    impl Drop for Mapping {
        fn drop(&mut self) {
            // SAFETY: `self.view` and `self.handle` are valid owned Win32 mapping resources.
            unsafe {
                UnmapViewOfFile(self.view);
                CloseHandle(self.handle);
            }
        }
    }

    fn to_wide_local(name: &str) -> Vec<u16> {
        let full = if name.starts_with(r"Local\") || name.starts_with(r"Global\") {
            name.to_owned()
        } else {
            format!(r"Local\{name}")
        };
        full.encode_utf16().chain(std::iter::once(0)).collect()
    }

    // Silence unused import if `c_void` isn't named directly.
    const _: Option<*mut c_void> = None;
}

#[cfg(unix)]
mod os_shm {
    use std::{
        ffi::CString,
        io,
        ptr::{NonNull, null_mut},
    };

    use crate::error::{PlugError, PlugResult};

    pub struct Mapping {
        ptr: NonNull<u8>,
        len: usize,
        unlink_name: Option<CString>,
    }

    // SAFETY: Mapped region remains valid until `Mapping::drop` unmaps it.
    unsafe impl Send for Mapping {}
    unsafe impl Sync for Mapping {}

    impl Mapping {
        pub fn create(name: &str, total_bytes: usize) -> PlugResult<Self> {
            let cname = format_posix_shm_name(name)?;
            // SAFETY: `cname` is a valid NUL-terminated POSIX shm name.
            let fd = unsafe {
                libc::shm_open(
                    cname.as_ptr(),
                    libc::O_CREAT | libc::O_RDWR,
                    0o600,
                )
            };
            if fd < 0 {
                return Err(PlugError::Io(io::Error::last_os_error()));
            }
            let size_off = libc::off_t::try_from(total_bytes)
                .map_err(|_| PlugError::InvalidArg("shared memory size overflow"))?;
            // SAFETY: `fd` is an open shared memory file descriptor.
            if unsafe { libc::ftruncate(fd, size_off) } != 0 {
                let err = io::Error::last_os_error();
                // SAFETY: Closing fd on error.
                unsafe {
                    libc::close(fd);
                    libc::shm_unlink(cname.as_ptr());
                }
                return Err(PlugError::Io(err));
            }
            Self::mmap_fd(fd, total_bytes, Some(cname))
        }

        pub fn open(name: &str, total_bytes: usize) -> PlugResult<Self> {
            let cname = format_posix_shm_name(name)?;
            // SAFETY: `cname` is a valid NUL-terminated POSIX shm name.
            let fd = unsafe { libc::shm_open(cname.as_ptr(), libc::O_RDWR, 0o600) };
            if fd < 0 {
                return Err(PlugError::Io(io::Error::last_os_error()));
            }
            Self::mmap_fd(fd, total_bytes, None)
        }

        fn mmap_fd(
            fd: libc::c_int,
            total_bytes: usize,
            unlink_name: Option<CString>,
        ) -> PlugResult<Self> {
            // SAFETY: Mapping `total_bytes` of shared memory from valid `fd`.
            let addr = unsafe {
                libc::mmap(
                    null_mut(),
                    total_bytes,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_SHARED,
                    fd,
                    0,
                )
            };
            // SAFETY: `fd` is no longer needed once `mmap` returns.
            unsafe {
                libc::close(fd);
            }
            if addr == libc::MAP_FAILED {
                let err = io::Error::last_os_error();
                if let Some(ref c) = unlink_name {
                    // SAFETY: Cleaning up on error.
                    unsafe {
                        libc::shm_unlink(c.as_ptr());
                    }
                }
                return Err(PlugError::Io(err));
            }
            let ptr = NonNull::new(addr.cast::<u8>())
                .ok_or_else(|| PlugError::Io(io::Error::other("mmap returned null")))?;
            Ok(Self {
                ptr,
                len: total_bytes,
                unlink_name,
            })
        }

        #[must_use]
        pub const fn base_ptr(&self) -> NonNull<u8> {
            self.ptr
        }

        #[must_use]
        pub const fn len(&self) -> usize {
            self.len
        }
    }

    impl Drop for Mapping {
        fn drop(&mut self) {
            // SAFETY: `self.ptr` and `self.len` come from a successful `mmap`.
            unsafe {
                libc::munmap(self.ptr.as_ptr().cast::<libc::c_void>(), self.len);
            }
            if let Some(ref cname) = self.unlink_name {
                // SAFETY: Unlinking owned shm object name on host shutdown.
                unsafe {
                    libc::shm_unlink(cname.as_ptr());
                }
            }
        }
    }

    /// macOS caps `shm_open` names at `PSHMNAMLEN` (31 bytes including leading `/`).
    fn format_posix_shm_name(name: &str) -> PlugResult<CString> {
        let sanitized: String = name
            .chars()
            .map(|ch| {
                if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' {
                    ch
                } else {
                    '_'
                }
            })
            .collect();

        let candidate = if sanitized.len() <= 26 {
            format!("/be_{sanitized}")
        } else {
            // Deterministic FNV-1a 64-bit hash to stay safely within macOS 31-byte limit.
            let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
            for b in name.as_bytes() {
                hash ^= u64::from(*b);
                hash = hash.wrapping_mul(0x0100_0000_01b3);
            }
            format!("/be_{hash:016x}")
        };

        CString::new(candidate).map_err(|_| PlugError::InvalidArg("invalid shm name"))
    }
}

// ============================================================================
// Lock-Free Bidirectional Ring Link
// ============================================================================

/// Cross-platform lock-free Shared Memory full-duplex byte-frame transport.
pub struct ShmLink {
    mapping: os_shm::Mapping,
    role: ShmRole,
    ring_cap: usize,
    max_frame_bytes: usize,
    label: String,
    closed: Arc<AtomicBool>,
}

impl ShmLink {
    /// Opens or attaches to a Shared Memory plug region.
    ///
    /// `requested_cap` is rounded up to a power of two (between 4 KiB and 64 MiB).
    ///
    /// # Errors
    /// Returns [`PlugError`] if OS mapping fails or the control header mismatches.
    pub fn open(
        name: &str,
        role: ShmRole,
        requested_cap: usize,
        max_frame_bytes: usize,
    ) -> PlugResult<Self> {
        let ring_cap = requested_cap
            .clamp(MIN_RING_CAP, MAX_RING_CAP)
            .next_power_of_two();
        let total_bytes = CTRL_HEADER_SIZE
            .checked_add(ring_cap.saturating_mul(2))
            .ok_or(PlugError::InvalidArg("shared memory capacity overflow"))?;

        let mapping = match role {
            ShmRole::Host => {
                let map = os_shm::Mapping::create(name, total_bytes)?;
                // SAFETY: `map.base_ptr()` points to `total_bytes >= CTRL_HEADER_SIZE` writable bytes.
                unsafe {
                    std::ptr::write_bytes(map.base_ptr().as_ptr(), 0, CTRL_HEADER_SIZE);
                    let ctrl = map.base_ptr().cast::<ShmControlBlock>().as_mut();
                    ctrl.magic = SHM_MAGIC;
                    ctrl.version = SHM_VERSION;
                    ctrl.ring_cap = u64::try_from(ring_cap).unwrap_or(u64::MAX);
                    ctrl.host_alive.store(1, Ordering::Release);
                }
                map
            }
            ShmRole::Peer => {
                let map = os_shm::Mapping::open(name, total_bytes)?;
                // SAFETY: `map.base_ptr()` points to `CTRL_HEADER_SIZE` mapped bytes.
                let ctrl = unsafe { map.base_ptr().cast::<ShmControlBlock>().as_ref() };
                if ctrl.magic != SHM_MAGIC || ctrl.version != SHM_VERSION {
                    return Err(PlugError::MalformedFrame("invalid shared memory magic/version"));
                }
                if usize::try_from(ctrl.ring_cap).ok() != Some(ring_cap) {
                    return Err(PlugError::InvalidArg(
                        "shared memory capacity does not match host",
                    ));
                }
                ctrl.peer_alive.store(1, Ordering::Release);
                map
            }
        };

        let _ = mapping.len();
        Ok(Self {
            mapping,
            role,
            ring_cap,
            max_frame_bytes,
            label: format!("shm://{name}"),
            closed: Arc::new(AtomicBool::new(false)),
        })
    }

    fn ctrl(&self) -> &ShmControlBlock {
        // SAFETY: `mapping` guarantees `CTRL_HEADER_SIZE` aligned bytes for its entire lifetime.
        unsafe { self.mapping.base_ptr().cast::<ShmControlBlock>().as_ref() }
    }

    fn tx_ring(&self) -> (&RingCtrl, NonNull<u8>) {
        let base = self.mapping.base_ptr();
        let ctrl = self.ctrl();
        match self.role {
            ShmRole::Host => {
                // SAFETY: Offset `CTRL_HEADER_SIZE` is within `total_bytes`.
                let ptr = unsafe { NonNull::new_unchecked(base.as_ptr().add(CTRL_HEADER_SIZE)) };
                (&ctrl.host_to_peer, ptr)
            }
            ShmRole::Peer => {
                // SAFETY: Offset `CTRL_HEADER_SIZE + ring_cap` is within `total_bytes`.
                let ptr = unsafe {
                    NonNull::new_unchecked(base.as_ptr().add(CTRL_HEADER_SIZE + self.ring_cap))
                };
                (&ctrl.peer_to_host, ptr)
            }
        }
    }

    fn rx_ring(&self) -> (&RingCtrl, NonNull<u8>) {
        let base = self.mapping.base_ptr();
        let ctrl = self.ctrl();
        match self.role {
            ShmRole::Host => {
                // SAFETY: Offset `CTRL_HEADER_SIZE + ring_cap` is within `total_bytes`.
                let ptr = unsafe {
                    NonNull::new_unchecked(base.as_ptr().add(CTRL_HEADER_SIZE + self.ring_cap))
                };
                (&ctrl.peer_to_host, ptr)
            }
            ShmRole::Peer => {
                // SAFETY: Offset `CTRL_HEADER_SIZE` is within `total_bytes`.
                let ptr = unsafe { NonNull::new_unchecked(base.as_ptr().add(CTRL_HEADER_SIZE)) };
                (&ctrl.host_to_peer, ptr)
            }
        }
    }

    fn peer_is_alive(&self) -> bool {
        let ctrl = self.ctrl();
        match self.role {
            ShmRole::Host => ctrl.peer_alive.load(Ordering::Acquire) != 0,
            ShmRole::Peer => ctrl.host_alive.load(Ordering::Acquire) != 0,
        }
    }
}

impl Drop for ShmLink {
    fn drop(&mut self) {
        let ctrl = self.ctrl();
        match self.role {
            ShmRole::Host => ctrl.host_alive.store(0, Ordering::Release),
            ShmRole::Peer => ctrl.peer_alive.store(0, Ordering::Release),
        }
    }
}

/// Copies `src` into the circular ring buffer starting at logical `write_pos`.
///
/// # Safety
/// Caller must ensure `ring_ptr` points to `ring_cap` writable bytes and `src.len()` fits
/// within currently free ring space without overtaking `read_idx`.
unsafe fn ring_write_wrapped(ring_ptr: *mut u8, ring_cap: usize, write_pos: u64, src: &[u8]) {
    let mask = ring_cap - 1;
    let start = usize::try_from(write_pos).unwrap_or(0) & mask;
    let first_len = src.len().min(ring_cap - start);
    // SAFETY: Caller guarantees bounds; `first_len <= ring_cap - start`.
    unsafe {
        std::ptr::copy_nonoverlapping(src.as_ptr(), ring_ptr.add(start), first_len);
    }
    let rem = src.len() - first_len;
    if rem > 0 {
        // SAFETY: Wrapped remainder goes to `[0..rem]` which is free space verified by caller.
        unsafe {
            std::ptr::copy_nonoverlapping(src.as_ptr().add(first_len), ring_ptr, rem);
        }
    }
}

/// Copies `dst.len()` bytes from the circular ring buffer starting at logical `read_pos`.
///
/// # Safety
/// Caller must ensure `ring_ptr` points to `ring_cap` readable bytes and `dst.len()` bytes
/// were published before `write_idx`.
unsafe fn ring_read_wrapped(ring_ptr: *const u8, ring_cap: usize, read_pos: u64, dst: &mut [u8]) {
    let mask = ring_cap - 1;
    let start = usize::try_from(read_pos).unwrap_or(0) & mask;
    let first_len = dst.len().min(ring_cap - start);
    // SAFETY: Caller guarantees bounds; `first_len <= ring_cap - start`.
    unsafe {
        std::ptr::copy_nonoverlapping(ring_ptr.add(start), dst.as_mut_ptr(), first_len);
    }
    let rem = dst.len() - first_len;
    if rem > 0 {
        // SAFETY: Wrapped remainder comes from `[0..rem]`.
        unsafe {
            std::ptr::copy_nonoverlapping(ring_ptr, dst.as_mut_ptr().add(first_len), rem);
        }
    }
}

impl TransportLink for ShmLink {
    fn write_wire(&mut self, wire_bytes: &[u8], _pool: &Arc<BufPool>) -> PlugResult<()> {
        if self.closed.load(Ordering::Acquire) {
            return Err(PlugError::Closed);
        }
        let max_allowed = self
            .max_frame_bytes
            .saturating_add(WIRE_OVERHEAD_BYTES)
            .min(self.ring_cap.saturating_sub(4));
        if wire_bytes.len() > max_allowed {
            return Err(PlugError::FrameTooLarge {
                size: wire_bytes.len(),
                limit: max_allowed,
            });
        }

        let len_u32 = u32::try_from(wire_bytes.len()).map_err(|_| PlugError::FrameTooLarge {
            size: wire_bytes.len(),
            limit: max_allowed,
        })?;
        let needed = 4_u64 + u64::from(len_u32);
        let (ring, buf_ptr) = self.tx_ring();

        let write_idx = ring.write_idx.val.load(Ordering::Relaxed);
        let read_idx = ring.read_idx.val.load(Ordering::Acquire);
        let used = write_idx.saturating_sub(read_idx);
        let free = u64::try_from(self.ring_cap).unwrap_or(0).saturating_sub(used);

        if free < needed {
            return Err(PlugError::WouldBlock);
        }

        // SAFETY: Free space >= `needed`, single-producer ring owned by our `ShmRole`.
        unsafe {
            ring_write_wrapped(
                buf_ptr.as_ptr(),
                self.ring_cap,
                write_idx,
                &len_u32.to_le_bytes(),
            );
            ring_write_wrapped(
                buf_ptr.as_ptr(),
                self.ring_cap,
                write_idx + 4,
                wire_bytes,
            );
        }

        ring.write_idx
            .val
            .store(write_idx + needed, Ordering::Release);
        Ok(())
    }

    fn read_wire(&mut self, timeout: Duration, pool: &Arc<BufPool>) -> PlugResult<Option<PooledBuf>> {
        let deadline = Instant::now() + timeout;
        let (ring, buf_ptr) = self.rx_ring();
        let mut backoff_us = 25_u64;

        loop {
            if self.closed.load(Ordering::Acquire) {
                return Ok(None);
            }

            let read_idx = ring.read_idx.val.load(Ordering::Relaxed);
            let write_idx = ring.write_idx.val.load(Ordering::Acquire);
            let avail = write_idx.saturating_sub(read_idx);

            if avail >= 4 {
                let mut len_bytes = [0_u8; 4];
                // SAFETY: `avail >= 4` verified above after `Acquire` load of `write_idx`.
                unsafe {
                    ring_read_wrapped(buf_ptr.as_ptr(), self.ring_cap, read_idx, &mut len_bytes);
                }
                let frame_len = u32::from_le_bytes(len_bytes) as usize;
                let max_allowed = self
                    .max_frame_bytes
                    .saturating_add(WIRE_OVERHEAD_BYTES)
                    .min(self.ring_cap.saturating_sub(4));
                if frame_len > max_allowed {
                    return Err(PlugError::FrameTooLarge {
                        size: frame_len,
                        limit: max_allowed,
                    });
                }

                let total = 4_u64 + u64::try_from(frame_len).unwrap_or(u64::MAX);
                if avail >= total {
                    let mut out = pool.acquire(frame_len);
                    let vec = out.as_mut_vec();
                    vec.resize(frame_len, 0);
                    // SAFETY: `avail >= total` verified above after `Acquire` load of `write_idx`.
                    unsafe {
                        ring_read_wrapped(buf_ptr.as_ptr(), self.ring_cap, read_idx + 4, vec);
                    }
                    ring.read_idx.val.store(read_idx + total, Ordering::Release);
                    return Ok(Some(out));
                }
            } else if !self.peer_is_alive() && self.role == ShmRole::Peer {
                // Host cleanly exited and ring is drained.
                return Ok(None);
            }

            let now = Instant::now();
            if now >= deadline {
                return Err(PlugError::WouldBlock);
            }
            let sleep_dur = Duration::from_micros(backoff_us).min(deadline - now);
            thread::sleep(sleep_dur);
            backoff_us = (backoff_us * 2).min(500);
        }
    }

    fn shutdown(&self) {
        self.closed.store(true, Ordering::Release);
        let ctrl = self.ctrl();
        match self.role {
            ShmRole::Host => ctrl.host_alive.store(0, Ordering::Release),
            ShmRole::Peer => ctrl.peer_alive.store(0, Ordering::Release),
        }
    }

    fn peer_label(&self) -> &str {
        &self.label
    }
}