use std::{
    ffi::{CStr, c_void},
    os::raw::c_char,
    panic::{AssertUnwindSafe, catch_unwind},
    time::Duration,
};

use crate::{
    error::BeStatus,
    frame::{CompactHeader, FrameCodecConfig, FrameMode},
    plug::{AllowAllGate, BeTransportVTable, Plug, PlugConfig, RawRxCallback, RxCallbackSlot},
};

/// Opaque C handle representing an active Beryllium Plug.
pub struct BePlug {
    inner: Plug,
}

/// C-ABI configuration passed to `be_plug_open` / `be_plug_open_custom`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct BePlugOptions {
    /// `0` = raw bytes (zero overhead), `1` = 8-byte compact header (channels, flags, LZ4).
    pub frame_mode: u8,
    /// Non-zero enables LZ4 compression in `CompactHeader` mode.
    pub enable_lz4: u8,
    pub _reserved: [u8; 2],
    /// Minimum payload bytes before applying LZ4 (`0` -> default 256).
    pub lz4_threshold_bytes: u32,
    /// Maximum payload bytes (`0` -> default 16 MiB).
    pub max_frame_bytes: u32,
    /// Shared memory ring size per direction (`0` -> default 1 MiB).
    pub shm_capacity: u32,
    /// Bounded queue depth (`0` -> default 512).
    pub channel_capacity: u32,
    /// Non-zero keeps listener plugs accepting subsequent peers after disconnect.
    pub auto_reaccept: u8,
    pub _pad: [u8; 3],
}

/// C-ABI snapshot of plug throughput and state.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct BePlugStats {
    pub rx_frames: u64,
    pub tx_frames: u64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub dropped_frames: u64,
    pub connected: u8,
    pub closed: u8,
    pub _pad: [u8; 6],
}

fn build_config(opts: Option<&BePlugOptions>) -> PlugConfig {
    let mut cfg = PlugConfig::default();
    let Some(o) = opts else {
        return cfg;
    };
    let mode = if o.frame_mode == 0 {
        FrameMode::Raw
    } else {
        FrameMode::CompactHeader
    };
    let max_frame_bytes = if o.max_frame_bytes == 0 {
        cfg.frame.max_frame_bytes
    } else {
        o.max_frame_bytes as usize
    };
    let lz4_threshold_bytes = if o.enable_lz4 == 0 {
        None
    } else if o.lz4_threshold_bytes == 0 {
        Some(256)
    } else {
        Some(o.lz4_threshold_bytes as usize)
    };
    cfg.frame = FrameCodecConfig {
        mode,
        max_frame_bytes,
        lz4_threshold_bytes,
    };
    if o.shm_capacity != 0 {
        cfg.shm_capacity = o.shm_capacity as usize;
    }
    if o.channel_capacity != 0 {
        let cap = o.channel_capacity as usize;
        cfg.inbound_capacity = cap;
        cfg.outbound_capacity = cap;
    }
    cfg.auto_reaccept = o.auto_reaccept != 0;
    cfg
}

fn guard_ffi<F: FnOnce() -> i32>(f: F) -> i32 {
    catch_unwind(AssertUnwindSafe(f)).unwrap_or_else(|_| BeStatus::InternalPanic.as_i32())
}

/// Returns a default-initialized [`BePlugOptions`] struct.
#[unsafe(no_mangle)]
pub extern "C" fn be_plug_default_options() -> BePlugOptions {
    BePlugOptions {
        frame_mode: 1,
        enable_lz4: 1,
        _reserved: [0; 2],
        lz4_threshold_bytes: 256,
        max_frame_bytes: 16 * 1024 * 1024,
        shm_capacity: 1024 * 1024,
        channel_capacity: 512,
        auto_reaccept: 1,
        _pad: [0; 3],
    }
}

/// Opens a plug for any supported URI (`tcp://`, `pipe://`, `shm://`, `http://`, `ws://`, etc.).
///
/// # Safety
/// - `uri` must be a valid NUL-terminated UTF-8 C string.
/// - `opts` may be `NULL` for defaults, or point to a valid [`BePlugOptions`].
/// - `out_plug` must be a valid non-null pointer to receive the allocated handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn be_plug_open(
    uri: *const c_char,
    opts: *const BePlugOptions,
    out_plug: *mut *mut BePlug,
) -> i32 {
    guard_ffi(|| {
        if uri.is_null() || out_plug.is_null() {
            return BeStatus::InvalidArg.as_i32();
        }
        // SAFETY: Caller guarantees `uri` is NUL-terminated.
        let Ok(uri_str) = unsafe { CStr::from_ptr(uri) }.to_str() else {
            return BeStatus::InvalidArg.as_i32();
        };
        // SAFETY: `opts` is either null or points to a readable `BePlugOptions`.
        let cfg = build_config(unsafe { opts.as_ref() });
        match Plug::open(uri_str, cfg) {
            Ok(plug) => {
                let boxed = Box::new(BePlug { inner: plug });
                // SAFETY: `out_plug` was verified non-null.
                unsafe {
                    *out_plug = Box::into_raw(boxed);
                }
                BeStatus::Ok.as_i32()
            }
            Err(err) => err.status_code().as_i32(),
        }
    })
}

/// Opens a plug backed by a caller-supplied C/C++ [`BeTransportVTable`].
///
/// # Safety
/// - `label` must be a valid NUL-terminated UTF-8 string (or `NULL` for `"ffi://custom"`).
/// - `vtable` and `out_plug` must be valid non-null pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn be_plug_open_custom(
    label: *const c_char,
    vtable: *const BeTransportVTable,
    opts: *const BePlugOptions,
    out_plug: *mut *mut BePlug,
) -> i32 {
    guard_ffi(|| {
        if vtable.is_null() || out_plug.is_null() {
            return BeStatus::InvalidArg.as_i32();
        }
        let label_str = if label.is_null() {
            "ffi://custom"
        } else {
            // SAFETY: `label` checked non-null and guaranteed NUL-terminated by caller.
            match unsafe { CStr::from_ptr(label) }.to_str() {
                Ok(s) => s,
                Err(_) => return BeStatus::InvalidArg.as_i32(),
            }
        };
        // SAFETY: `vtable` checked non-null; `opts` may be null.
        let vt = unsafe { *vtable };
        // SAFETY: `opts` is null or valid `BePlugOptions`.
        let cfg = build_config(unsafe { opts.as_ref() });
        match Plug::open_custom(
            label_str,
            vt,
            cfg,
            std::sync::Arc::new(AllowAllGate),
            None,
        ) {
            Ok(plug) => {
                let boxed = Box::new(BePlug { inner: plug });
                // SAFETY: `out_plug` verified non-null.
                unsafe {
                    *out_plug = Box::into_raw(boxed);
                }
                BeStatus::Ok.as_i32()
            }
            Err(err) => err.status_code().as_i32(),
        }
    })
}

/// Sends a raw byte array on the default channel (`channel = 1`).
///
/// # Safety
/// - `plug` must be a valid handle returned by `be_plug_open*`.
/// - If `len > 0`, `data` must point to `len` readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn be_plug_send(plug: *mut BePlug, data: *const u8, len: usize) -> i32 {
    // SAFETY: Caller upholds the same contract as `be_plug_send_ex`.
    unsafe { be_plug_send_ex(plug, 1, 0, 0, data, len) }
}

/// Sends a byte array with explicit channel, flags, and 16-bit metadata tag.
///
/// # Safety
/// - `plug` must be a valid handle returned by `be_plug_open*`.
/// - If `len > 0`, `data` must point to `len` readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn be_plug_send_ex(
    plug: *mut BePlug,
    channel: u16,
    flags: u8,
    meta: u16,
    data: *const u8,
    len: usize,
) -> i32 {
    guard_ffi(|| {
        // SAFETY: Null check precedes dereference; handle lives until `be_plug_destroy`.
        let Some(handle) = (unsafe { plug.as_ref() }) else {
            return BeStatus::InvalidArg.as_i32();
        };
        if len > 0 && data.is_null() {
            return BeStatus::InvalidArg.as_i32();
        }
        let slice = if len == 0 {
            &[]
        } else {
            // SAFETY: `data` is non-null and valid for `len` bytes per caller contract.
            unsafe { std::slice::from_raw_parts(data, len) }
        };
        let header = CompactHeader {
            flags,
            channel,
            meta,
            ..CompactHeader::default()
        };
        match handle.inner.send_ex(header, slice) {
            Ok(()) => BeStatus::Ok.as_i32(),
            Err(err) => err.status_code().as_i32(),
        }
    })
}

/// Polls for the next inbound byte frame into caller-owned `out_buf` (non-blocking if `timeout_ms == 0`).
///
/// If the frame is larger than `out_cap`, writes the required byte length into `*out_len` and returns
/// `BeStatus::BufferTooSmall` (`-2`) without dropping the frame—no, wait: note `try_recv` pops from queue.
/// To avoid losing oversized frames when `out_cap` is too small, callers should pass `>= max_frame_bytes`
/// OR use `be_plug_set_rx_callback`.
///
/// # Safety
/// - `plug` and `out_len` must be valid non-null pointers.
/// - If `out_cap > 0`, `out_buf` must point to `out_cap` writable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn be_plug_poll(
    plug: *mut BePlug,
    out_buf: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
    timeout_ms: u32,
) -> i32 {
    // SAFETY: Null pointers passed for optional header fields are handled by `be_plug_poll_ex`.
    unsafe {
        be_plug_poll_ex(
            plug,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            out_buf,
            out_cap,
            out_len,
            timeout_ms,
        )
    }
}

/// Polls for the next inbound byte frame including [`CompactHeader`] fields.
///
/// # Safety
/// - `plug` and `out_len` must be valid non-null pointers.
/// - `out_channel`, `out_flags`, `out_meta` may be `NULL`.
/// - If `out_cap > 0`, `out_buf` must point to `out_cap` writable bytes.
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn be_plug_poll_ex(
    plug: *mut BePlug,
    out_channel: *mut u16,
    out_flags: *mut u8,
    out_meta: *mut u16,
    out_buf: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
    timeout_ms: u32,
) -> i32 {
    guard_ffi(|| {
        // SAFETY: Null check precedes dereference.
        let Some(handle) = (unsafe { plug.as_ref() }) else {
            return BeStatus::InvalidArg.as_i32();
        };
        if out_len.is_null() || (out_cap > 0 && out_buf.is_null()) {
            return BeStatus::InvalidArg.as_i32();
        }

        let frame = if timeout_ms == 0 {
            match handle.inner.try_recv() {
                Some(f) => f,
                None => {
                    return if handle.inner.stats().closed {
                        BeStatus::Closed.as_i32()
                    } else {
                        BeStatus::WouldBlock.as_i32()
                    };
                }
            }
        } else {
            match handle
                .inner
                .recv_timeout(Duration::from_millis(u64::from(timeout_ms)))
            {
                Ok(f) => f,
                Err(err) => {
                    return if matches!(err, crate::error::PlugError::TimedOut) {
                        BeStatus::WouldBlock.as_i32()
                    } else {
                        err.status_code().as_i32()
                    };
                }
            }
        };

        let payload = frame.as_bytes();
        // SAFETY: `out_len` verified non-null above.
        unsafe {
            *out_len = payload.len();
        }
        if !out_channel.is_null() {
            // SAFETY: Checked non-null.
            unsafe {
                *out_channel = frame.header.channel;
            }
        }
        if !out_flags.is_null() {
            // SAFETY: Checked non-null.
            unsafe {
                *out_flags = frame.header.flags;
            }
        }
        if !out_meta.is_null() {
            // SAFETY: Checked non-null.
            unsafe {
                *out_meta = frame.header.meta;
            }
        }

        if payload.len() > out_cap {
            return BeStatus::BufferTooSmall.as_i32();
        }
        if !payload.is_empty() {
            // SAFETY: `out_buf` is non-null and `out_cap >= payload.len()`.
            unsafe {
                std::ptr::copy_nonoverlapping(payload.as_ptr(), out_buf, payload.len());
            }
        }
        BeStatus::Ok.as_i32()
    })
}

/// Registers (or clears with `cb == NULL`) a push-mode callback invoked when frames arrive.
///
/// # Safety
/// - `plug` must be a valid handle.
/// - `cb` and `user_data` must remain valid and thread-safe while registered.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn be_plug_set_rx_callback(
    plug: *mut BePlug,
    cb: Option<RawRxCallback>,
    user_data: *mut c_void,
) -> i32 {
    guard_ffi(|| {
        // SAFETY: Null check precedes dereference.
        let Some(handle) = (unsafe { plug.as_ref() }) else {
            return BeStatus::InvalidArg.as_i32();
        };
        let slot = cb.map(|func| RxCallbackSlot {
            cb: func,
            user_data,
        });
        handle.inner.set_rx_callback(slot);
        BeStatus::Ok.as_i32()
    })
}

/// Populates `out_stats` with live throughput and connection state counters.
///
/// # Safety
/// `plug` and `out_stats` must be valid non-null pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn be_plug_stats(plug: *const BePlug, out_stats: *mut BePlugStats) -> i32 {
    guard_ffi(|| {
        // SAFETY: Null checks precede dereferences.
        let (Some(handle), Some(out)) = (unsafe { plug.as_ref() }, unsafe { out_stats.as_mut() })
        else {
            return BeStatus::InvalidArg.as_i32();
        };
        let snap = handle.inner.stats();
        *out = BePlugStats {
            rx_frames: snap.rx_frames,
            tx_frames: snap.tx_frames,
            rx_bytes: snap.rx_bytes,
            tx_bytes: snap.tx_bytes,
            dropped_frames: snap.dropped_frames,
            connected: u8::from(snap.connected),
            closed: u8::from(snap.closed),
            _pad: [0; 6],
        };
        BeStatus::Ok.as_i32()
    })
}

/// Returns `1` if connected to a peer, `0` if disconnected/listening, or negative on invalid handle.
///
/// # Safety
/// `plug` must be null or a valid handle returned by `be_plug_open*`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn be_plug_is_connected(plug: *const BePlug) -> i32 {
    guard_ffi(|| {
        // SAFETY: Null check precedes dereference.
        let Some(handle) = (unsafe { plug.as_ref() }) else {
            return BeStatus::InvalidArg.as_i32();
        };
        i32::from(handle.inner.is_connected())
    })
}

/// Shuts down the plug cleanly, joins its background I/O thread, and frees the handle.
///
/// # Safety
/// `plug` must be null or a valid handle that has not yet been destroyed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn be_plug_destroy(plug: *mut BePlug) {
    let _ = guard_ffi(|| {
        if !plug.is_null() {
            // SAFETY: `plug` was created via `Box::into_raw` and is uniquely owned here.
            unsafe {
                drop(Box::from_raw(plug));
            }
        }
        BeStatus::Ok.as_i32()
    });
}

/// Returns a static NUL-terminated ASCII string describing a [`BeStatus`] code.
#[unsafe(no_mangle)]
pub extern "C" fn be_plug_status_message(status: i32) -> *const c_char {
    let msg: &'static [u8] = match status {
        0 => b"ok\0",
        1 => b"would block\0",
        2 => b"closed\0",
        -1 => b"invalid argument\0",
        -2 => b"buffer too small\0",
        -3 => b"frame too large\0",
        -4 => b"unsupported transport\0",
        -5 => b"malformed frame\0",
        -6 => b"trust denied\0",
        -7 => b"io error\0",
        -8 => b"timed out\0",
        -99 => b"internal panic\0",
        _ => b"unknown error\0",
    };
    msg.as_ptr().cast::<c_char>()
}