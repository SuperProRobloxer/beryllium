use std::{
    ops::{Deref, DerefMut},
    sync::Arc,
};

use parking_lot::Mutex;

use crate::error::{PlugError, PlugResult};

/// 2-byte wire magic ("BE" in ASCII/LE) for `CompactHeader` frames.
pub const COMPACT_MAGIC: u16 = 0x4245;
/// Fixed size of [`CompactHeader`] on the wire.
pub const COMPACT_HEADER_LEN: usize = 8;
/// Protocol version embedded in [`CompactHeader`].
pub const COMPACT_VERSION: u8 = 1;
/// Default max frame payload limit (16 MiB) to guard against OOM `DoS`.
pub const DEFAULT_MAX_FRAME_BYTES: usize = 16 * 1024 * 1024;

/// Controls whether payloads carry the optional 8-byte metadata header.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FrameMode {
    /// Zero wire header overhead: bytes passed in are delivered verbatim.
    Raw = 0,
    /// Prepends an 8-byte [`CompactHeader`] supporting channels, flags, and LZ4.
    #[default]
    CompactHeader = 1,
}

/// Payload compression codec recorded in [`CompactHeader`].
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Codec {
    #[default]
    None = 0,
    Lz4 = 1,
}

impl Codec {
    fn from_u8(val: u8) -> PlugResult<Self> {
        match val {
            0 => Ok(Self::None),
            1 => Ok(Self::Lz4),
            _ => Err(PlugError::MalformedFrame("unknown compression codec")),
        }
    }
}

/// Optional 8-byte wire header for multiplexed/compressed byte frames.
///
/// Layout (all little-endian):
/// - `[0..2]`: `magic` (`0x4245`)
/// - `[2]`: `(version << 4) | (flags & 0x0F)`
/// - `[3]`: `codec` (`0 = None`, `1 = Lz4`)
/// - `[4..6]`: `channel` (`0 = control`, `1 = default data`, `16.. = custom`)
/// - `[6..8]`: `meta` (caller-defined 16-bit tag/sequence)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompactHeader {
    pub flags: u8,
    pub codec: Codec,
    pub channel: u16,
    pub meta: u16,
}

impl Default for CompactHeader {
    fn default() -> Self {
        Self {
            flags: 0,
            codec: Codec::None,
            channel: 1,
            meta: 0,
        }
    }
}

impl CompactHeader {
    /// Serializes the header into an 8-byte stack array.
    #[must_use]
    pub const fn to_bytes(self) -> [u8; COMPACT_HEADER_LEN] {
        let [m0, m1] = COMPACT_MAGIC.to_le_bytes();
        let vf = (COMPACT_VERSION << 4) | (self.flags & 0x0F);
        let [c0, c1] = self.channel.to_le_bytes();
        let [t0, t1] = self.meta.to_le_bytes();
        [m0, m1, vf, self.codec as u8, c0, c1, t0, t1]
    }

    /// Parses an 8-byte header slice.
    ///
    /// # Errors
    /// Returns [`PlugError::MalformedFrame`] if the slice length, magic, version, or codec is invalid.
    pub fn from_bytes(src: &[u8]) -> PlugResult<Self> {
        if src.len() < COMPACT_HEADER_LEN {
            return Err(PlugError::MalformedFrame("truncated compact header"));
        }
        let magic = u16::from_le_bytes([src[0], src[1]]);
        if magic != COMPACT_MAGIC {
            return Err(PlugError::MalformedFrame("invalid compact header magic"));
        }
        let version = src[2] >> 4;
        if version != COMPACT_VERSION {
            return Err(PlugError::MalformedFrame("unsupported compact header version"));
        }
        let flags = src[2] & 0x0F;
        let codec = Codec::from_u8(src[3])?;
        let channel = u16::from_le_bytes([src[4], src[5]]);
        let meta = u16::from_le_bytes([src[6], src[7]]);
        Ok(Self {
            flags,
            codec,
            channel,
            meta,
        })
    }
}

/// Bounded reusable byte-buffer pool to eliminate per-frame allocations on hot paths.
#[derive(Debug)]
pub struct BufPool {
    pool: Mutex<Vec<Vec<u8>>>,
    max_retained: usize,
    max_cap_to_retain: usize,
}

impl BufPool {
    /// Creates a new buffer pool.
    #[must_use]
    pub fn new(max_retained: usize, max_cap_to_retain: usize) -> Arc<Self> {
        Arc::new(Self {
            pool: Mutex::new(Vec::with_capacity(max_retained)),
            max_retained,
            max_cap_to_retain,
        })
    }

    /// Checks out a cleared buffer with at least `min_cap` bytes of capacity.
    #[must_use]
    pub fn acquire(self: &Arc<Self>, min_cap: usize) -> PooledBuf {
        let mut buf = self
            .pool
            .lock()
            .pop()
            .unwrap_or_else(|| Vec::with_capacity(min_cap));
        buf.clear();
        if buf.capacity() < min_cap {
            buf.reserve(min_cap - buf.capacity());
        }
        PooledBuf {
            buf,
            pool: Some(Arc::clone(self)),
        }
    }

    fn release(&self, mut buf: Vec<u8>) {
        if buf.capacity() > self.max_cap_to_retain {
            return;
        }
        buf.clear();
        let mut guard = self.pool.lock();
        if guard.len() < self.max_retained {
            guard.push(buf);
        }
    }
}

impl Default for BufPool {
    fn default() -> Self {
        Self {
            pool: Mutex::new(Vec::with_capacity(64)),
            max_retained: 64,
            max_cap_to_retain: 256 * 1024,
        }
    }
}

/// Owned byte buffer that returns its backing allocation to [`BufPool`] on drop.
#[derive(Debug)]
pub struct PooledBuf {
    buf: Vec<u8>,
    pool: Option<Arc<BufPool>>,
}

impl PooledBuf {
    /// Wraps an existing `Vec<u8>` without associating a pool.
    #[must_use]
    pub const fn from_vec(buf: Vec<u8>) -> Self {
        Self { buf, pool: None }
    }

    /// Mutable access to the underlying `Vec<u8>` for zero-copy I/O fills.
    #[must_use]
    pub fn as_mut_vec(&mut self) -> &mut Vec<u8> {
        &mut self.buf
    }

    /// Detaches the buffer from the pool and returns the raw `Vec<u8>`.
    #[must_use]
    pub fn into_vec(mut self) -> Vec<u8> {
        self.pool = None;
        std::mem::take(&mut self.buf)
    }
}

impl Deref for PooledBuf {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        &self.buf
    }
}

impl DerefMut for PooledBuf {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.buf
    }
}

impl AsRef<[u8]> for PooledBuf {
    fn as_ref(&self) -> &[u8] {
        &self.buf
    }
}

impl Drop for PooledBuf {
    fn drop(&mut self) {
        if let Some(pool) = self.pool.take() {
            let taken = std::mem::take(&mut self.buf);
            pool.release(taken);
        }
    }
}

/// Decoded inbound frame delivered by a [`crate::Plug`].
#[derive(Debug)]
pub struct PlugFrame {
    pub header: CompactHeader,
    pub payload: PooledBuf,
}

impl PlugFrame {
    /// Returns the decoded payload slice.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.payload
    }
}

/// Wire encoding/decoding options for frames.
#[derive(Debug, Clone, Copy)]
pub struct FrameCodecConfig {
    pub mode: FrameMode,
    pub max_frame_bytes: usize,
    pub lz4_threshold_bytes: Option<usize>,
}

impl Default for FrameCodecConfig {
    fn default() -> Self {
        Self {
            mode: FrameMode::CompactHeader,
            max_frame_bytes: DEFAULT_MAX_FRAME_BYTES,
            lz4_threshold_bytes: Some(256),
        }
    }
}

/// Encodes an outbound payload into `out_wire` according to `cfg`.
///
/// # Errors
/// Returns [`PlugError::FrameTooLarge`] or [`PlugError::Codec`] on invalid input.
pub fn encode_wire_payload(
    cfg: FrameCodecConfig,
    mut header: CompactHeader,
    payload: &[u8],
    pool: &Arc<BufPool>,
) -> PlugResult<PooledBuf> {
    if payload.len() > cfg.max_frame_bytes {
        return Err(PlugError::FrameTooLarge {
            size: payload.len(),
            limit: cfg.max_frame_bytes,
        });
    }

    match cfg.mode {
        FrameMode::Raw => {
            let mut out = pool.acquire(payload.len());
            out.as_mut_vec().extend_from_slice(payload);
            Ok(out)
        }
        FrameMode::CompactHeader => {
            #[cfg(feature = "lz4")]
            if let Some(threshold) = cfg.lz4_threshold_bytes
                && payload.len() >= threshold
                && let Ok(uncompressed_u32) = u32::try_from(payload.len())
            {
                let max_comp = lz4_flex::block::get_maximum_output_size(payload.len());
                let mut out = pool.acquire(COMPACT_HEADER_LEN + 4 + max_comp);
                let vec = out.as_mut_vec();
                vec.resize(COMPACT_HEADER_LEN + 4 + max_comp, 0);

                if let Ok(comp_len) =
                    lz4_flex::block::compress_into(payload, &mut vec[COMPACT_HEADER_LEN + 4..])
                    && comp_len + 4 < payload.len()
                {
                    header.codec = Codec::Lz4;
                    vec[..COMPACT_HEADER_LEN].copy_from_slice(&header.to_bytes());
                    vec[COMPACT_HEADER_LEN..COMPACT_HEADER_LEN + 4]
                        .copy_from_slice(&uncompressed_u32.to_le_bytes());
                    vec.truncate(COMPACT_HEADER_LEN + 4 + comp_len);
                    return Ok(out);
                }
            }

            header.codec = Codec::None;
            let mut out = pool.acquire(COMPACT_HEADER_LEN + payload.len());
            let vec = out.as_mut_vec();
            vec.extend_from_slice(&header.to_bytes());
            vec.extend_from_slice(payload);
            Ok(out)
        }
    }
}

/// Decodes a single wire payload according to `cfg` into a pooled [`PlugFrame`].
///
/// # Errors
/// Returns [`PlugError::MalformedFrame`], [`PlugError::FrameTooLarge`], or [`PlugError::Codec`].
pub fn decode_wire_payload(
    cfg: FrameCodecConfig,
    wire: &[u8],
    pool: &Arc<BufPool>,
) -> PlugResult<PlugFrame> {
    if wire.len() > cfg.max_frame_bytes.saturating_add(COMPACT_HEADER_LEN + 16) {
        return Err(PlugError::FrameTooLarge {
            size: wire.len(),
            limit: cfg.max_frame_bytes,
        });
    }

    match cfg.mode {
        FrameMode::Raw => {
            if wire.len() > cfg.max_frame_bytes {
                return Err(PlugError::FrameTooLarge {
                    size: wire.len(),
                    limit: cfg.max_frame_bytes,
                });
            }
            let mut buf = pool.acquire(wire.len());
            buf.as_mut_vec().extend_from_slice(wire);
            Ok(PlugFrame {
                header: CompactHeader::default(),
                payload: buf,
            })
        }
        FrameMode::CompactHeader => {
            let header = CompactHeader::from_bytes(wire)?;
            let body = &wire[COMPACT_HEADER_LEN..];

            match header.codec {
                Codec::None => {
                    if body.len() > cfg.max_frame_bytes {
                        return Err(PlugError::FrameTooLarge {
                            size: body.len(),
                            limit: cfg.max_frame_bytes,
                        });
                    }
                    let mut buf = pool.acquire(body.len());
                    buf.as_mut_vec().extend_from_slice(body);
                    Ok(PlugFrame {
                        header,
                        payload: buf,
                    })
                }
                Codec::Lz4 => {
                    #[cfg(feature = "lz4")]
                    {
                        let (uncompressed_len, compressed) = lz4_flex::block::uncompressed_size(body)
                            .map_err(|e| PlugError::Codec(e.to_string()))?;
                        if uncompressed_len > cfg.max_frame_bytes {
                            return Err(PlugError::FrameTooLarge {
                                size: uncompressed_len,
                                limit: cfg.max_frame_bytes,
                            });
                        }
                        let mut buf = pool.acquire(uncompressed_len);
                        let vec = buf.as_mut_vec();
                        vec.resize(uncompressed_len, 0);
                        let written = lz4_flex::block::decompress_into(compressed, vec)
                            .map_err(|e| PlugError::Codec(e.to_string()))?;
                        vec.truncate(written);
                        Ok(PlugFrame {
                            header,
                            payload: buf,
                        })
                    }
                    #[cfg(not(feature = "lz4"))]
                    {
                        Err(PlugError::Codec("lz4 feature is disabled".to_owned()))
                    }
                }
            }
        }
    }
}

/// Incremental length-prefixed (`[u32 LE len][payload...]`) parser for byte-stream transports.
///
/// Handles arbitrary partial reads and coalesced multi-frame bursts without `O(n^2)` buffer shifts.
#[derive(Debug)]
pub struct StreamFramer {
    buf: Vec<u8>,
    read_pos: usize,
    max_wire_bytes: usize,
}

impl StreamFramer {
    /// Creates a stream framer enforcing `max_wire_bytes` per frame.
    #[must_use]
    pub fn new(max_wire_bytes: usize) -> Self {
        Self {
            buf: Vec::with_capacity(64 * 1024),
            read_pos: 0,
            max_wire_bytes,
        }
    }

    /// Appends newly read bytes from a stream socket or pipe.
    pub fn push_bytes(&mut self, chunk: &[u8]) {
        if chunk.is_empty() {
            return;
        }
        self.compact_if_needed();
        self.buf.extend_from_slice(chunk);
    }

    /// Attempts to extract the next complete frame slice.
    ///
    /// # Errors
    /// Returns [`PlugError::FrameTooLarge`] if the length prefix exceeds `max_wire_bytes`.
    pub fn next_frame(&mut self) -> PlugResult<Option<&[u8]>> {
        let available = self.buf.len().saturating_sub(self.read_pos);
        if available < 4 {
            return Ok(None);
        }

        let len_bytes: [u8; 4] = [
            self.buf[self.read_pos],
            self.buf[self.read_pos + 1],
            self.buf[self.read_pos + 2],
            self.buf[self.read_pos + 3],
        ];
        let frame_len = u32::from_le_bytes(len_bytes) as usize;
        if frame_len > self.max_wire_bytes {
            return Err(PlugError::FrameTooLarge {
                size: frame_len,
                limit: self.max_wire_bytes,
            });
        }

        let total_len = 4_usize
            .checked_add(frame_len)
            .ok_or(PlugError::MalformedFrame("frame length overflow"))?;

        if available < total_len {
            return Ok(None);
        }

        let start = self.read_pos + 4;
        let end = start + frame_len;
        self.read_pos = end;
        Ok(Some(&self.buf[start..end]))
    }

    fn compact_if_needed(&mut self) {
        if self.read_pos == 0 {
            return;
        }
        if self.read_pos >= self.buf.len() {
            self.buf.clear();
            self.read_pos = 0;
        } else if self.read_pos >= 4096 && self.read_pos * 2 >= self.buf.len() {
            self.buf.copy_within(self.read_pos.., 0);
            self.buf.truncate(self.buf.len() - self.read_pos);
            self.read_pos = 0;
        }
    }
}

/// Writes a 4-byte LE length prefix + payload into a pooled buffer for stream transports.
///
/// # Errors
/// Returns [`PlugError::FrameTooLarge`] if `wire_payload.len()` exceeds `u32::MAX`.
pub fn pack_stream_frame(wire_payload: &[u8], pool: &Arc<BufPool>) -> PlugResult<PooledBuf> {
    let len_u32 = u32::try_from(wire_payload.len()).map_err(|_| PlugError::FrameTooLarge {
        size: wire_payload.len(),
        limit: u32::MAX as usize,
    })?;
    let mut out = pool.acquire(4 + wire_payload.len());
    let vec = out.as_mut_vec();
    vec.extend_from_slice(&len_u32.to_le_bytes());
    vec.extend_from_slice(wire_payload);
    Ok(out)
}