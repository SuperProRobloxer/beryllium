use std::io;
use thiserror::Error;

/// C-ABI compatible status codes returned across the FFI boundary.
#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BeStatus {
    /// Operation succeeded.
    Ok = 0,
    /// Non-blocking poll/send could not complete immediately.
    WouldBlock = 1,
    /// The plug or peer has closed cleanly.
    Closed = 2,
    /// Caller passed a null pointer, invalid handle, or invalid UTF-8/URI.
    InvalidArg = -1,
    /// Caller-provided output buffer is smaller than the incoming byte frame.
    BufferTooSmall = -2,
    /// Incoming or outgoing payload exceeded configured `max_frame_bytes`.
    FrameTooLarge = -3,
    /// Transport backend URI scheme or configuration is unsupported on this OS.
    UnsupportedTransport = -4,
    /// Malformed wire header, invalid magic, or corrupted compressed payload.
    MalformedFrame = -5,
    /// Rejected by the host trust gate or friction policy.
    TrustDenied = -6,
    /// Underlying OS I/O failure.
    IoError = -7,
    /// Operation timed out.
    TimedOut = -8,
    /// Internal Rust panic caught at the FFI boundary.
    InternalPanic = -99,
}

impl BeStatus {
    /// Converts the status code to its raw `i32` representation for C callers.
    #[must_use]
    pub const fn as_i32(self) -> i32 {
        self as i32
    }
}

/// Domain errors produced by `beryllium-plug`.
#[derive(Debug, Error)]
pub enum PlugError {
    #[error("invalid argument: {0}")]
    InvalidArg(&'static str),

    #[error("invalid endpoint URI '{uri}': {reason}")]
    InvalidUri { uri: String, reason: &'static str },

    #[error("unsupported transport '{scheme}' on this platform")]
    UnsupportedTransport { scheme: String },

    #[error("frame size {size} exceeds configured limit {limit}")]
    FrameTooLarge { size: usize, limit: usize },

    #[error("malformed frame: {0}")]
    MalformedFrame(&'static str),

    #[error("compression codec error: {0}")]
    Codec(String),

    #[error("connection rejected by trust policy: {0}")]
    TrustDenied(String),

    #[error("plug channel is closed")]
    Closed,

    #[error("operation timed out")]
    TimedOut,

    #[error("would block")]
    WouldBlock,

    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
}

impl PlugError {
    /// Maps a Rust `PlugError` to a stable C-ABI [`BeStatus`] code.
    #[must_use]
    pub fn status_code(&self) -> BeStatus {
        match self {
            Self::InvalidArg(_) | Self::InvalidUri { .. } => BeStatus::InvalidArg,
            Self::UnsupportedTransport { .. } => BeStatus::UnsupportedTransport,
            Self::FrameTooLarge { .. } => BeStatus::FrameTooLarge,
            Self::MalformedFrame(_) | Self::Codec(_) => BeStatus::MalformedFrame,
            Self::TrustDenied(_) => BeStatus::TrustDenied,
            Self::Closed => BeStatus::Closed,
            Self::TimedOut => BeStatus::TimedOut,
            Self::WouldBlock => BeStatus::WouldBlock,
            Self::Io(err) => match err.kind() {
                io::ErrorKind::WouldBlock => BeStatus::WouldBlock,
                io::ErrorKind::TimedOut => BeStatus::TimedOut,
                io::ErrorKind::BrokenPipe
                | io::ErrorKind::ConnectionReset
                | io::ErrorKind::ConnectionAborted
                | io::ErrorKind::UnexpectedEof => BeStatus::Closed,
                _ => BeStatus::IoError,
            },
        }
    }
}

pub type PlugResult<T> = Result<T, PlugError>;