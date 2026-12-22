use thiserror::Error;

#[derive(Debug, Error)]
pub enum BerylliumError {
    #[error("Luau compilation failed: {0}")]
    Compile(String),

    #[error("Luau bytecode is malformed or truncated at offset {offset}: {reason}")]
    MalformedBytecode { offset: usize, reason: String },

    #[error("Unsupported Luau bytecode version {0} (expected 3..=14)")]
    UnsupportedBytecodeVersion(u8),

    #[error("Luau AST parse error: {0}")]
    AstParse(String),

    #[error("Compression error ({codec}): {reason}")]
    Compression { codec: &'static str, reason: String },

    #[error("Sandbox runtime error: {0}")]
    Sandbox(String),

    #[error("Bridge plug error: {0}")]
    Plug(#[from] beryllium_plug::PlugError),

    #[error("Bridge trust policy rejected connection: {0}")]
    BridgeTrust(String),
}