/// Framing violations found while parsing or building a sealed body.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FramingError {
    #[error("Content-Type is not multipart/encrypted or multipart/x-multi-encrypted")]
    NotEncrypted,
    #[error("invalid Content-Type: {0}")]
    BadContentType(&'static str),
    #[error("unknown encryption protocol {0:?}")]
    UnknownProtocol(String),
    #[error("part protocol does not match the Content-Type protocol")]
    ProtocolMismatch,
    #[error("body is {len} bytes, limit is {max}")]
    BodyTooLarge { len: usize, max: usize },
    #[error("more than {max} encrypted parts")]
    TooManyParts { max: usize },
    #[error("claimed plaintext length {claimed} exceeds limit {max}")]
    PlaintextTooLarge { claimed: u64, max: usize },
    #[error("token length {token_len} exceeds the {available} bytes available")]
    TokenLengthOutOfRange { token_len: u64, available: usize },
    #[error("malformed encrypted body at offset {offset}: {reason}")]
    Malformed { offset: usize, reason: &'static str },
    #[error("unsealed {actual} bytes but OriginalContent claimed Length={expected}")]
    LengthMismatch { expected: usize, actual: usize },
    #[error("token is longer than a u32 length prefix can express")]
    TokenTooLong,
}

/// Failure of [`crate::unseal_body`] / [`crate::seal_body`]: either framing or
/// the caller-provided crypto context.
#[derive(Debug, thiserror::Error)]
pub enum SealError<E> {
    #[error(transparent)]
    Framing(#[from] FramingError),
    #[error("GSS context error: {0}")]
    Context(E),
}
