use core::error;

#[derive(Debug, thiserror::Error)]
pub enum ParseError {
    #[error("read past end of packet at offset {pos} (packet is {len} bytes)")]
    OutOfBounds { pos: usize, len: usize },

    #[error("too many compression pointer jumps (limit {limit})")]
    TooManyJumps { limit: usize },

    #[error("label is not valid UTF-8")]
    InvalidLabel,

    #[error("malformed record data")]
    Malformed,

    #[error("label too long: {len} bytes (max 63)")]
    LabelTooLong { len: usize },
}
