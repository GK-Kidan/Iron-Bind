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

#[derive(Debug, thiserror::Error)]
pub enum ServerError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    #[error("parse error: {0}")]
    Parse(#[from] ParseError),

    #[error("upstream response did not match the query")]
    ResponseMismatch,

    #[error("server depth limit reached")]
    TooDeep,

    #[error("no available servers")]
    NoServers,

    #[error("no glue found")]
    NoGlue,
}

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("could not read config file: {0}")]
    Io(#[from] std::io::Error),

    #[error("invalid config: {0}")]
    Parse(#[from] toml::de::Error),
}
