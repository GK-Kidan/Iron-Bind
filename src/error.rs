#[derive(Debug, thiserror::Error)]
pub enum ParseError {
    #[error("read past end of packet at offset {pos} (packet is {len} bytes)")]
    OutOfBounds { pos: usize, len: usize },
}
