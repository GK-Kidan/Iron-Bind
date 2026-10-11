use crate::error::ParseError;

pub struct PacketBuffer<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> PacketBuffer<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        PacketBuffer { buf, pos: 0 }
    }

    pub fn read_u8(&mut self) -> Result<u8, ParseError> {
        if self.pos >= self.buf.len() {
            return Err(ParseError::OutOfBounds {
                pos: self.pos,
                len: self.buf.len(),
            });
        }
        let byte = self.buf[self.pos];
        self.pos += 1;
        Ok(byte)
    }

    pub fn read_u16(&mut self) -> Result<u16, ParseError> {
        Ok(u16::from_be_bytes([self.read_u8()?, self.read_u8()?]))
    }

    pub fn read_u32(&mut self) -> Result<u32, ParseError> {
        Ok(u32::from_be_bytes([
            self.read_u8()?,
            self.read_u8()?,
            self.read_u8()?,
            self.read_u8()?,
        ]))
    }
}
