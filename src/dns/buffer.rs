use crate::dns::name::Name;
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

    pub fn read_bytes(&mut self, n: usize) -> Result<&'a [u8], ParseError> {
        let end = self.pos.checked_add(n).ok_or(ParseError::OutOfBounds {
            pos: self.pos,
            len: self.buf.len(),
        })?;
        // 2. error if end > self.buf.len()
        if end > self.buf.len() {
            return Err(ParseError::OutOfBounds {
                pos: self.pos,
                len: self.buf.len(),
            });
        }

        let slice = &self.buf[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    pub fn read_name(&mut self) -> Result<Name, ParseError> {
        let mut pos = self.pos;
        let mut jumps = 0;
        let mut jumped = false;
        let mut labels: Vec<String> = Vec::new();

        loop {
            let len = self.at(pos)?;

            if len == 0 {
                if !jumped {
                    self.pos = pos + 1;
                }
                return Ok(Name { labels });
            }

            if len & 0xC0 == 0xC0 {
                if !jumped {
                    self.pos = pos + 2;
                }
                jumped = true;
                jumps += 1;
                if jumps > 128 {
                    return Err(ParseError::TooManyJumps { limit: 128 });
                }
                let b2 = self.at(pos + 1)?;
                pos = (((len as usize) & 0x3F) << 8) | b2 as usize;
                continue;
            }

            if len & 0xC0 != 0 {
                return Err(ParseError::InvalidLabel);
            }

            pos += 1;
            let end = pos + len as usize;
            let slice = self.buf.get(pos..end).ok_or(ParseError::OutOfBounds {
                pos,
                len: self.buf.len(),
            })?;
            labels.push(
                String::from_utf8(slice.to_vec())
                    .map_err(|_| ParseError::InvalidLabel)?
                    .to_lowercase(),
            );
            pos = end;
        }
    }

    fn at(&self, pos: usize) -> Result<u8, ParseError> {
        self.buf.get(pos).copied().ok_or(ParseError::OutOfBounds {
            pos,
            len: self.buf.len(),
        })
    }

    pub fn pos(&self) -> usize {
        self.pos
    }
}
