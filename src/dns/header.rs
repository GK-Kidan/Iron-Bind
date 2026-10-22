use crate::dns::buffer::PacketBuffer;
use crate::dns::writer::PacketWriter;
use crate::error::ParseError;

#[derive(Debug, Clone, PartialEq)]
pub struct Header {
    pub id: u16,
    pub response: bool,
    pub opcode: u8,
    pub authoritative: bool,
    pub truncated: bool,
    pub recursion_desired: bool,
    pub recursion_available: bool,
    pub rcode: u8,
    pub qdcount: u16,
    pub ancount: u16,
    pub nscount: u16,
    pub arcount: u16,
}

impl Header {
    pub fn parse(buf: &mut PacketBuffer) -> Result<Header, ParseError> {
        let id = buf.read_u16()?;
        let flags = buf.read_u16()?;
        let response = (flags >> 15) & 1 == 1;
        let opcode = ((flags >> 11) & 0x0F) as u8;
        let authoritative = (flags >> 10) & 1 == 1;
        let truncated = (flags >> 9) & 1 == 1;
        let recursion_desired = (flags >> 8) & 1 == 1;
        let recursion_available = (flags >> 7) & 1 == 1;
        let rcode = (flags & 0x0F) as u8;
        let qdcount = buf.read_u16()?;
        let ancount = buf.read_u16()?;
        let nscount = buf.read_u16()?;
        let arcount = buf.read_u16()?;

        Ok(Header {
            id,
            response,
            opcode,
            authoritative,
            truncated,
            recursion_desired,
            recursion_available,
            rcode,
            qdcount,
            ancount,
            nscount,
            arcount,
        })
    }

    pub fn write(&self, w: &mut PacketWriter) {
        w.write_u16(self.id);

        let mut flags: u16 = 0;
        if self.response {
            flags |= 1 << 15;
        }
        flags |= (self.opcode as u16 & 0x0F) << 11;
        if self.authoritative {
            flags |= 1 << 10;
        }
        if self.truncated {
            flags |= 1 << 9;
        }
        if self.recursion_desired {
            flags |= 1 << 8;
        }
        if self.recursion_available {
            flags |= 1 << 7;
        }
        flags |= self.rcode as u16 & 0x0F;
        w.write_u16(flags);

        w.write_u16(self.qdcount);
        w.write_u16(self.ancount);
        w.write_u16(self.nscount);
        w.write_u16(self.arcount);
    }
}
