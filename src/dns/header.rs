use crate::dns::buffer::PacketBuffer;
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
}
