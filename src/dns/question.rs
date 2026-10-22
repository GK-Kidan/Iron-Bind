use crate::dns::buffer::PacketBuffer;
use crate::dns::name::Name;
use crate::dns::writer::PacketWriter;
use crate::error::ParseError;

#[derive(Debug, Clone, PartialEq)]
pub struct Question {
    pub name: Name,
    pub qtype: u16,
    pub qclass: u16,
}

impl Question {
    pub fn parse(buf: &mut PacketBuffer) -> Result<Question, ParseError> {
        let name = buf.read_name()?;
        let qtype = buf.read_u16()?;
        let qclass = buf.read_u16()?;

        Ok(Question {
            name,
            qtype,
            qclass,
        })
    }

    pub fn write(&self, w: &mut PacketWriter) -> Result<(), ParseError> {
        self.name.write(w)?;
        w.write_u16(self.qtype);
        w.write_u16(self.qclass);
        Ok(())
    }
}
