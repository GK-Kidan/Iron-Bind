use crate::dns::writer::PacketWriter;
use crate::error::ParseError;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Name {
    pub labels: Vec<String>,
}

impl Name {
    pub fn write(&self, w: &mut PacketWriter) -> Result<(), ParseError> {
        for label in &self.labels {
            if label.len() > 63 {
                return Err(ParseError::LabelTooLong { len: label.len() });
            }
            w.write_u8(label.len() as u8);
            w.write_bytes(label.as_bytes());
        }
        w.write_u8(0);
        Ok(())
    }
}
