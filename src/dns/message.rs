use crate::dns::buffer::PacketBuffer;
use crate::dns::header::Header;
use crate::dns::question::Question;
use crate::dns::record::Record;
use crate::dns::writer::PacketWriter;

use crate::error::ParseError;

#[derive(Debug, Clone, PartialEq)]
pub struct Message {
    pub header: Header,
    pub questions: Vec<Question>,
    pub answers: Vec<Record>,
    pub authorities: Vec<Record>,
    pub additionals: Vec<Record>,
}

impl Message {
    pub fn parse(buf: &mut PacketBuffer) -> Result<Message, ParseError> {
        let header = Header::parse(buf)?;

        let mut questions = Vec::new();
        for _ in 0..header.qdcount {
            questions.push(Question::parse(buf)?);
        }

        let mut answers = Vec::new();
        for _ in 0..header.ancount {
            answers.push(Record::parse(buf)?);
        }

        let mut authorities = Vec::new();
        for _ in 0..header.nscount {
            authorities.push(Record::parse(buf)?);
        }

        let mut additionals = Vec::new();
        for _ in 0..header.arcount {
            additionals.push(Record::parse(buf)?);
        }

        Ok(Message {
            header,
            questions,
            answers,
            authorities,
            additionals,
        })
    }

    pub fn serialise(&self) -> Result<Vec<u8>, ParseError> {
        let mut w = PacketWriter::new();

        let mut header = self.header.clone();
        header.qdcount = self.questions.len() as u16;
        header.ancount = self.answers.len() as u16;
        header.nscount = self.authorities.len() as u16;
        header.arcount = self.additionals.len() as u16;
        header.write(&mut w);

        for q in &self.questions {
            q.write(&mut w)?;
        }
        for r in &self.answers {
            r.write(&mut w)?;
        }
        for r in &self.authorities {
            r.write(&mut w)?;
        }
        for r in &self.additionals {
            r.write(&mut w)?;
        }

        Ok(w.into_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::buffer::PacketBuffer;

    const RESPONSE: [u8; 61] = [
        0x00, 0x02, 0x81, 0x80, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x07, b'e', b'x',
        b'a', b'm', b'p', b'l', b'e', 0x03, b'c', b'o', b'm', 0x00, 0x00, 0x01, 0x00, 0x01, 0xc0,
        0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x6b, 0x00, 0x04, 0xac, 0x42, 0x93, 0xf3,
        0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x6b, 0x00, 0x04, 0x68, 0x14, 0x17,
        0x9a,
    ];

    #[test]
    fn parse_serialise_parse() {
        let mut buf = PacketBuffer::new(&RESPONSE);
        let first = Message::parse(&mut buf).unwrap();

        let bytes = first.serialise().unwrap();

        let mut buf2 = PacketBuffer::new(&bytes);
        let second = Message::parse(&mut buf2).unwrap();

        assert_eq!(first, second);
    }

    #[test]
    fn rejects_truncated_packet() {
        let mut buf = PacketBuffer::new(&RESPONSE[..20]);
        assert!(Message::parse(&mut buf).is_err());
    }

    #[test]
    fn rejects_pointer_loop() {
        const EVIL: [u8; 14] = [
            0x00, 0x02, 0x81, 0x80, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xc0, 0x0c,
        ];
        let mut buf = PacketBuffer::new(&EVIL);
        assert!(Message::parse(&mut buf).is_err());
    }
}
