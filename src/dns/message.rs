use crate::dns::buffer::PacketBuffer;
use crate::dns::header::Header;
use crate::dns::question::Question;
use crate::dns::record::Record;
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
}
