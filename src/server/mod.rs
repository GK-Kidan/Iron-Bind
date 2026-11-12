pub mod tcp;
pub mod udp;

use crate::cache::{Cache, Key};
use crate::dns::buffer::PacketBuffer;
use crate::dns::message::Message;
use crate::dns::record::Record;
use crate::error::ServerError;
use crate::resolver::Resolver;
use crate::server::udp::lookup;
use crate::server::udp::servfail_message;

fn client_udp_size(request: &Message) -> usize {
    for r in &request.additionals {
        if let Record::Unknown {
            rtype: 41, class, ..
        } = r
        {
            return (*class).max(512) as usize;
        }
    }
    512
}
pub fn handle_query(
    data: &[u8],
    cache: &Cache,
    resolver: &dyn Resolver,
    is_udp: bool,
) -> Result<Vec<u8>, ServerError> {
    let mut pb = PacketBuffer::new(data);
    let request = Message::parse(&mut pb)?;

    let q = match request.questions.first() {
        Some(q) => q,
        None => return Err(ServerError::ResponseMismatch),
    };

    let key = Key {
        name: q.name.clone(),
        qtype: q.qtype,
        qclass: q.qclass,
    };

    let local = if q.qtype == 1 && q.qclass == 1 {
        lookup(&q.name)
    } else {
        None
    };

    let response: Message = if let Some(addr) = local {
        let mut header = request.header.clone();
        header.response = true;
        header.recursion_available = true;
        header.authoritative = true;

        Message {
            header,
            questions: request.questions.clone(),
            answers: vec![Record::A {
                name: q.name.clone(),
                ttl: 300,
                addr,
            }],
            authorities: Vec::new(),
            additionals: Vec::new(),
        }
    } else if let Some(records) = cache.get(&key) {
        let mut header = request.header.clone();
        header.response = true;
        header.recursion_available = true;
        header.authoritative = false;

        Message {
            header,
            questions: request.questions.clone(),
            answers: records,
            authorities: Vec::new(),
            additionals: Vec::new(),
        }
    } else {
        match resolver.resolve(q) {
            Ok(mut r) => {
                r.header.id = request.header.id;
                r.header.recursion_desired = request.header.recursion_desired;
                r.header.recursion_available = true;
                r.header.authoritative = false;

                if r.header.rcode == 0 && !r.answers.is_empty() {
                    cache.insert(key, r.answers.clone());
                }
                r
            }
            Err(e) => {
                eprintln!("resolve failed: {e}");
                servfail_message(&request)
            }
        }
    };

    let bytes = response.serialise()?;

    if is_udp {
        let max = client_udp_size(&request);
        if bytes.len() > max {
            let mut t = response.clone();
            t.header.truncated = true;
            t.answers.clear();
            t.authorities.clear();
            t.additionals.clear();
            return Ok(t.serialise()?);
        }
    }

    Ok(bytes)
}
