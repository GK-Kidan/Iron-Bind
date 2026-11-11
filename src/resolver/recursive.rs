use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::time::Duration;

use crate::dns::buffer::PacketBuffer;
use crate::dns::header::Header;
use crate::dns::message::Message;
use crate::dns::question::Question;
use crate::dns::record::Record;
use crate::error::ServerError;
use crate::resolver::Resolver;

fn root_hints() -> Vec<Ipv4Addr> {
    vec![Ipv4Addr::new(198, 41, 0, 4)]
}

pub fn query_server(server: Ipv4Addr, question: &Question) -> Result<Message, ServerError> {
    let sock = UdpSocket::bind("0.0.0.0:0")?;
    sock.set_read_timeout(Some(Duration::from_secs(3)))?;

    let id = rand::random::<u16>();

    let header = Header {
        id,
        response: false,
        opcode: 0,
        authoritative: false,
        truncated: false,
        recursion_desired: false,
        recursion_available: false,
        rcode: 0,
        qdcount: 1,
        ancount: 0,
        nscount: 0,
        arcount: 0,
    };

    let request = Message {
        header,
        questions: vec![question.clone()],
        answers: Vec::new(),
        authorities: Vec::new(),
        additionals: Vec::new(),
    };

    let bytes = request.serialise()?;
    sock.send_to(&bytes, SocketAddr::new(server.into(), 53))?;

    let mut buf = [0u8; 4096];
    let (len, _) = sock.recv_from(&mut buf)?;

    let mut pb = PacketBuffer::new(&buf[..len]);
    let response = Message::parse(&mut pb)?;

    if response.header.id != id {
        return Err(ServerError::ResponseMismatch);
    }
    if response.questions != request.questions {
        return Err(ServerError::ResponseMismatch);
    }

    Ok(response)
}

pub fn resolve_recursive(question: &Question, depth: u8) -> Result<Message, ServerError> {
    if depth > 16 {
        return Err(ServerError::TooDeep);
    }

    let mut servers: Vec<Ipv4Addr> = root_hints();

    loop {
        let server = match servers.first() {
            Some(s) => *s,
            None => return Err(ServerError::NoServers),
        };

        eprintln!("asking {}", server);

        let response = query_server(server, question)?;

        if !response.answers.is_empty() {
            return Ok(response);
        }

        let mut next: Vec<Ipv4Addr> = Vec::new();

        for auth in &response.authorities {
            if let Record::Ns { host, .. } = auth {
                for add in &response.additionals {
                    if let Record::A { name, addr, .. } = add {
                        if name == host {
                            next.push(*addr);
                        }
                    }
                }
            }
        }

        if next.is_empty() {
            return Err(ServerError::NoGlue);
        }

        servers = next;

        continue;
    }
}

pub struct Recursive;

impl Resolver for Recursive {
    fn resolve(&self, q: &Question) -> Result<Message, ServerError> {
        resolve_recursive(q, 0)
    }
}
