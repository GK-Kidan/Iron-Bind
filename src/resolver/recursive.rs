use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream, UdpSocket};
use std::time::Duration;

use crate::dns::buffer::PacketBuffer;
use crate::dns::header::Header;
use crate::dns::message::Message;
use crate::dns::name::Name;
use crate::dns::question::Question;
use crate::dns::record::Record;

use crate::error::ServerError;

use crate::resolver::Resolver;

fn root_hints() -> Vec<Ipv4Addr> {
    vec![
        Ipv4Addr::new(198, 41, 0, 4),
        Ipv4Addr::new(170, 247, 170, 2),
        Ipv4Addr::new(192, 33, 4, 12),
        Ipv4Addr::new(199, 7, 91, 13),
        Ipv4Addr::new(192, 203, 230, 10),
        Ipv4Addr::new(192, 5, 5, 241),
        Ipv4Addr::new(192, 112, 36, 4),
        Ipv4Addr::new(198, 97, 190, 53),
        Ipv4Addr::new(192, 36, 148, 17),
        Ipv4Addr::new(192, 58, 128, 30),
        Ipv4Addr::new(193, 0, 14, 129),
        Ipv4Addr::new(199, 7, 83, 42),
        Ipv4Addr::new(202, 12, 27, 33),
    ]
}

fn build_query(question: &Question) -> (Message, u16) {
    let id = rand::random::<u16>();

    let opt = Record::Unknown {
        name: Name { labels: Vec::new() },
        rtype: 41,
        class: 4096,
        ttl: 0,
        rdata: Vec::new(),
    };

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

    let message = Message {
        header,
        questions: vec![question.clone()],
        answers: Vec::new(),
        authorities: Vec::new(),
        additionals: vec![opt],
    };

    (message, id)
}

pub fn query_server(server: Ipv4Addr, question: &Question) -> Result<Message, ServerError> {
    let sock = UdpSocket::bind("0.0.0.0:0")?;
    sock.set_read_timeout(Some(Duration::from_secs(3)))?;

    let (request, id) = build_query(question);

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

fn query_server_tcp(server: Ipv4Addr, question: &Question) -> Result<Message, ServerError> {
    let addr = SocketAddr::new(server.into(), 53);
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(5))?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;

    let (request, id) = build_query(question);

    let bytes = request.serialise()?;

    stream.write_all(&(bytes.len() as u16).to_be_bytes())?;
    stream.write_all(&bytes)?;

    let mut len_buf = [0u8; 2];
    stream.read_exact(&mut len_buf)?;
    let len = u16::from_be_bytes(len_buf) as usize;

    let mut msg = vec![0u8; len];
    stream.read_exact(&mut msg)?;

    let mut pb = PacketBuffer::new(&msg);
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

        let mut response = query_server(server, question)?;

        if response.header.truncated {
            eprintln!("  truncated, retrying over TCP");
            response = query_server_tcp(server, question)?;
        }

        eprintln!(
            "  tc={} ns={} ar={}",
            response.header.truncated,
            response.authorities.len(),
            response.additionals.len()
        );

        if !response.answers.is_empty() {
            return Ok(response);
        }

        let has_ns = response
            .authorities
            .iter()
            .any(|r| matches!(r, Record::Ns { .. }));

        if !has_ns {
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
