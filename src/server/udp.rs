use std::net::Ipv4Addr;
use std::net::SocketAddr;
use std::net::UdpSocket;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use crate::cache::{Cache, Key};
use crate::dns::buffer::PacketBuffer;
use crate::dns::message::Message;
use crate::dns::name::Name;
use crate::dns::record::Record;
use crate::error::ServerError;

pub fn run(port: u16) -> Result<(), ServerError> {
    let socket = Arc::new(UdpSocket::bind(("0.0.0.0", port))?);
    let cache = Arc::new(Cache::new());
    let mut buf = [0u8; 512];

    loop {
        let (len, src) = socket.recv_from(&mut buf)?;
        let data = buf[..len].to_vec();
        let sock = Arc::clone(&socket);
        let cache = Arc::clone(&cache);

        thread::spawn(move || match handle_query(&data, &cache) {
            Ok(response) => {
                let _ = sock.send_to(&response, src);
            }
            Err(e) => eprintln!("Bad query from {src}: {e}"),
        });
    }
}

fn lookup(name: &Name) -> Option<Ipv4Addr> {
    let joined = name.labels.join(".");
    match joined.as_str() {
        "printer.home" => Some(Ipv4Addr::new(192, 168, 1, 50)),
        "nas.home" => Some(Ipv4Addr::new(192, 168, 1, 51)),
        _ => None,
    }
}

fn handle_query(data: &[u8], cache: &Cache) -> Result<Vec<u8>, ServerError> {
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

    if q.qtype == 1 && q.qclass == 1 {
        if let Some(addr) = lookup(&q.name) {
            let mut header = request.header.clone();
            header.response = true;
            header.recursion_available = true;
            header.authoritative = true;

            let response = Message {
                header,
                questions: request.questions.clone(),
                answers: vec![Record::A {
                    name: q.name.clone(),
                    ttl: 300,
                    addr,
                }],
                authorities: Vec::new(),
                additionals: Vec::new(),
            };
            return Ok(response.serialise()?);
        }

        if let Some(records) = cache.get(&key) {
            let mut header = request.header.clone();
            header.response = true;
            header.recursion_available = true;
            header.authoritative = false;

            let response = Message {
                header,
                questions: request.questions.clone(),
                answers: records,
                authorities: Vec::new(),
                additionals: Vec::new(),
            };
            return Ok(response.serialise()?);
        }
    }

    let upstream: SocketAddr = "1.1.1.1:53".parse().unwrap();
    let mut response = match forward(&request, upstream) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("upstream failed: {e}");
            return Ok(servfail(&request)?);
        }
    };

    response.header.recursion_available = true;
    response.header.authoritative = false;

    if response.header.rcode == 0 && !response.answers.is_empty() {
        cache.insert(key, response.answers.clone());
    }

    Ok(response.serialise()?)
}

fn forward(request: &Message, upstream: SocketAddr) -> Result<Message, ServerError> {
    let sock = UdpSocket::bind("0.0.0.0:0")?;
    sock.set_read_timeout(Some(Duration::from_secs(3)))?;

    let client_id = request.header.id;

    let mut outgoing = request.clone();
    outgoing.header.id = rand::random::<u16>();

    let query_id = outgoing.header.id;

    let bytes = outgoing.serialise()?;
    sock.send_to(&bytes, upstream)?;

    let mut buf = [0u8; 512];
    let (len, _) = sock.recv_from(&mut buf)?;

    let mut pb = PacketBuffer::new(&buf[..len]);
    let mut response = Message::parse(&mut pb)?;

    if response.header.id != query_id {
        return Err(ServerError::ResponseMismatch);
    }
    if response.questions != request.questions {
        return Err(ServerError::ResponseMismatch);
    }
    response.header.id = client_id;
    Ok(response)
}

fn servfail(request: &Message) -> Result<Vec<u8>, ServerError> {
    let mut header = request.header.clone();
    header.response = true;
    header.recursion_available = true;
    header.authoritative = false;
    header.rcode = 2;

    let response = Message {
        header,
        questions: request.questions.clone(),
        answers: Vec::new(),
        authorities: Vec::new(),
        additionals: Vec::new(),
    };
    Ok(response.serialise()?)
}
