use std::net::Ipv4Addr;
use std::net::UdpSocket;

use crate::dns::buffer::PacketBuffer;
use crate::dns::message::Message;
use crate::dns::name::Name;
use crate::dns::record::Record;
use crate::error::ServerError;

pub fn run() -> Result<(), ServerError> {
    let socket = UdpSocket::bind("0.0.0.0:5354")?;
    let mut buf = [0u8; 512];

    loop {
        let (len, src) = socket.recv_from(&mut buf)?;
        println!("{} bytes from {}", len, src);

        match handle_query(&buf[..len]) {
            Ok(response) => {
                let _ = socket.send_to(&response, src);
            }
            Err(e) => eprintln!("Bad query from {src}: {e}"),
        }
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

fn handle_query(data: &[u8]) -> Result<Vec<u8>, ServerError> {
    let mut pb = PacketBuffer::new(data);
    let request = Message::parse(&mut pb)?;

    let mut header = request.header.clone();
    header.response = true;
    header.recursion_available = false;
    header.authoritative = true;

    let mut answers = Vec::new();

    if let Some(q) = request.questions.first() {
        if q.qtype == 1 && q.qclass == 1 {
            if let Some(addr) = lookup(&q.name) {
                answers.push(Record::A {
                    name: q.name.clone(),
                    ttl: 300,
                    addr,
                });
            } else {
                header.rcode = 3
            }
        }
    }

    let response = Message {
        header,
        questions: request.questions.clone(),
        answers,
        authorities: Vec::new(),
        additionals: Vec::new(),
    };

    Ok(response.serialise()?)
}
