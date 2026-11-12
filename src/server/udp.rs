use std::net::Ipv4Addr;
use std::net::SocketAddr;
use std::net::UdpSocket;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use crate::cache::Cache;
use crate::dns::buffer::PacketBuffer;
use crate::dns::message::Message;
use crate::dns::name::Name;
use crate::error::ServerError;
use crate::resolver::Resolver;
use crate::server::handle_query;

pub fn run(port: u16, cache: Arc<Cache>, resolver: Arc<dyn Resolver>) -> Result<(), ServerError> {
    let socket = Arc::new(UdpSocket::bind(("0.0.0.0", port))?);
    let mut buf = [0u8; 512];

    loop {
        let (len, src) = socket.recv_from(&mut buf)?;
        let data = buf[..len].to_vec();
        let sock = Arc::clone(&socket);
        let cache = Arc::clone(&cache);
        let resolver = Arc::clone(&resolver);

        thread::spawn(
            move || match handle_query(&data, &cache, &*resolver, true) {
                Ok(response) => {
                    let _ = sock.send_to(&response, src);
                }
                Err(e) => eprintln!("Bad query from {src}: {e}"),
            },
        );
    }
}

pub fn lookup(name: &Name) -> Option<Ipv4Addr> {
    let joined = name.labels.join(".");
    match joined.as_str() {
        "printer.home" => Some(Ipv4Addr::new(192, 168, 1, 50)),
        "nas.home" => Some(Ipv4Addr::new(192, 168, 1, 51)),
        _ => None,
    }
}
pub fn forward(request: &Message, upstream: SocketAddr) -> Result<Message, ServerError> {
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

pub fn servfail(request: &Message) -> Result<Vec<u8>, ServerError> {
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

pub(crate) fn servfail_message(request: &Message) -> Message {
    let mut header = request.header.clone();
    header.response = true;
    header.recursion_available = true;
    header.authoritative = false;
    header.rcode = 2;

    Message {
        header,
        questions: request.questions.clone(),
        answers: Vec::new(),
        authorities: Vec::new(),
        additionals: Vec::new(),
    }
}
