use std::net::SocketAddr;
use std::net::UdpSocket;
use std::time::Duration;

use crate::dns::buffer::PacketBuffer;
use crate::dns::header::Header;
use crate::dns::message::Message;
use crate::dns::name::Name;
use crate::dns::question::Question;
use crate::dns::record::Record;
use crate::error::ServerError;
use crate::resolver::Resolver;

pub struct Forwarder {
    upstream: Vec<SocketAddr>,
}

impl Forwarder {
    pub fn new(upstream: Vec<SocketAddr>) -> Self {
        Forwarder { upstream }
    }
}

impl Resolver for Forwarder {
    fn resolve(&self, q: &Question) -> Result<Message, ServerError> {
        let upstream = match self.upstream.first() {
            Some(a) => *a,
            None => return Err(ServerError::NoServers),
        };

        let sock = UdpSocket::bind("0.0.0.0:0")?;
        sock.set_read_timeout(Some(Duration::from_secs(3)))?;

        let (request, id) = build_query(q, true);

        let bytes = request.serialise()?;
        sock.send_to(&bytes, upstream)?;

        let mut buf = [0u8; 512];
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
}

pub(crate) fn build_query(question: &Question, recursion_desired: bool) -> (Message, u16) {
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
        recursion_desired,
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
