use std::collections::HashMap;
use std::collections::HashSet;
use std::net::Ipv4Addr;
use std::net::UdpSocket;
use std::sync::Arc;
use std::thread;
use std::time::Instant;

use crate::cache::{Cache, Key};
use crate::config::Config;
use crate::dns::buffer::PacketBuffer;
use crate::dns::message::Message;
use crate::dns::name::Name;
use crate::dns::record::Record;
use crate::error::ServerError;
use crate::resolver::Resolver;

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

pub struct Server {
    pub config: Config,
    pub cache: Cache,
    pub resolver: Box<dyn Resolver>,
    pub blocklist: HashSet<String>,
}

impl Server {
    fn is_blocked(&self, name: &Name) -> bool {
        let labels = &name.labels;
        for i in 0..labels.len() {
            if self.blocklist.contains(&labels[i..].join(".")) {
                return true;
            }
        }
        false
    }

    pub fn handle_query(&self, data: &[u8], is_udp: bool) -> Result<Vec<u8>, ServerError> {
        let start = Instant::now();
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
            lookup(&q.name, &self.config.zones)
        } else {
            None
        };

        let (response, source) = if self.is_blocked(&q.name) {
            let mut header = request.header.clone();
            header.response = true;
            header.recursion_available = true;
            header.authoritative = true;
            header.rcode = 3;

            (
                Message {
                    header,
                    questions: request.questions.clone(),
                    answers: Vec::new(),
                    authorities: Vec::new(),
                    additionals: Vec::new(),
                },
                "blocked",
            )
        } else if let Some(addr) = local {
            let mut header = request.header.clone();
            header.response = true;
            header.recursion_available = true;
            header.authoritative = true;

            (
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
                },
                "zone",
            )
        } else if let Some(records) = self.cache.get(&key) {
            let mut header = request.header.clone();
            header.response = true;
            header.recursion_available = true;
            header.authoritative = false;

            (
                Message {
                    header,
                    questions: request.questions.clone(),
                    answers: records,
                    authorities: Vec::new(),
                    additionals: Vec::new(),
                },
                "cache",
            )
        } else {
            (
                match self.resolver.resolve(q) {
                    Ok(mut r) => {
                        r.header.id = request.header.id;
                        r.header.recursion_desired = request.header.recursion_desired;
                        r.header.recursion_available = true;
                        r.header.authoritative = false;

                        if r.header.rcode == 0 && !r.answers.is_empty() {
                            self.cache.insert(key, r.answers.clone());
                        }
                        r
                    }
                    Err(e) => {
                        eprintln!("resolve failed: {e}");
                        servfail_message(&request)
                    }
                },
                "resolved",
            )
        };

        let (hits, misses) = self.cache.stats();

        println!(
            "{} {} -> {} {} ({:?}) [cache {}/{}, {} entries]",
            q.name.labels.join("."),
            qtype_name(q.qtype),
            source,
            rcode_name(response.header.rcode),
            start.elapsed(),
            hits,
            misses,
            self.cache.len(),
        );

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
}

fn qtype_name(t: u16) -> &'static str {
    match t {
        1 => "A",
        2 => "NS",
        5 => "CNAME",
        6 => "SOA",
        12 => "PTR",
        15 => "MX",
        16 => "TXT",
        28 => "AAAA",
        41 => "OPT",
        65 => "HTTPS",
        _ => "?",
    }
}

fn rcode_name(r: u8) -> &'static str {
    match r {
        0 => "NOERROR",
        1 => "FORMERR",
        2 => "SERVFAIL",
        3 => "NXDOMAIN",
        4 => "NOTIMP",
        5 => "REFUSED",
        _ => "?",
    }
}

pub fn run(port: u16, server: Arc<Server>) -> Result<(), ServerError> {
    let socket = Arc::new(UdpSocket::bind(("0.0.0.0", port))?);
    let mut buf = [0u8; 512];

    loop {
        let (len, src) = socket.recv_from(&mut buf)?;
        let data = buf[..len].to_vec();
        let sock = Arc::clone(&socket);
        let server = Arc::clone(&server);

        thread::spawn(move || match server.handle_query(&data, true) {
            Ok(response) => {
                let _ = sock.send_to(&response, src);
            }
            Err(e) => eprintln!("Bad query from {src}: {e}"),
        });
    }
}

pub fn lookup(name: &Name, zones: &HashMap<String, Ipv4Addr>) -> Option<Ipv4Addr> {
    zones.get(&name.labels.join(".")).copied()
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
