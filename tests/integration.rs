use std::collections::{HashMap, HashSet};
use std::net::{Ipv4Addr, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::thread;
use std::time::Duration;

use iron_bind::cache::Cache;
use iron_bind::config::{Config, Mode};
use iron_bind::dns::buffer::PacketBuffer;
use iron_bind::dns::message::Message;
use iron_bind::dns::name::Name;
use iron_bind::dns::question::Question;
use iron_bind::dns::record::Record;
use iron_bind::error::ServerError;
use iron_bind::resolver::Resolver;
use iron_bind::resolver::forward::build_query;
use iron_bind::server::udp::Server;

struct CountingResolver {
    calls: AtomicU32,
}

impl Resolver for CountingResolver {
    fn resolve(&self, q: &Question) -> Result<Message, ServerError> {
        self.calls.fetch_add(1, Ordering::Relaxed);

        let header = iron_bind::dns::header::Header {
            id: 0,
            response: true,
            opcode: 0,
            authoritative: true,
            truncated: false,
            recursion_desired: true,
            recursion_available: true,
            rcode: 0,
            qdcount: 1,
            ancount: 1,
            nscount: 0,
            arcount: 0,
        };

        Ok(Message {
            header,
            questions: vec![q.clone()],
            answers: vec![Record::A {
                name: q.name.clone(),
                ttl: 300,
                addr: Ipv4Addr::new(203, 0, 113, 7),
            }],
            authorities: Vec::new(),
            additionals: Vec::new(),
        })
    }
}


struct StubResolver;

impl Resolver for StubResolver {
    fn resolve(&self, _q: &Question) -> Result<Message, ServerError> {
        Err(ServerError::NoServers)
    }
}

fn test_server() -> Arc<Server> {
    let mut zones = HashMap::new();
    zones.insert("printer.home".to_string(), Ipv4Addr::new(192, 168, 1, 50));

    let config = Config {
        port: 0,
        mode: Mode::Recursive,
        upstream: Vec::new(),
        zones,
        blocklist: Vec::new(),
        blocklist_file: None,
    };

    let mut blocklist = HashSet::new();
    blocklist.insert("ads.example.com".to_string());

    Arc::new(Server {
        config,
        cache: Cache::new(),
        resolver: Box::new(StubResolver),
        blocklist,
    }) 
}

fn name(s: &str) -> Name {
    Name {
        labels: s.split('.').map(|l| l.to_string()).collect(),
    }
}


fn ask(port: u16, n: &str, qtype: u16) -> Message {
    let q = Question {
        name: name(n),
        qtype,
        qclass: 1,
    };
    let (query, _id) = build_query(&q, true);

    let sock = UdpSocket::bind("0.0.0.0:0").unwrap();
    sock.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    sock.send_to(&query.serialise().unwrap(), ("127.0.0.1", port))
        .unwrap();

    let mut buf = [0u8; 4096];
    let (len, _) = sock.recv_from(&mut buf).unwrap();
    let mut pb = PacketBuffer::new(&buf[..len]);
    Message::parse(&mut pb).unwrap()
}

#[test]
fn answers_local_zone() {
    let server = test_server();
    let port = 15353;

    thread::spawn(move || {
        iron_bind::server::udp::run(port, server).unwrap();
    });

    thread::sleep(std::time::Duration::from_millis(200));

    let response = ask(port, "printer.home", 1);

    assert_eq!(response.answers.len(), 1);
    match &response.answers[0] {
        Record::A {addr, ..} => assert_eq!(*addr, Ipv4Addr::new(192, 168, 1, 50)),
        other => panic!("expected an A record, got {other:?}")
    }
}

#[test]
fn blocklist_returns_nxdomain() {
    let server = test_server();
    let port = 15353;

    thread::spawn(move || {
        iron_bind::server::udp::run(port, server).unwrap();
    });

    thread::sleep(std::time::Duration::from_millis(200));

    let response = ask(port, "ads.example.com", 1);

    assert_eq!(response.header.rcode, 3);
    assert!(response.answers.is_empty());
}

#[test]
fn second_query_comes_from_cache() {
    let port = 15355;

    let server = {
        let mut zones = HashMap::new();
        zones.insert("printer.home".to_string(), Ipv4Addr::new(192, 168, 1, 50));

        Arc::new(Server {
            config: Config {
                port: 0,
                mode: Mode::Recursive,
                upstream: Vec::new(),
                zones,
                blocklist: Vec::new(),
                blocklist_file: None,
            },
            cache: Cache::new(),
            resolver: Box::new(CountingResolver { calls: AtomicU32::new(0) }),
            blocklist: HashSet::new(),
        })
    };

    let probe = Arc::clone(&server);

    thread::spawn(move || {
        iron_bind::server::udp::run(port, server).unwrap();
    });
    thread::sleep(Duration::from_millis(200));

    let first = ask(port, "cached.example.com", 1);
    let second = ask(port, "cached.example.com", 1);

    assert_eq!(first.answers.len(), 1);
    assert_eq!(second.answers.len(), 1);

    let (hits, _misses) = probe.cache.stats();
    assert_eq!(hits, 1, "second query should have been a cache hit");
}

