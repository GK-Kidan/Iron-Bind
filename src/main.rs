/*
const RESPONSE: [u8; 61] = [
    0x00, 0x02, 0x81, 0x80, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x07, b'e', b'x', b'a',
    b'm', b'p', b'l', b'e', 0x03, b'c', b'o', b'm', 0x00, 0x00, 0x01, 0x00, 0x01, 0xc0, 0x0c, 0x00,
    0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x6b, 0x00, 0x04, 0xac, 0x42, 0x93, 0xf3, 0xc0, 0x0c, 0x00,
    0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x6b, 0x00, 0x04, 0x68, 0x14, 0x17, 0x9a,
];
*/
use std::sync::Arc;
use std::thread;

use iron_bind::cache::Cache;
use iron_bind::resolver::Resolver;
use iron_bind::resolver::recursive::Recursive;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let port: u16 = std::env::args()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(5354);

    let cache = Arc::new(Cache::new());
    let resolver: Arc<dyn Resolver> = Arc::new(Recursive);

    let c = Arc::clone(&cache);
    let r = Arc::clone(&resolver);
    thread::spawn(move || {
        if let Err(e) = iron_bind::server::tcp::run(port, c, r) {
            eprintln!("tcp server died: {e}");
        }
    });

    iron_bind::server::udp::run(port, cache, resolver)?;
    Ok(())
}
