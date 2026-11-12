use std::io::Read;
use std::io::Write;
use std::net::TcpListener;
use std::net::TcpStream;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use crate::cache::Cache;
use crate::error::ServerError;
use crate::resolver::Resolver;
use crate::server::handle_query;

pub fn run(port: u16, cache: Arc<Cache>, resolver: Arc<dyn Resolver>) -> Result<(), ServerError> {
    let listener = TcpListener::bind(("0.0.0.0", port))?;

    for stream in listener.incoming() {
        let stream = match stream {
            Ok(s) => s,
            Err(e) => {
                eprintln!("accept failed: {e}");
                continue;
            }
        };

        let cache = Arc::clone(&cache);
        let resolver = Arc::clone(&resolver);

        thread::spawn(move || {
            if let Err(e) = handle_conn(stream, &cache, &*resolver) {
                eprintln!("tcp connection failed: {e}");
            }
        });
    }
    Ok(())
}

fn handle_conn(
    mut stream: TcpStream,
    cache: &Cache,
    resolver: &dyn Resolver,
) -> Result<(), ServerError> {
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;

    let mut len_buf = [0u8; 2];
    stream.read_exact(&mut len_buf)?;
    let len = u16::from_be_bytes(len_buf) as usize;

    let mut data = vec![0u8; len];
    stream.read_exact(&mut data)?;

    let response = handle_query(&data, cache, resolver, false)?;

    stream.write_all(&(response.len() as u16).to_be_bytes())?;
    stream.write_all(&response)?;
    Ok(())
}
