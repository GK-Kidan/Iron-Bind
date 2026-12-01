use std::sync::Arc;
use std::thread;
use std::time::Duration;

use iron_bind::cache::Cache;
use iron_bind::config::Mode;
use iron_bind::resolver::Resolver;
use iron_bind::resolver::forward::Forwarder;
use iron_bind::resolver::recursive::Recursive;
use iron_bind::server::udp::Server;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let config = iron_bind::config::load("config.toml")?;
    let port = config.port;

    let resolver: Box<dyn Resolver> = match config.mode {
        Mode::Recursive => Box::new(Recursive),
        Mode::Forward => Box::new(Forwarder::new(config.upstream.clone())),
    };

    let blocklist = iron_bind::config::load_blocklist(&config)?;
    tracing::info!("loaded {} blocklist entries", blocklist.len());

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let server = Arc::new(Server {
        config,
        cache: Cache::new(),
        resolver,
        blocklist,
    });

    let c = Arc::clone(&server);
    thread::spawn(move || {
        loop {
            thread::sleep(Duration::from_secs(60));
            let dropped = c.cache.purge();
            if dropped > 0 {
                tracing::debug!("purged {dropped} expired cache entries");
            }
        }
    });

    let s = Arc::clone(&server);
    thread::spawn(move || {
        if let Err(e) = iron_bind::server::tcp::run(port, s) {
            tracing::warn!("tcp server died: {e}");
        }
    });

    iron_bind::server::udp::run(port, server)?;
    Ok(())
}
