use serde::Deserialize;

use std::collections::{HashMap, HashSet};
use std::net::{Ipv4Addr, SocketAddr};

use crate::error::ConfigError;

#[derive(Debug, Deserialize)]
pub struct Config {
    #[serde(default = "default_port")]
    pub port: u16,

    #[serde(default)]
    pub mode: Mode,

    #[serde(default)]
    pub upstream: Vec<SocketAddr>,

    #[serde(default)]
    pub zones: HashMap<String, Ipv4Addr>,

    #[serde(default)]
    pub blocklist: Vec<String>,

    #[serde(default)]
    pub blocklist_file: Option<String>,
}

#[derive(Debug, Deserialize, Default, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    #[default]
    Recursive,
    Forward,
}

fn default_port() -> u16 {
    53
}

pub fn load(path: &str) -> Result<Config, ConfigError> {
    let text = std::fs::read_to_string(path)?;
    let config = toml::from_str(&text)?;
    Ok(config)
}

pub fn load_blocklist(config: &Config) -> Result<HashSet<String>, ConfigError> {
    let mut set: HashSet<String> = config.blocklist.iter().cloned().collect();

    if let Some(path) = &config.blocklist_file {
        let text = std::fs::read_to_string(path)?;
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let domain = line.split_whitespace().nth(1).unwrap_or(line);
            set.insert(domain.to_lowercase());
        }
    }

    Ok(set)
}
