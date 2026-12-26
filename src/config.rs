//! Configuration, read from a TOML file with defaults for every field.

use std::net::SocketAddr;
use std::path::Path;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use crate::relay;
use crate::rendezvous::server::MAX_LOGINS_PER_ADDRESS;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    /// The control port consoles talk to: Hello, auth, hosting, joining.
    pub rendezvous_addr: SocketAddr,
    /// The relay port. **A separate socket**, so relayed game traffic never
    /// contends with the control plane and can be rate-limited on its own.
    pub relay_addr: SocketAddr,
    /// The website. Put a reverse proxy in front of this for TLS.
    pub web_addr: SocketAddr,
    pub database: String,
    /// How many sessions may be open at once.
    pub max_sessions: usize,
    /// How many relayed pairs may run at once. **This is the bandwidth dial** --
    /// each one can move real traffic.
    pub max_relays: usize,
    /// How many relays one address may be an end of at the same time.
    pub max_relays_per_address: usize,
    /// What one relayed pair may move a second, both ways together. Below a
    /// megabyte it holds up a console that is sending a world.
    pub max_relay_bytes_per_second: u64,
    /// Set false to run as a pure introducer. Consoles behind carrier-grade NAT
    /// will then fail to connect at all, which is the trade being made.
    pub relay_enabled: bool,
    /// How many consoles may be logged in from one address (an IPv6 /56) at the
    /// same time. Raise it if many players reach this server through one
    /// address, as they all do behind a NAT or proxy of its own.
    pub max_logins_per_address: usize,
    /// Public address consoles should send relay traffic to. Needed when the
    /// server is behind its own NAT and cannot infer it.
    pub relay_public_addr: Option<SocketAddr>,
    /// Set false to turn world sharing off; the transfer port is then not bound.
    pub transfer_enabled: bool,
    /// The world-sharing port, TCP. Must be reachable from the internet.
    pub transfer_addr: SocketAddr,
    /// Where shared worlds are kept while they are shared. **Emptied of this
    /// server's own files at startup**, and never of anything else.
    pub transfer_dir: String,
    /// How many worlds may be shared at once. With `max_transfer_bytes`, this
    /// is the disk budget.
    pub max_transfers: usize,
    /// The largest compressed world a console may upload.
    pub max_transfer_bytes: u64,
    /// How many consoles may download one world at the same time.
    pub max_downloads_per_transfer: usize,
    /// How many worlds may be shared from one address at the same time. **What
    /// keeps one person from holding every share**: a login costs a key pair,
    /// an address does not come so easily.
    pub max_transfers_per_address: usize,
    /// How many downloads one address may have running, of any worlds.
    pub max_downloads_per_address: usize,
    /// How many minutes a finished world stays shared with nobody downloading
    /// it. 0 is for as long as its owner is online.
    pub max_transfer_idle_minutes: u32,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            rendezvous_addr: "0.0.0.0:7717".parse().expect("valid"),
            relay_addr: "0.0.0.0:7718".parse().expect("valid"),
            web_addr: "127.0.0.1:8080".parse().expect("valid"),
            database: "alphacomputer.db".into(),
            max_sessions: 512,
            max_relays: 64,
            max_relays_per_address: relay::MAX_PER_ADDRESS,
            max_relay_bytes_per_second: relay::BYTES_PER_SECOND,
            relay_enabled: true,
            max_logins_per_address: MAX_LOGINS_PER_ADDRESS,
            relay_public_addr: None,
            transfer_enabled: true,
            transfer_addr: "0.0.0.0:7719".parse().expect("valid"),
            transfer_dir: "transfers".into(),
            max_transfers: 32,
            max_transfer_bytes: 256 << 20,
            max_downloads_per_transfer: 8,
            max_transfers_per_address: 4,
            max_downloads_per_address: 8,
            max_transfer_idle_minutes: 15,
        }
    }
}

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        if !path.exists() {
            tracing::warn!(path = %path.display(), "no config file; using defaults");
            return Ok(Self::default());
        }
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("reading {}", path.display()))?;
        toml::from_str(&text).with_context(|| format!("parsing {}", path.display()))
    }

    pub fn to_toml(&self) -> String {
        toml::to_string_pretty(self).expect("config is serialisable")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_round_trip_through_toml() {
        let default = Config::default();
        let parsed: Config = toml::from_str(&default.to_toml()).unwrap();
        assert_eq!(parsed.rendezvous_addr, default.rendezvous_addr);
        assert_eq!(parsed.max_relays, default.max_relays);
    }

    #[test]
    fn a_partial_file_keeps_the_other_defaults() {
        let parsed: Config = toml::from_str(r#"max_relays = 8"#).unwrap();
        assert_eq!(parsed.max_relays, 8);
        assert_eq!(parsed.rendezvous_addr, Config::default().rendezvous_addr);
    }

    /// A typo in a config key should stop the server, not be ignored silently.
    #[test]
    fn an_unknown_key_is_an_error() {
        assert!(toml::from_str::<Config>(r#"max_relayz = 8"#).is_err());
    }

    #[test]
    fn a_missing_file_is_not_an_error() {
        let cfg = Config::load(Path::new("/nonexistent/alphacomputer.toml")).unwrap();
        assert_eq!(cfg.max_sessions, Config::default().max_sessions);
    }
}
