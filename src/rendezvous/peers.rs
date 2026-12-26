//! Who is logged in, found by token, by identity and by network.

use std::collections::HashMap;
use std::net::IpAddr;

use super::server::Peer;
use crate::identity::platform_id::PlatformId;
use crate::net::network_of;
use crate::wire::msg::TOKEN_LEN;

type Token = [u8; TOKEN_LEN];

/// **Nothing a datagram can ask for walks this.** Logins are cheap and all of
/// it is behind the server's one lock, so a lookup that looks at every login is
/// one that whoever makes many of them can stop the server with. Only the
/// sweep, which runs on a timer, goes over the whole.
#[derive(Default)]
pub struct Peers {
    by_token: HashMap<Token, Peer>,
    /// An identity has one login at a time.
    by_identity: HashMap<PlatformId, Token>,
    /// How many logins each network has. A peer's port changes under it and its
    /// address does not (`Rendezvous::touch`), so this never has to follow one.
    by_network: HashMap<IpAddr, usize>,
}

impl Peers {
    pub fn len(&self) -> usize {
        self.by_token.len()
    }

    pub fn get(&self, token: &Token) -> Option<&Peer> {
        self.by_token.get(token)
    }

    pub fn get_mut(&mut self, token: &Token) -> Option<&mut Peer> {
        self.by_token.get_mut(token)
    }

    pub fn token_of(&self, identity: &PlatformId) -> Option<Token> {
        self.by_identity.get(identity).copied()
    }

    pub fn of(&self, identity: &PlatformId) -> Option<&Peer> {
        self.by_token.get(self.by_identity.get(identity)?)
    }

    pub fn on_network(&self, ip: IpAddr) -> usize {
        self.by_network.get(&network_of(ip)).copied().unwrap_or(0)
    }

    /// The caller has removed the identity's earlier login, and flushed it.
    pub fn insert(&mut self, token: Token, peer: Peer) {
        let replaced = self.by_identity.insert(peer.identity.clone(), token);
        debug_assert!(replaced.is_none(), "an identity has one login");
        *self.by_network.entry(network_of(peer.addr.ip())).or_default() += 1;
        self.by_token.insert(token, peer);
    }

    pub fn remove(&mut self, token: &Token) -> Option<Peer> {
        let peer = self.by_token.remove(token)?;
        self.by_identity.remove(&peer.identity);
        let network = network_of(peer.addr.ip());
        if let Some(n) = self.by_network.get_mut(&network) {
            *n -= 1;
            if *n == 0 {
                self.by_network.remove(&network);
            }
        }
        Some(peer)
    }

    pub fn iter(&self) -> impl Iterator<Item = (&Token, &Peer)> {
        self.by_token.iter()
    }

    pub fn values_mut(&mut self) -> impl Iterator<Item = &mut Peer> {
        self.by_token.values_mut()
    }
}
