//! The password login, apart from the server that will answer it.
//!
//! **Checking a password is slow on purpose**, so it is done between reading the
//! login and finishing it, with nothing locked: see `control::serve`.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::db::Db;
use crate::identity::account::Account;
use crate::identity::sealed::{Epoch, LoginKeys};
use crate::net::network_of;
use crate::throttle::Allowances;
use crate::wire::msg::{ClientMsg, MsgId, ServerMsg, COOKIE_LEN, SEALED_LEN};
use crate::wire::MAGIC;

/// Wrong passwords from one address: ten, then one every half a minute, which is
/// under three thousand a day.
const WRONG_PER_ADDRESS: (u32, Duration) = (10, Duration::from_secs(30));

/// Wrong passwords for one account from everywhere that has never signed in to
/// it. **Never from anywhere that has**: a limit on the account alone would let
/// anybody keep its owner out by guessing.
const WRONG_PER_ACCOUNT: (u32, Duration) = (100, Duration::from_secs(10));

/// How long an address that signed in to an account is remembered for it.
const KNOWN_FOR: Duration = Duration::from_secs(30 * 24 * 3600);

struct Guesses {
    by_network: Allowances<IpAddr>,
    by_account: Allowances<String>,
    known: HashMap<(String, IpAddr), Instant>,
}

/// The keys passwords are encrypted to, and how many wrong ones there have been.
/// Everything here is in memory and has its own locks.
pub struct DesktopLogins {
    keys: LoginKeys,
    guesses: Mutex<Guesses>,
}

impl DesktopLogins {
    pub fn new(secret: [u8; 32]) -> Self {
        Self {
            keys: LoginKeys::new(secret, Instant::now()),
            guesses: Mutex::new(Guesses {
                by_network: Allowances::new(WRONG_PER_ADDRESS.0, WRONG_PER_ADDRESS.1),
                by_account: Allowances::new(WRONG_PER_ACCOUNT.0, WRONG_PER_ACCOUNT.1),
                known: HashMap::new(),
            }),
        }
    }

    /// The key a client should remember this server by.
    pub fn public_key(&self) -> &[u8; 32] {
        self.keys.public()
    }

    pub fn offer(&self, from: SocketAddr, client: &[u8; 32], now: Instant) -> ServerMsg {
        self.keys.offer(from, client, now)
    }

    pub fn sweep(&self, now: Instant) {
        self.keys.rotate(now);
        let mut g = self.guesses.lock().expect("guesses mutex poisoned");
        g.by_network.sweep(now);
        g.by_account.sweep(now);
        g.known.retain(|_, at| now.saturating_duration_since(*at) < KNOWN_FOR);
    }

    /// **Taken before the password is looked at** and given back when it was
    /// right: counted afterwards, as many as fit in the line at once would each
    /// see an allowance that is not spent yet.
    fn may_guess(&self, handle: &str, network: IpAddr, now: Instant) -> bool {
        let mut g = self.guesses.lock().expect("guesses mutex poisoned");
        if !g.by_network.spend(network, now) {
            return false;
        }
        g.known.contains_key(&(handle.to_string(), network))
            || g.by_account.spend(handle.to_string(), now)
    }

    fn was_right(&self, handle: &str, network: IpAddr, now: Instant) {
        let mut g = self.guesses.lock().expect("guesses mutex poisoned");
        g.by_network.refund(&network);
        if g.known.insert((handle.to_string(), network), now).is_none() {
            g.by_account.refund(&handle.to_string());
        }
    }
}

/// A `SealedLogin` from an address that has shown it is there.
pub struct PasswordLogin {
    logins: Arc<DesktopLogins>,
    epoch: Arc<Epoch>,
    pub(super) protocol: u16,
    network: IpAddr,
    client: [u8; 32],
    cookie: [u8; COOKIE_LEN],
    pub(super) version: String,
    sealed: [u8; SEALED_LEN],
}

/// What came of one.
pub enum Checked {
    Right { account: Account, port: String },
    /// With what the player is told.
    Refused(&'static str),
    Failed(anyhow::Error),
}

impl PasswordLogin {
    /// `None` for every other datagram, one of these with a bad cookie
    /// included: `Rendezvous::handle` has the answer to those.
    pub fn read(
        logins: &Arc<DesktopLogins>,
        from: SocketAddr,
        datagram: &[u8],
        now: Instant,
    ) -> Option<Self> {
        if datagram.get(MAGIC.len()) != Some(&(MsgId::SealedLogin as u8)) {
            return None;
        }
        let Ok(ClientMsg::SealedLogin { protocol, client, cookie, version, sealed }) =
            ClientMsg::decode(datagram)
        else {
            return None;
        };
        let epoch = logins.keys.admit(from, &client, &cookie, now)?;
        Some(Self {
            logins: Arc::clone(logins),
            epoch,
            protocol,
            network: network_of(from.ip()),
            client,
            cookie,
            version,
            sealed,
        })
    }

    pub fn network(&self) -> IpAddr {
        self.network
    }

    /// The slow part. Runs in `password::Gate`.
    pub fn check(&self, db: &Db, now: Instant) -> Checked {
        let opened = self.logins.keys.open(
            &self.epoch,
            self.protocol,
            &self.client,
            &self.cookie,
            &self.version,
            &self.sealed,
        );
        let Some(login) = opened else {
            return Checked::Refused(NOT_FOR_US);
        };
        // As the lookup folds it, or every spelling would have its own.
        let handle = login.handle.trim().to_ascii_lowercase();
        if !self.logins.may_guess(&handle, self.network, now) {
            return Checked::Refused("too many attempts; wait a minute and try again");
        }
        match db.verify_password_login(&login.handle, &login.password) {
            Ok(Some(account)) => {
                self.logins.was_right(&handle, self.network, now);
                Checked::Right { account, port: login.port }
            }
            Ok(None) => Checked::Refused("that username and password do not match"),
            Err(e) => Checked::Failed(e),
        }
    }
}

/// A cookie that has run out or is not one, and a login that does not open. The
/// client starts over from `AskLoginKey`.
pub const NOT_FOR_US: &str = "that login has expired; try again";

#[cfg(test)]
mod tests {
    use super::*;

    /// From one address it is the address that is counted
    /// (`passwords_cannot_be_guessed_at_speed`); from many it is the account.
    #[test]
    fn guessing_from_everywhere_slows_down_and_does_not_lock_the_owner_out() {
        let now = Instant::now();
        let logins = DesktopLogins::new([1; 32]);
        let owner = IpAddr::from([198, 51, 100, 1]);
        let bot = |n: u32| IpAddr::from((0x0B00_0000 + n).to_be_bytes());
        assert!(logins.may_guess("victim", owner, now));
        logins.was_right("victim", owner, now);

        let tried = (0..5000).filter(|n| logins.may_guess("victim", bot(*n), now)).count();
        assert_eq!(tried, WRONG_PER_ACCOUNT.0 as usize);
        assert!(logins.may_guess("victim", owner, now), "its owner still gets in");
        assert!(logins.may_guess("another", bot(9000), now), "and so does everybody else");

        // Being right costs nothing, so signing in often is not guessing.
        for _ in 0..50 {
            assert!(logins.may_guess("victim", owner, now));
            logins.was_right("victim", owner, now);
        }
        let much_later = now + KNOWN_FOR + Duration::from_secs(1);
        logins.sweep(much_later);
        assert!(logins.guesses.lock().unwrap().known.is_empty());
    }
}
