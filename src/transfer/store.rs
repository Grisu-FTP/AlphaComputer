//! The shared worlds that exist right now: a code, a file, and how much of it
//! has arrived.
//!
//! **The lock is never held across an await**, and the only I/O under it is
//! creating or deleting one file -- the same trade `Db` makes with SQLite.

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use rand::{Rng, RngCore};
use tokio::sync::watch;

use crate::directory::CODE_ALPHABET;
use crate::identity::platform_id::PlatformId;
use crate::net::network_of;
use crate::throttle::{Allowances, TOO_MANY_WRONG_CODES, WRONG_CODES_PER_ADDRESS};
use crate::wire::msg::TOKEN_LEN;

pub const CODE_LEN: usize = 6;

pub const NOT_FOUND: &str = "no world is being shared with that code";

/// Every file this module writes is named `<32 hex>.acwt`. Startup deletes
/// those and only those, so a `transfer_dir` pointed at the wrong directory
/// cannot take the database with it.
const EXTENSION: &str = "acwt";

/// **What keeps a share alive after its host has left.** A finished world stays
/// up while someone is downloading it, but only while they really are: over the
/// last [`LINGER_WINDOW`] the downloads together must have taken
/// [`LINGER_MIN_BYTES`] per [`LINGER_STEP`]. Without a floor, one console that
/// opens a download and then reads a byte a minute would hold a file and a slot
/// open for ever.
pub const LINGER_WINDOW: Duration = Duration::from_secs(10 * 60);
pub const LINGER_STEP: Duration = Duration::from_secs(2 * 60);
pub const LINGER_MIN_BYTES: u64 = 1 << 20;

/// Delivered bytes are summed per second, so the record is at most
/// `LINGER_WINDOW` entries however many frames went out.
const BUCKET: Duration = Duration::from_secs(1);

#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub max_transfers: usize,
    pub max_bytes: u64,
    pub max_downloads: usize,
    /// Shares from one address.
    pub max_per_address: usize,
    /// Downloads by one address, whichever worlds they are of.
    pub max_downloads_per_address: usize,
    /// How long a finished world stays up with nobody downloading it. `None`
    /// is for as long as its owner is online.
    pub max_idle: Option<Duration>,
}

/// How far an upload has got. Downloads watch this.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Progress {
    /// Bytes on disk and readable.
    pub written: u64,
    /// The uploader sent `End` and the total matched.
    pub complete: bool,
    /// Why the share is over, if it is. **A complete world that has ended can
    /// still be finished** by a download that already opened it -- only new
    /// downloads are refused -- so a guest two megabytes from done is not cut
    /// off because the host put the console to sleep.
    pub ended: Option<String>,
}

#[derive(Debug)]
pub struct Transfer {
    pub code: String,
    pub world_name: String,
    pub owner: PlatformId,
    owner_token: [u8; TOKEN_LEN],
    /// Where it was uploaded from, which is what a person has fewer of than
    /// logins.
    source: IpAddr,
    pub path: PathBuf,
    progress: watch::Sender<Progress>,
    downloads: AtomicUsize,
    /// When the owner left with downloads still running. `None` while the owner
    /// is online.
    lingering_since: Mutex<Option<Instant>>,
    /// When this share was last of use to anybody: it was finished, a download
    /// of it was, or one was seen to be getting on.
    last_used: Mutex<Instant>,
    /// Bytes sent to downloads, as (second, bytes), oldest first.
    delivered: Mutex<Vec<(Instant, u64)>>,
}

impl Transfer {
    pub fn subscribe(&self) -> watch::Receiver<Progress> {
        self.progress.subscribe()
    }

    pub fn progress(&self) -> Progress {
        self.progress.borrow().clone()
    }

    pub fn advance(&self, written: u64) {
        self.progress.send_modify(|p| p.written = written);
    }

    pub fn complete(&self) {
        self.used(Instant::now());
        self.progress.send_modify(|p| p.complete = true);
    }

    /// A download of it got to its end. **That counts however small the world**:
    /// a floor in bytes alone would end one that is smaller than the floor.
    pub fn used(&self, now: Instant) {
        *self.last_used.lock().expect("transfer mutex poisoned") = now;
    }

    fn end(&self, reason: &str) {
        self.progress.send_if_modified(|p| {
            if p.ended.is_some() {
                return false;
            }
            p.ended = Some(reason.into());
            true
        });
    }

    /// A slot among this world's concurrent downloads, released on drop.
    pub fn try_download(self: &Arc<Self>, max: usize) -> Option<DownloadSlot> {
        self.downloads
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| (n < max).then_some(n + 1))
            .ok()
            .map(|_| DownloadSlot(Arc::clone(self)))
    }

    pub fn downloads(&self) -> usize {
        self.downloads.load(Ordering::Acquire)
    }

    /// Credits `bytes` that a download has just written to its console. Called
    /// after the write, so a console that is not reading earns nothing.
    pub fn record_sent(&self, now: Instant, bytes: u64) {
        let mut log = self.delivered.lock().expect("transfer log mutex poisoned");
        match log.last_mut() {
            Some((at, total)) if now.saturating_duration_since(*at) < BUCKET => *total += bytes,
            _ => log.push((now, bytes)),
        }
        let cutoff = now.checked_sub(LINGER_WINDOW);
        if let Some(cutoff) = cutoff {
            log.retain(|(at, _)| *at >= cutoff);
        }
    }

    pub fn is_lingering(&self) -> bool {
        self.lingering_since.lock().expect("transfer mutex poisoned").is_some()
    }

    /// Whether the downloads are taking enough to justify keeping a share
    /// whose owner is gone. **The floor is prorated while the share is
    /// younger than the window** -- it is `LINGER_MIN_BYTES` per `LINGER_STEP`
    /// of the time it has lingered, up to the whole window -- and not enforced
    /// at all in the first step, so a download that was already under way when
    /// the host left is not judged on a minute it did not have.
    fn keeping_up(&self, now: Instant) -> bool {
        let Some(since) = *self.lingering_since.lock().expect("transfer mutex poisoned") else {
            return true;
        };
        let elapsed = now.saturating_duration_since(since);
        if elapsed < LINGER_STEP {
            return true;
        }
        let window = elapsed.min(LINGER_WINDOW);
        let required = LINGER_MIN_BYTES.saturating_mul(window.as_secs()) / LINGER_STEP.as_secs();
        self.taken_in(window, now) >= required
    }

    /// Whether nobody has had any use of it for `max`. A download that is
    /// running keeps it only at the pace a lingering share asks for, or one
    /// that never reads would keep it for ever.
    fn is_idle(&self, max: Duration, now: Instant) -> bool {
        if self.downloads() > 0 && self.taken_in(LINGER_STEP, now) >= LINGER_MIN_BYTES {
            self.used(now);
        }
        let last = *self.last_used.lock().expect("transfer mutex poisoned");
        now.saturating_duration_since(last) >= max
    }

    /// What the downloads together were sent in the last `window`.
    fn taken_in(&self, window: Duration, now: Instant) -> u64 {
        let from = now.checked_sub(window);
        self.delivered
            .lock()
            .expect("transfer log mutex poisoned")
            .iter()
            .filter(|(at, _)| from.is_none_or(|f| *at >= f))
            .map(|(_, n)| n)
            .sum()
    }
}

pub struct DownloadSlot(Arc<Transfer>);

impl Drop for DownloadSlot {
    fn drop(&mut self) {
        self.0.downloads.fetch_sub(1, Ordering::AcqRel);
    }
}

type Downloading = Arc<Mutex<HashMap<IpAddr, usize>>>;

/// A place among one address's downloads, released on drop.
pub struct AddressSlot {
    downloading: Downloading,
    network: IpAddr,
}

impl Drop for AddressSlot {
    fn drop(&mut self) {
        let mut map = self.downloading.lock().expect("transfer downloads mutex poisoned");
        if let Some(n) = map.get_mut(&self.network) {
            *n -= 1;
            if *n == 0 {
                map.remove(&self.network);
            }
        }
    }
}

/// The shares there are, and the ones that ended.
#[derive(Default)]
struct Shares {
    by_code: HashMap<String, Arc<Transfer>>,
    /// **A file is on the disk for as long as somebody has it open**, deleted or
    /// not, so a download that finishes a world after its share ended still
    /// takes that world's place. Otherwise sharing, downloading slowly and
    /// stopping, over and over, would fill the disk past every limit.
    ended: Vec<Weak<Transfer>>,
}

impl Shares {
    /// The only way a share leaves `by_code`.
    fn remove(&mut self, code: &str) -> Option<Arc<Transfer>> {
        let transfer = self.by_code.remove(code)?;
        self.ended.push(Arc::downgrade(&transfer));
        Some(transfer)
    }

    /// Where each world on the disk came from.
    fn sources(&mut self) -> Vec<IpAddr> {
        self.ended.retain(|t| t.strong_count() > 0);
        let held = self.ended.iter().filter_map(Weak::upgrade).filter(|t| t.downloads() > 0);
        self.by_code.values().cloned().chain(held).map(|t| t.source).collect()
    }
}

pub struct Store {
    dir: PathBuf,
    limits: Limits,
    downloading: Downloading,
    shares: Mutex<Shares>,
    wrong_codes: Mutex<Allowances<IpAddr>>,
}

impl Store {
    /// Creates `dir` and clears what a previous run left in it. Every share
    /// ended with that process -- logins are not persisted -- so a file there
    /// now belongs to nobody.
    pub fn open(dir: impl Into<PathBuf>, limits: Limits) -> Result<Self> {
        let dir = dir.into();
        std::fs::create_dir_all(&dir)
            .with_context(|| format!("creating the transfer directory {}", dir.display()))?;
        let mut cleared = 0;
        for entry in std::fs::read_dir(&dir)? {
            let path = entry?.path();
            if is_ours(&path) {
                std::fs::remove_file(&path)
                    .with_context(|| format!("clearing {}", path.display()))?;
                cleared += 1;
            }
        }
        if cleared > 0 {
            tracing::info!(cleared, "cleared shared worlds left by the last run");
        }
        let (burst, every) = WRONG_CODES_PER_ADDRESS;
        Ok(Self {
            dir,
            limits,
            downloading: Arc::default(),
            shares: Mutex::default(),
            wrong_codes: Mutex::new(Allowances::new(burst, every)),
        })
    }

    pub fn limits(&self) -> Limits {
        self.limits
    }

    pub fn len(&self) -> usize {
        self.lock().by_code.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Shares> {
        self.shares.lock().expect("transfer store mutex poisoned")
    }

    /// Opens a share with an empty file and a code. **One share per console**:
    /// a second ends the first, which is what a console that crashed
    /// mid-upload and tried again wants.
    pub fn begin(
        &self,
        owner_token: [u8; TOKEN_LEN],
        owner: PlatformId,
        source: IpAddr,
        world_name: &str,
    ) -> Result<Arc<Transfer>, String> {
        let source = network_of(source);
        let mut shares = self.lock();
        let previous: Vec<String> = shares
            .by_code
            .values()
            .filter(|t| t.owner == owner)
            .map(|t| t.code.clone())
            .collect();
        for code in previous {
            if let Some(t) = shares.remove(&code) {
                finish_ending(&t, "its owner started sharing another world");
            }
        }
        let on_disk = shares.sources();
        if on_disk.len() >= self.limits.max_transfers {
            return Err("this server is sharing as many worlds as it can; try again later".into());
        }

        if on_disk.iter().filter(|from| **from == source).count() >= self.limits.max_per_address {
            return Err("too many worlds are being shared from your network".into());
        }

        let code = unique_code(&shares.by_code);
        let mut name = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut name);
        // Named by a random id, never by anything the console sent.
        let path = self.dir.join(format!("{}.{EXTENSION}", hex::encode(name)));
        if let Err(e) = std::fs::File::create(&path) {
            tracing::error!(error = %e, path = %path.display(), "creating a shared world");
            return Err("the server could not store the world".into());
        }

        let (progress, _) = watch::channel(Progress::default());
        let transfer = Arc::new(Transfer {
            code: code.clone(),
            world_name: world_name.into(),
            owner,
            owner_token,
            source,
            path,
            progress,
            downloads: AtomicUsize::new(0),
            lingering_since: Mutex::new(None),
            last_used: Mutex::new(Instant::now()),
            delivered: Mutex::new(Vec::new()),
        });
        shares.by_code.insert(code, Arc::clone(&transfer));
        Ok(transfer)
    }

    /// A download by `from`, if it has not as many running as one address may.
    /// **Counted over every world**, since somebody can share the worlds they
    /// then download and would otherwise hold every connection there is.
    pub fn download_from(&self, from: IpAddr) -> Option<AddressSlot> {
        let network = network_of(from);
        let mut map = self.downloading.lock().expect("transfer downloads mutex poisoned");
        let running = map.get(&network).copied().unwrap_or(0);
        if running >= self.limits.max_downloads_per_address {
            return None;
        }
        map.insert(network, running + 1);
        Some(AddressSlot { downloading: Arc::clone(&self.downloading), network })
    }

    /// The share a console at `from` typed the code of, or what it is told.
    ///
    /// **An address with too many wrong ones is refused before the code is looked
    /// at**, or a guess that is right would still be told apart from the others.
    pub fn look_up(
        &self,
        from: IpAddr,
        code: &str,
        now: Instant,
    ) -> Result<Arc<Transfer>, &'static str> {
        let network = network_of(from);
        let mut wrong = self.wrong_codes.lock().expect("transfer codes mutex poisoned");
        if !wrong.has(&network, now) {
            return Err(TOO_MANY_WRONG_CODES);
        }
        self.find(code).ok_or_else(|| {
            wrong.spend(network, now);
            NOT_FOUND
        })
    }

    pub fn sweep_wrong_codes(&self, now: Instant) {
        self.wrong_codes.lock().expect("transfer codes mutex poisoned").sweep(now);
    }

    /// Case- and separator-insensitive, like a join code.
    pub fn find(&self, code: &str) -> Option<Arc<Transfer>> {
        let folded: String = code
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .collect::<String>()
            .to_ascii_uppercase();
        self.lock().by_code.get(&folded).cloned()
    }

    /// Ends this share, if it is still the one under its code. Idempotent.
    pub fn end(&self, transfer: &Arc<Transfer>, reason: &str) {
        let removed = {
            let mut shares = self.lock();
            match shares.by_code.get(&transfer.code) {
                Some(current) if Arc::ptr_eq(current, transfer) => shares.remove(&transfer.code),
                _ => None,
            }
        };
        match removed {
            Some(t) => finish_ending(&t, reason),
            // Already gone from the map; still make sure anyone watching knows.
            None => transfer.end(reason),
        }
    }

    /// Ends whatever the login behind `token` is sharing. True if there was
    /// something.
    pub fn end_owned_by(&self, token: &[u8; TOKEN_LEN], reason: &str) -> bool {
        let ended: Vec<Arc<Transfer>> = {
            let mut shares = self.lock();
            let codes: Vec<String> = shares
                .by_code
                .values()
                .filter(|t| &t.owner_token == token)
                .map(|t| t.code.clone())
                .collect();
            codes.iter().filter_map(|c| shares.remove(c)).collect()
        };
        for t in &ended {
            finish_ending(t, reason);
        }
        !ended.is_empty()
    }

    /// The login tokens that own a share and are still expected to be online,
    /// for the sweep to check against the rendezvous without holding both locks
    /// at once. A lingering share has no owner to wait for and is left out.
    pub fn owner_tokens(&self) -> Vec<[u8; TOKEN_LEN]> {
        self.lock()
            .by_code
            .values()
            .filter(|t| !t.is_lingering())
            .map(|t| t.owner_token)
            .collect()
    }

    /// The owner behind `token` is gone. **A complete world with a download
    /// running is kept** (see [`LINGER_MIN_BYTES`]); anything else ends now --
    /// an upload that is not finished has nobody left to finish it.
    pub fn owner_left(&self, token: &[u8; TOKEN_LEN], now: Instant) {
        let theirs: Vec<Arc<Transfer>> =
            self.lock().by_code.values().filter(|t| &t.owner_token == token).cloned().collect();
        for t in theirs {
            if t.progress().complete && t.downloads() > 0 {
                *t.lingering_since.lock().expect("transfer mutex poisoned") = Some(now);
                tracing::info!(code = %t.code, "its owner left; kept while it is downloaded");
            } else {
                self.end(&t, "its owner went offline");
            }
        }
    }

    /// Ends every finished share whose owner is still here and which nobody has
    /// downloaded for [`Limits::max_idle`]. An upload still arriving has a floor
    /// of its own, and a lingering share has [`Store::sweep_lingering`].
    pub fn sweep_idle(&self, now: Instant) {
        let Some(max) = self.limits.max_idle else {
            return;
        };
        let finished: Vec<Arc<Transfer>> = self
            .lock()
            .by_code
            .values()
            .filter(|t| t.progress().complete && !t.is_lingering())
            .cloned()
            .collect();
        for t in finished {
            if t.is_idle(max, now) {
                self.end(&t, "nobody was downloading it");
            }
        }
    }

    /// Ends every lingering share that nobody is downloading or whose
    /// downloads have fallen below the floor.
    pub fn sweep_lingering(&self, now: Instant) {
        let lingering: Vec<Arc<Transfer>> =
            self.lock().by_code.values().filter(|t| t.is_lingering()).cloned().collect();
        for t in lingering {
            if t.downloads() == 0 {
                self.end(&t, "its owner went offline and nobody is downloading it");
            } else if !t.keeping_up(now) {
                self.end(&t, "its owner went offline and the downloads were too slow to keep it");
            }
        }
    }
}

/// Marks it ended and deletes the file. **Open handles keep working** -- a
/// download already reading a complete world finishes from its descriptor,
/// and the disk space goes when it closes.
fn finish_ending(transfer: &Transfer, reason: &str) {
    transfer.end(reason);
    match std::fs::remove_file(&transfer.path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => tracing::warn!(error = %e, path = %transfer.path.display(), "deleting a shared world"),
    }
    tracing::info!(code = %transfer.code, reason, "a shared world ended");
}

fn is_ours(path: &Path) -> bool {
    path.extension().and_then(|e| e.to_str()) == Some(EXTENSION)
        && path
            .file_stem()
            .and_then(|s| s.to_str())
            .is_some_and(|s| s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit()))
}

fn unique_code(map: &HashMap<String, Arc<Transfer>>) -> String {
    let mut rng = rand::thread_rng();
    // Not bounded, and does not need to be: the map holds at most
    // `max_transfers` codes out of 31^6, so this ends on its first pass.
    loop {
        let code: String = (0..CODE_LEN)
            .map(|_| CODE_ALPHABET[rng.gen_range(0..CODE_ALPHABET.len())] as char)
            .collect();
        if !map.contains_key(&code) {
            return code;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::platform_id::{friend_code_for, Platform};

    const HERE: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(198, 51, 100, 1));

    fn who(n: u32) -> PlatformId {
        PlatformId::new(Platform::Ctr, &format!("{:012}", friend_code_for(n))).unwrap()
    }

    const IDLE: Duration = Duration::from_secs(15 * 60);

    fn limits() -> Limits {
        Limits {
            max_transfers: 2,
            max_bytes: 1024,
            max_downloads: 2,
            max_per_address: 2,
            max_downloads_per_address: 2,
            max_idle: Some(IDLE),
        }
    }

    struct Dir(PathBuf);
    impl Dir {
        fn new() -> Self {
            let mut n = [0u8; 8];
            rand::thread_rng().fill_bytes(&mut n);
            Self(std::env::temp_dir().join(format!("ac-store-{}", hex::encode(n))))
        }
    }
    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn startup_clears_what_a_crash_left_but_nothing_else() {
        let dir = Dir::new();
        std::fs::create_dir_all(&dir.0).unwrap();
        let leftover = dir.0.join(format!("{}.acwt", "a".repeat(32)));
        let database = dir.0.join("alphacomputer.db");
        let lookalike = dir.0.join("notes.acwt");
        for p in [&leftover, &database, &lookalike] {
            std::fs::write(p, b"x").unwrap();
        }
        Store::open(&dir.0, limits()).unwrap();
        assert!(!leftover.exists());
        assert!(database.exists(), "a misconfigured directory must not cost the database");
        assert!(lookalike.exists());
    }

    #[test]
    fn a_second_share_by_the_same_console_ends_the_first() {
        let dir = Dir::new();
        let store = Store::open(&dir.0, limits()).unwrap();
        let first = store.begin([1; 16], who(1), HERE, "A").unwrap();
        let second = store.begin([1; 16], who(1), HERE, "B").unwrap();
        assert!(first.progress().ended.is_some());
        assert!(!first.path.exists());
        assert!(store.find(&first.code).is_none());
        assert_eq!(store.find(&second.code.to_lowercase()).unwrap().world_name, "B");
        assert_eq!(store.len(), 1);
    }

    #[test]
    fn the_store_refuses_past_its_limit_rather_than_growing() {
        let dir = Dir::new();
        let store = Store::open(&dir.0, limits()).unwrap();
        store.begin([1; 16], who(1), HERE, "A").unwrap();
        store.begin([2; 16], who(2), HERE, "B").unwrap();
        assert!(store.begin([3; 16], who(3), HERE, "C").is_err());
    }

    #[test]
    fn download_slots_are_bounded_and_given_back() {
        let dir = Dir::new();
        let store = Store::open(&dir.0, limits()).unwrap();
        let t = store.begin([1; 16], who(1), HERE, "A").unwrap();
        let a = t.try_download(2).unwrap();
        let _b = t.try_download(2).unwrap();
        assert!(t.try_download(2).is_none());
        drop(a);
        assert!(t.try_download(2).is_some());
    }

    #[test]
    fn ending_by_token_takes_only_that_logins_share() {
        let dir = Dir::new();
        let store = Store::open(&dir.0, limits()).unwrap();
        let mine = store.begin([1; 16], who(1), HERE, "A").unwrap();
        let theirs = store.begin([2; 16], who(2), HERE, "B").unwrap();
        assert!(store.end_owned_by(&[1; 16], "stopped"));
        assert!(!store.end_owned_by(&[1; 16], "stopped"), "idempotent");
        assert_eq!(mine.progress().ended.as_deref(), Some("stopped"));
        assert!(theirs.progress().ended.is_none());
        assert!(theirs.path.exists());
    }

    fn complete(store: &Store, token: u8, n: u32) -> Arc<Transfer> {
        let t = store.begin([token; 16], who(n), HERE, "A").unwrap();
        t.complete();
        t
    }

    #[test]
    fn a_host_leaving_does_not_end_a_world_someone_is_downloading() {
        let dir = Dir::new();
        let store = Store::open(&dir.0, limits()).unwrap();
        let t = complete(&store, 1, 1);
        let _slot = t.try_download(2).unwrap();
        let now = Instant::now();
        store.owner_left(&[1; 16], now);
        assert!(t.progress().ended.is_none());
        assert!(store.find(&t.code).is_some(), "new downloads may still join");
        assert!(store.owner_tokens().is_empty(), "no owner left to wait for");
    }

    #[test]
    fn a_host_leaving_ends_a_world_nobody_is_downloading_or_still_uploading() {
        let dir = Dir::new();
        let store = Store::open(&dir.0, limits()).unwrap();
        let idle = complete(&store, 1, 1);
        let unfinished = store.begin([2; 16], who(2), HERE, "B").unwrap();
        let _slot = unfinished.try_download(2).unwrap();
        store.owner_left(&[1; 16], Instant::now());
        store.owner_left(&[2; 16], Instant::now());
        assert!(idle.progress().ended.is_some());
        assert!(unfinished.progress().ended.is_some(), "nobody is left to finish the upload");
    }

    #[test]
    fn a_lingering_world_ends_when_the_last_download_does() {
        let dir = Dir::new();
        let store = Store::open(&dir.0, limits()).unwrap();
        let t = complete(&store, 1, 1);
        let slot = t.try_download(2).unwrap();
        let t0 = Instant::now();
        store.owner_left(&[1; 16], t0);
        store.sweep_lingering(t0);
        assert!(t.progress().ended.is_none());
        drop(slot);
        store.sweep_lingering(t0);
        assert!(t.progress().ended.is_some());
        assert!(!t.path.exists());
    }

    #[test]
    fn a_trickling_download_does_not_hold_a_world_open() {
        let dir = Dir::new();
        let store = Store::open(&dir.0, limits()).unwrap();
        let t = complete(&store, 1, 1);
        let _slot = t.try_download(2).unwrap();
        let t0 = Instant::now();
        store.owner_left(&[1; 16], t0);
        // A byte a second is a download, but not a fast enough one.
        for s in 0..600 {
            t.record_sent(t0 + Duration::from_secs(s), 1);
        }
        store.sweep_lingering(t0 + Duration::from_secs(60));
        assert!(t.progress().ended.is_none(), "the first step is a grace period");
        store.sweep_lingering(t0 + Duration::from_secs(600));
        assert!(t.progress().ended.is_some());
    }

    #[test]
    fn a_download_taking_a_megabyte_every_two_minutes_keeps_the_world() {
        let dir = Dir::new();
        let store = Store::open(&dir.0, limits()).unwrap();
        let t = complete(&store, 1, 1);
        let _slot = t.try_download(2).unwrap();
        let t0 = Instant::now();
        store.owner_left(&[1; 16], t0);
        // Half a megabyte a minute, for twenty minutes: past the window, so
        // the rule is judged on exactly ten minutes of it.
        for minute in 1..=20u64 {
            let at = t0 + Duration::from_secs(minute * 60);
            t.record_sent(at, LINGER_MIN_BYTES / 2);
            store.sweep_lingering(at);
            assert!(t.progress().ended.is_none(), "minute {minute}");
        }
        // And it stops: the window drains and the world goes.
        store.sweep_lingering(t0 + Duration::from_secs(20 * 60 + 600));
        assert!(t.progress().ended.is_some());
    }

    #[test]
    fn the_record_of_what_was_sent_stays_bounded() {
        let dir = Dir::new();
        let store = Store::open(&dir.0, limits()).unwrap();
        let t = complete(&store, 1, 1);
        let t0 = Instant::now();
        for ms in 0..1_000_000u64 {
            t.record_sent(t0 + Duration::from_millis(ms), 1);
        }
        assert!(t.delivered.lock().unwrap().len() <= LINGER_WINDOW.as_secs() as usize + 1);
    }

    /// Logins are free and addresses are not, so it is addresses that are
    /// counted -- by the /56 where a customer has that many.
    #[test]
    fn one_address_cannot_hold_every_share() {
        let dir = Dir::new();
        let store = Store::open(&dir.0, Limits { max_transfers: 8, ..limits() }).unwrap();
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        for n in 1..=2u8 {
            store.begin([n; 16], who(n.into()), ip(&format!("2001:db8::{n}")), "W").unwrap();
        }
        assert!(store.begin([3; 16], who(3), ip("2001:db8:0:ff::3"), "W").is_err());
        store.begin([4; 16], who(4), ip("2001:db8:0:100::1"), "W").unwrap();
        store.begin([5; 16], who(5), HERE, "W").unwrap();
        // Replacing its own does not count twice.
        store.begin([2; 16], who(2), ip("2001:db8::2"), "W").unwrap();
    }

    #[test]
    fn one_address_cannot_hold_every_download() {
        let dir = Dir::new();
        let store = Store::open(&dir.0, limits()).unwrap();
        let first = store.download_from(HERE).unwrap();
        let _second = store.download_from(HERE).unwrap();
        assert!(store.download_from(HERE).is_none());
        assert!(store.download_from("198.51.100.2".parse().unwrap()).is_some());
        drop(first);
        assert!(store.download_from(HERE).is_some(), "one that ended gives its place back");
    }

    #[test]
    fn a_finished_world_nobody_downloads_does_not_stay_for_ever() {
        let dir = Dir::new();
        let store = Store::open(&dir.0, limits()).unwrap();
        let t = complete(&store, 1, 1);
        let uploading = store.begin([2; 16], who(2), HERE, "W").unwrap();
        let t0 = Instant::now();
        store.sweep_idle(t0 + IDLE - Duration::from_secs(5));
        assert!(t.progress().ended.is_none());

        // Somebody gets it, and it has the whole time again.
        t.used(t0 + IDLE);
        store.sweep_idle(t0 + 2 * IDLE - Duration::from_secs(5));
        assert!(t.progress().ended.is_none());
        store.sweep_idle(t0 + 2 * IDLE);
        assert!(t.progress().ended.is_some());
        assert!(!t.path.exists());
        assert!(uploading.progress().ended.is_none(), "it is not finished, so not idle");
    }

    #[test]
    fn only_a_download_that_is_getting_on_keeps_an_idle_world() {
        let dir = Dir::new();
        let store = Store::open(&dir.0, limits()).unwrap();
        let t = complete(&store, 1, 1);
        let _slot = t.try_download(2).unwrap();
        let t0 = Instant::now();
        // A big world on a slow line: an hour of it.
        for minute in 1..=60 {
            let at = t0 + Duration::from_secs(minute * 60);
            t.record_sent(at, LINGER_MIN_BYTES);
            store.sweep_idle(at);
            assert!(t.progress().ended.is_none(), "minute {minute}");
        }
        // Then it reads a byte a minute, and is still connected.
        for minute in 61..=80 {
            let at = t0 + Duration::from_secs(minute * 60);
            t.record_sent(at, 1);
            store.sweep_idle(at);
        }
        assert!(t.progress().ended.is_some());
    }

    #[test]
    fn the_idle_limit_can_be_turned_off() {
        let dir = Dir::new();
        let store = Store::open(&dir.0, Limits { max_idle: None, ..limits() }).unwrap();
        let t = complete(&store, 1, 1);
        store.sweep_idle(Instant::now() + 100 * IDLE);
        assert!(t.progress().ended.is_none());
    }
}
