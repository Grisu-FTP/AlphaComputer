//! The shared worlds that exist right now: a code, a file, and how much of it
//! has arrived.
//!
//! **The lock is never held across an await**, and the only I/O under it is
//! creating or deleting one file -- the same trade `Db` makes with SQLite.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result};
use rand::{Rng, RngCore};
use tokio::sync::watch;

use crate::directory::CODE_ALPHABET;
use crate::identity::platform_id::PlatformId;
use crate::wire::msg::TOKEN_LEN;

pub const CODE_LEN: usize = 6;

/// Every file this module writes is named `<32 hex>.acwt`. Startup deletes
/// those and only those, so a `transfer_dir` pointed at the wrong directory
/// cannot take the database with it.
const EXTENSION: &str = "acwt";

#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub max_transfers: usize,
    pub max_bytes: u64,
    pub max_downloads: usize,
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
    pub path: PathBuf,
    progress: watch::Sender<Progress>,
    downloads: AtomicUsize,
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
        self.progress.send_modify(|p| p.complete = true);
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
}

pub struct DownloadSlot(Arc<Transfer>);

impl Drop for DownloadSlot {
    fn drop(&mut self) {
        self.0.downloads.fetch_sub(1, Ordering::AcqRel);
    }
}

pub struct Store {
    dir: PathBuf,
    limits: Limits,
    by_code: Mutex<HashMap<String, Arc<Transfer>>>,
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
        Ok(Self { dir, limits, by_code: Mutex::new(HashMap::new()) })
    }

    pub fn limits(&self) -> Limits {
        self.limits
    }

    pub fn len(&self) -> usize {
        self.lock().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, Arc<Transfer>>> {
        self.by_code.lock().expect("transfer store mutex poisoned")
    }

    /// Opens a share with an empty file and a code. **One share per console**:
    /// a second ends the first, which is what a console that crashed
    /// mid-upload and tried again wants.
    pub fn begin(
        &self,
        owner_token: [u8; TOKEN_LEN],
        owner: PlatformId,
        world_name: &str,
    ) -> Result<Arc<Transfer>, String> {
        let mut map = self.lock();
        let previous: Vec<String> = map
            .values()
            .filter(|t| t.owner == owner)
            .map(|t| t.code.clone())
            .collect();
        for code in previous {
            if let Some(t) = map.remove(&code) {
                finish_ending(&t, "its owner started sharing another world");
            }
        }
        if map.len() >= self.limits.max_transfers {
            return Err("this server is sharing as many worlds as it can; try again later".into());
        }

        let code = unique_code(&map);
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
            path,
            progress,
            downloads: AtomicUsize::new(0),
        });
        map.insert(code, Arc::clone(&transfer));
        Ok(transfer)
    }

    /// Case- and separator-insensitive, like a join code.
    pub fn find(&self, code: &str) -> Option<Arc<Transfer>> {
        let folded: String = code
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .collect::<String>()
            .to_ascii_uppercase();
        self.lock().get(&folded).cloned()
    }

    /// Ends this share, if it is still the one under its code. Idempotent.
    pub fn end(&self, transfer: &Arc<Transfer>, reason: &str) {
        let removed = {
            let mut map = self.lock();
            match map.get(&transfer.code) {
                Some(current) if Arc::ptr_eq(current, transfer) => map.remove(&transfer.code),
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
            let mut map = self.lock();
            let codes: Vec<String> = map
                .values()
                .filter(|t| &t.owner_token == token)
                .map(|t| t.code.clone())
                .collect();
            codes.iter().filter_map(|c| map.remove(c)).collect()
        };
        for t in &ended {
            finish_ending(t, reason);
        }
        !ended.is_empty()
    }

    /// The login tokens that own a share, for the sweep to check against the
    /// rendezvous without holding both locks at once.
    pub fn owner_tokens(&self) -> Vec<[u8; TOKEN_LEN]> {
        self.lock().values().map(|t| t.owner_token).collect()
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

    fn who(n: u32) -> PlatformId {
        PlatformId::new(Platform::Ctr, &format!("{:012}", friend_code_for(n))).unwrap()
    }

    fn limits() -> Limits {
        Limits { max_transfers: 2, max_bytes: 1024, max_downloads: 2 }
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
        let first = store.begin([1; 16], who(1), "A").unwrap();
        let second = store.begin([1; 16], who(1), "B").unwrap();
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
        store.begin([1; 16], who(1), "A").unwrap();
        store.begin([2; 16], who(2), "B").unwrap();
        assert!(store.begin([3; 16], who(3), "C").is_err());
    }

    #[test]
    fn download_slots_are_bounded_and_given_back() {
        let dir = Dir::new();
        let store = Store::open(&dir.0, limits()).unwrap();
        let t = store.begin([1; 16], who(1), "A").unwrap();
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
        let mine = store.begin([1; 16], who(1), "A").unwrap();
        let theirs = store.begin([2; 16], who(2), "B").unwrap();
        assert!(store.end_owned_by(&[1; 16], "stopped"));
        assert!(!store.end_owned_by(&[1; 16], "stopped"), "idempotent");
        assert_eq!(mine.progress().ended.as_deref(), Some("stopped"));
        assert!(theirs.progress().ended.is_none());
        assert!(theirs.path.exists());
    }
}
