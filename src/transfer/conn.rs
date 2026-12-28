//! One TCP connection on the transfer port: an upload, a download or a stop.

use std::cmp::Reverse;
use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{oneshot, Semaphore};
use tokio::time::timeout;

use super::frame::{self, kind, FrameError, Request, DOWNLOAD_CHUNK, MAGIC, MAX_FRAME, TRANSFER_PROTOCOL};
use super::store::{Store, Transfer, NOT_FOUND};
use crate::db::{Db, StatColumn};
use crate::identity::platform_id::PlatformId;
use crate::net::network_of;
use crate::rendezvous::server::Rendezvous;
use crate::wire::msg::TOKEN_LEN;

/// How long a connection may take to say what it wants.
pub const HELLO_TIMEOUT: Duration = Duration::from_secs(10);

/// An upload that sends nothing for this long is abandoned. **This is also what
/// guarantees a waiting download ends**: every download is either being sent
/// bytes or waiting on an upload that this timeout will finish one way or the
/// other.
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(30);

/// **The least an upload may bring**, over each step of this long. A share is
/// one of few, and without a floor a byte every [`IDLE_TIMEOUT`] would hold one.
/// Some 9 KB/s, which is well under what the slowest console sends, and a world
/// that is all here within the first step is never held to it.
pub const UPLOAD_STEP: Duration = Duration::from_secs(2 * 60);
pub const UPLOAD_MIN_BYTES: u64 = 1 << 20;

/// A console that will not take a frame for this long is dropped, so a stalled
/// reader does not hold a slot forever. **Every frame, not only the large ones**:
/// see [`send`].
pub const WRITE_TIMEOUT: Duration = Duration::from_secs(30);

/// What a download must take while it is being sent to, or it is ended: the
/// same as an upload must bring. **Every download by itself, and after its share
/// has ended too**, which is when it is all that keeps the file on the disk.
/// Only time spent sending counts, or one that follows a slow upload would
/// answer for the uploader.
pub const DOWNLOAD_STEP: Duration = UPLOAD_STEP;
pub const DOWNLOAD_MIN_BYTES: u64 = UPLOAD_MIN_BYTES;

pub struct Service {
    pub store: Store,
    pub rendezvous: Arc<Mutex<Rendezvous>>,
    pub db: Arc<Db>,
}

impl Service {
    /// **The transfer port authenticates with the control port's login
    /// token.** A console logs in over UDP as it always does, and the token it
    /// was given is its credential here; there is no second login to get wrong.
    fn identity_for(&self, token: &[u8; TOKEN_LEN]) -> Option<PlatformId> {
        self.rendezvous
            .lock()
            .expect("rendezvous mutex poisoned")
            .identity_for(token)
    }

    /// Ends the shares whose owner is no longer logged in. Run on the same
    /// timer as the rendezvous sweep, after it.
    ///
    /// **A host that has gone does not end a finished world someone is still
    /// downloading**; see `Store::owner_left` and the floor in `store`.
    pub fn sweep(&self) {
        let now = Instant::now();
        let owners = self.store.owner_tokens();
        if !owners.is_empty() {
            // The two locks are never held together.
            let gone: Vec<[u8; TOKEN_LEN]> = {
                let r = self.rendezvous.lock().expect("rendezvous mutex poisoned");
                owners.into_iter().filter(|t| r.identity_for(t).is_none()).collect()
            };
            for token in gone {
                self.store.owner_left(&token, now);
            }
        }
        self.store.sweep_lingering(now);
        self.store.sweep_idle(now);
        self.store.sweep_wrong_codes(now);
    }
}

/// Connections that have not yet shown a login, over all and from one address.
///
/// **They are counted apart from the ones that have.** Opening a connection
/// costs nothing and proves nothing, so if the two shared a limit, a handful of
/// sockets that never say a word would keep every console out. One address gets
/// a few: TCP does not work from a forged one.
const MAX_WAITING: usize = 256;
const MAX_WAITING_PER_ADDRESS: usize = 8;

/// The first frame is a token and a short string. The buffer for a world's
/// frames is only given to a connection that has a login.
const MAX_REQUEST: usize = 256;

#[derive(Default)]
struct Waiting(Mutex<WaitingLine>);

#[derive(Default)]
struct WaitingLine {
    /// By arrival. The sender goes with the entry, which is what tells a
    /// connection that its place went to another.
    places: BTreeMap<u64, (IpAddr, oneshot::Sender<()>)>,
    next: u64,
}

/// A place among them, given back on drop.
struct WaitingPlace {
    waiting: Arc<Waiting>,
    number: u64,
}

impl Waiting {
    /// The place, and what resolves when it is taken away again.
    ///
    /// **A full line makes room rather than turning anybody away.** A console
    /// says what it wants as soon as it is connected, so what has waited is what
    /// is not one. The place comes from whoever has the most, and from the
    /// oldest among those: a console with one is not what goes while somebody
    /// with eight is there.
    fn enter(self: &Arc<Self>, from: IpAddr) -> Option<(WaitingPlace, oneshot::Receiver<()>)> {
        let from = network_of(from);
        let mut line = self.0.lock().expect("transfer waiting mutex poisoned");
        let mut held: HashMap<IpAddr, usize> = HashMap::new();
        for (network, _) in line.places.values() {
            *held.entry(*network).or_default() += 1;
        }
        if held.get(&from).is_some_and(|n| *n >= MAX_WAITING_PER_ADDRESS) {
            return None;
        }
        if line.places.len() >= MAX_WAITING {
            let goes = line
                .places
                .iter()
                .max_by_key(|(number, (network, _))| (held[network], Reverse(**number)))
                .map(|(number, _)| *number)?;
            line.places.remove(&goes);
        }
        let number = line.next;
        line.next += 1;
        let (keep, taken) = oneshot::channel();
        line.places.insert(number, (from, keep));
        Some((WaitingPlace { waiting: Arc::clone(self), number }, taken))
    }
}

impl Drop for WaitingPlace {
    fn drop(&mut self) {
        let mut line = self.waiting.0.lock().expect("transfer waiting mutex poisoned");
        line.places.remove(&self.number);
    }
}

/// Accepts until the task is aborted. **Connections are capped twice**: before
/// their login is known by [`Waiting`], and after it at enough for every share
/// to have its uploader and a full set of downloads.
pub async fn serve(listener: TcpListener, service: Arc<Service>) {
    let limits = service.store.limits();
    let permits = Arc::new(Semaphore::new(
        limits.max_transfers.saturating_mul(limits.max_downloads + 1).max(1),
    ));
    let waiting = Arc::new(Waiting::default());
    loop {
        let (stream, from) = match listener.accept().await {
            Ok(pair) => pair,
            Err(e) => {
                tracing::warn!(error = %e, "transfer accept");
                // Out of descriptors, most likely, and that fails again at once.
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let Some((place, taken)) = waiting.enter(from.ip()) else {
            tracing::debug!(%from, "too many connections waiting; closing");
            continue;
        };
        let service = Arc::clone(&service);
        let permits = Arc::clone(&permits);
        tokio::spawn(async move {
            if let Err(e) = handle(stream, from.ip(), &service, place, taken, &permits).await {
                tracing::debug!(%from, error = %e, "transfer connection");
            }
        });
    }
}

async fn handle<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    from: IpAddr,
    service: &Service,
    place: WaitingPlace,
    taken: oneshot::Receiver<()>,
    permits: &Semaphore,
) -> Result<(), FrameError> {
    // **One clock for the whole request**, refusals included, so a connection
    // cannot stretch it by sending a byte at a time.
    let opened = tokio::select! {
        opened = timeout(HELLO_TIMEOUT, open(&mut stream, service)) => opened,
        _ = taken => return Ok(()),
    };
    let Ok(Some((request, token, identity))) = opened.unwrap_or(Ok(None)) else {
        return Ok(());
    };
    drop(place);
    let Ok(_permit) = permits.try_acquire() else {
        return refuse(&mut stream, "this server is busy; try again shortly").await;
    };

    // Allocated once, at the ceiling, before any length has been read.
    let mut buf = vec![0u8; MAX_FRAME];
    match request {
        Request::Upload { world_name, .. } => {
            upload(&mut stream, service, token, identity, from, &world_name, &mut buf).await
        }
        Request::Download { code, .. } => download(&mut stream, service, from, &code, &mut buf).await,
        Request::Stop { .. } => {
            service.store.end_owned_by(&token, "its owner stopped sharing it");
            send(&mut stream, kind::STOPPED, &[]).await?;
            Ok(())
        }
    }
}

/// Everything up to knowing who is asking and for what. `None` is a connection
/// that has been answered, or is not worth an answer.
async fn open<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    service: &Service,
) -> Result<Option<(Request, [u8; TOKEN_LEN], PlatformId)>, FrameError> {
    let mut head = [0u8; 6];
    if stream.read_exact(&mut head).await.is_err() {
        return Ok(None);
    }
    // **Nothing without the magic gets a reply**, the same rule as the control
    // port -- a stray scanner gets a closed connection and no information.
    if head[..4] != MAGIC {
        return Ok(None);
    }
    let version = u16::from_be_bytes([head[4], head[5]]);
    if version != TRANSFER_PROTOCOL {
        let reason = format!("transfer protocol {version} is not {TRANSFER_PROTOCOL}");
        return refuse(stream, &reason).await.map(|()| None);
    }

    let mut buf = [0u8; MAX_REQUEST];
    let request = match frame::read_frame(stream, &mut buf).await {
        Ok((kind, payload)) => Request::decode(kind, payload).map_err(|e| e.to_string()),
        Err(FrameError::TooLong(_)) => Err("that frame is over the size limit".into()),
        Err(e) => return Err(e),
    };
    let request = match request {
        Ok(request) => request,
        Err(reason) => return refuse(stream, &reason).await.map(|()| None),
    };

    let token = match &request {
        Request::Upload { token, .. } | Request::Download { token, .. } | Request::Stop { token } => {
            *token
        }
    };
    let Some(identity) = service.identity_for(&token) else {
        return refuse(stream, "unknown or expired session").await.map(|()| None);
    };
    Ok(Some((request, token, identity)))
}

/// The only way a frame leaves here. A frame of a few bytes waits as long as a
/// large one does when the frames before it filled the socket's buffer, so a
/// reader that stops just short of the end would otherwise never be let go.
async fn send<S: AsyncWrite + Unpin>(
    stream: &mut S,
    kind: u8,
    payload: &[u8],
) -> Result<(), FrameError> {
    match timeout(WRITE_TIMEOUT, frame::write_frame(stream, kind, payload)).await {
        Ok(result) => Ok(result?),
        Err(_) => Err(FrameError::Io(std::io::ErrorKind::TimedOut.into())),
    }
}

async fn refuse<S: AsyncWrite + Unpin>(stream: &mut S, reason: &str) -> Result<(), FrameError> {
    send(stream, kind::ERROR, &frame::string_payload(reason, frame::MAX_REASON))
        .await?;
    let _ = stream.shutdown().await;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn upload<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    service: &Service,
    token: [u8; TOKEN_LEN],
    identity: PlatformId,
    from: IpAddr,
    world_name: &str,
    buf: &mut [u8],
) -> Result<(), FrameError> {
    let transfer = match service.store.begin(token, identity, from, world_name) {
        Ok(t) => t,
        Err(reason) => return refuse(stream, &reason).await,
    };
    let file = match tokio::fs::OpenOptions::new().write(true).open(&transfer.path).await {
        Ok(f) => f,
        Err(e) => {
            tracing::error!(error = %e, "opening a shared world to write");
            service.store.end(&transfer, "the server could not store the world");
            return refuse(stream, "the server could not store the world").await;
        }
    };
    tracing::info!(code = %transfer.code, owner = %transfer.owner.canonical(), "sharing a world");

    // The code goes out before the first byte comes in: the console shows it
    // while it is still compressing.
    let sent = send(
        stream,
        kind::CODE,
        &frame::string_payload(&transfer.code, frame::MAX_CODE),
    )
    .await;
    if let Err(e) = sent {
        service.store.end(&transfer, "the upload was interrupted");
        return Err(e);
    }

    match receive(stream, &transfer, file, service.store.limits().max_bytes, buf).await {
        Ok(total) => {
            transfer.complete();
            tracing::info!(code = %transfer.code, bytes = total, "a shared world is complete");
            send(stream, kind::STORED, &frame::u64_payload(total)).await?;
            Ok(())
        }
        Err(reason) => {
            service.store.end(&transfer, &reason);
            refuse(stream, &reason).await
        }
    }
}

/// The upload's body. Every way out that is not `Ok` ends the share, so a
/// download never waits on an upload that has stopped.
async fn receive<S: AsyncRead + Unpin>(
    stream: &mut S,
    transfer: &Transfer,
    mut file: tokio::fs::File,
    max_bytes: u64,
    buf: &mut [u8],
) -> Result<u64, String> {
    let mut written = 0u64;
    let mut step = (tokio::time::Instant::now(), 0u64);
    loop {
        let (kind, payload) = match timeout(IDLE_TIMEOUT, frame::read_frame(stream, buf)).await {
            Err(_) => return Err("the upload stalled".into()),
            Ok(Err(FrameError::Closed)) => return Err("the upload was interrupted".into()),
            Ok(Err(e)) => return Err(e.to_string()),
            Ok(Ok(pair)) => pair,
        };
        if let Some(reason) = transfer.progress().ended {
            return Err(reason);
        }
        match kind {
            kind::DATA => {
                let next = written + payload.len() as u64;
                if next > max_bytes {
                    return Err(format!(
                        "the world is larger than the {} MiB this server accepts",
                        max_bytes >> 20
                    ));
                }
                // Flushed before `advance`, so a download that reads up to
                // `written` never reads past what the file holds.
                if let Err(e) = async {
                    file.write_all(payload).await?;
                    file.flush().await
                }
                .await
                {
                    tracing::error!(error = %e, "writing a shared world");
                    return Err("the server could not store the world".into());
                }
                written = next;
                transfer.advance(written);
                if step.0.elapsed() >= UPLOAD_STEP {
                    if written - step.1 < UPLOAD_MIN_BYTES {
                        return Err("the upload was too slow".into());
                    }
                    step = (tokio::time::Instant::now(), written);
                }
            }
            kind::END => {
                let total = frame::decode_u64(payload).map_err(|e| e.to_string())?;
                if total != written {
                    return Err(format!("the upload said {total} bytes but sent {written}"));
                }
                return Ok(written);
            }
            other => return Err(format!("expected Data or End, got {other:#04x}")),
        }
    }
}

async fn download<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    service: &Service,
    from: IpAddr,
    code: &str,
    buf: &mut [u8],
) -> Result<(), FrameError> {
    let transfer = match service.store.look_up(from, code, Instant::now()) {
        Ok(transfer) => transfer,
        Err(reason) => return refuse(stream, reason).await,
    };
    let Some(_place) = service.store.download_from(from) else {
        return refuse(stream, "too many downloads are running from your network").await;
    };
    let Some(_slot) = transfer.try_download(service.store.limits().max_downloads) else {
        return refuse(stream, "too many consoles are downloading this world; try again shortly")
            .await;
    };
    // Opened before `Found`, so from here on this download holds the file even
    // if the share ends and the name is unlinked.
    let Ok(mut file) = tokio::fs::File::open(&transfer.path).await else {
        return refuse(stream, NOT_FOUND).await;
    };
    send(
        stream,
        kind::FOUND,
        &frame::string_payload(&transfer.world_name, frame::MAX_WORLD_NAME),
    )
    .await?;

    let mut progress = transfer.subscribe();
    let mut sent = 0u64;
    let mut step = (Duration::ZERO, 0u64);
    loop {
        let now = progress.borrow_and_update().clone();
        if sent < now.written {
            let n = (now.written - sent).min(DOWNLOAD_CHUNK as u64) as usize;
            file.read_exact(&mut buf[..n]).await?;
            let began = tokio::time::Instant::now();
            send(stream, kind::DATA, &buf[..n]).await?;
            sent += n as u64;
            transfer.record_sent(Instant::now(), n as u64);
            step = (step.0 + began.elapsed(), step.1 + n as u64);
            if step.0 >= DOWNLOAD_STEP {
                if step.1 < DOWNLOAD_MIN_BYTES {
                    return refuse(stream, "the download was too slow").await;
                }
                step = (Duration::ZERO, 0);
            }
            continue;
        }
        if now.complete {
            send(stream, kind::END, &frame::u64_payload(sent)).await?;
            transfer.used(Instant::now());
            let _ = service.db.bump_stat(&transfer.owner, StatColumn::WorldsSent, 1);
            return Ok(());
        }
        if let Some(reason) = now.ended {
            return refuse(stream, &format!("the world is no longer shared: {reason}")).await;
        }
        // The sender lives in `transfer`, which this download holds, so this
        // only errors if something has gone badly wrong.
        if progress.changed().await.is_err() {
            return refuse(stream, "the world is no longer shared").await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::platform_id::Platform;
    use crate::transfer::Limits;

    fn ip(n: u32) -> IpAddr {
        IpAddr::from(n.to_be_bytes())
    }

    /// Thirty-two addresses that say nothing used to be all it took.
    #[test]
    fn a_full_line_of_silent_connections_makes_room_for_a_console() {
        let waiting = Arc::new(Waiting::default());
        // The console was there first, so it is not only age that decides.
        let (_console, mut kept) = waiting.enter(ip(1)).unwrap();
        let mut silent = Vec::new();
        for n in 0..MAX_WAITING as u32 - 1 {
            silent.push(waiting.enter(ip(100 + n / MAX_WAITING_PER_ADDRESS as u32)).unwrap());
        }
        let _late = waiting.enter(ip(2)).expect("room is made");
        assert!(silent[0].1.try_recv().is_err_and(|e| e == oneshot::error::TryRecvError::Closed));
        assert!(kept.try_recv().is_err_and(|e| e == oneshot::error::TryRecvError::Empty));
        assert_eq!(waiting.0.lock().unwrap().places.len(), MAX_WAITING);

        // A place that was taken is not given back a second time.
        silent.clear();
        assert_eq!(waiting.0.lock().unwrap().places.len(), 2);
    }

    /// An upload of `frame` bytes every `every`, on a clock that skips the wait.
    async fn upload_at(frame: usize, every: Duration, frames: usize) -> Result<u64, String> {
        let mut n = [0u8; 8];
        rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut n);
        let dir = std::env::temp_dir().join(format!("ac-conn-{}", hex::encode(n)));
        let limits = Limits {
            max_transfers: 1,
            max_bytes: 1 << 30,
            max_downloads: 1,
            max_per_address: 1,
            max_downloads_per_address: 1,
            max_idle: None,
        };
        let store = Store::open(&dir, limits).unwrap();
        let owner = PlatformId::new(Platform::Pc, "grisu").unwrap();
        let transfer = store.begin([1; TOKEN_LEN], owner, ip(1), "W").unwrap();
        let file = tokio::fs::File::create(&transfer.path).await.unwrap();
        let (mut console, mut server) = tokio::io::duplex(MAX_FRAME * 2);
        let sending = tokio::spawn(async move {
            let data = vec![7u8; frame];
            for _ in 0..frames {
                tokio::time::sleep(every).await;
                if frame::write_frame(&mut console, kind::DATA, &data).await.is_err() {
                    return;
                }
            }
            let total = frame::u64_payload((frame * frames) as u64);
            let _ = frame::write_frame(&mut console, kind::END, &total).await;
        });
        let mut buf = vec![0u8; MAX_FRAME];
        let got = receive(&mut server, &transfer, file, limits.max_bytes, &mut buf).await;
        drop(server);
        sending.await.unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        got
    }

    #[tokio::test(start_paused = true)]
    async fn an_upload_cannot_hold_a_share_with_a_byte_now_and_then() {
        let got = upload_at(1, Duration::from_secs(29), 100).await;
        assert_eq!(got, Err("the upload was too slow".into()));
    }

    #[tokio::test(start_paused = true)]
    async fn a_slow_console_still_gets_its_world_up() {
        // Ten minutes at 16 KB/s.
        let got = upload_at(16 << 10, Duration::from_secs(1), 600).await;
        assert_eq!(got, Ok(600 * (16 << 10)));
    }

    #[tokio::test(start_paused = true)]
    async fn a_small_world_is_not_held_to_a_rate() {
        assert_eq!(upload_at(100, Duration::from_secs(10), 11).await, Ok(1100));
    }

    /// Downloads 4 MiB of a share that was stopped, a frame every `every`, on a
    /// clock that skips the wait. Whether it got to the end.
    async fn download_at(every: Duration) -> bool {
        let mut n = [0u8; 8];
        rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut n);
        let dir = std::env::temp_dir().join(format!("ac-conn-{}", hex::encode(n)));
        let limits = Limits {
            max_transfers: 1,
            max_bytes: 4 << 20,
            max_downloads: 1,
            max_per_address: 1,
            max_downloads_per_address: 1,
            max_idle: None,
        };
        let db = Arc::new(Db::in_memory().unwrap());
        let service = Service {
            store: Store::open(&dir, limits).unwrap(),
            rendezvous: Arc::new(Mutex::new(Rendezvous::new(Arc::clone(&db), 1, 1, false, None))),
            db,
        };
        let owner = PlatformId::new(Platform::Pc, "grisu").unwrap();
        let transfer = service.store.begin([1; TOKEN_LEN], owner.clone(), ip(1), "W").unwrap();
        std::fs::write(&transfer.path, vec![7u8; 4 << 20]).unwrap();
        transfer.advance(4 << 20);
        transfer.complete();

        let (mut console, mut server) = tokio::io::duplex(DOWNLOAD_CHUNK);
        let mut out = vec![0u8; MAX_FRAME];
        let running = async {
            let _ = download(&mut server, &service, ip(2), &transfer.code, &mut out).await;
            drop(server);
        };
        let reading = async {
            let mut buf = vec![0u8; MAX_FRAME];
            frame::read_frame(&mut console, &mut buf).await.unwrap();
            assert!(service.store.end_owned_by(&[1; TOKEN_LEN], "stopped"));
            let again = service.store.begin([2; TOKEN_LEN], owner.clone(), ip(3), "W");
            assert!(again.is_err(), "the world is still on the disk");
            loop {
                tokio::time::sleep(every).await;
                match frame::read_frame(&mut console, &mut buf).await {
                    Ok((kind::DATA, _)) => {}
                    Ok((kind, _)) => return kind == kind::END,
                    Err(_) => return false,
                }
            }
        };
        let ((), whole) = tokio::join!(running, reading);
        assert!(service.store.begin([2; TOKEN_LEN], owner, ip(3), "W").is_ok(), "and now it is not");
        let _ = std::fs::remove_dir_all(&dir);
        whole
    }

    #[tokio::test(start_paused = true)]
    async fn a_download_cannot_keep_a_deleted_world_on_the_disk_with_a_frame_now_and_then() {
        assert!(!download_at(Duration::from_secs(4)).await);
    }

    #[tokio::test(start_paused = true)]
    async fn a_slow_console_still_gets_the_whole_world() {
        // 16 KB/s.
        assert!(download_at(Duration::from_secs(1)).await);
    }

    /// The world's last bytes fill the buffer to the brim, so it is the few
    /// bytes after them that have nowhere to go.
    #[tokio::test(start_paused = true)]
    async fn a_console_that_stops_reading_just_before_the_end_gives_its_slot_back() {
        let mut n = [0u8; 8];
        rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut n);
        let dir = std::env::temp_dir().join(format!("ac-conn-{}", hex::encode(n)));
        let limits = Limits {
            max_transfers: 1,
            max_bytes: 1 << 20,
            max_downloads: 1,
            max_per_address: 1,
            max_downloads_per_address: 1,
            max_idle: None,
        };
        let db = Arc::new(Db::in_memory().unwrap());
        let service = Service {
            store: Store::open(&dir, limits).unwrap(),
            rendezvous: Arc::new(Mutex::new(Rendezvous::new(Arc::clone(&db), 1, 1, false, None))),
            db,
        };
        let owner = PlatformId::new(Platform::Pc, "grisu").unwrap();
        let transfer = service.store.begin([1; TOKEN_LEN], owner, ip(1), "W").unwrap();
        let world = [7u8; 100];
        std::fs::write(&transfer.path, world).unwrap();
        transfer.advance(world.len() as u64);
        transfer.complete();

        const FRAME_HEAD: usize = 5;
        let found = frame::string_payload("W", frame::MAX_WORLD_NAME).len();
        let brim = FRAME_HEAD + found + FRAME_HEAD + world.len();
        let (_console, mut server) = tokio::io::duplex(brim);
        let mut buf = vec![0u8; MAX_FRAME];
        let running = download(&mut server, &service, ip(2), &transfer.code, &mut buf);
        let ended = timeout(WRITE_TIMEOUT * 2, running).await.expect("it is let go");
        assert!(ended.is_err(), "and not counted as a download");
        assert_eq!(transfer.downloads(), 0);
        assert!(service.store.download_from(ip(2)).is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
