//! One TCP connection on the transfer port: an upload, a download or a stop.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio::time::timeout;

use super::frame::{self, kind, FrameError, Request, DOWNLOAD_CHUNK, MAGIC, MAX_FRAME, TRANSFER_PROTOCOL};
use super::store::{network_of, Store, Transfer};
use crate::db::{Db, StatColumn};
use crate::identity::platform_id::PlatformId;
use crate::rendezvous::server::Rendezvous;
use crate::wire::msg::TOKEN_LEN;

/// How long a connection may take to say what it wants.
pub const HELLO_TIMEOUT: Duration = Duration::from_secs(10);

/// An upload that sends nothing for this long is abandoned. **This is also what
/// guarantees a waiting download ends**: every download is either being sent
/// bytes or waiting on an upload that this timeout will finish one way or the
/// other.
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(30);

/// A download whose console will not take a frame for this long is dropped,
/// so a stalled reader does not hold a slot forever.
pub const WRITE_TIMEOUT: Duration = Duration::from_secs(30);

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
struct Waiting(Mutex<HashMap<IpAddr, usize>>);

/// A place among them, given back on drop.
struct WaitingPlace {
    waiting: Arc<Waiting>,
    from: IpAddr,
}

impl Waiting {
    fn enter(self: &Arc<Self>, from: IpAddr) -> Option<WaitingPlace> {
        let from = network_of(from);
        let mut map = self.0.lock().expect("transfer waiting mutex poisoned");
        if map.values().sum::<usize>() >= MAX_WAITING {
            return None;
        }
        let n = map.entry(from).or_default();
        if *n >= MAX_WAITING_PER_ADDRESS {
            return None;
        }
        *n += 1;
        Some(WaitingPlace { waiting: Arc::clone(self), from })
    }
}

impl Drop for WaitingPlace {
    fn drop(&mut self) {
        let mut map = self.waiting.0.lock().expect("transfer waiting mutex poisoned");
        if let Some(n) = map.get_mut(&self.from) {
            *n -= 1;
            if *n == 0 {
                map.remove(&self.from);
            }
        }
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
        let Some(place) = waiting.enter(from.ip()) else {
            tracing::debug!(%from, "too many connections waiting; closing");
            continue;
        };
        let service = Arc::clone(&service);
        let permits = Arc::clone(&permits);
        tokio::spawn(async move {
            if let Err(e) = handle(stream, from.ip(), &service, place, &permits).await {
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
    permits: &Semaphore,
) -> Result<(), FrameError> {
    // **One clock for the whole request**, refusals included, so a connection
    // cannot stretch it by sending a byte at a time.
    let opened = timeout(HELLO_TIMEOUT, open(&mut stream, service)).await;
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
        Request::Download { code, .. } => download(&mut stream, service, &code, &mut buf).await,
        Request::Stop { .. } => {
            service.store.end_owned_by(&token, "its owner stopped sharing it");
            frame::write_frame(&mut stream, kind::STOPPED, &[]).await?;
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

async fn refuse<S: AsyncWrite + Unpin>(stream: &mut S, reason: &str) -> Result<(), FrameError> {
    frame::write_frame(stream, kind::ERROR, &frame::string_payload(reason, frame::MAX_REASON))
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
    let sent = frame::write_frame(
        stream,
        kind::CODE,
        &frame::string_payload(&transfer.code, frame::MAX_CODE),
    )
    .await;
    if let Err(e) = sent {
        service.store.end(&transfer, "the upload was interrupted");
        return Err(e.into());
    }

    match receive(stream, &transfer, file, service.store.limits().max_bytes, buf).await {
        Ok(total) => {
            transfer.complete();
            tracing::info!(code = %transfer.code, bytes = total, "a shared world is complete");
            frame::write_frame(stream, kind::STORED, &frame::u64_payload(total)).await?;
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
    code: &str,
    buf: &mut [u8],
) -> Result<(), FrameError> {
    const NOT_FOUND: &str = "no world is being shared with that code";
    let Some(transfer) = service.store.find(code) else {
        return refuse(stream, NOT_FOUND).await;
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
    frame::write_frame(
        stream,
        kind::FOUND,
        &frame::string_payload(&transfer.world_name, frame::MAX_WORLD_NAME),
    )
    .await?;

    let mut progress = transfer.subscribe();
    let mut sent = 0u64;
    loop {
        let now = progress.borrow_and_update().clone();
        if sent < now.written {
            let n = (now.written - sent).min(DOWNLOAD_CHUNK as u64) as usize;
            file.read_exact(&mut buf[..n]).await?;
            match timeout(WRITE_TIMEOUT, frame::write_frame(stream, kind::DATA, &buf[..n])).await {
                Ok(result) => result?,
                Err(_) => return Ok(()),
            }
            sent += n as u64;
            transfer.record_sent(Instant::now(), n as u64);
            continue;
        }
        if now.complete {
            frame::write_frame(stream, kind::END, &frame::u64_payload(sent)).await?;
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
