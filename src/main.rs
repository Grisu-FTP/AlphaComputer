//! AlphaComputer: four sockets and a database.
//!
//! **What this process does:** introduces consoles to each other, keeps a
//! directory of open sessions, relays for the pairs that cannot be introduced,
//! holds a shared world for as long as its owner is online, and serves a small
//! website. **What it does not do:** simulate a world. No chunk, block or entity
//! is ever parsed here -- relayed bytes are forwarded without being looked at,
//! and a shared world is stored and sent back out the same way.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use tokio::net::UdpSocket;

use alphacomputer::config::Config;
use alphacomputer::db::Db;
use alphacomputer::relay::Action;
use alphacomputer::rendezvous::server::Rendezvous;
use alphacomputer::transfer::{self, Limits, Service, Store};
use alphacomputer::web::routes::{router, WebState};
use alphacomputer::wire::MAX_DATAGRAM;

/// Relayed payloads are larger than control messages.
const RELAY_BUFFER: usize = 2048;

const SWEEP_INTERVAL: Duration = Duration::from_secs(5);

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "alphacomputer=info,tower_http=warn".into()),
        )
        .init();

    let config_path = std::env::args()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("alphacomputer.toml"));
    let config = Config::load(&config_path)?;

    let db = Arc::new(Db::open(&config.database)?);
    let rendezvous = Arc::new(Mutex::new(Rendezvous::new(
        Arc::clone(&db),
        config.max_sessions,
        config.max_relays,
        config.relay_enabled,
        config.relay_public_addr,
    )));

    if config.relay_enabled && config.relay_public_addr.is_none() {
        tracing::warn!(
            "relay_enabled is true but relay_public_addr is unset; \
             consoles behind carrier-grade NAT will not connect"
        );
    }

    let control = Arc::new(
        UdpSocket::bind(config.rendezvous_addr)
            .await
            .with_context(|| format!("binding the control port {}", config.rendezvous_addr))?,
    );
    tracing::info!(addr = %config.rendezvous_addr, "rendezvous listening");

    let relay_socket = Arc::new(
        UdpSocket::bind(config.relay_addr)
            .await
            .with_context(|| format!("binding the relay port {}", config.relay_addr))?,
    );
    tracing::info!(addr = %config.relay_addr, "relay listening");

    let control_task = tokio::spawn(control_loop(
        Arc::clone(&control),
        Arc::clone(&rendezvous),
    ));
    let relay_task = tokio::spawn(relay_loop(
        Arc::clone(&relay_socket),
        Arc::clone(&rendezvous),
    ));
    let transfers = if config.transfer_enabled {
        let store = Store::open(
            &config.transfer_dir,
            Limits {
                max_transfers: config.max_transfers,
                max_bytes: config.max_transfer_bytes,
                max_downloads: config.max_downloads_per_transfer,
            },
        )?;
        let service = Arc::new(Service {
            store,
            rendezvous: Arc::clone(&rendezvous),
            db: Arc::clone(&db),
        });
        let listener = tokio::net::TcpListener::bind(config.transfer_addr)
            .await
            .with_context(|| format!("binding the transfer port {}", config.transfer_addr))?;
        tracing::info!(addr = %config.transfer_addr, "world sharing listening");
        // **Advertised only once it is bound**, and as the port it really got,
        // so a console is never sent to a port nothing is listening on.
        let port = listener.local_addr().context("the transfer port's address")?.port();
        rendezvous.lock().expect("rendezvous mutex poisoned").set_transfer_port(port);
        Some((tokio::spawn(transfer::serve(listener, Arc::clone(&service))), service))
    } else {
        None
    };

    let sweep_task = tokio::spawn(sweep_loop(
        Arc::clone(&control),
        Arc::clone(&rendezvous),
        Arc::clone(&db),
        transfers.as_ref().map(|(_, service)| Arc::clone(service)),
    ));

    let app = router(WebState {
        db: Arc::clone(&db),
        rendezvous: Arc::clone(&rendezvous),
    })
    .layer(tower_http::trace::TraceLayer::new_for_http());
    let listener = tokio::net::TcpListener::bind(config.web_addr)
        .await
        .with_context(|| format!("binding the web port {}", config.web_addr))?;
    tracing::info!(addr = %config.web_addr, "website listening");

    let web_task = tokio::spawn(async move {
        if let Err(e) = axum::serve(listener, app).await {
            tracing::error!(error = %e, "the website stopped");
        }
    });

    tokio::signal::ctrl_c().await.ok();
    tracing::info!("shutting down");
    // Before the tasks go, so the seconds consoles are part-way through are
    // written rather than lost with the peers holding them.
    rendezvous
        .lock()
        .expect("rendezvous mutex poisoned")
        .flush_all_playtime();
    control_task.abort();
    relay_task.abort();
    sweep_task.abort();
    web_task.abort();
    if let Some((task, _)) = transfers {
        task.abort();
    }
    Ok(())
}

async fn control_loop(socket: Arc<UdpSocket>, rendezvous: Arc<Mutex<Rendezvous>>) {
    let mut buf = vec![0u8; MAX_DATAGRAM];
    loop {
        let (len, from) = match socket.recv_from(&mut buf).await {
            Ok(pair) => pair,
            Err(e) => {
                tracing::warn!(error = %e, "control recv");
                continue;
            }
        };
        // The lock is held for the decode and the state update, never across an
        // await -- the handler is synchronous precisely so that stays true.
        let replies = {
            let mut r = rendezvous.lock().expect("rendezvous mutex poisoned");
            r.handle(from, &buf[..len], Instant::now())
        };
        send_all(&socket, replies).await;
    }
}

async fn send_all(
    socket: &UdpSocket,
    replies: Vec<alphacomputer::rendezvous::server::Outgoing>,
) {
    for out in replies {
        match out.msg.encode() {
            Ok(bytes) => {
                if let Err(e) = socket.send_to(&bytes, out.to).await {
                    tracing::debug!(error = %e, to = %out.to, "control send");
                }
            }
            Err(e) => tracing::error!(error = %e, "encoding a reply"),
        }
    }
}

/// The hot path. **Nothing here parses the payload** -- it looks up a token,
/// finds the other end, and forwards the bytes.
async fn relay_loop(socket: Arc<UdpSocket>, rendezvous: Arc<Mutex<Rendezvous>>) {
    let mut buf = vec![0u8; RELAY_BUFFER];
    loop {
        let (len, from) = match socket.recv_from(&mut buf).await {
            Ok(pair) => pair,
            Err(e) => {
                tracing::warn!(error = %e, "relay recv");
                continue;
            }
        };
        let action = {
            let mut r = rendezvous.lock().expect("rendezvous mutex poisoned");
            r.relay.handle(from, &buf[..len], Instant::now())
        };
        if let Action::Forward { to, offset, len } = action {
            if let Err(e) = socket.send_to(&buf[offset..offset + len], to).await {
                tracing::debug!(error = %e, to = %to, "relay send");
            }
        }
    }
}

async fn sweep_loop(
    socket: Arc<UdpSocket>,
    rendezvous: Arc<Mutex<Rendezvous>>,
    db: Arc<Db>,
    transfers: Option<Arc<Service>>,
) {
    let mut ticker = tokio::time::interval(SWEEP_INTERVAL);
    let mut since_db_sweep = Duration::ZERO;
    loop {
        ticker.tick().await;
        let out = {
            let mut r = rendezvous.lock().expect("rendezvous mutex poisoned");
            r.sweep(Instant::now())
        };
        send_all(&socket, out).await;
        // After the rendezvous sweep, so a console it just forgot loses its
        // shared world on this tick rather than the next.
        if let Some(transfers) = &transfers {
            transfers.sweep();
        }

        since_db_sweep += SWEEP_INTERVAL;
        if since_db_sweep >= Duration::from_secs(300) {
            since_db_sweep = Duration::ZERO;
            if let Err(e) = db.sweep_expired() {
                tracing::warn!(error = %e, "sweeping expired rows");
            }
        }
    }
}

/// Exposed so the binary's address parsing is covered too.
#[allow(dead_code)]
fn parse_addr(s: &str) -> Result<SocketAddr> {
    s.parse().with_context(|| format!("`{s}` is not an address"))
}
