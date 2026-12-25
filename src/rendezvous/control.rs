//! The control port's loop: receive, handle, send.

use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use tokio::net::UdpSocket;

use super::server::{Outgoing, PasswordLogin, Rendezvous};
use crate::db::Db;
use crate::identity::password;
use crate::wire::MAX_DATAGRAM;

/// Serves until the task is aborted.
pub async fn serve(socket: Arc<UdpSocket>, rendezvous: Arc<Mutex<Rendezvous>>, db: Arc<Db>) {
    let mut buf = vec![0u8; MAX_DATAGRAM];
    // The consoles whose password is being checked. A login that waits its turn
    // is resent meanwhile, and answering it twice would make the second token
    // end the first.
    let checking: Arc<Mutex<HashSet<SocketAddr>>> = Arc::default();
    loop {
        let (len, from) = match socket.recv_from(&mut buf).await {
            Ok(pair) => pair,
            Err(e) => {
                tracing::warn!(error = %e, "control recv");
                continue;
            }
        };
        if let Some(login) = PasswordLogin::read(&buf[..len]) {
            // **No answer when the line is full.** The console sends it again,
            // and a flood with forged sources gets nothing to reflect.
            let Some(place) = password::CONSOLES.enter() else {
                continue;
            };
            if !checking.lock().expect("login set mutex poisoned").insert(from) {
                continue;
            }
            let (socket, rendezvous, db, checking) = (
                Arc::clone(&socket),
                Arc::clone(&rendezvous),
                Arc::clone(&db),
                Arc::clone(&checking),
            );
            tokio::spawn(async move {
                let checked = place
                    .run(move || {
                        let account = login.check(&db);
                        (login, account)
                    })
                    .await;
                if let Some((login, account)) = checked {
                    let replies = rendezvous
                        .lock()
                        .expect("rendezvous mutex poisoned")
                        .finish_password_login(from, &login, account, Instant::now());
                    send_all(&socket, replies).await;
                }
                checking.lock().expect("login set mutex poisoned").remove(&from);
            });
            continue;
        }
        // The lock is held for the decode and the state update, never across an
        // await -- the handler is synchronous precisely so that stays true.
        let replies = {
            let mut r = rendezvous.lock().expect("rendezvous mutex poisoned");
            r.handle(from, &buf[..len], Instant::now())
        };
        send_all(&socket, replies).await;
    }
}

pub async fn send_all(socket: &UdpSocket, replies: Vec<Outgoing>) {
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
