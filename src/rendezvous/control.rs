//! The control port's loop: receive, handle, send.

use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use tokio::net::UdpSocket;

use super::desktop::PasswordLogin;
use super::server::{Outgoing, Rendezvous};
use crate::db::Db;
use crate::identity::password;
use crate::wire::MAX_DATAGRAM;

/// Serves until the task is aborted.
pub async fn serve(socket: Arc<UdpSocket>, rendezvous: Arc<Mutex<Rendezvous>>, db: Arc<Db>) {
    let mut buf = vec![0u8; MAX_DATAGRAM];
    let desktop = rendezvous.lock().expect("rendezvous mutex poisoned").desktop();
    // The networks a password is being checked for, **one each**: a place in
    // the line by the port would be as many as somebody has ports. It is also
    // what keeps a login that is resent while it waits from being answered
    // twice, where the second token would end the first. Another player on the
    // same network is not answered either, and is let in by a resend.
    let checking: Arc<Mutex<HashSet<IpAddr>>> = Arc::default();
    loop {
        let (len, from) = match socket.recv_from(&mut buf).await {
            Ok(pair) => pair,
            Err(e) => {
                tracing::warn!(error = %e, "control recv");
                continue;
            }
        };
        let now = Instant::now();
        // **Only from an address that brought its cookie back**, so a forged one
        // takes nobody's place in the line.
        if let Some(login) = PasswordLogin::read(&desktop, from, &buf[..len], now) {
            let network = login.network();
            if checking.lock().expect("login set mutex poisoned").contains(&network) {
                continue;
            }
            // **No answer when the line is full.** The client sends it again.
            let Some(place) = password::CONSOLES.enter() else {
                continue;
            };
            checking.lock().expect("login set mutex poisoned").insert(network);
            let (socket, rendezvous, db, checking) = (
                Arc::clone(&socket),
                Arc::clone(&rendezvous),
                Arc::clone(&db),
                Arc::clone(&checking),
            );
            tokio::spawn(async move {
                let checked = place
                    .run(move || {
                        let checked = login.check(&db, now);
                        (login, checked)
                    })
                    .await;
                if let Some((login, checked)) = checked {
                    let replies = rendezvous
                        .lock()
                        .expect("rendezvous mutex poisoned")
                        .finish_password_login(from, &login, checked, Instant::now());
                    send_all(&socket, replies).await;
                }
                checking.lock().expect("login set mutex poisoned").remove(&network);
            });
            continue;
        }
        // The lock is held for the decode and the state update, never across an
        // await -- the handler is synchronous precisely so that stays true.
        let replies = {
            let mut r = rendezvous.lock().expect("rendezvous mutex poisoned");
            r.handle(from, &buf[..len], now)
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
