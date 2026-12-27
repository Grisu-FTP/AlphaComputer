//! Emits the C++ header that 3DAlpha's wire tests read.
//!
//! **Two implementations of one protocol are only compatible if something
//! checks.** The console's encoder and decoder are written in C++ against
//! docs/protocol.md; a round-trip test on either side proves only that it
//! agrees with itself. So this prints the canonical encoding of every message,
//! produced by the encoder the server actually runs, and the console's test
//! suite asserts byte equality against it.
//!
//!     cargo run --example wire_vectors > ../AlphaCore/tests/ac_wire_vectors.hpp
//!
//! Re-run it whenever `wire::PROTOCOL` or `transfer::frame::TRANSFER_PROTOCOL`
//! moves.

use std::net::SocketAddr;

use alphacomputer::wire::msg::{
    AccountSave, Activity, Beside, Candidate, CandidateKind, ClientMsg, FriendInfo, SaveProfile,
    ServerMsg, SessionInfo, Standing, WorldKind, COOKIE_LEN, SAVE_ID_LEN, TOKEN_LEN,
};
use alphacomputer::transfer::frame::{self, kind, Request, MAGIC, TRANSFER_PROTOCOL};
use alphacomputer::identity::sealed;
use alphacomputer::wire::PROTOCOL;

fn addr(s: &str) -> SocketAddr {
    s.parse().unwrap()
}

fn bytes(name: &str, encoded: &[u8]) {
    println!("inline constexpr mc::u8 {name}[] = {{");
    for chunk in encoded.chunks(12) {
        let row: Vec<String> = chunk.iter().map(|b| format!("0x{b:02x}")).collect();
        println!("    {},", row.join(", "));
    }
    println!("}};");
}

/// One transfer-port frame as it crosses: kind, `u32` length, payload.
fn transfer_frame(kind: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = vec![kind];
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

fn main() {
    println!("#pragma once");
    println!();
    println!("// AlphaComputer's own encoding of every ACMP message, as bytes.");
    println!("//");
    println!("// **Generated, not written.** `cargo run --example wire_vectors` in the");
    println!("// AlphaComputer repository prints this file; it is the server's encoder");
    println!("// talking, so core/net/ac_wire.cpp is checked against the other");
    println!("// implementation of the protocol rather than against itself. Regenerate it");
    println!("// whenever the protocol version moves.");
    println!("//");
    println!("// Protocol {PROTOCOL}.");
    println!();
    println!("#include \"core/util/types.hpp\"");
    println!();
    println!("namespace mc::test {{");
    println!();
    println!("inline constexpr mc::u16 kAcVectorProtocol = {PROTOCOL};");
    println!();

    let token = [0x11u8; TOKEN_LEN];

    // A whole password login from fixed secrets. **A client that makes these
    // bytes from them does the key agreement as this server does**, which no
    // round trip on its own side would show.
    let client_secret = [0x65u8; 32];
    let login_key = ServerMsg::LoginKey {
        lasting: sealed::public_of(&[0x21; 32]),
        passing: sealed::public_of(&[0x43; 32]),
        cookie: [0x7e; COOKIE_LEN],
    };
    let sealed_login = sealed::answer(
        &client_secret,
        &login_key,
        "Grisu",
        "correct horse battery staple",
        "alphax64",
        "a1.1.2",
    )
    .unwrap();

    let client: Vec<(&str, ClientMsg)> = vec![
        (
            "kAcHello",
            ClientMsg::Hello {
                protocol: PROTOCOL,
                identity: "3ds:000123456789".into(),
                public_key: [0x2a; 32],
                port: Some("3dalpha".into()),
                version: Some("a1.1.2".into()),
            },
        ),
        (
            "kAcAuthNamed",
            ClientMsg::Auth { signature: [0x5c; 64], platform_name: Some("Grisu".into()) },
        ),
        (
            "kAcAuthAnonymous",
            ClientMsg::Auth { signature: [0x5c; 64], platform_name: None },
        ),
        (
            // From the client secret 0x65 thirty-two times, as is the next.
            "kAcAskLoginKey",
            sealed::ask(&client_secret),
        ),
        // The answer to kAcLoginKey for "Grisu", "correct horse battery staple",
        // "alphax64" and "a1.1.2".
        ("kAcSealedLogin", sealed_login),
        ("kAcKeepalive", ClientMsg::Keepalive { token }),
        ("kAcStillPlaying", ClientMsg::StillPlaying { token }),
        (
            "kAcStillPlayingWith",
            ClientMsg::StillPlayingWith {
                token,
                beside: vec![
                    Beside { name: "Guest 1".into(), guest: true },
                    Beside { name: "Anna".into(), guest: false },
                ],
            },
        ),
        (
            "kAcStillPlayingIn",
            ClientMsg::StillPlayingIn { token, world: WorldKind::Singleplayer, beside: vec![] },
        ),
        (
            "kAcStillPlayingInWith",
            ClientMsg::StillPlayingIn {
                token,
                world: WorldKind::Multiplayer,
                beside: vec![Beside { name: "Guest 1".into(), guest: true }],
            },
        ),
        ("kAcGoodbye", ClientMsg::Goodbye { token }),
        ("kAcSetStatusHidden", ClientMsg::SetStatus { token, shown: false }),
        (
            "kAcHostSession",
            ClientMsg::HostSession {
                token,
                world_name: "New World".into(),
                game: "3ds".into(),
                max_players: 4,
                locked: true,
                local_addr: Some(addr("192.168.1.50:7717")),
            },
        ),
        ("kAcCloseSession", ClientMsg::CloseSession { token }),
        ("kAcListSessions", ClientMsg::ListSessions { token, game: Some("3ds".into()) }),
        (
            "kAcJoinByCode",
            ClientMsg::JoinRequest {
                token,
                join_code: Some("PIGLIN".into()),
                session_id: 0,
                local_addr: Some(addr("192.168.1.50:7717")),
            },
        ),
        (
            "kAcJoinById",
            ClientMsg::JoinRequest {
                token,
                join_code: None,
                session_id: 0x0102_0304_0506_0708,
                local_addr: None,
            },
        ),
        (
            "kAcPunchResult",
            ClientMsg::PunchResult { token, session_id: 42, connected: true },
        ),
        ("kAcRequestLinkCode", ClientMsg::RequestLinkCode { token }),
        ("kAcUnlink", ClientMsg::Unlink { token }),
        ("kAcAskFriends", ClientMsg::AskFriends { token, known: 0x0102_0304, from: 12 }),
        ("kAcAddFriend", ClientMsg::AddFriend { token, name: "Grisu the Builder".into() }),
        ("kAcRemoveFriend", ClientMsg::RemoveFriend { token, handle: "Grisu".into() }),
    ];

    // The same handshake from a Wii U, in both the shapes that namespace takes
    // -- a user whose slot has an NNID, and one whose slot has none -- so
    // AlphaU's encoder has bytes to check against before it has ever reached
    // this server. Each with the port its build sends.
    let cafe_hellos = [
        ("kAcHelloWiiU", "wiiu:0123456789", "alphau"),
        // AlphaSwitch: a hash of the local account, the same shape as above.
        ("kAcHelloSwitch", "switch:u-3f9a1c0e8b7d4a2f6c5e0d1b7a8f2e40", "alphaswitch"),
        // AlphaSwitch², the Switch 2's build. The same id bytes as above, so
        // the two vectors differ in the port alone.
        ("kAcHelloSwitch2", "switch:u-3f9a1c0e8b7d4a2f6c5e0d1b7a8f2e40", "alphaswitch2"),
        // Reserved for the day a title can read a friend code. Never sent yet.
        ("kAcHelloSwitchFriendCode", "switch:123456789012", "alphaswitch"),
        (
            "kAcHelloWiiULocal",
            "wiiu:u-3f9a1c0e8b7d4a2f6c5e0d1b7a8f2e40",
            "alphau",
        ),
        // A console with no namespace of its own, and a port nobody added.
        ("kAcHelloOther", "other:u-3f9a1c0e8b7d4a2f6c5e0d1b7a8f2e40", "other"),
    ];

    println!("// What the console sends. The C++ encoder must produce these exactly.");
    for (name, msg) in &client {
        bytes(name, &msg.encode().unwrap());
    }
    for (name, identity, port) in &cafe_hellos {
        let hello = ClientMsg::Hello {
            protocol: PROTOCOL,
            identity: (*identity).into(),
            public_key: [0x2a; 32],
            port: Some((*port).into()),
            version: Some("a1.1.2".into()),
        };
        bytes(name, &hello.encode().unwrap());
    }
    println!();

    let server: Vec<(&str, ServerMsg)> = vec![
        (
            "kAcChallenge",
            ServerMsg::Challenge { nonce: [0x7e; 32], reflexive: addr("203.0.113.7:51000") },
        ),
        ("kAcLoginKey", login_key),
        (
            "kAcAuthOkLinked",
            ServerMsg::AuthOk {
                token,
                display_name: "Grisu the Builder".into(),
                account_handle: Some("Grisu".into()),
                first_claim: false,
                key_fingerprint: Some("abcd-ef01-2345-6789".into()),
                transfer_port: 7719,
            },
        ),
        (
            "kAcAuthOkUnlinked",
            ServerMsg::AuthOk {
                token,
                display_name: "Steve#A1B2".into(),
                account_handle: None,
                first_claim: true,
                key_fingerprint: Some("0f1e-2d3c-4b5a-6978".into()),
                transfer_port: 0,
            },
        ),
        (
            "kAcAuthOkPc",
            ServerMsg::AuthOk {
                token,
                display_name: "Grisu the Builder".into(),
                account_handle: Some("Grisu".into()),
                first_claim: false,
                // A pc login has no key, so nothing to fingerprint.
                key_fingerprint: None,
                transfer_port: 7719,
            },
        ),
        (
            "kAcAuthFail",
            ServerMsg::AuthFail { reason: "already bound to a different key".into() },
        ),
        ("kAcKeepaliveAck", ServerMsg::KeepaliveAck { reflexive: addr("[2001:db8::5]:9000") }),
        (
            "kAcPlaytimeAck",
            ServerMsg::PlaytimeAck { credited_s: 8, total_s: 123_456 },
        ),
        (
            "kAcSessionOpened",
            ServerMsg::SessionOpened { session_id: 9, join_code: "PIGLIN".into() },
        ),
        (
            "kAcSessionList",
            ServerMsg::SessionList {
                sessions: vec![
                    SessionInfo {
                        id: 1,
                        join_code: "ABC234".into(),
                        host_name: "Grisu".into(),
                        world_name: "New World".into(),
                        game: "3ds".into(),
                        players: 2,
                        max_players: 4,
                        locked: false,
                    },
                    SessionInfo {
                        id: 2,
                        join_code: "XYZ789".into(),
                        host_name: "Steve#A1B2".into(),
                        world_name: "Caves".into(),
                        game: "3ds".into(),
                        players: 1,
                        max_players: 4,
                        locked: false,
                    },
                ],
            },
        ),
        (
            "kAcPunchNow",
            ServerMsg::PunchNow {
                session_id: 9,
                peer_name: "Steve#A1B2".into(),
                candidates: vec![
                    Candidate { addr: addr("192.168.1.9:7717"), kind: CandidateKind::Local },
                    Candidate {
                        addr: addr("203.0.113.9:40000"),
                        kind: CandidateKind::Reflexive,
                    },
                ],
                punch_token: [0x33; TOKEN_LEN],
                window_ms: 3000,
                guest: None,
            },
        ),
        (
            "kAcPunchNowGuest",
            ServerMsg::PunchNow {
                session_id: 9,
                peer_name: "Steve#A1B2".into(),
                candidates: vec![Candidate {
                    addr: addr("203.0.113.9:40000"),
                    kind: CandidateKind::Reflexive,
                }],
                punch_token: [0x33; TOKEN_LEN],
                window_ms: 3000,
                guest: Some(SaveProfile { console: [0x55; SAVE_ID_LEN], account: None }),
            },
        ),
        (
            "kAcPunchNowGuestLinked",
            ServerMsg::PunchNow {
                session_id: 9,
                peer_name: "Steve#A1B2".into(),
                candidates: vec![Candidate {
                    addr: addr("203.0.113.9:40000"),
                    kind: CandidateKind::Reflexive,
                }],
                punch_token: [0x33; TOKEN_LEN],
                window_ms: 3000,
                guest: Some(SaveProfile {
                    console: [0x55; SAVE_ID_LEN],
                    account: Some(AccountSave {
                        save_id: [0x66; SAVE_ID_LEN],
                        consoles: vec![[0x77; SAVE_ID_LEN], [0x55; SAVE_ID_LEN]],
                    }),
                }),
            },
        ),
        (
            "kAcRelayAllocated",
            ServerMsg::RelayAllocated {
                session_id: 9,
                relay: addr("203.0.113.1:7718"),
                token: [0x44; TOKEN_LEN],
            },
        ),
        ("kAcLinkCode", ServerMsg::LinkCode { code: "K7P2M4QX".into(), expires_in_s: 600 }),
        ("kAcStatusSetHidden", ServerMsg::StatusSet { shown: false }),
        ("kAcUnlinked", ServerMsg::Unlinked { display_name: "Steve#A1B2".into() }),
        (
            "kAcFriends",
            ServerMsg::Friends {
                state: 0x0102_0304,
                total: 5,
                from: 2,
                friends: vec![
                    FriendInfo {
                        handle: "Anna".into(),
                        name: "Anna".into(),
                        standing: Standing::Friends,
                        activity: Activity::Singleplayer,
                        port: "alphaswitch2".into(),
                        version: "a1.1.2".into(),
                    },
                    FriendInfo {
                        handle: "Grisu".into(),
                        name: "Grisu the Builder".into(),
                        standing: Standing::Friends,
                        activity: Activity::Offline,
                        port: String::new(),
                        version: String::new(),
                    },
                    FriendInfo {
                        handle: "Steve".into(),
                        name: "Steve".into(),
                        standing: Standing::TheyAsked,
                        activity: Activity::Offline,
                        port: String::new(),
                        version: String::new(),
                    },
                ],
            },
        ),
        ("kAcFriendsSame", ServerMsg::FriendsSame { state: 0x0102_0304 }),
        (
            "kAcFriendStanding",
            ServerMsg::FriendStanding {
                handle: "Grisu".into(),
                name: "Grisu the Builder".into(),
                standing: Standing::YouAsked,
            },
        ),
        ("kAcError", ServerMsg::Error { reason: "no such session".into() }),
    ];

    println!("// What the server sends. The C++ decoder must read these back.");
    for (name, msg) in &server {
        bytes(name, &msg.encode().unwrap());
    }

    println!();
    println!("// The transfer port (docs/transfer.md), which is versioned on its own.");
    println!("inline constexpr mc::u16 kAcwtVectorProtocol = {TRANSFER_PROTOCOL};");
    println!();
    let mut opening = MAGIC.to_vec();
    opening.extend_from_slice(&TRANSFER_PROTOCOL.to_be_bytes());
    println!("// What a console sends first on every connection, then one request.");
    bytes("kAcwtOpening", &opening);
    let requests = [
        ("kAcwtUpload", Request::Upload { token, world_name: "New World".into() }),
        ("kAcwtDownload", Request::Download { token, code: "K7QX2M".into() }),
        ("kAcwtStop", Request::Stop { token }),
    ];
    for (name, request) in &requests {
        let (kind, payload) = request.encode();
        bytes(name, &transfer_frame(kind, &payload));
    }
    bytes("kAcwtDataUp", &transfer_frame(kind::DATA, &[1, 2, 3]));
    bytes("kAcwtEndUp", &transfer_frame(kind::END, &frame::u64_payload(3)));
    println!();
    println!("// What the server answers with, frame by frame.");
    let replies: Vec<(&str, Vec<u8>)> = vec![
        ("kAcwtCode", transfer_frame(kind::CODE, &frame::string_payload("K7QX2M", frame::MAX_CODE))),
        (
            "kAcwtFound",
            transfer_frame(kind::FOUND, &frame::string_payload("New World", frame::MAX_WORLD_NAME)),
        ),
        ("kAcwtData", transfer_frame(kind::DATA, &[9, 8, 7, 6])),
        ("kAcwtEnd", transfer_frame(kind::END, &frame::u64_payload(0x0102_0304_0506_0708))),
        ("kAcwtStored", transfer_frame(kind::STORED, &frame::u64_payload(4096))),
        ("kAcwtStopped", transfer_frame(kind::STOPPED, &[])),
        (
            "kAcwtError",
            transfer_frame(
                kind::ERROR,
                &frame::string_payload("no world is being shared with that code", frame::MAX_REASON),
            ),
        ),
    ];
    for (name, encoded) in &replies {
        bytes(name, encoded);
    }

    println!();
    println!("}}  // namespace mc::test");
}
