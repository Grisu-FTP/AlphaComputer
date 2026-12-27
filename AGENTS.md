# Working in this repository

AlphaComputer is a rendezvous, directory and relay server. **It never simulates a
world**, and no change should make it start. If a task seems to need the server to
understand a chunk, a block or an entity, the design has gone wrong — say so
rather than implementing it.

It does *hold* a world now, on the transfer port ([docs/transfer.md](docs/transfer.md)),
for as long as the uploader is online. **That world is an opaque blob**: stored,
sent back out, deleted. Never decompress, parse or validate one here.

## Read first

- [README.md](README.md) for what it is.
- [docs/identity.md](docs/identity.md) before touching anything under
  `src/identity/`. The threat model there is load-bearing and non-obvious: a
  friend code is forgeable and the code says so in several places on purpose.
- [docs/protocol.md](docs/protocol.md) before changing `src/wire/`. Bump
  `wire::PROTOCOL` for any shape change; two builds that disagree must refuse
  each other at `Hello`, never misread each other's bytes. The one exception
  is `OLDEST_PROTOCOL`: the server still reads protocol 5, because 6 only
  appended a field to the `Hello`s and the version picks their layout, and 7
  only added a message that older consoles are not sent. 9 only changed the password
  login, which no console sends. 10 appended to the `Hello`s again and added
  messages. Raise it with
  `PROTOCOL` the next time any other message changes.
- [docs/transfer.md](docs/transfer.md) before changing `src/transfer/`. It has
  its own `TRANSFER_PROTOCOL`; bump that one, not `wire::PROTOCOL`.

## Rules this codebase keeps

- **Derive from the headers, not from memory.** Claims about the 3DS are checked
  against `/opt/devkitpro/libctru/include` and cited at the point they are made.
- **The decoder faces the open internet.** Every read is bounds-checked, every
  failure is an error rather than a panic, and no attacker-supplied count ever
  sizes an allocation. There are tests that feed it truncations and bit flips;
  keep them passing.
- **Nothing without the magic gets a reply.** The server must never be a UDP
  reflector. This was a real bug caught by a test, not a hypothetical.
- **Nothing unproven is worth spoofing.** An address that has not answered a
  challenge is never sent more than came from it, a token never moves a login to
  another address, and the relay only sends to addresses that logged in.
- **No datagram walks every login.** They are cheap and behind one lock; look
  peers up through `rendezvous::peers::Peers`. Per-address limits count by
  `net::network_of`, never by a bare address.
- **Argon2 runs in `password::Gate` and nowhere else**, never under a lock.
- **A password never crosses the network in the clear**, and is not looked at
  before its sender has returned a cookie. `identity::sealed` is the one place
  that puts cryptography together; read docs/identity.md, "The encrypted login",
  before changing a byte of it.
- **A `pc:` identity never has a key.** Its credential is the password.
- **Escape everything on the way into HTML.** Mii names are attacker-controlled.
- **Playtime is measured, never reported.** A console sends `StillPlaying` and
  nothing else; the seconds it is worth come from this server's clock, capped at
  `PLAYTIME_MAX_STEP`. No message may ever carry a duration a console chose, and
  the credit must stay bounded by the wall-clock time that really passed --
  `pinging_faster_does_not_buy_a_single_second` is the test that says so.
- **A player beside a console's first is a name in memory and nothing more**: no
  identity, no hours, no row, and no place taken in a session. See
  docs/protocol.md, "Players beside the first".
- **An identity is never shown to another player**, not on a page and not in a
  datagram: a friend code is all it takes to claim one. Friends are accounts.
  Whether somebody is online is for their friends only, and for nobody while
  their console hides it (`Peer::hidden`).
- **A version of the game is compared and never understood**
  (`identity::version`). One that is missing plays with every other.
- **Schema changes are migrations, never edits.** Add an entry to `MIGRATIONS`
  with the next version; do not touch one that has shipped. `CREATE TABLE IF NOT
  EXISTS` silently skips an existing table and the next statement then fails on a
  column that was never added — that is a real bug this repository already had.
- **Never echo a password back into a page**, and never let an auth failure say
  which half was wrong. Both have tests; keep them passing.
- **Comment the why, never the what.** Match the existing density: a comment
  earns its place by explaining a decision, a trap, or a thing that looks wrong
  and is not.

## Tests

```sh
cargo test              # 310, all of them fast
cargo clippy --all-targets
```

Unit tests live beside their module. `tests/end_to_end.rs` drives two consoles
through the real handler with no sockets; `tests/web_flow.rs` drives the browser
flow through the real router; `tests/world_transfer.rs` drives world sharing
through a real TCP listener with consoles logged in through the real handler.
`tests/hardening.rs` is what somebody hostile can try, each one a hole once;
`tests/control_port.rs` drives the control loop over real sockets.
Those catch wiring mistakes between modules — add to them when you add a
message, a route or a transfer frame.

Name a test after the property it defends, not the function it calls —
`a_forged_friend_code_does_not_get_you_someone_elses_identity`, not `test_auth`.

## Not done

- NAT-PMP/PCP on the console side — belongs in the 3DAlpha repo; the gateway
  address is already available there via `NETOPT_ROUTING_TABLE`.
- **AlphaU itself.** What is here is the `wiiu:` namespace, the platform labels,
  the per-platform counters and the `kAcHelloWiiU`/`kAcHelloWiiULocal` vectors.
  The console half does not exist. Two things about that namespace are
  load-bearing and derived from wut rather than from memory, both written up in
  docs/identity.md: **an id is one user, not one console** (a per-console
  identity would lock the second person on a shared Wii U out of linking it),
  and **a slot may have no NNID**, so `wiiu:` takes a device-scoped `u-<32 hex>`
  shape as well as a principal ID. AlphaU picks the bytes behind `u-`; this
  server only validates the shape.
- **AlphaSwitch on hardware.** The `switch:` namespace is `u-<32 hex>`, a hash
  of the local account the port computes (libnx gives a title no friend code),
  plus a reserved 12-digit friend-code shape with no checksum. The console half
  is in `../AlphaSwitch` and speaks protocol 6, sending `alphaswitch` or
  (the Switch 2 build) `alphaswitch2` as its port; it has passed its host
  suite against `kAcHelloSwitch`/`kAcHelloSwitch2` but not reached this
  server from a console.
- **The rest of the console half of protocol 10**: `StillPlayingIn` from a
  singleplayer world, and friends. docs/protocol.md says
  what a port has to do.
- **Achievements and stats** from singleplayer worlds. They need messages that are
  acknowledged, not fields on the ping; docs/protocol.md, "Singleplayer worlds".
- **Blocking a player.** A declined request can be sent again.
- The console-side `StillPlaying` ping and the "total hours played" the
  `PlaytimeAck` carries for a port's own home screen. The server sends the
  number; nothing reads it yet.
- Copies over local wireless never touch this server and are not counted in
  "Worlds transferred"; only downloads on the transfer port are.
- **A console is not told that its shared world was given up** for want of
  downloads (`max_transfer_idle_minutes`): it goes on showing the code. Saying so
  on its share screen belongs in AlphaCore.
- **No throttle on wrong transfer codes**, as with join codes. Written down in
  docs/transfer.md.
- **One relay allocation per session.** `Relay::allocate` keys them by session
  id, so the server refuses a second guest that needs one while the first is
  using it; lifting the limit means keying allocations by pair.
- **The desktop half of the encrypted login.** `identity::sealed` has both ends
  and docs/protocol.md says what a client must do, remembering the server's key
  above all. Alphax64's online code is still the protocol-4 harness.
- **The website does not count wrong passwords**; its proxy has to.

## Done since, and where the other half lives

The client half exists: 3DAlpha's `core/net/ac_wire.{hpp,cpp}` (this codec in
C++), `ac_client` (the login and the errands), `ac_link` (the punch, the relay
and the demultiplexing) and `platform/ctr/online.{hpp,cpp}`; world sharing is
`core/net/world_share` and `platform/ctr/online_share`. Two things keep the
two implementations honest and both should be kept working:

- `cargo run --example wire_vectors > ../AlphaCore/tests/ac_wire_vectors.hpp`
  prints this encoder's bytes for every message, and the console's test suite
  asserts its own encoder produces them and its decoder reads them back. The
  transfer port's frames are in the same file. **Re-run it whenever
  `wire::PROTOCOL` or `TRANSFER_PROTOCOL` moves**, together with `kProtocol`. The
  three ports share the one file through their `AlphaCore/` submodule.
- `./build-host/3dalpha --online <server> host` and `... join <code>` in that
  repository drive two consoles through this server for real -- login,
  introduction, punch and a full session handshake; `... export <world dir>`
  and `... import <code> <saves dir> <name>` do the same for world sharing.
