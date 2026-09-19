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
  each other at `Hello`, never misread each other's bytes.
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
- **Escape everything on the way into HTML.** Mii names are attacker-controlled.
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
cargo test              # 156, all of them fast
cargo clippy --all-targets
```

Unit tests live beside their module. `tests/end_to_end.rs` drives two consoles
through the real handler with no sockets; `tests/web_flow.rs` drives the browser
flow through the real router; `tests/world_transfer.rs` drives world sharing
through a real TCP listener with consoles logged in through the real handler.
Those catch wiring mistakes between modules — add to them when you add a
message, a route or a transfer frame.

Name a test after the property it defends, not the function it calls —
`a_forged_friend_code_does_not_get_you_someone_elses_identity`, not `test_auth`.

## Not done

- NAT-PMP/PCP on the console side — belongs in the 3DAlpha repo; the gateway
  address is already available there via `NETOPT_ROUTING_TABLE`.
- Friend lists: the table exists, nothing reads or writes it.
- Copies over local wireless never touch this server and are not counted in
  "Worlds transferred"; only downloads on the transfer port are.
- **No throttle on wrong transfer codes**, as with join codes. Written down in
  docs/transfer.md.
- **One relay allocation per session.** `Relay::allocate` keys them by session
  id, so a host whose second guest also fails to punch would take the first
  guest's allocation. 3DAlpha refuses the second relayed guest rather than
  breaking the first; lifting the limit means keying allocations by pair.

## Done since, and where the other half lives

The client half exists: 3DAlpha's `core/net/ac_wire.{hpp,cpp}` (this codec in
C++), `ac_client` (the login and the errands), `ac_link` (the punch, the relay
and the demultiplexing) and `platform/ctr/online.{hpp,cpp}`; world sharing is
`core/net/world_share` and `platform/ctr/online_share`. Two things keep the
two implementations honest and both should be kept working:

- `cargo run --example wire_vectors > ../3DAlpha/tests/ac_wire_vectors.hpp`
  prints this encoder's bytes for every message, and the console's test suite
  asserts its own encoder produces them and its decoder reads them back. The
  transfer port's frames are in the same file. **Re-run it whenever
  `wire::PROTOCOL` or `TRANSFER_PROTOCOL` moves.**
- `./build-host/3dalpha --online <server> host` and `... join <code>` in that
  repository drive two consoles through this server for real -- login,
  introduction, punch and a full session handshake; `... export <world dir>`
  and `... import <code> <saves dir> <name>` do the same for world sharing.
