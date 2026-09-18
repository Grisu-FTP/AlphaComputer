# Working in this repository

AlphaComputer is a rendezvous, directory and relay server. **It never simulates a
world**, and no change should make it start. If a task seems to need the server to
understand a chunk, a block or an entity, the design has gone wrong — say so
rather than implementing it.

## Read first

- [README.md](README.md) for what it is.
- [docs/identity.md](docs/identity.md) before touching anything under
  `src/identity/`. The threat model there is load-bearing and non-obvious: a
  friend code is forgeable and the code says so in several places on purpose.
- [docs/protocol.md](docs/protocol.md) before changing `src/wire/`. Bump
  `wire::PROTOCOL` for any shape change; two builds that disagree must refuse
  each other at `Hello`, never misread each other's bytes.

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
cargo test              # 129, all of them fast
cargo clippy --all-targets
```

Unit tests live beside their module. `tests/end_to_end.rs` drives two consoles
through the real handler with no sockets; `tests/web_flow.rs` drives the browser
flow through the real router. Those two catch wiring mistakes between modules —
add to them when you add a message or a route.

Name a test after the property it defends, not the function it calls —
`a_forged_friend_code_does_not_get_you_someone_elses_identity`, not `test_auth`.

## Not done

- NAT-PMP/PCP on the console side — belongs in the 3DAlpha repo; the gateway
  address is already available there via `NETOPT_ROUTING_TABLE`.
- The client half of this protocol. None of this has spoken to a console.
- Friend lists: the table exists, nothing reads or writes it.
