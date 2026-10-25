# The console protocol

Big-endian. One message per UDP datagram; UDP already delivers a whole frame or
none, so framing is the transport's job. Every datagram begins `ACMP`.

**Nothing here carries world data.** The largest message is a session list.
Sharing a world is a separate TCP port with its own format — see
[transfer.md](transfer.md).

## Rules the decoder follows

- Every read is bounds-checked and every failure is an error, never a panic. The
  port faces the open internet.
- **A list count never sizes an allocation** before being checked against a
  ceiling.
- **Nothing without the magic gets a reply**, including datagrams too short to
  have held it. Otherwise four bytes of junk would buy an attacker an error
  message aimed at a spoofed source.
- Trailing bytes are refused — sender and decoder disagreeing about a shape is
  worth catching, not ignoring.
- `PROTOCOL` is checked at `Hello` **before any later field is interpreted**.

## Handshake

```
C -> S  0x01 Hello         u16 protocol, string identity, [32] public_key
S -> C  0x02 Challenge     [32] nonce, addr reflexive
C -> S  0x03 Auth          [64] signature, opt<string> platform_name
S -> C  0x04 AuthOk        [16] token, string display_name, opt<string> handle,
                           bool first_claim, opt<string> key_fingerprint, u16 transfer_port
        0x05 AuthFail      string reason
C -> S  0x06 HelloPassword u16 protocol, string handle, string password
```

`transfer_port` is protocol 3: the TCP port world sharing listens on, on the
host the console reached this one at, or 0 when `transfer_enabled` is false.
See [transfer.md](transfer.md).

The signature covers `AUTH_DOMAIN || len(identity) || identity || nonce`. See
[identity.md](identity.md).

`identity` is `<namespace>:<id>`, and **the namespaces do not have the same
shape**, because the consoles do not:

```
3ds:000123456789                         a 12-digit friend code
wiiu:0123456789                          a user slot's nn::act::PrincipalId
wiiu:u-3f9a1c0e8b7d4a2f6c5e0d1b7a8f2e40  a user slot with no NNID
switch:u-3f9a1c0e8b7d4a2f6c5e0d1b7a8f2e40  a Switch user: a hash of its local account
switch:123456789012                      reserved: a Switch friend code, not sent yet
pc:grisu                                 an account handle, lowercased
```

A `switch:` id is **one user on one console**: libnx gives a title no friend
code, so the port sends a hash of its local account (see
[identity.md](identity.md)). The 12-digit form is reserved, accepted with or
without `SW-`, and carries no check byte. Login is the same Ed25519 challenge as
every console namespace -- no new message, so `wire::PROTOCOL` does not move.

A server that does not recognise a namespace, or a shape, refuses the `Hello`
with `AuthFail`, so AlphaU, AlphaSwitch and 3DAlpha can share this port without either having
to know what the other sends.

`reflexive` is the source address the server saw — the console's public address,
free of charge, no STUN server needed.

### `pc`: a password instead of a key

A desktop build has no console secret to stake a key against, so it does not
send `Hello` at all — it sends **`HelloPassword`**, straight through to
`AuthOk` or `AuthFail` in one round trip, with no `Challenge` in between and
no `public_key`. `handle` and `password` are what a player would type on the
website's sign-in form, and the server checks them the same way — the same
`verify_password_login` a wrong guess costs the same Argon2 verification
whether or not the username exists.

Because a `pc:` identity *is* the account's own handle (see
[identity.md](identity.md)), a successful password check both authenticates
this login **and** is the whole of what a console's link code otherwise does
— there is nothing further to link, and `RequestLinkCode` and `Unlink` are
both refused with an `Error` for a token issued this way.

`AuthOk.key_fingerprint` is `None` for a `pc` login: there is no key, so
nothing to show a player to compare. Protocol 5 added `HelloPassword` and made
`key_fingerprint` optional for it.

## Session

```
C -> S  0x10 Keepalive       [16] token
S -> C  0x11 KeepaliveAck    addr reflexive
C -> S  0x12 StillPlaying    [16] token
S -> C  0x13 PlaytimeAck     u16 credited_s, u32 total_s
```

Every 10 s. Two jobs: holding the NAT mapping open, and re-learning the address
when it rebinds. `token` is the session, not the address — which is what lets a
3DS close its lid and come back on a new mapping.

## Playtime

`StillPlaying` means **"I am in a world right now"**, and a port sends it every
5–10 s while the player is actually playing. A `Keepalive` says the console is
reachable; this says it is being played, which is a different thing — sitting in
the online menu is not playtime and a test says so.

**It carries no duration, and that is the whole design.** The server decides what
a ping is worth, from its own clock: the seconds since the same console's
previous ping, capped at `PLAYTIME_MAX_STEP` (30 s).

```
credit = min(now - that console's last ping, 30 s)
```

Two consequences, both of them tested:

- **Sending more pings buys nothing.** The mark moves forward by exactly what
  was credited and never past `now`, so a thousand pings in one instant credit
  the instant between them —
  which rounds to zero whole seconds — and the seconds credited over a login can
  never exceed the seconds that have really passed since its first ping.
  (`pinging_faster_does_not_buy_a_single_second`.) That is why there is no
  throttle on this message: there is nothing to throttle for.
- **Being away is not playing.** A lid closed for an hour credits at most 30 s,
  and in practice zero, because the sweep ends the stretch while it is shut and
  the next ping starts a fresh one measuring from itself.

The first ping of a stretch is worth zero. There is no earlier mark to measure
from and inventing one would be inventing playtime.

Only whole seconds are credited, and the mark advances by what was credited
rather than to `now`, so the fraction left over is measured again by the next
ping instead of being rounded away — at a 5–10 s cadence that would otherwise
lose several percent of a player's hours.

`credited_s` is what that ping was worth and `total_s` is the player's lifetime
seconds — **the account's, summed across every console linked to it**, so a port
can draw "total hours played" on its own home screen without a second request.
It is read once at login and carried forward, so it costs no query per ping.

Seconds accumulate in memory and are written a minute at a time
(`PLAYTIME_FLUSH`); a crash costs at most a minute per player, which is the
trade for not doing an `UPDATE` per console every few seconds. Every path that
drops a peer — a timeout, a fresh login replacing it — flushes first.

Protocol 4 added both messages.

## Hosting and joining

```
C -> S  0x20 HostSession     [16] token, string world, string game, u8 max,
                             bool locked, opt<addr> local
S -> C  0x21 SessionOpened   u64 id, string join_code
C -> S  0x22 CloseSession    [16] token
C -> S  0x24 ListSessions    [16] token, opt<string> game
S -> C  0x25 SessionList     u8 count, [SessionInfo; count]
C -> S  0x26 JoinRequest     [16] token, opt<string> code, u64 id, opt<addr> local
S -> C  0x27 PunchNow        u64 id, string peer_name, [Candidate], [16] punch_token, u16 window_ms
C -> S  0x28 PunchResult     [16] token, u64 id, bool connected
S -> C  0x29 RelayAllocated  u64 id, addr relay, [16] token
```

`PunchNow` goes to **both** consoles from one `JoinRequest`, with the same
`punch_token`. See [nat-traversal.md](nat-traversal.md).

**`locked` means unlisted, not sealed.** A locked session is kept out of
`browse`, and the only way into it is its six-character code -- `may_join` takes
`by_code` and refuses a locked session named by an id, which could only have come
from the browser it is not in. That is how a console hosts a world without
strangers walking into it, and it is what 3DAlpha hosts with by default.

**What two consoles say to each other is not here.** Once they are introduced
the server is out of the path, and the probes they fire are theirs: 3DAlpha's
are four bytes of `ACPK`, the shared `punch_token`, and a byte saying whether
this is the opening probe or the answer. This server neither sends nor parses
one. See `core/net/ac_link.hpp` in that repository.

Join codes are six characters from `ABCDEFGHJKLMNPQRSTVWXYZ23456789` — no `O`/`0`,
`I`/`1` or `U`, which reads as `V` in the game's font. Lookup is case-insensitive
and ignores separators, because a person types it.

## Website link

```
C -> S  0x2A RequestLinkCode [16] token
S -> C  0x2B LinkCode        string code, u16 expires_in_s
C -> S  0x2C Unlink          [16] token
S -> C  0x2D Unlinked        string display_name
S -> C  0xFF Error           string reason
```

`Unlink` takes this console off whatever account it is on. **The token is the
whole authorisation**: it was issued against an Ed25519 signature, so it proves
possession of this console, and a console can only ever unlink itself.
`display_name` is what the console is called afterwards -- the friend-list name
it came in under -- because `resolve_display_name` is the server's rule and not
something the console should be reconstructing. A console that is not linked is
told so with an `Error` rather than given a silent success: the button that sent
this says "Unlink", and a player is entitled to know it did nothing.

Protocol 2 added both.

## Types

| Type | Encoding |
|---|---|
| `string` | `u16` byte length + UTF-8. **Plain UTF-8**, not Java's modified form — this is our protocol, not Minecraft's. |
| `opt<T>` | presence byte, then `T` |
| `addr` | `4` + 4 bytes, or `6` + 16 bytes, then `u16` port |
| `[N]` | `N` raw bytes |
| list | `u8` count, then items |

Strings truncate on a **UTF-8 boundary**, never splitting a character — the bug
the console side hit cutting Mii names for the UDS beacon.
