# The console protocol

Big-endian. One message per UDP datagram; UDP already delivers a whole frame or
none, so framing is the transport's job. Every datagram begins `ACMP`.

**Nothing here carries world data.** The largest message is a session list.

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
C -> S  0x01 Hello      u16 protocol, string identity, [32] public_key
S -> C  0x02 Challenge  [32] nonce, addr reflexive
C -> S  0x03 Auth       [64] signature, opt<string> platform_name
S -> C  0x04 AuthOk     [16] token, string display_name, opt<string> handle,
                        bool first_claim, string key_fingerprint
        0x05 AuthFail   string reason
```

The signature covers `AUTH_DOMAIN || len(identity) || identity || nonce`. See
[identity.md](identity.md).

`reflexive` is the source address the server saw — the console's public address,
free of charge, no STUN server needed.

## Session

```
C -> S  0x10 Keepalive       [16] token
S -> C  0x11 KeepaliveAck    addr reflexive
```

Every 10 s. Two jobs: holding the NAT mapping open, and re-learning the address
when it rebinds. `token` is the session, not the address — which is what lets a
3DS close its lid and come back on a new mapping.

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

Join codes are six characters from `ABCDEFGHJKLMNPQRSTVWXYZ23456789` — no `O`/`0`,
`I`/`1` or `U`, which reads as `V` in the game's font. Lookup is case-insensitive
and ignores separators, because a person types it.

## Website link

```
C -> S  0x2A RequestLinkCode [16] token
S -> C  0x2B LinkCode        string code, u16 expires_in_s
S -> C  0xFF Error           string reason
```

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
