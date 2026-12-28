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
- **An address nobody has proved is theirs is never sent more than came from
  it.** The magic is public, so the rule above stops scanners and not a person.
  Until a login, an error's reason is cut to fit the datagram that earned it, and
  not sent at all where that leaves no room for a word.
- **The session list is cut to the datagram**: as many sessions as fit, newest
  first, at most 16.
- Trailing bytes are refused — sender and decoder disagreeing about a shape is
  worth catching, not ignoring.
- The protocol is checked at `Hello` **before any later field is interpreted**,
  and it alone decides that `Hello`'s layout.
- **The server reads `OLDEST_PROTOCOL` (5) through `PROTOCOL` (10).** 5 and 6
  differ only in the `Hello`s, by a field appended at the end, so a protocol-5
  console is read exactly as it was; every other message is the same bytes in
  both. 7 changed no message: it added `PunchNowGuest`, which only a host at 7 or
  later is sent. 8 likewise: it added `StillPlayingWith`, which an older console
  never sends. 9 changed only the password login, which no console sends. 10
  appended a field to the `Hello`s again, and to the password login, and
  otherwise only added messages. **A server older than a console refuses it** at `Hello`, as the
  rule has always been, so the server is updated before the consoles are. Raise `OLDEST_PROTOCOL` with `PROTOCOL` the next time
  anything *other* than the `Hello`s changes shape.

## Handshake

```
C -> S  0x01 Hello         u16 protocol, string identity, [32] public_key,
                           string port                    (from protocol 6)
                           string version                 (from protocol 10)
S -> C  0x02 Challenge     [32] nonce, addr reflexive
C -> S  0x03 Auth          [64] signature, opt<string> platform_name
S -> C  0x04 AuthOk        [16] token, string display_name, opt<string> handle,
                           bool first_claim, opt<string> key_fingerprint, u16 transfer_port
        0x05 AuthFail      string reason
C -> S  0x07 AskLoginKey   u16 protocol, [32] client, [46] zeroes      (protocol 10)
S -> C  0x08 LoginKey      [32] lasting, [32] passing, [16] cookie
C -> S  0x09 SealedLogin   u16 protocol, [32] client, [16] cookie,
                           string version, [216] sealed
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
other:u-3f9a1c0e8b7d4a2f6c5e0d1b7a8f2e40   a console with no namespace of its own
```

`switch:` covers the Switch and the Switch 2: AlphaSwitch and AlphaSwitch² send
the same shape, and are told apart by the [port](#the-port). A `switch:` id is
**one user on one console**: libnx gives a title no friend
code, so the port sends a hash of its local account (see
[identity.md](identity.md)). The 12-digit form is reserved, accepted with or
without `SW-`, and carries no check byte. Login is the same Ed25519 challenge as
every console namespace -- no new message, so `wire::PROTOCOL` does not move.

A server that does not recognise a namespace, or a shape, refuses the `Hello`
with `AuthFail`, so AlphaU, AlphaSwitch and 3DAlpha can share this port without either having
to know what the other sends.

### The port

`port` is **which build** is logging in, where the identity's namespace is
**which console family**. One namespace can have several: `switch:` is
AlphaSwitch on a Switch and AlphaSwitch² on a Switch 2. Each build runs on its
own console only, so a `switch:` identity is always one or the other, and the
port is how the server tells which.

```
3dalpha       3DAlpha        on 3ds:
alphau        AlphaU         on wiiu:
alphax64      Alphax64       on pc:
alphaswitch   AlphaSwitch    on switch:
alphaswitch2  AlphaSwitch²   on switch:
other         Other          on any console
```

**A port is a label, never refused.** A tag the server does not know, and a
known one sent from a console it does not run on (`3ds:` saying
`alphaswitch2`), is filed as `other` -- so a build nobody has added can log in
and be counted the day it exists, and so can a console with no namespace of its
own, as `other:u-<32 hex>`. Case and surrounding spaces are ignored. A
protocol-5 `Hello` has no port and is filed under its console's only one (the
first of each above; `other:` under `other`). See `src/identity/port.rs`.

What the server does with it: hours per console and port
(`identity_port_playtime`, credited to the login's port), which a profile's
console list opens to and the front page sums per namespace and port; and
`identity.last_port`, which names the console on a page -- AlphaSwitch² runs
only on a Switch 2, so a `switch:` identity that last logged in with it is
shown as a Switch 2.

### The version

`version` is **which version of the game** the build plays, as `a1.1.2` (at most
16 bytes).

- **Two consoles are introduced only when their versions could play together in
  the real game**, which is when both spoke the same network protocol: a1.1.0 and
  a1.1.2_01, or b1.7 and b1.7.3. The table is in `src/identity/version.rs`.
- A version that is not in the table is introduced to itself alone, whatever its
  case and hotfix suffix, so a new one works without a change here.
- A world on a version that does not fit is left out of `SessionList`, and
  `JoinRequest` for one gets an `Error` that names both.
- **A console that names none is introduced to everybody**: one from before
  protocol 10, an empty string, or something that is not a version. It is never
  refused at `Hello` for it.
- It is a label a console reports about itself. The consoles' own handshake is
  what really keeps two versions apart.
- A build that plays several versions logs in again when it changes.

`reflexive` is the source address the server saw — the console's public address,
free of charge, no STUN server needed.

### `pc`: a password instead of a key

A desktop build has no console secret to stake a key against, so it does not send
`Hello` (one naming a `pc:` identity is refused: a key would be a way past the
password). It sends its account's username and password, **encrypted**:

```
desktop                                server
-- AskLoginKey(client) -------------->
                                       <-- LoginKey(lasting, passing, cookie)
-- SealedLogin(client, cookie, sealed) ->
                                       <-- AuthOk or AuthFail
```

`client`, `lasting` and `passing` are X25519 public keys. `sealed` is
ChaCha20-Poly1305 (RFC 8439) with

```
key    first 32 bytes of SHA-512(
         "alphacomputer/sealed-login/v1\0"
         || X25519(client, lasting) || X25519(client, passing)
         || client || lasting || passing)
nonce  twelve zeroes
aad    the datagram up to `sealed`: magic, id, protocol, client, cookie, version
plain  string handle, string password, string port, then zeroes up to 200 bytes
```

What the client has to do, and `identity::sealed` has it written out:

- **A new `client` key for every login**, from the system's random source. The
  nonce never changes, so a key used for two different logins gives both away. A
  resend is the same bytes again.
- **Remember `lasting`** beside the server's address, and send nothing to a server
  that answers with another one: that is what somebody in between looks like. Tell
  the player rather than asking them to accept it. The server prints its key when
  it starts, as `login key`.
- Refuse an X25519 result that is all zeroes.
- On `AuthFail` with "that login has expired", start over from `AskLoginKey`. A
  cookie is good for two minutes at least, for one address and port.

`AskLoginKey` is as long as its answer, so a forged source gains nothing by it.
The server checks the password the way the website does -- the same
`verify_password_login`, the same Argon2 whether or not the username exists --
and limits how often it may be wrong; see [identity.md](identity.md#passwords).

**Protocol 9 had this login without a version**, and is refused: nothing had
been built that sent it.

**`HelloPassword` (0x06, protocols 5 to 8) carried the password as it was typed**
and is gone. Nothing had shipped that sent it. Its id is not to be used again.

Because a `pc:` identity *is* the account's own handle (see
[identity.md](identity.md)), a successful password check both authenticates
this login **and** is the whole of what a console's link code otherwise does
— there is nothing further to link, and `RequestLinkCode` and `Unlink` are
both refused with an `Error` for a token issued this way.

`AuthOk.key_fingerprint` is `None` for a `pc` login: there is no key, so
nothing to show a player to compare.

## Session

```
C -> S  0x10 Keepalive       [16] token
S -> C  0x11 KeepaliveAck    addr reflexive
C -> S  0x12 StillPlaying    [16] token
S -> C  0x13 PlaytimeAck     u16 credited_s, u32 total_s
C -> S  0x14 StillPlayingWith [16] token, u8 count, [string name, bool guest; count]
C -> S  0x15 StillPlayingIn  [16] token, u8 world, u8 count, [string name, bool guest; count]
```

Every 10 s. Two jobs: holding the NAT mapping open, and re-learning the port
when it rebinds. `token` is the session, not the port — which is what lets a
3DS close its lid and come back on a new mapping.

**A token follows a console to another port and never to another address.** A
source address is whatever the sender writes in the datagram, so a token used
from a new one is answered with `AuthFail`, exactly as an expired one is. The
consoles answer that by logging in again, which proves the new address: the
`Challenge` is sent there. The session a console hosts, its place as a guest and
its end of a relay carry over.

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

### Players beside the first

A console in split screen has one login and up to four people at it.
**`StillPlayingWith` is `StillPlaying` from such a console**, sent in its place,
answered by the same `PlaytimeAck` and worth the same seconds. It names everybody
but the player who is logged in (at most 8): `guest` is true for one on a local
profile of that console, and false for one with a user of their own there.

- **The whole list, every time.** A lost datagram is put right by the next ping,
  and a plain `StillPlaying` says nobody is beside the player any more.
- **In memory only**, on the login, and gone when the stretch of play ends or
  the login does. They have no identity here: no row, no hours, no save id.
- `SessionInfo.players` counts them, on the host's console and on every joined
  one. **It may therefore exceed `max_players`**, which counts consoles: a place
  in a session is a link, and they need none, so they never make one full.
- Their names are shown on the player's own profile page while they play, and to
  nobody else.

Protocol 8 added it.

### Singleplayer worlds

**`StillPlayingIn` is either of the two pings with the kind of world it is in**:
`world` is 1 for singleplayer and 2 for multiplayer. It is sent in their place,
answered by the same `PlaytimeAck` and worth the same seconds.

A singleplayer world needs nothing from this server, so reporting one is
**optional and the player's choice**. A port that does it logs in like for
anything else, in the background, and sends this every 5-10 s while the world is
open. It never waits for an answer: a world must play the same with no network.
Nothing is hosted and no session opens.

What it gets the player is their hours, and being shown as playing to
[their friends](#friends). **Neither the world's name nor anything about it is
sent.**

From an older ping the server only knows whether it introduced that console to
anybody. It calls that multiplayer, and anything else singleplayer.

**Achievements and stats will be messages of their own**, not fields of this one.
A ping that is lost is made good by the next; an achievement that is lost has to
be sent again until it is acknowledged. Adding a message costs older consoles
nothing.

Protocol 10 added it.

## Friends

```
C -> S  0x30 AskFriends      [16] token, u32 known, u8 from
S -> C  0x31 Friends         u32 state, u8 total, u8 from, u8 count, [FriendInfo; count]
S -> C  0x32 FriendsSame     u32 state
C -> S  0x33 AddFriend       [16] token, string name
C -> S  0x34 RemoveFriend    [16] token, string handle
S -> C  0x35 FriendStanding  string handle, string name, u8 standing

FriendInfo   string handle, string name, u8 standing, u8 activity, string port, string version
standing     0 none, 1 friends, 2 they asked, 3 you asked
activity     0 offline, 1 online, 2 singleplayer, 3 multiplayer
```

**One question answers everything a friends screen shows**: who, the requests
waiting either way, who is online and what they play. `state` stands for the
whole list as it is now. A console sends the last one it was given as `known`,
and while nothing has changed the answer is nine bytes. Ask every 10-15 s while
the screen is open, and every minute or so for a notification.

- Rows come by username, as many as fit. For the rest, ask with `known` 0 and
  `from` where the last answer ended, until there are `total`. **Parts with
  different `state`s are of different lists**: start over.
- `AddFriend` asks, **and accepts when they have already asked**. `name` is a
  username, or a display name only one player has. `RemoveFriend` ends a
  friendship, declines a request or takes one back. Both can be sent again.
- `port` and `version` are empty while somebody is offline, and `version` for a
  build that does not say.
- **A row that is not a friend is always offline**, or asking somebody would be a
  way to watch them.
- **Only accounts have friends.** A console on none gets an `Error`.
- A console that asks too often (30 at once, then one a second) gets no answer.
- At most 100 friends, 50 requests sent and 100 waiting.

Protocol 10 added all of it. See [identity.md](identity.md#friends).

## Being seen, and going

```
C -> S  0x16 Goodbye         [16] token
C -> S  0x17 SetStatus       [16] token, bool shown
S -> C  0x18 StatusSet       bool shown
```

**`Goodbye` ends a login at once**: its playtime is written, the session it hosts
closes, its place as a guest is given back, and its friends see it offline. Without
it all of that waits for 60 s of silence. It is sent once and **never answered**; a
lost one costs that minute and nothing else.

**`SetStatus` with `shown` 0 makes a player offline to everybody else**, on this
console, in the menus and in any world. Everything still works and the hours still
count, and the player's own profile page still says what they are doing.

- **Every login starts shown.** A console that hides says so right after each
  `AuthOk`, before anything else, and sends it again until `StatusSet` comes. A
  friend who looks in between sees them for that round trip.
- It is about friends. A session that is not `locked` is in the public list under
  its host's name, so a port whose player hides should lock it.
- On another console of the same account they are seen as that one says.

A server from before protocol 11 answers both with an `Error` that begins "unknown
message". Protocol 11 added them, and a console may send them whatever its `Hello`
says it speaks.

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
S -> C  0x2E PunchNowGuest   PunchNow's fields, then
                             [16] console, opt<[16] account, [[16] console]>
C -> S  0x28 PunchResult     [16] token, u64 id, bool connected
S -> C  0x29 RelayAllocated  u64 id, addr relay, [16] token
```

**`CloseSession` is for guests too**: a host closes its world with it and a guest
gives its place back. So does joining another world, or a login that times out.

`PunchResult` counts only from the host and from the guest that was introduced.
A host does not say which guest it means, so while two are trying at once its
word is not used and each guest's own is.

`PunchNow` goes to **both** consoles from one `JoinRequest`, with the same
`punch_token`. See [nat-traversal.md](nat-traversal.md).

**A host at protocol 7 or later gets `PunchNowGuest` instead**: the same introduction, and
whose save the guest plays in its world. `console` is the guest's own save id;
when it is on an account, the account's save id follows with those of every
console on it (at most 16). They are random and mean nothing but "the same
player as last time" -- see [identity.md](identity.md#save-ids). It is an id of
its own so that the id alone decides the layout, and it is one message rather
than two so that an introduction cannot arrive without it. Which save a host
then hands the guest is the host's business: AlphaCore's
`core/net/guest_saves.hpp`.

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

**Joining and hosting are limited**: 20 `JoinRequest`s and 20 `HostSession`s from
one login at once, then one of each every 2 s. Past that there is no answer, as if
the datagram was lost, and the console's resend gets one. Join codes that lead
nowhere are counted by address: 30, then one every 5 s, and until then every code
from there is refused with an `Error`, right ones included.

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
