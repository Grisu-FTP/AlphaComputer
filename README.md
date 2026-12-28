# AlphaComputer

A small Linux server that introduces consoles to each other, so that nobody has
to forward a port.

It is built for the Minecraft ports in this account — today
[3DAlpha](https://github.com/Grisu-FTP/3DAlpha), a Minecraft Alpha 1.1.2 client
for the 3DS, with **AlphaU** on the Wii U and **AlphaSwitch** on the Switch next. All log in here, all appear in
one directory, and a player who links both plays under one name.

**It does not simulate a world.** No chunk, block or entity is ever parsed here.
Consoles run the game; this process tells them where to find each other, holds a
directory of open sessions, forwards bytes for the pairs that cannot be
introduced any other way, and keeps a shared world for as long as its owner is
online without ever opening it. That is the whole job.

## What it does

| | |
|---|---|
| **Rendezvous** | Reports each console's public address and introduces two of them at the same instant, so their NATs open for each other. |
| **Directory** | Open sessions, browsable, with a six-character join code. |
| **Relay** | For connections a hole punch cannot make — symmetric and carrier-grade NAT. Bounded, blind, and a last resort. |
| **World sharing** | One console uploads a compressed world and gets a code; others download it with the code, even mid-upload. Deleted when the owner goes offline. Blind, like the relay. |
| **Identity** | One player across platforms, with cross-play collisions made structurally impossible. |
| **Playtime** | Counted by the server from its own clock while a console says it is in a world. Per console, per platform, and per player. |
| **Friends** | Between accounts. Who is online, in which kind of world, on which port and version — for friends only. |
| **Versions** | Consoles on different versions of the game are not introduced to each other. |
| **Website** | Stats, player pages, friends, and the account settings where several consoles become one player. |

## The identity model in one screen

**A friend code is an identifier, not a credential.** This was checked, not
assumed: `FRD_PrincipalIdToFriendCode` and `FRD_FriendCodeToPrincipalId` are a
pure reversible pair, so anyone can mint a valid-looking friend code for any
principal ID; and `PS_SignRsaSha256` signs with a key the *caller* supplies, so
it attests to nothing. On a modded console there is no attestation to be had.

So identity is **staked, not proved**:

```
first contact   claim 3ds:000123456789 + ed25519 key   ->  bound, owned
every login     sign a server nonce                    ->  verified
another key                                            ->  takes it over, unlinked
```

Collisions are prevented by namespacing rather than by hoping:

```
3ds:000123456789   ≠   wiiu:0123456789        same principal ID, different players
Steve#A1B2         ≠   Steve#C3D4             same name, different consoles
```

The namespaces do not even have the same shape, and that was checked rather than
assumed. wut exposes `nn::act::GetPrincipalId()` (a `uint32_t`) and **no
friend-code conversion at all**, because a Wii U shows people an NNID string.
So a `wiiu:` id is the bare principal ID — which loses nothing, as the 3DS's
check byte never proved anything either.

**A `wiiu:` id is one user, not one console.** The Wii U has several user slots
(`GetNumOfAccounts`, and an `Ex(..., SlotNo)` twin on nearly every getter), so
two people sharing one can each link it to their own account and keep their own
hours. A slot with no NNID has no principal ID to take — `IsNetworkAccountEx`
reports that, and NNIDs cannot be created any more — so it gets a second,
device-scoped shape instead: `wiiu:u-<32 hex>`. The two cannot collide, because
`u` is not a digit.

**A `switch:` id is one user on one console.** libnx gives a title no friend
code, so AlphaSwitch sends `switch:u-<32 hex>`, a hash of the local account; the
same Nintendo account on two Switches is two identities, joined by linking. A
12-digit friend-code shape is reserved for the day a title can read one.
AlphaSwitch² on the Switch 2 is the same namespace, and the login's **port**
says which of the two builds -- and so which console -- it was.

**Anything unlisted is `other`.** A console with no namespace logs in as
`other:u-<32 hex>`, and a build the server has not been told about -- under any
namespace -- is filed under the port `other`, so neither is locked out.

Display names follow one rule: **the friend-list name until you link the console
to an account, the account name afterwards, everywhere at once.**

**The residual risk: anyone who knows a console's friend code can take its
identity over with a key of their own**, at any time, and the owner can take it
back the same way. That is deliberate, because a console that lost its key has
nothing else to show. What they get is the bare console, with its hours and the
saves it left in other people's worlds: the link to an account is cut, so never
the account, its name or its friends. The argument is in [docs/identity.md](docs/identity.md).

## Getting in, as a player

1. **Register** on the website — username and password.
2. On the console: **Multiplayer → Internet → Link this console**. It shows eight
   characters.
3. Type them into **Settings → Link a console**.

On the console that is **Options → Profile**, which also has the server address
and the button that takes the console back off the account again.

That console now plays under your account's name, as does every other one you
link. The code lasts ten minutes and works once.

You do not need an account to play at all — a console works on its own under its
friend-list name. An account is what makes several consoles one player.

Passwords are Argon2id, and there are **no strength rules** — pick what you
like, including something short. Login spends the same time whether or not the
username exists, and says the same thing when either half is wrong, so the form
is not a username oracle. The trade that comes with that is written down in
[docs/identity.md](docs/identity.md).

## Build and run

```sh
cargo build --release
./target/release/alphacomputer alphacomputer.toml
```

Arch packaging is in [`packaging/`](packaging) — `cd packaging && makepkg -si`
installs the binary, a hardened systemd unit and a default config. Full
instructions in [docs/deployment.md](docs/deployment.md).

You open **two UDP ports and one TCP port on this server, once**. Players open
nothing. That is the trade.

## Layout

```
src/identity/   platform ids, TOFU auth, passwords, accounts and linking
src/wire/       the console protocol: bounds-checked codec and message set
src/rendezvous/ the control plane and the punch coordinator
src/relay/      the blind forwarder and its budgets
src/directory/  open sessions and join codes
src/transfer/   world sharing: the TCP port, the store, the framing
src/web/        link codes, pages, routes
src/friends.rs  friends, requests, finding a player
src/db.rs       SQLite, one file
```

## Hours played

A console sends "I am still playing" every 5–10 seconds while the player is in a
world. **It never says how long**, and the server credits the seconds since that
console's previous ping from its own clock, capped at thirty. So sending the
ping a thousand times in one instant is worth exactly what sending it once was,
which is why there is no throttle on it — there is nothing to throttle for.

The front page totals it, and breaks it down by console and **port** -- one
namespace can have several builds (a Switch runs AlphaSwitch, a Switch 2
AlphaSwitch²), and each is its own row. A profile lists its consoles, each of
which opens to its hours on every port, and **"Plays on"**: every console that
player has ever played on, with the hours on each — including one they have since unlinked, which is marked as unlinked and
**keeps counting toward the total**. Taking an old console off your account is
not un-playing its hours, and the total has to add up to the list above it.

While a console is in a world, its player's profile also says so under **"Playing
now"**, with whoever is playing beside them in split screen. Those names are kept
in memory for as long as they play; only the player who is logged in gets hours.

## Friends

A player's page is at `/player/<username>`, and their display name leads there
too. From it you can ask them to be friends; **Friends** lists yours, who is
playing what, and the requests waiting. Only friends see that you are online.

A **singleplayer** world can report that it is being played as well. That is
optional, counts the hours, and says nothing about the world.

The server's half of this is done and tested. The ports have the other half, which
has not been seen on a console yet.

## Documentation

- [docs/identity.md](docs/identity.md) — why the friend code cannot be verified,
  what is done instead, and the residual risk
- [docs/nat-traversal.md](docs/nat-traversal.md) — the three tiers and how the
  choice between them is made
- [docs/protocol.md](docs/protocol.md) — the wire format
- [docs/transfer.md](docs/transfer.md) — world sharing: its port, its format,
  when a world is deleted
- [docs/deployment.md](docs/deployment.md) — Arch, systemd, ports, backups

## State

**316 tests pass. Nothing has run against a real console.** Every claim here about
the 3DS and the Wii U is read off devkitPro headers on the development machine
(libctru and wut) and cited where it is made. The client half is 3DAlpha's, and
has run against this server from that repository's host harness -- sessions, the
relay and world sharing -- but not yet from a console. The other ports share that
client through AlphaCore, and are checked against the same wire vectors.

The number worth watching once one does is the direct-connection percentage on the
front page. If it is high, the punch strategy works and the relay is nearly free.
If it is low, the relay is quietly paying for everything.

## Licence

AlphaComputer is free software under the **GNU General Public License, version 3
or later** — see [LICENSE](LICENSE).
