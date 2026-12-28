# World sharing

One console uploads a compressed world and gets a code. Any number of consoles
download it with that code, **at the same time and while it is still
uploading**. When the uploader's login ends, the world is deleted.

**The server never opens the world.** It stores bytes and sends them back out.
It does not decompress, parse or validate what it holds, and nothing should
make it — the receiving console checks a world the way it already checks one
that arrived over local wireless (`world::safeRelativePath`, the size limits in
`core/world/world_transfer.hpp`, the staging directory). What the compression
is, is the consoles' decision.

## The console's half

3DAlpha's `core/net/world_share` is the client, and decides what the blob is: a
zlib stream of a small header and every file of the world, each a path, a size
and its bytes (the format is written down in that header). The receiving console
checks every path and size before it writes, into the same staging directory a
copy over local wireless uses. `./build-host/3dalpha --online <server> export
<world dir>` and `... import <code> <saves dir> <name>` drive it against this
server; the console reaches it through World Settings -> Export and the world
list's Import row, answering Internet.

## Why a separate port

The control protocol is one datagram per message, under 1200 bytes, with no
delivery guarantee. A world is megabytes and has to arrive whole and in order,
which is what TCP is for. The console already has a portable TCP socket
(`core/net/tcp_socket` in 3DAlpha).

**The transfer port has its own version**, `TRANSFER_PROTOCOL`, so changing it
does not refuse consoles at `Hello` that never share a world.

## Finding it

**`AuthOk` says where it is**: `transfer_port`, added in `wire::PROTOCOL` 3. The
console connects to that port on the host it logged in to, so an operator can
move `transfer_addr` without a console build knowing, and a server with
`transfer_enabled = false` answers 0 -- the console says "this server does not
share worlds" instead of timing out on a closed port. The port advertised is
the one the listener actually bound, and it is advertised only once it is bound.

That was the one control-port change sharing needed, and it is why protocol 3
exists: before it, a console could only guess `7719`.

## Authentication

**The login token from the control port.** A console logs in over UDP exactly as
it always does; the 16-byte token in `AuthOk` is its credential here too. Both
uploading and downloading need one. The console must **keep sending keepalives
on the control port while it shares** — the share lives as long as the login.

## Wire format

TCP, port 7719 by default. Big-endian. A connection opens with

```
"ACWT"  u16 version
```

and is frames from then on:

```
u8 kind   u32 len   [len] payload          len <= 65536
```

Strings, `u64`s and the token use the control port's encoding (`string` is a
`u16` length then UTF-8).

```
C -> S  0x01 Upload    [16] token, string world_name (<= 32 bytes)
C -> S  0x02 Download  [16] token, string code
C -> S  0x03 Stop      [16] token
        0x10 Data      raw bytes               both directions
        0x11 End       u64 total               both directions
S -> C  0x81 Code      string code
S -> C  0x82 Stored    u64 total
S -> C  0x83 Found     string world_name
S -> C  0x84 Stopped
S -> C  0xFF Error     string reason
```

The first frame is `Upload`, `Download` or `Stop`; each connection does one of
them and is closed afterwards.

### Uploading

```
console                               server
-- ACWT 0001, Upload(token, name) -->
                                      <-- Code("K7QX2M")      show this now
-- Data ... Data (<= 64 KiB each) -->
-- End(total) ---------------------->
                                      <-- Stored(total)
```

`Code` is sent **before the first byte is accepted**, so the console can show it
while it is still compressing. `End`'s total must equal the bytes sent. After
`Stored` the console may close the connection; the world stays shared.

A second `Upload` from the same console ends its first share.

### Downloading

```
-- ACWT 0001, Download(token, code) ->
                                      <-- Found(name)
                                      <-- Data ... Data (<= 16 KiB each)
                                      <-- End(total)
```

A download that starts while the upload is still arriving is sent what has
arrived and then waits for more. `End` comes once the upload is complete and
every byte has been sent; its total is the number of bytes in the `Data` frames.
**An `Error` can arrive in place of any frame**, and means the rest is not
coming.

Codes are six characters from the join-code alphabet
(`ABCDEFGHJKLMNPQRSTVWXYZ23456789`), case-insensitive and separator-blind. They
are a separate namespace from join codes.

### Stopping

```
-- ACWT 0001, Stop(token) ---------->
                                      <-- Stopped
```

Ends whatever this login is sharing. Idempotent.

## When a share ends

| Cause | What happens |
|---|---|
| The uploader's login ends (no keepalive for 60 s, or it logged in again), and no download is running or the upload was unfinished | Deleted on the next sweep, within 5 s. |
| The uploader's login ends **while a download of the finished world is running** | Kept; see below. |
| Nobody has downloaded the finished world for 15 minutes | Deleted on the next sweep; see below. |
| `Stop` | Deleted immediately. |
| A second `Upload` from the same console | The first is deleted. |
| The upload drops, stalls for 30 s, brings less than 1 MiB in 2 minutes, overruns `max_transfer_bytes`, or ends short | Deleted; downloads in progress get an `Error`. |
| The server restarts | Everything is deleted. Nothing here is persisted. |

### Nobody downloads it

A finished world is given up after `max_transfer_idle_minutes` (15) of no use to
anybody, **with its owner still online**. The time starts when the upload is
finished and again whenever a download is; one that is running holds it off only
while the downloads take 1 MiB per 2 minutes together. It is a time and not a
number of bytes because worlds are small: one of 2 MB, downloaded by the one
friend it was for, would fail any floor. An upload still arriving is not idle.

**The uploading console is not told.** Its connection ended with `Stored`, so it
goes on showing a code that no longer works, and whoever types it is told that
no world is being shared with it.

### The host may leave

A finished world whose uploader has gone **stays up while someone is
downloading it, and new consoles may still join**. It ends on the next sweep
once no download is running, or once the downloads fall below a floor:
**1 MiB per 2 minutes, measured over the last 10 minutes** (all downloads of the
world together). The floor is prorated while the share has lingered for less
than 10 minutes and is not enforced in the first 2, so a download already under
way when the host left is not judged on time it did not have. Without a floor,
one console reading a byte a minute would hold a file and a slot for ever.

An upload that is not finished does not linger -- nobody is left to finish it.
`Stop` is the host saying they are done and still deletes at once. A new
`Upload` from the same console still ends its old share, lingering or not.

**A download that already started on a complete world may finish** after the
share ends. It holds the file open; new downloads are refused. So a guest near
the end of a world is not cut off because the host closed their 3DS. **The file is
on the disk until then**, so it still counts against `max_transfers` and, for the
address it was uploaded from, `max_transfers_per_address`.

## Limits

| Config | Default | |
|---|---|---|
| `max_transfers` | 32 | worlds shared at once; with the next, the disk budget |
| `max_transfer_bytes` | 256 MiB | the largest compressed world |
| `max_downloads_per_transfer` | 8 | concurrent downloads of one world |
| `max_transfers_per_address` | 4 | worlds shared at once from one address |
| `max_downloads_per_address` | 8 | downloads running at once from one address, of any worlds |
| `max_transfer_idle_minutes` | 15 | a finished world nobody downloads is given up; 0 for never |

An IPv6 address is counted by its /56, which is what one subscriber may have.

**Connections are counted apart until they have shown a login**: 256 of them, 8
from one address, 10 s each for the whole request. A socket costs nothing to open,
so ones that say nothing must not use up the room of ones that have logged in.
**When the 256 are full a new one takes the place of an old one**, from whichever
address holds the most: a console says what it wants at once, so what has waited
is not one.
Those get `max_transfers × (max_downloads_per_transfer + 1)`. A download whose
console stops reading for 30 s is dropped, and so is one that takes less than 1 MiB
in 2 minutes of being sent to; waiting for a slow upload does not count.

**An upload must bring 1 MiB every 2 minutes** (some 9 KB/s) or it is ended, so a
byte now and then does not hold a share. A world that is all here within the first
2 minutes is never held to it.

## What is not defended

- **Codes are unlisted, not secret**, the same as a locked session's join code.
  31⁶ is about 887 million, and wrong ones are counted by address: 30, then one
  every 5 s, and until then every code from there is refused. Anyone logged in who
  guesses a live code still gets that world.
- **Shares can still be held by enough addresses.** Downloading a world keeps it
  up, and nothing says whose download it is, so `max_transfers /
  max_transfers_per_address` addresses -- 8 by default -- can hold every share by
  fetching their own every few minutes.
- **It is file hosting for anyone with a login**, and a login is a fresh key
  pair away. The bounds are the size cap, one share per console, four per
  address, and the share ending with the login. There is no content check, and there cannot be one
  without opening the file, which this server does not do.
- **Nothing is encrypted.** The token and the world cross the network in the
  clear, like the rest of the console protocol.

## Stats

Each completed download adds one to the uploader's `worlds_sent`, which the
front page sums as **Worlds transferred**. A download that ends in an `Error` is
not counted.
