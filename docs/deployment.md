# Running it on Arch

## Build

```sh
cargo build --release
```

One static-ish binary at `target/release/alphacomputer`. SQLite is bundled
(`rusqlite/bundled`), so there is no system libsqlite3 to match.

## Package

```sh
cd packaging && makepkg -si
```

The `PKGBUILD` builds from the local tree, installs the binary to
`/usr/bin/alphacomputer`, the unit to `/usr/lib/systemd/system/`, and a default
config to `/etc/alphacomputer/alphacomputer.toml`.

## Configure

`/etc/alphacomputer/alphacomputer.toml`:

```toml
rendezvous_addr = "0.0.0.0:7717"
relay_addr      = "0.0.0.0:7718"
web_addr        = "127.0.0.1:8080"
database        = "/var/lib/alphacomputer/alphacomputer.db"
max_sessions    = 512
max_logins_per_address = 32
max_relays      = 64
max_relays_per_address = 4
max_relay_bytes_per_second = 1048576
relay_enabled   = true

transfer_addr   = "0.0.0.0:7719"
transfer_dir    = "/var/lib/alphacomputer/transfers"

# REQUIRED if relay_enabled. Consoles are told to send relay traffic here, so it
# must be the address they can actually reach — not the bind address.
relay_public_addr = "203.0.113.10:7718"
```

**An unknown key is a hard error**, so a typo stops the server rather than being
silently ignored.

**The per-address limits need to see real addresses.** `max_logins_per_address`,
`max_relays_per_address`,
`max_transfers_per_address` and `max_downloads_per_address` count what the
sockets say, so behind something that rewrites sources -- Docker's userland
proxy, a NAT that masquerades inbound traffic -- every player is one address and
these have to be raised. **Do not run it like that with desktop players**: wrong
passwords are counted by address too, and one person's would be everybody's.

If `relay_enabled` is true and `relay_public_addr` is unset, the server warns at
startup and every fallback fails — consoles behind carrier-grade NAT will not
connect at all.

## Run

```sh
sudo systemctl enable --now alphacomputer
journalctl -u alphacomputer -f
```

`RUST_LOG=alphacomputer=debug` for per-connection detail.

## Ports

**You open these once, on the server.** That is the entire point: the players
open nothing.

| Port | Protocol | Purpose |
|---|---|---|
| 7717 | UDP | control plane — must be reachable from the internet |
| 7718 | UDP | relay — must be reachable from the internet |
| 7719 | TCP | world sharing — must be reachable from the internet |
| 8080 | TCP | website — bind to localhost and reverse-proxy |

```sh
# nftables
nft add rule inet filter input 'udp dport { 7717, 7718 } accept'
nft add rule inet filter input 'tcp dport 7719 accept'
```

## TLS and the website

**Do not put the transfer port behind the proxy.** It is not HTTP, and the
console speaks it directly.

**Consoles are told the transfer port, not the address.** `AuthOk` carries the
port `transfer_addr` bound, and the console connects to it on the host it logged
in to. So a NAT in front of the server must forward that same port number; a
mapping that changes the number leaves consoles connecting to the wrong one.

The site binds to `127.0.0.1` by default and expects a reverse proxy. The session
cookie is `HttpOnly; SameSite=Lax` but **not `Secure`**, so that a LAN deployment
over plain HTTP works; add `Secure` at the proxy if you terminate TLS. With nginx:

```nginx
location / {
    proxy_pass http://127.0.0.1:8080;
    proxy_set_header Host $host;
    proxy_cookie_flags ac_session secure;
}
```

**`Host` has to be passed on**, as above: a form's `Origin` is checked against it.

Nothing here limits how fast one address may sign in, register or guess link
codes, and behind a proxy the server cannot tell addresses apart. On a public
server do it in nginx:

```nginx
# in http {}
limit_req_zone $binary_remote_addr zone=ac_forms:10m rate=10r/m;
limit_conn_zone $binary_remote_addr zone=ac_waiting:10m;

# in server {}, with the proxy_* lines above
location ~ ^/(login|register|settings/(link|password)) {
    limit_req zone=ac_forms burst=10 nodelay;
    limit_conn ac_waiting 2;
    ...
}
```

`limit_conn` is what keeps one address from taking the website's whole line for
password checks, which is 32 long. The control port keeps to one each by itself.
Both zones count single IPv6 addresses, of which one subscriber has plenty.

## The unit's hardening

`alphacomputer.service` runs as a dynamic user with `ProtectSystem=strict`,
`PrivateTmp`, `NoNewPrivileges`, a restricted address family set and a writable
`StateDirectory` for the database. It needs no privileged port and no capability.

## Schema changes

The database file carries its version in SQLite's `user_version`. On startup the
server applies every migration above that number, each in its own transaction,
and stamps the new version. **Upgrading the binary is enough; there is no
migration command to remember.**

A file written before versioning existed (anything created between this
repository's first two commits) is detected and adopted automatically — the
missing columns are added and the file is stamped. That path logs
`adopted a database that predates schema versioning`. Accounts in such a file
predate passwords and cannot sign in until an operator sets a hash for them; they
are not open, because an empty hash never verifies.

**Before upgrading past version 8**, see whether anybody used the key a `pc`
identity could once be given (migration 9 clears them, and the evidence with
them):

```sh
sqlite3 alphacomputer.db "SELECT platform_id, account_id, datetime(claimed_at, 'unixepoch'),
  datetime(last_seen, 'unixepoch') FROM identity WHERE platform = 'pc' AND public_key IS NOT NULL"
```

**Migration 12 deletes every email address** and rewrites the file so none is left
in its free space. Backups made before it still hold them: delete those once the
upgrade has settled.

**Migration 13 signs every browser out once**: sessions are stored as hashes from
then on, and the old ones cannot be converted. Backups made before it hold cookies
that work on a server restored from them.

**Never edit a migration that has shipped.** Add another. `CREATE TABLE IF NOT
EXISTS` is not a migration and will silently skip a table that already exists.

## Shared worlds

Kept as files in `transfer_dir` while they are shared, deleted when their owner
goes offline, and **cleared at startup** — only files this server names
(`<32 hex>.acwt`), so pointing it at the wrong directory does not cost anything
else. They are never backed up and need not be. The disk they can take is at
most `max_transfers × max_transfer_bytes`, 8 GiB by default. Set
`transfer_enabled = false` to turn sharing off and leave the port closed.

## Backups

One SQLite file. `sqlite3 alphacomputer.db ".backup out.db"` while running — do
not copy the file directly, WAL mode makes that unsafe.

Losing it loses every TOFU binding, which means every identity becomes claimable
again, and the key desktop builds know this server by, so they refuse it. **It is
the one piece of state worth backing up**, and a copy has that key in it: keep it
as private as the server.

## Capacity

Control traffic is one small datagram per console per 10 s. The relay is the only
part that scales with players: budget for `max_relays` concurrent pairs at
whatever the port's bitrate turns out to be. Watch the direct-connection
percentage on the front page — if it drops, relay load rises with it.

World sharing is the other thing that moves real bytes: every download is the
whole world again. `max_downloads_per_transfer` is its dial.
