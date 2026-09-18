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
max_relays      = 64
relay_enabled   = true

# REQUIRED if relay_enabled. Consoles are told to send relay traffic here, so it
# must be the address they can actually reach — not the bind address.
relay_public_addr = "203.0.113.10:7718"
```

**An unknown key is a hard error**, so a typo stops the server rather than being
silently ignored.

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
| 8080 | TCP | website — bind to localhost and reverse-proxy |

```sh
# nftables
nft add rule inet filter input udp dport {7717, 7718} accept
```

## TLS and the website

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

**Never edit a migration that has shipped.** Add another. `CREATE TABLE IF NOT
EXISTS` is not a migration and will silently skip a table that already exists.

## Backups

One SQLite file. `sqlite3 alphacomputer.db ".backup out.db"` while running — do
not copy the file directly, WAL mode makes that unsafe.

Losing it loses every TOFU binding, which means every identity becomes claimable
again. **It is the one piece of state worth backing up.**

## Capacity

Control traffic is one small datagram per console per 10 s. The relay is the only
part that scales with players: budget for `max_relays` concurrent pairs at
whatever the port's bitrate turns out to be. Watch the direct-connection
percentage on the front page — if it drops, relay load rises with it.
