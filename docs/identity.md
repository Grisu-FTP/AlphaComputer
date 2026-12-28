# Identity, and why the friend code is not a credential

The question this document answers: *is there a way to verify a friend code on a
modded 3DS so that nobody can pretend to be someone else?*

**No. Not cryptographically, and not by any route the console exposes.** What
follows is why, what is done instead, and exactly what residual risk remains.

## What the console can and cannot prove

Three things were checked against the devkitPro headers on this machine rather
than assumed:

| Fact | Where | Consequence |
|---|---|---|
| `FRD_PrincipalIdToFriendCode` and `FRD_FriendCodeToPrincipalId` are a pure, reversible pair | `libctru/include/3ds/services/frd.h` | A friend code is a 32-bit principal ID plus a check byte. Anyone can compute a valid one for any ID. |
| `PS_SignRsaSha256(hash, ctx, sig)` takes a **caller-supplied** `psRSAContext` | `libctru/include/3ds/services/ps.h` | It signs with a key you hand it. It is not a sealed hardware oracle and attests to nothing. |
| `PS_GetLocalFriendCodeSeed` and `PS_GetDeviceId` return console-unique **values** | same | Readable secrets, not signing oracles. LFCS is derivable by seedminer and is static once leaked. |

Add the decisive one: **the homebrew is ours and the console is modded.** Whatever
check we write, the person running it can patch out. A value a program reports
about itself is a claim, never a proof.

The check byte *is* reproduced, in `friend_code_checksum` —
`sha1(principal_id_le)[0] >> 1`. It rejects typos and line noise at the door. It
does not reject a liar and is documented as not doing so.

## What is done instead: trust on first use

Identity is not proved, it is **staked**.

```
first contact     claim 3ds:000123456789 + ed25519 public key  ->  bound, owned
every login       server: 32-byte nonce
                  console: sign(domain || identity || nonce)   ->  verified
another key, signing the same way                              ->  takes the identity
                                                                   over, off its account
```

The signature is unforgeable without the private key, which never leaves the SD
card. **What it protects is the account, not the identity**: nobody can log in as
a linked console and stay linked without its key, but a new key can take the bare
identity over, for the reasons in the next section.

Two details that are load-bearing:

- **The identity is inside the signed payload** (`Challenge::signing_payload`).
  Without it, an answer collected for one identity could be presented as the
  answer for another that shares a key.
- **Domain separation** (`AUTH_DOMAIN = b"alphacomputer/auth/v1\0"`). This key
  will later sign other things; a signature gathered for one purpose must not be
  replayable as another.

## The residual risk, stated plainly

**Anyone who knows a friend code can take that identity**, whether or not its
owner has ever connected. It is the entire cost of having no attestation, and it
is worth naming rather than papering over:

- It requires knowing the target's friend code, and nothing else.
- It is detectable: every rebind is logged at `warn`, the console that lost the
  identity finds its login gone, and the fingerprint on the website changes.
- Recovery is **by the console itself, with no ownership proof.** A console
  that lost its key (a reinstalled system, a wiped SD card) logs in with a new
  one; the new key signs the nonce, replaces the old (`Db::rebind_key`), every
  login the old key had is superseded, and the console is told `first_claim`
  so it shows the new fingerprint. Hours and stats stay -- they belong to the
  identity, not the key.
- **This is deliberate, and the cost is stated plainly.** Anyone who knows a
  friend code can take that identity at any time, and its owner takes it back
  the same way. The alternative -- a rule the real owner must satisfy -- lets a
  troll squat consoles their owners cannot recover, which is worse than a tug
  of war over a label that holds nothing but hours.
- **A rebind cuts the account link.** A new key proves nothing about the
  account behind the old one, so the taker gets the bare console, never the
  account's name or session. The account is untouched and keeps the hours it
  had counted. An unlink on the website or `ClientMsg::Unlink` is therefore
  no longer needed to recover a console; it just ends the link.

The key fingerprint is shown on the console on first claim and on the website, so
a player has something to compare if an identity is ever disputed.

## Namespacing: why cross-play cannot collide

The primary key is `(platform, platform_id)`, never the number alone.

```
3ds:000123456789    and    wiiu:0123456789    are two different players
```

`Platform::ALL` enumerates the namespaces so a migration cannot miss one, and
`the_same_principal_on_two_consoles_is_two_players` is a test rather than a
comment.

### What a Switch identity actually is

The first draft of this namespace was the profile's friend code. **That is not
possible**, and the AlphaSwitch port found out by checking libnx's `acc.h`,
`friends.h` and `friends_la.h`: no call returns the friend code or the network
service account id it derives from (the id appears only as an *input* to
applets). `FriendsUserSetting.friend_code` is declared, but a title is not
given the service that fills it. What a title can read is the local
`AccountUid`: 128 bits, one per user per console.

So `switch:` takes two shapes, told apart by the first character:

```
switch:u-3f9a1c0e8b7d4a2f6c5e0d1b7a8f2e40   SHA-512("AlphaSwitch switch user id v1" || AccountUid)[0:16]
switch:123456789012                         reserved: a friend code, never sent yet
```

- The derivation is AlphaSwitch's (spec: its `docs/switch-identity.md`). This
  server validates the shape -- lowercase hex, exactly 32 -- and cannot check
  where the bytes came from, as with `wiiu:u-`.
- **One user on one console.** `AccountUid` is per console, so the same
  Nintendo account on two Switches is two identities, and two profiles on one
  Switch are two more. Linking them to one account is the supported route.
- The friend-code shape is accepted now so the port need not wait on a server
  release if a title ever can read one. It has **no checksum** (none is
  documented), and since `friend_code_next_issuable_time` shows a user can
  have it reissued, it would be a label that changes under a player, never a
  key.
- Same bytes under `switch:` and `wiiu:`, or the same digits under `switch:`
  and `3ds:`, are different players.

### What a Wii U identity actually is

**Not a friend code.** Checked against wut on this machine rather than assumed,
the same way the 3DS facts above were:

| Fact | Where | Consequence |
|---|---|---|
| `nn::act::PrincipalId` is a `uint32_t`, returned by `nn::act::GetPrincipalId()` | `wut/include/nn/act/client_cpp.h` | The Wii U has the same 32-bit principal ID space the 3DS does. |
| `nn::fp` keys its whole friends API on `nn::act::PrincipalId` — `GetFriendList`, `GetFriendMii`, `GetMyPrincipalId` | `wut/include/nn/fp/fp_cpp.h` | The principal ID is the stable handle a Wii U port would use, exactly as the 3DS uses its own. |
| **Nothing in wut converts a principal ID to a friend code.** What the Wii U shows a person is an NNID string — `nn::act::GetAccountId`, `AccountIdSize = 17` | `client_cpp.h` | There is no twelve-digit code to reproduce and no check byte to verify. |
| `nn::act::GetMiiName(int16_t[MiiNameSize])`, `MiiNameSize = 11` | `client_cpp.h` | The Mii name is the `platform_name` — the same fallback display name a 3DS reports. |

So a `wiiu:` id is the principal ID printed as ten decimal digits, the width of
`u32::MAX`. **Nothing is lost by having no checksum**: the 3DS check byte was
only ever a typo guard, and it is documented above as proving nothing. Identity
on the Wii U is staked exactly as it is on the 3DS — an Ed25519 key bound on
first claim, verified against a nonce on every login.

Two things this buys, both tested:

- A 3DS and a Wii U carrying **the same principal ID** each claim their own row
  and neither is refused (`a_wii_u_and_a_3ds_with_one_principal_id_are_two_players`).
- A 3DS friend code handed to the `wiiu:` namespace is refused on width rather
  than silently truncated into a principal ID, which would have put two consoles
  on one row (`a_friend_code_is_not_a_wii_u_identity`).

The NNID string is deliberately *not* the identity. It is what a person reads,
it is not what `nn::fp` is keyed on, and the friend-list name slot this server
already has is where a name belongs.

### A Wii U identity is a user, not a console

The API says so itself. Nearly every `nn::act` getter has an
`Ex(..., SlotNo slot)` twin — `GetPrincipalIdEx`, `GetMiiNameEx`,
`GetAccountIdEx`, `GetPersistentIdEx` — beside `GetNumOfAccounts()`,
`IsSlotOccupied(slot)` and `GetSlotNo()`. These things belong to a person.

This is the **same grain as the 3DS**, which just cannot hold more than one
user: a 3DS friend code wraps its NNID's principal ID, so on both platforms the
number identifies the player.

One identity per console would break three things, and the first is fatal:

- **A console belongs to at most one account.** Two people sharing a Wii U
  would mean only the first could ever link it — the second is locked out with
  no route back. `several_users_on_one_wii_u_are_several_players` is the test.
- Their hours would pool into one number, and "Plays on" would list a household
  rather than a player.
- There would be no right name to show, since `GetMiiNameEx(..., slot)` is per
  user.

### The slot with no NNID

`nn::act::IsNetworkAccount()` and `IsNetworkAccountEx(slot)` exist because **an
occupied slot need not have an NNID**, and then there is no principal ID to
read. This is not an edge case going forward: NNIDs cannot be created any more,
so a Wii U user account made today has none. Requiring one would lock out most
new players of a port being written now.

So `wiiu:` takes two shapes:

```
wiiu:0123456789                          the slot's nn::act::PrincipalId
wiiu:u-3f9a1c0e8b7d4a2f6c5e0d1b7a8f2e40  a slot with no NNID to take one from
```

**They cannot collide.** A principal ID is decimal digits; the other always
begins `u-`, and `u` is not a digit. One namespace covers both, and the
distinction is structural rather than something a lookup has to remember.

The principal ID is preferred wherever there is one: it is what `nn::fp` is
keyed on, and it follows the person through a system transfer to another Wii U.
The device-scoped form does not — it is tied to the console it was minted on.

**This server validates the shape and does not mint the bytes.** The derivation
is AlphaU's; what it must satisfy is what every identity here must: stable for a
given user on a given console, so a reinstall comes back to the same row, and
never equal to another user's. `nn::act::GetDeviceHash` (8 bytes, per console)
hashed with `GetPersistentIdEx(slot)` (per user, and present whether or not
there is an NNID) is the obvious source.

A player who later links an NNID becomes a *different* identity, with a
different key and different hours. That is stated rather than worked around: the
server has no way to know the two were the same person, and guessing would mean
letting one identity claim another's history. Linking both to one account is the
supported route, which is exactly what accounts are for.

### `pc`: no key, a password every time

The 3DS, the Wii U and the Switch each have something to stake a key against: a friend
code, a principal ID, a device -- some number the console reports about
itself, on the first day, before anyone has proved anything about it. A
desktop build has nothing of the kind. There is no console-unique value to
read, no SD card to keep a private key on that the process itself does not
also have full access to, and "the first key offered for this identity wins"
is a TOFU model built for exactly the threat a desktop process does not
narrow down at all -- anyone who can run the client can offer any key for any
handle.

So `pc:` does not stake a key. **The `pc` build's identity is its account's
own handle**, and the account's password is checked fresh on *every* login,
the same `verify_password_login` the website's sign-in form calls. This is
not a weaker version of the console scheme; it is the scheme a password
already is, applied to the one platform where a password is available to
begin with -- a person types it, same as on the website, and there is
nothing a modded client could report about itself that would be worth
trusting more than that.

Three consequences fall out of identity and account being the same thing here:

- **No link code.** A link code exists to prove possession of a console that
  has no password of its own; a `pc` login already has one. `RequestLinkCode`
  and `Unlink` are both refused for it on the wire -- there is no separate
  binding to create or remove.
- **No key fingerprint.** `AuthOk.key_fingerprint` is `None` for a `pc`
  login -- there is nothing bound to show a player, and `identity.public_key`
  is `NULL` for every `pc` row in the database, deliberately, rather than a
  filler value that would look like a credential to something reading the
  column later.
- **No key is ever taken for one.** A `Hello` naming a `pc:` identity is refused,
  and a password login clears whatever `public_key` the row has. It was not
  always so: a key could be staked for anybody's handle, and was then a login
  to that account which no password change ended. Migration 9 removes them.
- **No squatting race.** The TOFU risk named above -- someone claims an
  identity before its real owner ever connects -- does not apply: a `pc:`
  row can only ever belong to the account whose handle it is, and getting in
  requires that account's password, not merely being first to say a name.

What this does *not* change: a `pc` login still costs the same Argon2
verification whether or not the username exists
(`Db::verify_password_login`), and gets the one generic "that username and
password do not match" for either failure, same as the website. Everything
below this section about accounts, handles and playtime applies to a `pc`
identity exactly as it does to a console's.

## Names: three layers, and the rule between them

Your note asked for the friend-list name by default and the account name once
linked. That is `resolve_display_name`, and it is one function:

| Situation | Shown | Unique? |
|---|---|---|
| Account linked | the account's display name | handle is globally unique |
| No account, console reported a name | `Steve#A1B2` | tag disambiguates |
| No account, no name (common — `FRD_GetMyScreenName` fails if the friend service is unset; `nn::act::GetMiiName` is the Wii U's equivalent) | `Player#A1B2` | tag disambiguates |

The tag is four hex characters of `sha1("alphacomputer/tag/v1\0" || canonical_id)`.
It depends on the **canonical** ID, so a 3DS and a Wii U carrying the same
principal ID get two different tags — tested.

**Two players may share a display name and that is fine.** Only handles are
unique, and only handles are compared case-insensitively (`Grisu` and `GRISU`
cannot both exist; the capitals the player typed are kept for display).

## Accounts and linking

An account is optional and is **registered on the website with a username and a
password**. A console that never visits the site plays normally, under its
friend-list name.

```
register   username + password                      ->  account exists
sign in    username + password                      ->  account session
link       code shown on the console, typed in      ->  console joins the account
```

### Passwords

Argon2id, via the `argon2` crate's recommended parameters. Stored as a PHC string
(`$argon2id$v=19$m=...,t=...,p=...$salt$hash`), which carries its own salt and
cost, so raising the cost later does not invalidate existing hashes.

- **There are no strength rules.** No minimum length, no composition
  requirements, no blocklist. `a` is a password this server accepts. The only
  bound is a 1024-character ceiling, which is a denial-of-service guard so that
  a request cannot hand Argon2 an unbounded amount of data — not a policy anyone
  is meant to meet. An empty password is still refused.
- **Login spends the same time whether or not the account exists**
  (`password::verify_dummy`). An early return on an unknown username would make
  the form a username oracle, since a missing row answers instantly and a real
  one costs an Argon2 verification. The dummy hash is computed once per process,
  not per request, so the cost measured is verification and not hashing.
- **One error message for both failures** — "that username and password do not
  match" — for the same reason. There is a test asserting the two responses read
  identically.
- **Changing a password requires the current one**, even though the session is
  already valid. A browser left open should not be enough to lock its owner out.
- **Changing a password signs everybody else out**: every other browser, those a
  linked console opened included, and the desktop login. Consoles keep theirs;
  they have keys.
- **Argon2 runs only in `password::Gate`**: off the threads that serve everything
  else, with no lock held, two at a time and 32 in line. It is slow on purpose,
  so anybody who can ask for it could otherwise stop the server with it. Past
  that the website says it is busy and the console port says nothing. **On the
  console port each address has one place** (an IPv6 /56 is one address), and only
  one that has shown it is there gets that.
- **On the console port wrong passwords are counted**: ten from one address and then
  one every 30 s; a hundred for one account from everywhere, then one every 10 s.
  The second does not count an address that has signed in to that account before,
  or anybody could keep its owner out by guessing. That memory is lost in a
  restart. The website cannot tell addresses apart and leaves this to its proxy
  ([deployment.md](deployment.md)).
- A stored hash that will not parse returns `false` rather than erroring: a
  corrupt row fails closed.

**No email address is asked for or stored.** One was, for a password recovery that
was never built; migration 12 drops them, because what is not kept cannot leak.

### The encrypted login

A desktop build's password crosses the open internet over UDP, and is the same one
that opens the website. `identity::sealed` encrypts it; the bytes are in
[protocol.md](protocol.md#pc-a-password-instead-of-a-key). What it is for:

- **Somebody listening** gets nothing, not the length of the password either.
- **Somebody in between** can only answer with a key that is not this server's.
  Encryption alone does not stop them, so the client has to remember the server's
  lasting key from its first login and refuse another. **The first login is on
  trust**, like an identity's first claim here.
- **Somebody who gets the database later** cannot read logins they recorded: half
  of every key comes from one that is thrown away after four minutes.
- **Somebody forging sources** does not get as far as a password check. The cookie
  has to be sent back, and it was sent to the address that was claimed.

The lasting key is in the database (`server_secret`). **Losing it has every desktop
build refuse this server** until its player removes the old one, which is one more
reason for the backup.

What it does not do: only the login is encrypted. The token in `AuthOk` and
everything after it are in the clear, for a desktop as for a console, so somebody
on the same network can still act as that login **while it lasts**. They do not get
the password, and so neither the account nor the next login. The consoles' own
login has no secret in it to encrypt: it is a signature.

### Link codes

A link code is eight characters shown on the console. It proves possession of a
console — the console already passed the Ed25519 challenge — and it is what binds
that console to an account.

- Ten minutes, **single use**, and issuing a new one retires the old. Single use
  is enforced by the `used_at IS NULL` predicate *inside* the `UPDATE`, not by a
  read-then-write that could interleave.
- Same unambiguous alphabet as the join codes: no `O`/`0`, `I`/`1` or `U`.
- **A code also signs you in.** Once a console is linked, redeeming a code gives
  an account session — so a player can get at their profile from the console
  without typing a password into a browser. Before it is linked, it gives a
  console-only session that can see its own stats and is told to register.

### Sessions

One cookie, two kinds of session, distinguished by which columns are set:

| Signed in by | `account_id` | `platform`/`platform_id` |
|---|---|---|
| username + password | set | null |
| code, console linked | set | set |
| code, console not linked | null | set |

A `CHECK` constraint enforces that at least one side is present. `whoami`
re-reads the console's *current* account rather than trusting the one frozen in
the session row, so **linking a console upgrades a browser session that is
already open**, with no re-login — tested. **Unlinking one ends the sessions it
opened**: a console is unlinked before it is sold.

**The database holds a SHA-256 of the cookie, never the cookie**, so a copy of the
file signs nobody in.

**A form is only taken from our own pages** (`only_from_our_own_pages`), by the
`Sec-Fetch-Site` or `Origin` a browser sends. `SameSite=Lax` does not cover the
sign-in forms, which need no cookie: another site could sign a visitor in to an
account of its own, and get the console they linked next.

### Rules on linking

- A console belongs to **at most one** account. Moving it is unlink-then-link, so
  it is always two deliberate steps.
- At most 8 consoles per account.
- Unlinking is allowed down to zero: an account is reached with a password, so
  unlike the old console-only design it cannot strand itself. There was a
  `can_unlink` that refused the last console, left over from that older design;
  it is gone, because it meant the Unlink button on somebody's only console
  could never work, which is the case it exists for.
- **A console can unlink itself**, over the wire, with `ClientMsg::Unlink`. The
  token is the authorisation and a console may only ever unlink itself.
- Only a console the account actually holds may be unlinked — checked against the
  database, not taken from the form's hidden field.

## Save ids

A host keeps a save for every guest, and has to know the same player when they
come back -- from another console too, once both are on one account. Only this
server knows that, so it tells the host at the introduction
([protocol.md](protocol.md#hosting-and-joining)).

**What it tells is a random id, never the identity or a hash of it.** A friend
code is enough to take a `3ds:` identity, by the rebind rule above, so a host
that was shown one could take every guest's. A hash would not help: there are
only 2^32 principal IDs to try. So `identity.save_id` and `account.save_id` are
sixteen random bytes each (migration 8), and say only "the same one as before".

- A console keeps its own id through a link and an unlink. That is what lets a
  console that leaves an account go back to the save it had before.
- The host is given the ids of **every** console on the account, because the
  account's save starts as the newest one any of them left in that world.
- Read from the database at each join, so a link made on the website counts from
  the next world joined, with no new login.
- **They are not credentials.** A host believes this server about who a guest
  is, never the guest, so knowing somebody's save id gets nobody their save. A
  world that is copied carries the ids in it, and that is fine.
- A rebind keeps the console's id. Whoever takes an identity therefore gets the
  saves that bare console left in other people's worlds, as they get its hours;
  a linked account's are out of reach, because the rebind cuts the link.

## Friends

**Friends are accounts, never consoles** (`src/friends.rs`, migration 11). A
console's identity can be taken by whoever knows its friend code, by the rebind
rule above, and its friends would go with it.

- **Nobody is shown another player's identity**, friends included. It is all it
  takes to claim it. A friend is a username, a display name, a port and a version.
- **Whether somebody is online is for their friends**, and for themselves. A
  request shows nothing until it is accepted.
- `/player/<name>` is public, and has the names, the hours and the kinds of
  console they were played on. Not the consoles' ids, not their friend-list
  names, and not that the player is online.
- **The page is at the username.** A display name leads there. Usernames are
  looked up first, so taking somebody's username as a display name does not get
  their page; when several players have a display name they are listed.
- **Declining is not blocking**: the same player may ask again.

## Playtime

Hours played are **counted by this server from its own clock**, never taken from
a number a console reports about itself. A console sends `StillPlaying` every
5–10 s while the player is in a world, and the server credits the seconds since
that console's previous ping, capped at 30 s. The rule and the two properties it
guarantees are in [protocol.md](protocol.md#playtime); the short version is that
sending the ping faster cannot buy a second, so there is nothing to throttle.

Where it lands:

- `play_stats.seconds_online`, per console. Grouping this by namespace is the
  front page's per-platform breakdown.
- `account_console`, per account **and** per console, which is what the profile's
  "Plays on" list reads.

`account_console` is a history table and outlives the link: **unlinking a
console stops it playing under the account and does not erase the hours it
already played there** — and those hours still count toward the player's total.
A total that dropped when an old console came off the account would be telling
the player they had played less than they had, and it would not add up to the
list printed directly above it. An unlinked console is shown as unlinked rather
than as current; its hours are frozen at what they were, so a console that has
changed hands does not keep adding to its old owner's total.

The same table is why an operator clearing an `identity` row — the out-of-band
recovery above — does not quietly reduce anyone's hours. It has **no foreign key
to `identity`**, deliberately: an `ON DELETE CASCADE` from one would be exactly
the erasure this table exists to prevent.

Linking a console brings the hours it has already played with it, or linking
would look like it had reset them. The seed is **the seconds no account has yet
claimed** — the console's lifetime total minus whatever every `account_console`
row for it already holds. One expression covers every case: a first link brings
the whole history, a re-link brings only what was played in between, and a
console moving to a second account cannot carry hours the first has counted.

## Threats deliberately not addressed

- **A player sharing their own key.** They may; it is their identity.
- **One person holding many identities.** TOFU alone does not prevent sybils;
  `max_logins_per_address` only bounds how many are online from one place. If
  it becomes a problem the answer is invite codes, not console secrets — a
  closed registration needs no attestation and actually works.
- **A compromised server.** It can lie about who anyone is. Nothing here is
  end-to-end between consoles.
- **Online password guessing on the website.** This server has no rate limit on
  `/login` -- its proxy has to -- and there are no
  strength rules, so a player who picks `1234` is guessable in four tries.
  Argon2 makes each attempt cost real memory and time, which slows a remote
  attacker but does not stop one. **This is a deliberate trade** — the audience
  is a small community and being nagged about password strength was judged worse
  than the risk — but it means the proxy's limit in
  [deployment.md](deployment.md) is not optional on a public server. An account is worth a display name and a session
  list; it is not worth money, and it holds no world data. A world shared on the
  transfer port belongs to the console's login rather than the account, and is
  gone when that login is.
- **Password recovery.** There is none, and no email address is kept to build it on. An
  account whose password is lost is an operator problem today.

## The `other` namespace

`other:u-<32 hex>` is for a console this server has no namespace for. It takes
the device-scoped shape only -- there is nothing to say a friend code or a
principal ID would mean -- and has its own label and counters, so an unlisted
console can log in and be counted without being passed off as a 3DS or a PC. A
console that wants more than that should get a variant of its own.

## Ports: one namespace, several builds

The namespace says which **console family** a player is on; from protocol 6 the
`Hello` also says which **port** -- which build -- they are playing
([protocol.md](protocol.md#the-port), `src/identity/port.rs`). The two used to
be one fact, until the Switch got a second build: AlphaSwitch² for the
Switch 2, on the same Nintendo accounts and the same `switch:u-` shape as
AlphaSwitch. **Each build runs on one console only** -- AlphaSwitch crashes on
a Switch 2 and AlphaSwitch² does not run on a Switch 1 -- so they never share a
machine, a key file or an identity: the `AccountUid` behind `switch:u-` is per
console, and a Switch and a Switch 2 were two identities already. Nothing about
the namespace had to change; what the identity cannot say is which build sent
it, so the port is carried beside it.

**A port is a label and proves nothing.** It is not signed into the challenge,
nothing is decided by it, and a wrong one costs only a wrong row on a page. So
it is never refused: an unknown tag, or a known one from a console it does not
run on, is `other`, which is the port-side twin of the `other:` namespace. A
console that is not listed and a build that has not been added both log in,
and both are counted, under `other`.
