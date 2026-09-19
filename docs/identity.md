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
key does not match the bound one                               ->  refused
```

The signature is unforgeable without the private key, which never leaves the SD
card. So after first contact, impersonation is a cryptographic problem rather
than a social one.

Two details that are load-bearing:

- **The identity is inside the signed payload** (`Challenge::signing_payload`).
  Without it, an answer collected for one identity could be presented as the
  answer for another that shares a key.
- **Domain separation** (`AUTH_DOMAIN = b"alphacomputer/auth/v1\0"`). This key
  will later sign other things; a signature gathered for one purpose must not be
  replayable as another.

## The residual risk, stated plainly

**Someone can squat an identity whose real owner has never connected.** That is a
race, not a break. It is the entire cost of having no attestation, and it is
worth naming rather than papering over:

- It requires knowing the target's friend code *and* getting there first.
- It is detectable: the real owner is refused with "already bound to a different
  key", which is logged at `warn`.
- Recovery is deliberately **out of band** — an operator clears the row after
  satisfying themselves who the owner is. There is no self-service path, because
  any self-service path would be exactly the hole this design closes.

The key fingerprint is shown on the console on first claim and on the website, so
a player has something to compare if an identity is ever disputed.

## Namespacing: why cross-play cannot collide

The primary key is `(platform, platform_id)`, never the number alone.

```
3ds:000123456789    and    wiiu:000123456789    are two different players
```

`Platform::ALL` enumerates the namespaces so a migration cannot miss one, and
`the_same_number_on_two_consoles_is_two_players` is a test rather than a comment.

## Names: three layers, and the rule between them

Your note asked for the friend-list name by default and the account name once
linked. That is `resolve_display_name`, and it is one function:

| Situation | Shown | Unique? |
|---|---|---|
| Account linked | the account's display name | handle is globally unique |
| No account, console reported a name | `Steve#A1B2` | tag disambiguates |
| No account, no name (common — `FRD_GetMyScreenName` fails if the friend service is unset) | `Player#A1B2` | tag disambiguates |

The tag is four hex characters of `sha1("alphacomputer/tag/v1\0" || canonical_id)`.
It depends on the **canonical** ID, so the same friend code on two platforms gets
two different tags — tested.

**Two players may share a display name and that is fine.** Only handles are
unique, and only handles are compared case-insensitively (`Grisu` and `GRISU`
cannot both exist; the capitals the player typed are kept for display).

## Accounts and linking

An account is optional and is **registered on the website with a username and a
password**. A console that never visits the site plays normally, under its
friend-list name.

```
register   username + password (+ optional email)   ->  account exists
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
- A stored hash that will not parse returns `false` rather than erroring: a
  corrupt row fails closed.

Email is optional, folded to lowercase, unique among the addresses that are set
(a partial index, so any number of accounts may have none), and **nothing is sent
to it yet**. It exists so password recovery has somewhere to go when it is built.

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
already open**, with no re-login — tested.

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

## Threats deliberately not addressed

- **A player sharing their own key.** They may; it is their identity.
- **One person holding many identities.** TOFU alone does not prevent sybils. If
  it becomes a problem the answer is invite codes, not console secrets — a
  closed registration needs no attestation and actually works.
- **A compromised server.** It can lie about who anyone is. Nothing here is
  end-to-end between consoles.
- **Online password guessing.** There is no rate limit on `/login`, and no
  strength rules, so a player who picks `1234` is guessable in four tries.
  Argon2 makes each attempt cost real memory and time, which slows a remote
  attacker but does not stop one. **This is a deliberate trade** — the audience
  is a small community and being nagged about password strength was judged worse
  than the risk — but it means a per-address throttle on `/login` is now the most
  valuable thing still missing. An account is worth a display name and a session
  list; it is not worth money, and it holds no world data. A world shared on the
  transfer port belongs to the console's login rather than the account, and is
  gone when that login is.
- **Password recovery.** There is none, because nothing can send email yet. An
  account whose password is lost is an operator problem today.
