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

An account is optional and is made on the website. A console that never visits it
plays normally.

- Sign-in is a **link code**: eight characters shown on the console, typed into
  the site. No passwords — the console already passed a cryptographic challenge,
  which is strictly stronger than anything typeable on a 3DS keyboard.
- A code lasts ten minutes, works **once**, and issuing a new one retires the old.
  Single use is enforced by the `used_at IS NULL` predicate inside the `UPDATE`,
  not by a read-then-write that could interleave.
- Linking a second console is the same act from the other direction: get a code
  on console B, type it into the site while signed in as A.
- A console belongs to **at most one** account. Moving it is unlink-then-link, so
  it is always two deliberate steps.
- **The last console cannot be unlinked** — a console is the only way in, so an
  account with none would be unreachable forever.

## Threats deliberately not addressed

- **A player sharing their own key.** They may; it is their identity.
- **One person holding many identities.** TOFU alone does not prevent sybils. If
  it becomes a problem the answer is invite codes, not console secrets — a
  closed registration needs no attestation and actually works.
- **A compromised server.** It can lie about who anyone is. Nothing here is
  end-to-end between consoles.
