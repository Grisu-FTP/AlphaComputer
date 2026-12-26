# Getting two consoles connected without opening a port

## The problem

Both consoles are behind NAT. Neither can accept an unsolicited inbound packet.
Asking a player to forward a port is the thing this project exists to avoid.

## The three tiers, in the order they are tried

### 1. Coordinated hole punching — the normal path

A console can learn its own public address for free: it sends a packet here, and
the server reports the source address it saw (`ServerMsg::Challenge.reflexive`,
refreshed on every `KeepaliveAck`). That is the easy half.

The hard half is that knowing the other side's address is not enough. Most NATs
forward an inbound datagram only from an address the host has *recently sent to*.
So both ends must fire at roughly the same moment: each one's outbound packet
opens the pinhole the other's inbound packet needs.

**Simultaneity is the entire mechanism, and it is why a rendezvous server is
unavoidable.** `on_join` sends `PunchNow` to both consoles in the same call, with
a shared `punch_token` so each can tell a real peer from a stray datagram, and a
`window_ms` both count down together.

Fired one-sidedly — say, by typing a code with no coordination — this works only
on full-cone NAT. Fired together it works on most of the rest.

### 2. The local candidate — two consoles in one room

`candidates_for` puts the peer's **local** address first, ahead of the public one.
Two consoles on the same wireless network should talk across the room rather than
out to the internet and back; many home routers will not hairpin that traffic at
all, so the reflexive address can simply fail where the local one always works.

The local address is reported by the console and is therefore attacker-controlled,
so `is_plausible_local` takes only private, link-local and carrier-shared
(`100.64/10`) addresses. One of those is only ever tried by a peer on the same
network, where it is harmless; a public one would have every console introduced
to this one fire at whoever it names.

### 3. The relay — for the connections that cannot be made

Symmetric NAT allocates a fresh external port per destination, so the address
observed here is not the address the peer will see. Carrier-grade NAT usually
behaves this way, and it is increasingly common. **There is no hole to punch**, so
the only options are a relay or telling the player it cannot work.

`Relay` forwards `token || payload` to the other end of the allocation. It is
deliberately blind: it does not parse the payload, does not know it is Minecraft,
and would forward the same bytes for any port.

Because it costs real bandwidth, every allocation carries:

| Bound | Default | Why |
|---|---|---|
| Idle timeout | 30 s | A live session sends constantly; silence means a closed lid. |
| Max lifetime | 6 h | A forgotten session cannot relay forever. |
| Byte budget | 2 GiB | Bounds what one pair can cost. |
| Max payload | 1400 B | Larger is not plausible console traffic. |
| Rate | 1 MiB/s | Bounds what one pair can take from the others. A console's link sends about that at most; less and it is held up by its own resends. |
| Per address | 4 | Any two logins get a relay by saying their punch failed. |
| Concurrent allocations | 64 | The bandwidth dial. `relay_enabled = false` turns it off entirely. |

The token is the only credential — 16 random bytes, handed to exactly two
consoles, invalidated on release. The sender's port is **learned** and re-learned
on every packet, so a NAT rebind mid-session does not kill the link. **Its address
must be the one its console logged in at**: the relay sends to wherever the other
side last wrote from, and one packet with a forged source would aim it at a
stranger.

The cost of that is a console whose carrier gives it one public address for the
control port and another for the relay: it cannot be relayed. The same happens to
one on the server's own network that reaches the two ports by different routes.
`DropReason::WrongAddress` is what it looks like.

A session has one allocation, and the guest playing through it keeps it. A second
guest that needs one is told the relay is in use.

## Deciding between them

```
join -> PunchNow to both -> consoles fire for 3 s
                         -> either reports success  => Direct, server leaves the path
                         -> both report failure     => relay
                         -> nobody reports at all   => relay after 3 s + 1.5 s grace
```

Two details that are easy to get wrong and are tested:

- **Either side reporting success is enough.** A punch is symmetric; if one
  console has the other's packets, the path exists both ways.
- **Success is sticky.** The two reports race, and one is often simply late. A
  late failure must not tear down a link the other side already has working.

## Measuring whether it works

`direct_links` and `relayed_links` are counted per identity and totalled on the
front page as a percentage. **That number is the whole verdict on this design.**
If it falls, the punch strategy is failing and the relay is quietly paying for it.

Published figures for comparable systems put coordinated direct connectivity in
the 70–90% range, so roughly one connection in six needing a relay would be
unremarkable. That is a reference point, not a measurement of this server — there
is no hardware data yet.

## What is not implemented

- **NAT-PMP / PCP on the console side.** Asking the router to forward a port
  outright would skip all of this where it works. `3DAlpha`'s
  `platform/ctr/network.cpp` already reads `NETOPT_ROUTING_TABLE` and extracts
  `ROUTING_FLAG_G` entries, so the gateway address is a function that already
  exists there. Worth doing; it is a client-side change and belongs in that repo.
- **IPv6.** The wire format carries v6 addresses and the code paths handle them,
  but two consoles on IPv6 need no punching at all and that case is untested.
- **Relay selection.** One relay, wherever the server is. A geographically
  distributed one would need a different allocation protocol.
