# Compadrix — Design

A peer-to-peer Nix binary cache for your own packages. Machines that trust
each other share builds directly, on the local network or through NAT, with
an optional self-hosted lighthouse for machines on different networks.

This document describes the system as it is built. Things that are not built
or not tested are listed at the end.

**Stack:** Rust · [iroh](https://iroh.computer) · Nix flake · NixOS module.

## Goals

- Share builds of selected packages (e.g. `myapp`, `mytool`, `mylib`) between
  your own machines.
- Peer to peer: every member shares what it holds.
- Post-quantum security for confidentiality and authentication.
- Fully declarative trust: adding a machine is one line of Nix config.
- Near-zero cost on a laptop that is idle on battery.
- Homelab scale (2–20 machines).

## Non-goals

- A general cache for arbitrary store paths.
- Large swarms or a DHT.
- Downloading one path from several machines at once.

## Terms

| Term | Meaning |
|---|---|
| member | A machine running compadrix in the default mode. |
| lighthouse | A machine running compadrix in lighthouse mode: a relay with a public address. |
| builder | The member that built a path and signed the manifest listing it. |
| manifest | A builder's signed list of the paths it shares. |

## Roles

A machine runs either role or both. Each role is its own service with its own
state directory and identity.

| Role | Switch | Behaviour |
|---|---|---|
| member | `member.enable` | Fetches builds from other members, re-shares every published path it holds, and publishes its own builds of the packages in `publish`. |
| lighthouse | `lighthouse.enable` | Runs the relay. Has no member configuration and never sees plaintext. |

A machine that is both is a natural always-on hub: with `replicate = "always"`
it keeps a copy of every accepted build and is reachable through its own
lighthouse. The older `enable = true` with `mode` still selects one role.

## Cryptography

| Purpose | Algorithm |
|---|---|
| Signatures | Ed25519 **and** ML-DSA-87; both must verify |
| Key exchange | X25519MLKEM768 (X25519 + ML-KEM-768), and nothing else |
| Fingerprints | SHA3-256 |

- Ed25519 is required by iroh (endpoint ids, relay authentication) and by Nix
  (narinfo signatures). Wherever compadrix decides trust it is paired with
  ML-DSA-87 and never relied on alone.
- The TLS 1.3 provider offers one key exchange group: the standard hybrid
  X25519MLKEM768 (`0x11EC`). There is no fallback, classical or otherwise,
  so a connection uses it or fails. Being the standard group, it also works
  through a reverse proxy that terminates TLS in front of a lighthouse, if
  the proxy supports it. Signatures stay at the higher level: ML-DSA-87.
- The ML-DSA and ML-KEM implementations (RustCrypto `ml-dsa`, `ml-kem`) have
  not been independently audited, which is one reason every use is hybrid.

### Identity

Each machine has one 32-byte seed in its state directory. The Ed25519 and
ML-DSA-87 keys are derived from it with HKDF. The public identity is

```
cpx1 + base32( ed25519_pk[32] || sha3-256(mldsa87_pk)[32] )
```

a single 107-character string that is safe to publish. The Ed25519 half is
also the iroh endpoint id used to dial the machine.

### Handshake

iroh authenticates the Ed25519 key in TLS. On the first stream of every
connection each side then sends its full ML-DSA-87 public key and a hybrid
signature over keying material exported from that TLS session. A member is
accepted only if the key matches a configured identity and both signatures
verify, so the proof cannot be replayed on another connection.

## Trust

```nix
# one file, imported by every member
services.compadrix = {
  members = {
    desktop = { key = "cpx1…"; accept = [ "myapp" "mytool" ]; };
    homelab = { key = "cpx1…"; accept = [ "mylib" ]; };
    laptop  = { key = "cpx1…"; };
  };
  lighthouses.main = { url = "https://lh.example.net"; key = "cpx1…"; };
};
```

- Nix configuration is the only source of truth. There are no rosters,
  invites or certificate authorities.
- A member ignores its own entry, so the same file works on every machine.
- Listing a member lets it connect. `accept` additionally names the packages
  that are trusted when **that** member built and signed them. A name matches a
  store path named exactly that or that followed by `-<anything>`; `*` is a
  wildcard, and `[ "*" ]` accepts everything the member signs.
- Matching is strict: a path is not let in for being a dependency of an
  accepted one.
- Revoking or rotating a key is editing the line and redeploying.

### Machines that are not members

A member keeps a short list of machines it noticed but does not trust, so
that a newcomer's key can be copied from `compadrix seen` instead of being
sent around. A machine gets on the list in two ways:

- **It knocked.** It tried to connect, directly or through a lighthouse. The
  member reads its hello and checks the signature, which shows it holds the
  keys of the identity it presents, and then refuses it as before. Nothing
  is sent back, so the machine learns nothing about the member.
- **It was seen on the local network.** Members announce their full identity
  over mDNS. That is only a claim, apart from the transport key in it, and
  is listed as not checked.

A hello also carries what the sending machine calls itself, its host name.
A machine only sends a hello to members it trusts, and a lighthouse's proof
carries no name.

The list is not trust: anyone who can reach a member can appear in it under
any name, so the key has to be compared with its owner before it is added.
It holds at most 32 machines, the least recently seen going first; at most
20 strangers are heard per minute; it is kept across restarts. A lighthouse
does not take part: it still knows nothing about members.

## Publishing

```nix
services.compadrix.publish = [ "myapp" "mytool" ];
```

- A Nix `post-build-hook` tells the daemon about every finished build through
  a Unix socket and returns immediately.
- If the output's name matches `publish`, the daemon registers a GC root and
  adds to its manifest the build and every path in its closure that carries
  one of the published names (for example `myapp-deps`) and is not available
  upstream. Other dependencies, such as fetched sources or a toolchain from
  another cache, are left out unless `publishDependencies` is set. The list
  is recomputed when the daemon starts, so a changed setting takes effect.
- "Upstream" means signed by a key named in `upstreamKeys` (default
  `cache.nixos.org-1`) or present in one of `upstreamCaches`.
- The manifest lists `{store path, narHash, narSize, references, deriver}`
  per path and is signed with the builder's hybrid key. Its version follows
  wall-clock time, so it never goes backwards even if state is lost.
- `compadrix publish`, `unpublish` and `published` manage the list by hand.
  `keepGenerations` keeps only the newest N builds per package.
- Only local builds are published. A path that was fetched from a cache does
  not run the hook.

## Fetching

Each member runs a binary cache for its local Nix on `127.0.0.1:37515`.

1. Nix asks for `<hash>.narinfo`. The cache reports `Priority: 50`, which
   sorts after cache.nixos.org, so Nix only asks for paths upstream lacks and
   a builder can never shadow an upstream path.
2. The daemon asks every reachable member what it offers (at most every 30 s)
   and keeps, per builder, the newest manifest whose signature verifies.
   Only entries whose name is accepted from that builder are used.
3. A miss is answered from memory. A hit is answered with a narinfo signed by
   a **local-only Nix key**, the only compadrix key Nix trusts. It is created
   on the machine and reaches Nix through
   `!include /var/lib/compadrix/nix.conf`.
4. The NAR is streamed from any member that holds the path, zstd-compressed on
   the wire and uncompressed on loopback. Nix checks it against the `NarHash`
   from the signed manifest.

A member remembers the newest manifest of each builder on disk and never
adopts an older one, whoever delivers it.

Two delays follow from this. A running member sees a new publication within
30 seconds. And Nix itself remembers "not found" answers from a cache
(`narinfo-cache-negative-ttl`, an hour by default), so a path asked for
before it was published is not asked for again until that expires. The
module lowers this to a minute.

## Re-sharing

A member serves every path of a known manifest that is valid in its own
store, and passes the builder's signed manifest along with it. The receiver
checks the builder's signature and Nix checks the content, so the member
that delivers the bytes needs no trust for them. A build therefore stays
available while any member that has it is up, even if its builder is not.

## Copies

When a member publishes or withdraws a build it tells every member it can
reach at that moment. A member that is told, and whose `replicate` setting
allows it (`off` by default; `on-ac` or `always` to copy), asks its own Nix to
fetch the latest build of each package it accepts from that builder and
pins it with a GC root. It then holds the build: it is already in the store
when needed there, and it can be served after the builder has gone away.

Only the latest build of a package is copied. The builder marks it in its
signed manifest: per name in `publish`, the build published last. When a
newer build arrives the copy of the older one is unpinned, as are copies of
builds the builder withdraws; Nix removes them at its next garbage
collection. Older builds stay published and are fetched on demand.

News travels from member to member. A member that learns of a newer list of
builds, or comes to hold other builds than before, tells the members it is
connected to that something changed. Each of them asks only the one that
told it, and passes the news on only if it learned something itself, so it
dies out once everybody knows. This is how a member that cannot reach a
builder directly (one without a lighthouse, the other without local
discovery; a closed firewall in between) still gets a copy ahead of time,
from a member that holds one, and hears when a build is withdrawn. A member
passes on the lists of builds it knows even when it holds none of them.
Who may install what does not change: a list is only ever taken in from a
builder that the receiving member lists itself, under `accept`.

Copies do not outlive their builder for ever. Each member remembers when
it last heard from every other member. Once a member has not been seen for
`keepCopiesDays` (30 by default), the copies of its builds are unpinned, and
no new ones are made on its behalf until it shows up again. Copies of a
machine that is no longer a member are unpinned as well. This is looked at
shortly after the daemon starts and a few times a day.

Unpinning removes only the pin compadrix placed. A build the machine uses
itself is still held by whatever uses it (a system generation, a profile),
so letting go of a copy never takes anything away from a running system.
In the same spirit the module sets Nix's `fallback`, so a build that was
offered but could not be fetched is built locally instead of failing.

Across members, only the highest version of a package is copied. If one
member still publishes `myapp-1.3` while another publishes `myapp-1.7`, the
others copy 1.7 and not 1.3, and a member that publishes 1.7 itself does
not copy 1.3 either. A copy of 1.3 made earlier is unpinned once 1.7 is on
offer. Versions are compared the way Nix does. Two builds with the same
version from different members are both copied, since nothing says which is
newer. "Highest" is about the version in the name, not about which was
built last: a machine that keeps rebuilding an old version does not push it
to the others.

When a rebuild needs a build that is already held as a copy, Nix finds it
in the store and asks nobody, so nothing shows that the copy saved a
download or a build. The daemon therefore looks at what keeps each copy
alive: once something besides its own pin refers to one (a system
generation, a profile, a `result` link), it logs that the copy is in use,
once, and `compadrix status` lists copies as `in use` or `held`. It looks
whenever the status is asked for, and the NixOS module asks after every
switch to a new configuration.

This only ever speeds things up. A member that was away is not told and
fetches on demand as described above. `replicateOnly` limits copying to
named packages, for example to leave out large build artifacts.

## Staying up

`stayAwake` decides when an idle member keeps running:

| Value | Behaviour |
|---|---|
| `on-ac` (default) | Stay up on mains power; exit when idle on battery. |
| `always` | Never exit when idle. |
| `never` | Always exit when idle. |

On NixOS the daemon starts at boot and is socket-activated: Nix asking for a
path, or a finished build to publish, starts it again. A udev rule starts it
when mains power is connected. A member that is not running cannot be woken
by another member.

## Finding each other

1. Known addresses from `members.<name>.addrs`, if any.
2. mDNS on the local network. It runs over IPv4 on every interface that is
   up and can carry multicast (not loopback, not tunnels), whatever the
   default route is, and the interfaces are looked at again every 15
   seconds, so a network joined later is used. It needs UDP 5353 and the
   port members connect on (`peerPort`) open on both sides; `openFirewall` does that.
3. A lighthouse: both members hold a connection to it, it relays their first
   packets, and iroh then tries to establish a direct path, staying on the
   relay if that fails.

## Lighthouse

```nix
services.compadrix = {
  lighthouse.enable = true;
  lighthouse.domain = "lh.example.net";
  openFirewall = true;
};
```

A group can have several lighthouses. Members list all of them, connect to
one, and dial each other through whichever a member is on. If a lighthouse
goes away, members that were connected to it move to another within about a
minute; members already on another one are unaffected.

- An embedded iroh relay. It routes by endpoint id, coordinates hole punching
  and forwards end-to-end encrypted packets. It has no list of members.
- **Pinning.** The lighthouse has its own `cpx1…` identity and proves it,
  with a hybrid signature bound to the session, to members that set
  `lighthouses.<name>.key`. A member does not dial members through a pinned
  lighthouse until it has done so.
- **Limits.** A per-member rate limit in the relay; a daily byte quota and a
  connection cap per source address (an IPv4 address or an IPv6 /64),
  enforced by a small TCP proxy in front of the relay; an optional shared
  access token.
- **TLS.** Certificates come from `security.acme` or from files. Members can
  also be given an extra CA for a lighthouse.
- A compromised lighthouse can see which members are online and their
  addresses, and can refuse service. It cannot read or forge traffic.

Two limits of this design are worth knowing:

- Members enforce their own allowlists. A stranger can reach a member's
  socket through the lighthouse and is dropped in the handshake.
- Pinning proves that the lighthouse holds the key, not that the path to it
  is direct. Something that transparently forwards to the real lighthouse
  passes, and sees only what any network path sees: encrypted packets.

## Wire protocol — ALPN `compadrix/1`, protocol version 2

Messages are postcard-encoded, length-prefixed frames. One QUIC stream per
request.

Two members share one connection, whichever of them opened it: each asks
the other over it. A member that comes back after its network changed, or
after being away, connects to the others, and they reach it over that
connection instead of having to find a way to it themselves.

```
Hello          { version, ML-DSA-87 public key, hybrid signature over the session }
Announcements  -> [ { builder, builder key, signed manifest, have: [hash] } ]
Nar            { hash } -> zstd byte stream
Notify         -> nothing: "my list of builds changed"
Derivation     { hash of the .drv path } -> the derivation file, or nothing
```

`Derivation` exists since 1.9.3 and serves `compadrix why`. A member answers
it only for derivations that builds it offers were made from. An older
member does not know the request and closes the stream; nothing else is
affected, so the protocol version is unchanged.

Every hello ends with the sender's compadrix version. It is unsigned and
only shown to the user.

The ALPN stays the same across releases, so members on any version can say
hello. Two trusted members whose protocol versions differ exchange hellos,
learn which version the other runs, and then close the connection: nothing
else is exchanged between them. `compadrix status` shows such a member as
`1.9.0 (incompatible)`, or `older (incompatible)` for a member from before
1.8, which does not say its version. A lighthouse's version does not matter
to members and is only shown.

## Commands

| Command | Purpose |
|---|---|
| `compadrix identity` | Print this machine's member identity; `--lighthouse` prints its lighthouse identity. |
| `compadrix status` | Print this host, the other members and the lighthouses; `--live` keeps it updating, `--json` is for scripts. |
| `compadrix publish <path>…` | Publish store paths, whatever their name. |
| `compadrix unpublish <path-or-name>…` | Stop sharing a build, or every build of a package. |
| `compadrix published` | List the builds this member publishes. |
| `compadrix seen` | List machines that are not members but were noticed, with a line to paste. |
| `compadrix why <name>` | Say why this machine's build of a package differs from a member's. |
| `compadrix daemon`, `init`, `hook` | Run by the NixOS module. |

## What a participant can do

| Party | Can | Cannot |
|---|---|---|
| A member with packages in `accept` | Supply paths with those names that upstream lacks. Nix cannot verify such paths, so it is trusted to build them. | Supply any other path, or replace one upstream provides. |
| A member without `accept` | Connect, fetch, and pass on other builders' builds. | Have anything it built accepted. |
| A lighthouse | See who is online; refuse service. | Read or alter traffic. |
| A stranger | Reach a member's socket through a lighthouse. | Get past the handshake. |

## Tested

- Copying announced builds is tested between members in-process and in the
  VM test.
- Unit and integration tests for every crate, including two- and three-member
  runs over real QUIC, a lighthouse with TLS, pinning, tokens and quotas.
- Against real Nix: `nix copy` from a member's local cache accepts a path
  with the local key trusted and rejects it otherwise.
- Two lighthouses: a member reaches members connected to either one, and
  members move to the remaining lighthouse when one goes away (about 50 s
  when both were on the one that left).
- A NixOS VM test with a lighthouse and three members: publishing by build
  hook, fetching through a pinned, token-protected lighthouse, accept lists,
  re-sharing after the builder is switched off, idle exit and wake-up,
  restarts, first-time setup, and hosts with a restricted `allowed-users`.
  The lighthouse runs without TLS in that test.
- A second VM test with three members and no lighthouse or configured
  addresses: they find each other with mDNS and a build is copied over a
  direct connection, although the default route points at another
  interface. A member whose firewall is shut is seen by the others but
  reaches nobody. After a member's network goes down and comes back, a new
  build still arrives: that member connects to the others afresh, and an
  announcement that could not be delivered is tried again for a minute;
  after that the builder waits, and tells the member when it connects.
- A VM test with five members, two of which build the same package:
  copies, expiry after `keepCopiesDays`, and a member that builds locally
  when the others stop answering.
- VM tests of the lighthouse with an ACME certificate from a local test
  authority, and of the lighthouse container image.
- A chaos scenario with seven machines (with and without a lighthouse or
  mDNS, and on compadrix 1.8.2 and 1.7.1) that partitions, kills, corrupts
  state and sends garbage. It is run by hand: `nix build .#chaos.x86_64-linux`.
- On real networks: hole punching through a NAT and local discovery work.

## Not built or not tested

- Content-addressed derivations, which would remove the need to trust a
  builder for the paths it builds.
- The nix-darwin module and the macOS build have never been run.
- mDNS does not run over IPv6, so a network without IPv4 needs a
  lighthouse or configured addresses.
- Certificates from Let's Encrypt itself; ACME is tested against a local
  test authority.
- The udev rule that starts a member when power is connected.
