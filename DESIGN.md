# Compadrix — Design v1

A peer-to-peer Nix binary cache for a homelab. Shares only your own packages,
connects peers directly (LAN or hole-punched), with an optional cloud
lighthouse for discovery, NAT traversal, and relay fallback.

**Stack:** Rust · [iroh](https://iroh.computer) · Nix flake · NixOS module.

## Goals

- Share builds of selected packages (e.g. `myapp`, `mytool`, `mylib`) between
  your own machines.
- Post-quantum security for confidentiality and authentication.
- Fully declarative trust: adding a node = adding one line to Nix config.
- Truly peer to peer: every node shares what it holds.
- Near-zero cost on a laptop when idle on battery.
- Homelab scale (2–20 nodes).

## Non-goals (v1)

- Serving arbitrary store paths or acting as a general cache.
- Large swarms / DHT.
- Multi-source chunked downloads.
- Content-addressed derivation shortcuts.

## Cryptography

| Purpose | Algorithm |
|---|---|
| Signatures | **ML-DSA-87** AND Ed25519 (both must verify) |
| Key establishment | **ML-KEM-1024** + X25519 hybrid (ML-KEM-768 + X25519 fallback, see below) |
| Hashing / fingerprints | SHA3-256 |

- Ed25519 is required by iroh (node IDs, relay auth) and by Nix (narinfo
  signatures); it is always paired with ML-DSA-87, never relied on alone.
- ML-KEM-1024 is established ephemerally per connection. Preferred: custom
  rustls key-exchange group inside iroh's QUIC. Fallback: an inner
  ML-KEM-1024 + X25519 channel on top of the iroh connection.
- No long-term KEM keys.

### Node identity

```
cpx1 + base32( ed25519_pk[32] || sha3-256(mldsa87_pk)[32] )
```

A single ~107-char string. The Ed25519 part is the iroh node ID (used to dial).
During the handshake the peer sends its full ML-DSA-87 public key; it is
accepted only if its hash matches the fingerprint.

### Handshake

After the iroh connection is established, each side signs the session's TLS
exporter value (and the inner ML-KEM transcript, if used) with both its
Ed25519 and ML-DSA-87 keys. Peers not in the trusted set are dropped.

## Trust model — fully declarative

```nix
# shared, imported by every node host
services.compadrix = {
  nodes = {
    desktop = { key = "cpx1…"; accept = [ "myapp" "mytool" ]; };
    homelab = { key = "cpx1…"; accept = [ "mylib" ]; };
    laptop  = { key = "cpx1…"; };
  };
  lighthouses.vps = { url = "https://lh.example.net"; key = "cpx1…"; };
};
```

- No TOML, rosters, invites, or CA. Nix config is the single source of truth.
- A daemon ignores its own entry, so one shared file works on every host.
- `accept` lists the packages a node is trusted to build (`*` is a wildcard;
  `[ "*" ]` accepts everything it signs). Every node is asked what it offers,
  but only entries whose name is accepted from their publisher are used.
  Matching is strict: a path is not let in for being a dependency.
- Add: run `compadrix identity` on the new host, paste the string, deploy.
- Revoke / rotate: edit the line, redeploy.

## Integrity

- Publishers maintain a **manifest**: `{store path, narHash, narSize,
  references, deriver}` per published path, signed (hybrid) by the publisher.
- The consumer daemon verifies the manifest signature, then signs the narinfo
  with a **local-only Nix key**. That key is the only compadrix key Nix trusts;
  it is generated at runtime and added via
  `nix.extraOptions = "!include /var/lib/compadrix/nix.conf"`.
- Nix verifies the NAR against `NarHash`, which came from the signed manifest.
- A malicious or compromised peer can at worst waste bandwidth.

## Scope — only your packages

```nix
services.compadrix.publish = [ "myapp" "mytool" "mylib" ];
```

- A Nix `post-build-hook` notifies the daemon (Unix socket) of finished builds.
  Matches by derivation name are pinned with a GC root, added to the manifest,
  and the manifest is re-signed.
- Closure policy: publish the matched outputs plus every path in their closure
  that is **not** available from cache.nixos.org (e.g. crane `cargoArtifacts`).
- Peers exchange exact hash sets (small), so misses are answered from memory.

## Roles

| Role | Hosts | Behaviour |
|---|---|---|
| member | desktop, homelab, laptop | Fetches builds, re-shares what it holds, and builds and signs the packages in its `publish` list (if any). On mains power it stays up; on battery it exits when idle and is woken by its sockets. |
| lighthouse | VPS | No node configuration. Discovery + hole-punch coordination + relay fallback. |

## Local substituter (all node hosts)

- HTTP on `127.0.0.1:37515` implementing the Nix binary cache protocol:
  `/nix-cache-info` (`Priority: 30`), `/<hash>.narinfo`, `/nar/<hash>.nar.zst`.
- Miss → instant 404 from in-memory hash sets.
- Hit → narinfo built from verified manifest, signed by local key; NAR streamed
  from the publisher over QUIC.

## Lighthouse

```nix
services.compadrix = {
  enable = true;
  mode = "lighthouse";
  domain = "lh.example.net";
  openFirewall = true;
  relay.rateLimit = "10MiB/s";
  relay.quota = "5GiB/day";
};
```

- **Directory:** in-memory, short-TTL address records, each signed by the
  node's hybrid key. Only the key owner can register its fingerprint.
- **Address discovery + hole-punch coordination** via iroh (QAD + relay).
- **Relay fallback:** forwards end-to-end encrypted packets only.
- **Runtime allowlists:** each node, when registering, tells the relay which
  fingerprints may send to it (from its own `nodes`). Held in memory only.
- **Abuse limits:** per-client rate limit and daily quota, per-IP connection
  cap. Optional shared `relay.requireToken` secret if abused.
- Nodes pin the lighthouse key. A compromised lighthouse can see presence and
  IPs or deny service; it cannot read or forge anything.

## Discovery & connectivity

1. mDNS on the LAN.
2. Lighthouse lookup (signed address record).
3. Direct QUIC via hole punching; fall back to relay after ~2 s.
4. Lighthouse down → LAN still works.

## Wire protocol — ALPN `compadrix/1`

```
Hello          { version, identity (full ML-DSA-87 pk), hybrid sig over exporter }
Announcements  -> [ { publisher, publisher pk, signed manifest, have: [StoreHash] } ]
Nar            { hash } -> zstd byte stream
```

One QUIC stream per request.

## CLI

- `compadrix identity` — create/show this host's `cpx1…` identity.
- `compadrix daemon` — member or lighthouse mode (from config).
- `compadrix lighthouse` — run the lighthouse.
- `compadrix status` — peers, connection path, latency, manifest versions.
- `compadrix hook` — post-build-hook entry point.

## Later

- Multi-source chunked downloads.
- Content-addressed derivations.

---

## Implementation status (v0.1.0)

What the code in this repository does today, and where it deviates from the
design above.

### Implemented and tested

**Cryptography and trust**

- `cpx1…` identities derived from one 32-byte seed (HKDF → Ed25519 and
  ML-DSA-87 seeds); hybrid signatures where both halves must verify.
- Only hybrid post-quantum TLS 1.3 key exchange groups: X25519 + ML-KEM-1024
  first (custom rustls group, private-use codepoint `0xFE42`), then the
  standard X25519MLKEM768 (`0x11EC`), for peer QUIC connections and for HTTPS
  to the lighthouse. Two compadrix ends always negotiate ML-KEM-1024;
  X25519MLKEM768 is used only with a TLS peer that supports the standard
  group and not the private one. Traffic relayed between nodes stays
  end-to-end encrypted with ML-KEM-1024 either way. TLS 1.3 authenticates
  the offered groups, so forcing the fallback means breaking
  X25519MLKEM768. There is no classical-only group.
- Hybrid handshake bound to the TLS session through the keying material
  exporter; untrusted peers and mismatched ML-DSA fingerprints are rejected.
- Signed manifests; consumer-side re-signing with a local-only Nix key that
  Nix trusts through `!include /var/lib/compadrix/nix.conf`.
- Manifest rollback protection that survives restarts: a node persists
  each publisher's newest manifest and never adopts an older one, whoever
  delivers it; publisher versions follow wall-clock time so they stay
  monotonic even if its state is lost.

**Publishing (any member)**

- Post-build hook → name matching → closure minus upstream paths → GC root →
  persisted, versioned manifest.
- "Upstream" means: signed by one of `upstreamKeys`, or present in one of
  `upstreamCaches` (asked through `nix path-info --store`).
- `compadrix publish`, `unpublish` (by path or package name) and `published`.
- `keepGenerations`: only the newest N builds per package stay published.

**Every node**

- Per-node `accept` lists: a member takes only the named packages (with `*`
  wildcards) from each publisher, matched strictly by store path name.

- Local binary cache (`Compression: none` on loopback; zstd on the wire),
  instant misses from memory, lazy peer connections.
- Re-sharing: a node serves every published path it holds, passing on the
  original publisher's signed manifest. A fetch uses any node that offers
  the path, so builds stay available when their publisher is offline.
  Re-sharers need no trust: the publisher's signature and the NAR hash are
  checked by the receiver.
- Power awareness (`stayAwake`): on mains power a node stays up and shares;
  on battery it exits when idle. Its sockets wake it when Nix asks for a
  path or a build finishes, and plugging in the charger starts it again.
- Identity and Nix key are created by a boot-time `compadrix-init` unit so
  the Nix daemon sees the key.

**Lighthouse**

- Embedded iroh relay with no node configuration; nodes without any address
  information connect through it.
- Key pinning: the lighthouse has its own `cpx1…` identity and proves it
  (hybrid signature bound to the session) before a node dials peers through
  it. A lighthouse that fails the proof is not used.
- TLS with the hybrid key exchange (certificate from `security.acme` or
  files), optional extra CA per lighthouse.
- Limits: per-client rate limit, per-source daily byte quota, per-source
  connection cap, optional shared access token.

**Packaging**

- NixOS module for both modes (`member`, `lighthouse`); nix-darwin module
  (members).
- Verified against real Nix: `nix copy --from http://127.0.0.1:…` accepts a
  path with the local key trusted and rejects it otherwise.
- NixOS VM test (`checks.<system>.vm`): a lighthouse, a publisher and two
  other nodes on four machines. A node finds the publisher through the
  pinned, token-protected lighthouse and substitutes a build; unpublished
  builds stay private; after the publisher is switched off a second node
  gets the build from the first; an idle node exits and is restarted by its
  socket. The lighthouse runs without TLS in this test.

### Deviations from the design

- **Substituter priority is 50, not 30.** Sorting after cache.nixos.org means
  Nix only asks compadrix for paths upstream lacks, so a publisher can never
  shadow an upstream path.
- **No separate lighthouse directory or signed address records.** iroh's relay
  already routes by endpoint id and coordinates hole punching, and every
  connection is authenticated end to end, so a second directory would add
  nothing.
- **Allowlists are enforced by the nodes, not pushed to the relay.** iroh's
  relay offers no per-destination filter. A stranger can reach a node's
  socket through the relay but is dropped in the handshake.
- **Quota and connection cap are per source address** (IPv4 address or IPv6
  /64), not per client key: they are enforced by a metering TCP proxy in
  front of the relay, which cannot see client keys.
- **Lighthouse pinning proves key possession, not the relay path.** The proof
  is made by an endpoint registered with the lighthouse's relay. A party that
  transparently forwards to the real lighthouse would pass, and would see
  exactly what any network path sees: end-to-end encrypted packets.
- **Wire protocol** has `Announcements` and `Nar` requests only; `Has` is
  redundant because an announcement lists exactly what a node holds.
- The client keeps a fetched index for 30 s, so a new publication is visible
  to an already-running client within that time. Note that Nix itself caches
  "not found" answers (`narinfo-cache-negative-ttl`, one hour by default).

### Not exercised

- The nix-darwin module and the macOS build have never been run.
- mDNS discovery on a real LAN, and hole punching through real NAT.
- ACME-issued certificates (TLS is tested with a self-signed certificate).

### Later

- Multi-source chunked downloads.
- Content-addressed derivations.
