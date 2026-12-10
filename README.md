# compadrix

A peer-to-peer Nix binary cache for **your own packages**. Machines you trust
share builds directly with each other — on the LAN, or through NAT with the
help of an optional lighthouse you host yourself.

- **Scoped.** Only paths that carry a package name you list are published:
  the build and same-named parts of its closure such as crane's
  `myapp-deps`. Nothing cache.nixos.org already has, and no other dependencies
  unless you ask for them.
- **Post-quantum.** Ed25519 **and** ML-DSA-87 signatures (both must verify),
  X25519 + ML-KEM-1024 key exchange (standard X25519MLKEM768 as a
  fallback).
- **Declarative.** Trusting a node is one line of Nix config.
- **Peer to peer.** Every node re-shares what it has fetched, so a build stays
  available when the machine that made it is off. Only publishers' signatures
  are trusted, whoever delivers the bytes.
- **Power-aware.** A node stays up and shares on mains power; on battery it
  exits when idle and is woken on demand.

See [DESIGN.md](DESIGN.md) for how it works and what is and is not tested,
and [HANDOVER.md](HANDOVER.md) for step-by-step installation instructions written
for an agent.

## Quick start (NixOS)

```nix
# flake.nix
inputs.compadrix.url = "github:laktosterror/compadrix";
# …and add compadrix.nixosModules.default to each host's modules.
```

1. Enable it everywhere and deploy once, so every host creates its identity:

   ```nix
   services.compadrix.member.enable = true;   # lighthouse.enable on a lighthouse
   ```

2. On each host, read its identity:

   ```console
   $ sudo compadrix identity                # on a member
   $ sudo compadrix identity --lighthouse   # on a lighthouse
   cpx1…
   ```

3. Put the identities in one shared file and import it on every host:

   ```nix
   # compadrix-members.nix
   {
     services.compadrix.members = {
       desktop = { key = "cpx1…"; accept = [ "myapp" "mytool" ]; };
       homelab = { key = "cpx1…"; accept = [ "mylib" ]; };
       laptop  = { key = "cpx1…"; };
     };
     # optional, for use outside the LAN
     services.compadrix.lighthouses.vps = {
       url = "https://lh.example.net";
       key = "cpx1…"; # `compadrix identity` on the lighthouse
     };
   }
   ```

4. Configure each host. A machine can be a member, a lighthouse, or both. A
   member publishes if it lists packages in `publish`:

   ```nix
   # desktop: build, sign and share these packages
   services.compadrix = {
     member.enable = true;
     publish = [ "myapp" "mytool" "mylib" ];
     openFirewall = true;
   };

   # laptop: fetch and re-share
   services.compadrix = { member.enable = true; openFirewall = true; };

   # small VPS: lighthouse only — note: no members configured
   services.compadrix = {
     lighthouse.enable = true;
     lighthouse.domain = "lh1.example.net";
     openFirewall = true;
   };

   # always-on machine: member and lighthouse, keeps a copy of everything
   services.compadrix = {
     member.enable = true;
     replicate = "always";
     lighthouse.enable = true;
     lighthouse.domain = "lh2.example.net";
     openFirewall = true;
   };
   ```

From then on, anything a publisher builds whose name is `myapp` or starts
with `myapp-` is offered to the other members. `nix build` on the laptop
fetches it from a peer instead of compiling.

## Commands

| Command | Purpose |
|---|---|
| `compadrix identity` | Print this host's member identity (created on first use). `--lighthouse` prints its lighthouse identity. |
| `compadrix status` | Print this host, the other members and its lighthouses as tables, with shortened keys for a quick comparison and notes on anything that needs attention. Exits 2 when something does; `--json` for scripts. On a lighthouse: its relay and identity service. |
| `compadrix status --live` | The same, kept up to date on screen until `q` or Ctrl-C, with the most recent events. Answers at once. |
| `compadrix publish <path>…` | Publish store paths explicitly, regardless of name. |
| `compadrix unpublish <path-or-name>…` | Stop sharing a build, or every build of a package. |
| `compadrix published` | List what this publisher shares. |
| `compadrix daemon --config <file>` | Run the daemon (the module does this). |
| `compadrix hook` | Nix `post-build-hook` entry point (the module wires this). |

## Options worth knowing

| Option | Default | Purpose |
|---|---|---|
| `publish` | `[ ]` | Package names a publisher shares. |
| `members.<name>.accept` | `[ ]` | Packages accepted when that node built them. `*` is a wildcard. |
| `publishDependencies` | `false` | Also share differently named, non-upstream paths a build depends on. |
| `keepGenerations` | `null` | Keep only the newest N builds per package. |
| `upstreamCaches` | cache.nixos.org | Paths found there are not published. |
| `replicate` | `on-ac` | Fetch a copy of builds other members announce: `off`, `on-ac` or `always`. |
| `replicateOnly` | `[ ]` | Package names to copy; empty copies everything accepted. |
| `stayAwake` | `on-ac` | Stay up and share on mains power; exit when idle on battery. `always` and `never` override. |
| `idleTimeout` | `300` | Idle seconds before a node on battery exits. |
| `lighthouses.<name>.key` | `null` | Pin the lighthouse's identity. |
| `lighthouses.<name>.tokenFile` | `null` | Token for a lighthouse that requires one. |
| `lighthouse.quota` | 5 GiB | Bytes per source address per day. |
| `lighthouse.rateLimit` | 10 MiB/s | Per-client relay rate limit. |
| `lighthouse.tokenFile` | `null` | Require a shared token from every client. |

Nix remembers "not found" answers from substituters for an hour
(`narinfo-cache-negative-ttl`). If a laptop asked for a path before a
publisher had built it, lower that setting or wait before retrying.

## Building compadrix once

compadrix can share its own builds. Add it to a publishing member's list:

```nix
services.compadrix.publish = [ "myapp" "mytool" "compadrix" ];
```

The package is built with [crane](https://crane.dev), which compiles the
dependencies as a separate store path (`compadrix-deps`). That path matches the
`compadrix` name, so it is published too: another machine building a different
revision fetches the compiled dependencies and only compiles compadrix's own
crates.

## Logs

`journalctl -u compadrix` shows what a node does in plain terms: what it
publishes, what it fetches and from whom, and when a node or lighthouse
becomes unreachable (reported once, not on every retry). During end-to-end
testing the default is `info` for everything, networking libraries included
(except two parts of the relay that only report client-side events: its
HTTP server is off, and its per-client handlers log only errors, so a member
that disconnects is not reported as a warning). Set `COMPADRIX_LOG` to
change it, for example `COMPADRIX_LOG=debug`, or
`COMPADRIX_LOG=error,compadrix_daemon=info` for the quiet setting.

What a member logs at `info`:

| Event | Example |
|---|---|
| Found on the local network | `found a member on the local network (mDNS) member=desktop addresses=[…]` |
| Connections | `connected member=desktop path=direct ip:…`, `member connected to this one`, `connection path changed` |
| Stuck on the relay | `still connected through the relay after a minute: no direct path (UDP may be blocked on one side)` |
| Nix asking | `Nix asked for a build a member offers build=myapp-1.0` (misses are `debug`) |
| Transfers | `fetching path=… from=desktop`, `sending a build this member published build=… to=laptop` |
| Publishing | `published build=…`, `announced the change to the members that are up`, `member announced that its published builds changed` |
| Copies | `copied a published build build=… from=desktop` |
| Network changes | `local network discovery (mDNS) is active on these addresses`, `this machine's network changed: connecting to the members again`, `announced the change to members that came back` |
| Lighthouse | `connected to lighthouse`, `lost the connection to lighthouse`, identity check results |
| Addresses | `public address discovered`, or a warning when none is found |
| Power | `now on battery: this member will exit when idle`, `now on mains power` |

## Development

```console
$ nix develop
$ cargo test --workspace
$ cargo clippy --all-targets
```

With Nix: `nix build` builds the package (tests are not part of it),
`nix flake check` runs the tests, clippy and the VM test.

Workspace layout:

| Crate | Contents |
|---|---|
| `compadrix-core` | Pure types: store paths, nix32, narinfo, manifest, identity string, wire messages |
| `compadrix-crypto` | Hybrid identity and signatures, the TLS key exchange group, the local Nix signing key |
| `compadrix-store` | Nix store access (`nix` CLI) and an in-memory store for tests |
| `compadrix-net` | iroh endpoint, session-bound hybrid handshake, manifest/NAR requests |
| `compadrix-daemon` | Substituter HTTP server, publisher, hook socket, lighthouse and its metering proxy |
| `compadrix` | The CLI |

## Security notes

- The ML-DSA and ML-KEM implementations are the RustCrypto `ml-dsa` and
  `ml-kem` crates, which have **not been independently audited**. Every use is
  hybrid with a classical algorithm, so a flaw in them alone does not break
  compadrix.
- A member decides per node which packages it accepts (`accept`). A node can
  only supply paths with those names, and only ones upstream caches do not
  have. For those names it is trusted to build: Nix cannot verify the contents
  of such paths, so list only what you would let that machine build for you.
  `accept = [ "*" ]` trusts a node for everything it signs.
- Names are matched strictly. A runtime dependency that is not upstream and
  has another name must be listed too, or Nix builds it locally.
- The local substituter sorts after cache.nixos.org, so a publisher cannot
  replace a path that upstream provides.

## Areas to explore

Not built. Ideas for making direct connections more likely, and for saying
why when they fail.

- **Explain reachability in `compadrix status`.** Today a member on relay
  shows `via relay` without a reason. A REACH block could show the public
  IPv4 and IPv6 address, whether the router granted a port mapping, which
  addresses mDNS runs on, and a verdict:

  ```
  REACH
  public IPv4   198.51.100.9 · port differs per lighthouse (41022, 58817)
  public IPv6   none
  router        no port mapping offered
  local network mDNS on 192.168.1.42
  verdict       ▲ difficult NAT: direct only to members with a fixed or mapped port
  ```

  It would tell apart the two usual causes: outgoing UDP blocked (no public
  address at all) and a NAT that gives a new outside port per destination.
  Telling the second needs two lighthouses, or one reachable over IPv4 and
  IPv6. A member on relay would carry the reason under its row.
- **Getting past a difficult NAT with what exists.** IPv6 on the members and
  the lighthouse, so there is no NAT to punch; one member with a forwarded
  UDP port and its public address in `members.<name>.addrs`; a VPN address in
  `addrs` for members that share one; port mapping switched on in the router.
- **A relay close to home.** A lighthouse on the home network, or members
  relaying for each other, keeps relayed traffic fast and off a small
  server's quota.
- **Probing many ports** to guess the mapping of a difficult NAT. It means
  working inside the connection logic of the transport and still fails when
  both sides are difficult; probably not worth it.

## License

MIT. See [LICENSE](LICENSE).
