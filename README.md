# compadrix

A peer-to-peer Nix binary cache for **your own packages**. Machines you trust
share their builds directly with each other, so only one of them has to
compile.

See [DESIGN.md](DESIGN.md) for how it works and what is tested, and
[HANDOVER.md](HANDOVER.md) for step-by-step installation.

## What it does

- **Shares only what you name.** A member publishes the packages listed in
  `publish`, never what cache.nixos.org already has.
- **Fetches when Nix asks.** A rebuild that needs a build a member holds
  downloads it from that member instead of compiling.
- **Can copy ahead of time.** A machine set to `replicate = "always"`,
  typically one that is always on, takes a copy of each build as it is
  published. The build then stays available when its builder is off.
- **Keeps it tidy.** Only the latest build of a package is copied, and of
  one package only the highest version on offer. A machine still on an old
  version does not fill the others with it.
- **Serves from anyone.** Every member re-shares what it holds, so a build
  can be fetched from any member that has it. News of a new or withdrawn
  build travels from member to member, so it also reaches machines that
  cannot connect to the builder directly.
- **Works across networks.** Members find each other on the local network
  by themselves. An optional lighthouse you host lets them connect from
  anywhere, directly when the networks allow it and relayed otherwise.
- **Is declarative.** Trusting a member is one line of Nix config: its name
  and its key.
- **Is post-quantum.** Signatures are Ed25519 **and** ML-DSA-87; both must
  verify. Key exchange is X25519MLKEM768 and nothing else.
- **Never makes a machine depend on the others.** If nobody can supply a
  build, or a download fails half way, Nix builds it locally as if
  compadrix were not there. Copies are an extra: a machine keeps what it
  uses whatever happens to them.
- **Is power-aware.** A member stays up on mains power. On battery it exits
  when idle and is woken when needed.

## Roles

| Role | What it does |
|---|---|
| **Member** | Fetches builds, re-shares what it holds, and publishes its own builds of the packages it names. |
| **Lighthouse** | Lets members reach each other across networks. Needs a public address; knows nothing about the members. |

A machine can be either or both. A group can have several lighthouses. A
lighthouse also comes as a container image, for hosts that are not NixOS:
`ghcr.io/laktosterror/compadrix-lighthouse` (see [HANDOVER.md](HANDOVER.md)).

## Quick start (NixOS)

```nix
# flake.nix
inputs.compadrix.url = "github:laktosterror/compadrix";
# …and add compadrix.nixosModules.default to each host's modules.
```

1. Enable it on every machine and deploy once, so each creates its identity:

   ```nix
   services.compadrix.member.enable = true;   # lighthouse.enable on a lighthouse
   ```

2. Read each machine's identity:

   ```console
   $ sudo compadrix identity                # on a member
   $ sudo compadrix identity --lighthouse   # on a lighthouse
   cpx1…
   ```

3. Put the identities in one file and import it on every member:

   ```nix
   # compadrix-members.nix
   {
     services.compadrix.members = {
       desktop = { key = "cpx1…"; accept = [ "myapp" "mytool" ]; };
       homelab = { key = "cpx1…"; accept = [ "mylib" ]; };
       laptop  = { key = "cpx1…"; };
     };
     # optional, for use across networks
     services.compadrix.lighthouses.vps = {
       url = "https://lh.example.net";
       key = "cpx1…";
     };
   }
   ```

   `accept` lists the packages you trust that machine to build for you.

4. Configure each machine and deploy again:

   ```nix
   # builds and shares these packages
   services.compadrix = {
     member.enable = true;
     publish = [ "myapp" "mytool" ];
     openFirewall = true;
   };

   # only fetches and re-shares
   services.compadrix = { member.enable = true; openFirewall = true; };

   # always on: keeps the latest builds for when their builder is off
   services.compadrix = {
     member.enable = true;
     replicate = "always";
     openFirewall = true;
   };

   # lighthouse on a small server
   services.compadrix = {
     lighthouse.enable = true;
     lighthouse.domain = "lh.example.net";
     openFirewall = true;
   };
   ```

From then on, a build named `myapp` or `myapp-<something>` made on a
publishing member is offered to the others. Run `compadrix status` on each
member to check.

### Getting the same build on every machine

For a build to be reused, both machines must evaluate the package to the
**same store path**: same source revision, same nixpkgs, same architecture.
The version number plays no part. Two machines that both build `myapp-1.2`
from different commits, or with different nixpkgs, get different builds,
and neither can use the other's.

- **Machines that share one `flake.lock`** (one config repo, the same
  commit) get identical builds without further thought.
- **Machines with their own lock files** differ in nixpkgs sooner or later.
  If the package's flake is told to use each machine's nixpkgs,

  ```nix
  inputs.myapp.inputs.nixpkgs.follows = "nixpkgs";   # drop this line
  ```

  every machine builds it differently. Drop the `follows` for the packages
  you share. The package is then built with the nixpkgs pinned in its own
  repository, and its store path depends only on its own commit: the same
  on every machine that imports that commit. The price is a second copy of
  some libraries on disk.

To check, compare on both machines:

```console
$ nix eval --raw .#nixosConfigurations.<host>.pkgs.myapp.outPath
```

When a machine builds something a member already has under the same name
and version, its journal says so: `built here although a member has a
build with the same name and version: the inputs differ`. To find out which
inputs, ask:

```console
$ compadrix why myapp
myapp-1.2 from desktop
  there  /nix/store/…-myapp-1.2
  here   /nix/store/…-myapp-1.2

  The two machines build it with a different nixpkgs.
    rustc  1.80.0 there, 1.81.0 here
    41 inputs of the same version, built differently

  If the package's flake follows each machine's nixpkgs, drop that line …
```

It compares what the member's build was made from with what this machine
uses, and names the cause: another nixpkgs, another commit of the package,
or a setting that differs. To check before building, give it the
derivation instead of a name:

```console
$ compadrix why $(nix eval --raw .#nixosConfigurations.<host>.pkgs.myapp.drvPath)
```

### When the commit differs: share the slow part

Machines that update at different times are on different commits of a
package, and no setting makes those builds the same. What can be shared is
the part that does not change with every commit. A Rust package built with
[crane](https://crane.dev) is two builds: the compiled dependencies
(`myapp-deps`), which change only with `Cargo.lock`, and the program
itself. `publish = [ "myapp" ]` covers both, as it covers every build
named `myapp-<something>`. A machine on another commit then fetches the
dependencies and compiles only the last step. The same holds for any
package split this way, in any language.

## Commands

| Command | Purpose |
|---|---|
| `compadrix status` | This machine, the other members and the lighthouses: connection, path, version and what each offers. Exits 2 when something needs attention. `--json` for scripts. |
| `compadrix status --live` | The same, kept up to date until `q` or Ctrl-C, with recent events. |
| `compadrix identity` | Print this machine's identity. `--lighthouse` for its lighthouse identity. |
| `compadrix seen` | List machines that are not members but were noticed, each with a line to paste into the configuration. See below. |
| `compadrix why <name>` | Say why this machine's build of a package differs from the one a member offers: another nixpkgs, another commit, or a setting. Takes a derivation too, to check before building. |
| `compadrix published` | List what this member shares. Any user may ask; publishing and unpublishing need root. |
| `compadrix publish <path>…` | Share store paths explicitly, whatever their name. |
| `compadrix unpublish <path-or-name>…` | Stop sharing a build, or every build of a package. |

### Reading the status

- **VERSION** is what each member and lighthouse runs. `(incompatible)`
  after a member's version means the two cannot work together until both
  are updated.
- **PATH** is `direct` or `relay <lighthouse>`.
- **copies** lists builds held for others as `in use` or `held`.
- **REACH** says what this machine found out about its own network: its
  public addresses, whether the router shows each lighthouse a different
  address (known only with two lighthouses), and a verdict such as `direct
  connections should work`, `outgoing UDP looks blocked` or `difficult NAT`.

### Adding a newcomer without sending keys around

A new machine does not have to send you its key. Once it has compadrix
running with one existing member's key in its configuration, or simply sits
on the same local network, it shows up on the members that noticed it:

```console
$ compadrix seen
anna-laptop  knocked through vps 2m ago · key checked · compadrix 1.9.0
  anna-laptop = { key = "cpx1…"; };
```

- `key checked` means the machine tried to connect and proved it holds that
  key. `not checked` means it only announced the key on the local network.
- The name is whatever the machine calls itself.
- Being listed gives a machine nothing: it is refused exactly as before.
  **Compare the key with its owner** (the first and last characters are
  enough) before pasting the line under `services.compadrix.members`. On a
  network you do not control, anyone can appear in this list under any name.

## Options worth knowing

| Option | Default | Purpose |
|---|---|---|
| `publish` | `[ ]` | Package names this member shares. |
| `members.<name>.accept` | `[ ]` | Packages accepted when that member built them. `*` is a wildcard. |
| `members.<name>.addrs` | `[ ]` | Known addresses of a member, such as a forwarded port or a VPN address. |
| `replicate` | `off` | Copy other members' latest builds ahead of time: `off`, `on-ac` or `always`. Set `always` on one machine that is always on. |
| `replicateOnly` | `[ ]` | Package names to copy; empty copies everything accepted. |
| `keepCopiesDays` | `30` | Days a member's builds are kept as copies after it was last seen. `null` for no limit. |
| `keepGenerations` | `null` | Publish only the newest N builds per package. |
| `publishDependencies` | `false` | Also share differently named, non-upstream paths a build depends on. |
| `upstreamCaches` | cache.nixos.org | Paths found there are not published. |
| `stayAwake` | `on-ac` | Stay up on mains power and exit when idle on battery. `always` and `never` override. |
| `mdns` | `true` | Find members on the local network. |
| `openFirewall` | `false` | Open the ports members need. Required for local discovery. |
| `lighthouses.<name>.key` | `null` | Pin the lighthouse's identity. |
| `lighthouses.<name>.tokenFile` | `null` | Token for a lighthouse that requires one. |
| `lighthouse.quota` | 5 GiB | Relayed bytes per source address per day. |
| `lighthouse.tokenFile` | `null` | Require a shared token from every member. |

Nix remembers for a while that a cache did not have a build. compadrix
shortens that from an hour to a minute (`narinfo-cache-negative-ttl`), so a
build published shortly after a machine asked is found at its next rebuild.
Set the option yourself to choose another value.

## Updating

Update all members together: `nix flake update compadrix`, then redeploy.
Members whose protocol versions differ do not work together, and
`compadrix status` marks the other one `(incompatible)`. A lighthouse can be
updated at any time.

## Logs

`journalctl -u compadrix` says in plain terms what a member does. Set
`COMPADRIX_LOG=debug` for more.

| Event | Example |
|---|---|
| Found on the local network | `found a member on the local network (mDNS) member=desktop` |
| Connections | `connected member=desktop path=direct …`, `member connected to this one` |
| Stuck on the relay | `still connected through the relay after a minute: no direct path` |
| Publishing | `published build=…`, `announced the change to the members that are up` |
| Copies | `copied a published build build=… from=desktop` |
| A newcomer | `a machine that is not a member tried to connect`, `… is on the local network` (once each; see `compadrix seen`) |
| A cache miss explained | `built here although a member has a build with the same name and version: the inputs differ, so theirs could not be used` |
| A copy saved work | `a copied build is now in use here: no download or build was needed` |
| Fetching on demand | `Nix asked for a build a member offers`, `fetching path=… from=desktop` |
| Network changes | `this machine's network changed: connecting to the members again` |
| Version mismatch | `turned a member away … update all members together` |
| Lighthouse | `connected to lighthouse`, `lighthouse proved its identity` |
| Power | `now on battery: this member will exit when idle` |

## Sharing compadrix itself

Add `compadrix` to a publishing member's `publish` list. The package is
built with [crane](https://crane.dev), so the compiled dependencies are a
separate build (`compadrix-deps`) that is shared too.

## Security notes

- A member is trusted to build the packages you list under `accept` for it,
  and nothing else. Nix cannot verify the contents of such builds, so list
  only what you would let that machine build for you.
- Only a builder's signature is trusted, whoever delivers the bytes.
- compadrix sorts after cache.nixos.org, so a member cannot replace a path
  that upstream provides.
- The ML-DSA and ML-KEM implementations are the RustCrypto `ml-dsa` and
  `ml-kem` crates, which have **not been independently audited**. Every use
  is hybrid with a classical algorithm.
- The identity strings (`cpx1…`) are public keys and safe to commit. The
  files `identity.key` and `nix-key.secret` are not.

## How far it has been tested

Everything is covered by automated tests in virtual machines. Beyond that:

| What | Status |
|---|---|
| Hole punching through a NAT | Works on a real network. |
| Local discovery (mDNS) | Works on a real network. |
| Lighthouse certificates | Tested against a local test authority only, not Let's Encrypt. |
| nix-darwin module | Never run. |

## Areas to explore

- **Getting past a difficult NAT.** IPv6 on members and lighthouse; one
  member with a forwarded UDP port and its public address in `addrs`; a
  shared VPN address in `addrs`; port mapping switched on in the router.
- **A relay close to home.** A lighthouse on the home network, or members
  relaying for each other.
- **A cache held by the daemon** instead of the Nix store, for machines
  that only serve others.

## Development

```console
$ nix develop
$ cargo test --workspace
$ cargo clippy --all-targets
$ nix flake check        # tests, clippy and five NixOS VM tests
$ nix build .#chaos.x86_64-linux -L   # tries to break seven machines on purpose
```

| Crate | Contents |
|---|---|
| `compadrix-core` | Store paths, narinfo, manifest, identity string, wire messages |
| `compadrix-crypto` | Hybrid identity and signatures, the key exchange group, the local Nix key |
| `compadrix-store` | Nix store access and an in-memory store for tests |
| `compadrix-net` | Transport, handshake, local discovery, requests |
| `compadrix-daemon` | Local cache server, publishing, copies, lighthouse |
| `compadrix` | The CLI |

## License

MIT. See [LICENSE](LICENSE).
