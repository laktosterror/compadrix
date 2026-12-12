# Installing compadrix — handover for an agent

This file tells an agent (or a person) how to install compadrix on a set of
NixOS machines and how to prove that it works. Read it top to bottom before
changing anything. [README.md](README.md) describes the options;
[DESIGN.md](DESIGN.md) explains why things are the way they are.

## What you are installing

compadrix lets machines that trust each other share Nix builds of selected
packages, so only one of them has to compile.

- A **member** fetches builds, re-shares what it holds, and publishes its own
  builds of the packages it names.
- A **lighthouse** (optional) lets members reach each other outside the local
  network. It needs a public address and knows nothing about the members.

## Ask the owner first

Do not guess these. Get an answer for each before you start.

1. Which machines become members, and what is each one called?
2. Which package names should be shared, and which machine builds each one?
3. Is a lighthouse wanted? If so: on which machine, under which public DNS
   name, and how does that machine obtain TLS certificates?
4. May you open firewall ports on the members (UDP 37516, and UDP 5353 for
   local discovery) and on the lighthouse (TCP 443, UDP 7842)?
5. How are the machines deployed (one flake for all hosts, or one per host)?

## Requirements

- NixOS with flakes on every member. A nix-darwin module exists but has never
  been run; treat macOS as unsupported.
- All members should run the same compadrix release. Members whose protocol
  versions differ do not work together; `compadrix status` then shows the
  other one's version followed by `(incompatible)`.
- For a build made on one machine to be usable on another, both must evaluate
  the package to the **same store path**: same source revision, same nixpkgs,
  same architecture. Hosts that share one `flake.lock` get this for free.
  Hosts with their own lock files should not make the shared packages
  follow their nixpkgs (`inputs.<package>.inputs.nixpkgs.follows`): drop
  that line, so each package is built with the nixpkgs pinned in its own
  repository and comes out the same everywhere. See "Getting the same build
  on every machine" in the README.

## Rules

- Never copy, print or commit `/var/lib/compadrix/identity.key` or
  `/var/lib/compadrix/nix-key.secret`. Each machine creates its own.
- The `cpx1…` identity strings are public keys. They are safe to put in
  configuration and in version control.
- Change only the options described here. Ask before touching anything else
  on the machines.
- Deploy in the two phases below. The identities do not exist until the first
  deploy has run.

## Phase 1 — install and create identities

Add the flake input and the module to every machine, members and lighthouse
alike:

```nix
# flake.nix
inputs.compadrix.url = "github:laktosterror/compadrix";

# in each host's module list
compadrix.nixosModules.default
```

Enable it on every member:

```nix
services.compadrix.member.enable = true;
```

and on the lighthouse, if there is one:

```nix
services.compadrix = {
  lighthouse.enable = true;
  lighthouse.domain = "lh.example.net";   # the owner's DNS name
  openFirewall = true;
};
```

A machine can be both: set `member.enable` and `lighthouse.enable` together.
A group can also have more than one lighthouse; members then list all of them.

The lighthouse takes its certificate from `security.acme` for that domain, so
`security.acme.acceptTerms`, a contact address and a working challenge method
must already be configured on that machine. To use existing certificate files
instead, set `lighthouse.tls.acme = false` and point `lighthouse.tls.certFile`
and `lighthouse.tls.keyFile` at them.

Deploy all machines. On the first deploy the Nix daemon restarts once on each
machine; that is expected.

Then read the identity of every machine, lighthouse included:

```console
$ sudo compadrix identity                # on a member
$ sudo compadrix identity --lighthouse   # on a lighthouse
cpx1…
```

A machine that is both has two identities, one per role. Read both.
Record each string next to the machine's name.

## Phase 2 — declare trust and roles

Put the members in one file and import it on **every member** (not on the
lighthouse). A machine ignores its own entry, so the same file works
everywhere.

```nix
# compadrix-members.nix
{
  services.compadrix.members = {
    desktop = { key = "cpx1…"; accept = [ "myapp" "mytool" ]; };
    homelab = { key = "cpx1…"; accept = [ "mylib" ]; };
    laptop  = { key = "cpx1…"; };
  };

  # only if there is a lighthouse
  services.compadrix.lighthouses.main = {
    url = "https://lh.example.net";
    key = "cpx1…";   # the lighthouse's identity
  };
}
```

- `accept` lists the package names that are trusted when **that** machine
  built them. Leave it out for machines that build nothing for others.
- A name matches a store path named exactly that or that followed by
  `-<anything>`: `myapp` matches `myapp-1.2.0` and `myapp-deps-1.2.0`.
  `*` is a wildcard; `[ "*" ]` accepts everything the machine signs.
- Matching is strict. A package's runtime dependency that is not in
  cache.nixos.org and has a different name must be listed as well.

On each machine that builds packages for the others, name them:

```nix
services.compadrix = {
  member.enable = true;
  publish = [ "myapp" "mytool" ];
  openFirewall = true;
};
```

On machines that only fetch and re-share:

```nix
services.compadrix = { member.enable = true; openFirewall = true; };
```

On one machine that is always on, if there is one, keep a copy of every
build, so builds stay available when their builder is off:

```nix
services.compadrix = {
  member.enable = true;
  replicate = "always";
  openFirewall = true;
};
```

Every name in a machine's `publish` list should appear in that machine's
`accept` list in the shared file, or nobody will take what it builds.

Deploy all members again.

## A lighthouse in a container

For a lighthouse on a machine that is not NixOS. Members are unaffected:
they pin and use it like any other lighthouse.

The image is published for every release, for x86_64 and arm64; a pull
picks the right one for the machine:

```console
$ docker pull ghcr.io/laktosterror/compadrix-lighthouse:latest
```

or built from the flake: `nix build .#lighthouse-image`, then
`docker load < result`. Podman works the same way.

```console
$ docker run -d --name lighthouse --restart unless-stopped \
    -p 443:8443/tcp -p 7842:7842/udp \
    -v compadrix-lighthouse:/data \
    -v /etc/letsencrypt/live/lh.example.net:/certs:ro \
    ghcr.io/laktosterror/compadrix-lighthouse:latest

$ docker exec lighthouse compadrix identity
cpx1…          # what members pin as lighthouses.<name>.key
```

- `/data` holds the lighthouse's identity. Keep it on a volume: a new
  identity means every member has to pin a new key.
- `/certs` must contain `fullchain.pem` and `key.pem` for the lighthouse's
  DNS name, readable by uid 1000. The container does not obtain or renew
  certificates. Restart it after a renewal so it loads the new one.
- TCP 443 and UDP 7842 must reach it from the internet.
- To set a token, a quota or other ports, mount your own file over
  `/etc/compadrix/lighthouse.json`. It takes the same settings the NixOS
  module writes.

## Verify

Run these on each member. Stop and report if any step fails.

```console
$ systemctl is-active compadrix.socket compadrix.service
active
active

$ curl -sf http://127.0.0.1:37515/nix-cache-info
StoreDir: /nix/store
WantMassQuery: 1
Priority: 50

$ nix config show | grep -E '^(substituters|trusted-public-keys)'
# must contain http://127.0.0.1:37515 and a key named compadrix-<host>-1

$ compadrix status
# Lighthouses: "relay  connected (home relay)" and "identity  verified"
# Members: every other member, "connected" for those that are up
# VERSION: what each member and lighthouse runs; "(incompatible)" after a
#   member's version means the two cannot work together until both are updated
# Exit status 0; 2 means something needs attention (the output says what).
# `compadrix status --json` gives the same as JSON.
```

Then prove one build travels end to end:

1. On a publishing machine, build one of its `publish` packages. The build
   must actually run there; a path fetched from a cache is not published.
2. On that machine, `compadrix published` must list the build.
3. On another member, build the same package from the same flake revision.
   Nix should fetch it instead of compiling. `journalctl -u compadrix` on the
   fetching machine shows a line `fetching path=… from=…`.

To check in advance that two machines agree on the path:

```console
$ nix eval --raw .#nixosConfigurations.<host>.pkgs.myapp.outPath   # the same on both
```

## When it does not work

| Symptom | Likely cause |
|---|---|
| A member shows `not connected` | It is off or asleep, the firewall blocks UDP 37516, or (across networks) the lighthouse is unreachable. |
| Two members on the same network connect `via relay`, or not at all without a lighthouse | Local discovery needs UDP 5353 and UDP 37516 open on **both**; set `openFirewall = true`. The journal says `local network discovery (mDNS) is active on these addresses` with the addresses in use, and `found a member on the local network (mDNS)` for each member it hears. |
| Lighthouse shows `identity  MISMATCH` | The pinned `key` is not the lighthouse's identity. Re-read it with `compadrix identity` on the lighthouse. |
| Lighthouse shows `relay  not connected, retrying` | This member has no live connection to the lighthouse; the line shows the last error. Right after the daemon starts this can take a while. If it persists: DNS, certificate or firewall. TCP 443 and UDP 7842 must reach it. |
| Looking for the lighthouse's log | The lighthouse runs as `compadrix-lighthouse.service` (`journalctl -u compadrix-lighthouse`); the member is `compadrix.service`. |
| Lighthouse identity is not `verified` | `compadrix status` says why after the identity state, and the journal logs the same text once when the check first fails and again whenever the reason changes. On the lighthouse, the journal says `identity service ready` once members can verify it. |
| Lighthouse shows `relay  connected` but `identity  no answer` | The relay is reachable but its identity service did not respond, so the pinned key could not be confirmed and the lighthouse is not used yet. It is asked again automatically. If it persists: the pinned `key` may be wrong (a key that belongs to no running lighthouse gets no answer at all, so compare it with `compadrix identity` on the lighthouse), or the lighthouse runs a different compadrix version. |
| Lighthouse is behind a reverse proxy and unreachable | Members offer one key exchange only, the standard post-quantum hybrid X25519MLKEM768. A proxy that terminates TLS must support X25519MLKEM768 and connect to the lighthouse over HTTPS; otherwise it must pass TCP through untouched. |
| Nix builds instead of fetching | The two machines want different store paths (the journal then says `built here although a member has a build with the same name and version`; `compadrix why <name>` names the cause), the name is missing from `publish` or `accept`, or the builder has not built it yet. |
| It still builds after the builder has built | Nix remembers "not found" answers for a minute (`narinfo-cache-negative-ttl`, which the module sets). Wait a minute and rebuild. |
| The journal says `could not publish … cannot open connection to remote store` | The Nix daemon turned the `compadrix` user away. The module adds it to `extra-allowed-users`; check that nothing overrides that on a host with a restricted `allowed-users`. |
| `compadrix published` does not list a build | The path was substituted, not built, on that machine; or its name does not match `publish`. `compadrix publish <path>` shares it explicitly. |
| A build is not copied to another member unasked | That member was not running or not reachable when the build was published, has `replicate` off (the default) or is on battery with `on-ac`, or does not list the package under `accept` for the builder. It still fetches on demand. |
| A laptop does not share | On battery a member exits when idle and only shares while awake. It returns on mains power or when Nix next needs it. |

For more detail in the journal, set
`systemd.services.compadrix.environment.COMPADRIX_LOG = "debug";` and redeploy.

## Day-to-day

- Add a machine: run phase 1 on it, add its line to the shared file, redeploy
  the members. Its key does not have to be sent over: give the new machine
  the shared file (so it knows the existing members), and `compadrix seen` on
  a member it reached lists the newcomer with its key and a line to paste.
  Have the owner confirm the first and last characters of the key first.
- Remove a machine: delete its line and redeploy.
- Update compadrix: `nix flake update compadrix`, then redeploy **all**
  machines together.
- Stop sharing a package: remove it from `publish` and run
  `compadrix unpublish <name>` on the machine that built it.

## What to report back

- Each machine's name, role and identity string.
- The output of `compadrix status` on every member.
- Whether the end-to-end check passed, and between which two machines.
- Anything you were asked to do that this file does not cover.
