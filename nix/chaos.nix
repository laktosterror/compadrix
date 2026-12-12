# Trying to break compadrix. Not part of `nix flake check`: it is slow, and
# it builds two older releases to mix versions. Run it with
#
#   nix build .#chaos.x86_64-linux -L
#
# Seven machines on one network:
#
#   lighthouse  lighthouse only, this version
#   a           builds; lighthouse and local discovery
#   b           builds; lighthouse only (no local discovery)
#   c           local discovery only (no lighthouse)
#   d           lighthouse only, firewall shut
#   e           compadrix 1.8.2 (works with this version); builds too
#   f           compadrix 1.7.1 (does not)
#
# Every attempt is recorded and the run goes on; the test fails at the end
# with a list of what broke.
{
  self,
  pkgs,
  crane,
}:

let
  system = pkgs.stdenv.hostPlatform.system;
  keys = {
    lighthouse = "cpx1p3xfxztwhpvjbqmf4qu5s2ixq5tpnomjvyk72yyounia3x6ehrqpml22kzcc4zaizcg4t76xvtwub3pmuwebtx7h3jam5af2wtv5xui";
    a = "cpx1bsgpkerokssxvvxmltya2tmatbuyfbsxtdadvmmdoqjzkyvn6jvn2uctqrqg46xktlrn2y2dptyefrcsky6jor2cn7setnekijuvtcy";
    b = "cpx13uyxbrvqzoxotioidwjwkzvzcri2m7l6fhywbvz3gfvxl2jxjeyt4kqqscgyhxf3jhn5b5nhgjpasgeko4izivim5qrydr2c5ojgrzq";
    c = "cpx17lj4i2v7lifuaujjkarldaxhmglln6qfq4jaxwba7revbhse7phnryawzmzpyux4nocorv72vlpbdu3d46dmxrclr3kmbfu6z34nn4i";
    d = "cpx1d46yrymzhaffr5d3tfcic3ut4hvwdtbs3dn4hgttb7ey5cwn4q6h5cj2brxxm6sxe5nndfojjkoalu7uhfmjwlryh3ewr423jpuufhi";
    e = "cpx1rukiscwwelsiyhijd3edpab7j6hfftupheiqokxwtmykaocu5v66vkcwbytdvtuj5kncg67rlhcwroroktpy2yy4pnoasojdpfhz2fa";
    f = "cpx1yw2nd6pux7gz7z6c22yo7nhar2dm3mjrdmjxoauqmabv6yj4y5jn577wjyht2linbcl5pkx2si5mtywss5bbtfl2bnorg7znqn4hhdq";
  };
  keyFile = {
    a = "builder";
    b = "hub";
    c = "laptop";
    d = "home-lighthouse";
    e = "chaos-e";
    f = "chaos-f";
  };

  # An older release: its package and its NixOS module.
  release =
    { tag, hash }:
    let
      src = pkgs.fetchFromGitHub {
        owner = "laktosterror";
        repo = "compadrix";
        rev = tag;
        inherit hash;
      };
      package = (pkgs.callPackage "${src}/nix/package.nix" { craneLib = crane.mkLib pkgs; }).package;
    in
    import "${src}/nix/module.nix" { packages.${system}.compadrix = package; };
  modules = {
    current = self.nixosModules.default;
    "1.8.2" = release {
      tag = "v1.8.2";
      hash = "sha256-jkcSXPCUR8d9f+HXjpPCznLEs/v265c0pl28txIyGLk=";
    };
    "1.7.1" = release {
      tag = "v1.7.1";
      hash = "sha256-N9EN9bkQo2lvrkwso0SauJBANeDqtGp4RMUqso4oWgU=";
    };
  };

  # Things to build. `/bin/sh` is all a build has, so no tools.
  drv = name: script: ''
    derivation {
      name = "${name}";
      system = builtins.currentSystem;
      builder = "/bin/sh";
      args = [ "-c" ${builtins.toJSON script} ];
    }
  '';
  small = name: drv name "echo ${name} > $out";
  # About 16 MB, the same on every machine.
  large =
    name:
    drv name ''s=${name}xx; i=0; while [ $i -lt 21 ]; do s="$s$s"; i=$((i+1)); done; echo "$s" > $out'';
  builds = {
    "myapp-1.nix" = small "myapp-1.0";
    "myapp-2.nix" = small "myapp-2.0";
    "myapp-3.nix" = small "myapp-3.0";
    "myapp-old.nix" = small "myapp-0.9";
    "legacy.nix" = small "legacy-1.0";
    "big-1.nix" = large "big-1.0";
    "big-2.nix" = large "big-2.0";
    # Differs from machine to machine: the same store path, other contents.
    "flaky.nix" = drv "flaky-1.0" "read u < /proc/sys/kernel/random/uuid; echo $u > $out";
  };

  member =
    {
      name,
      version ? "current",
      lighthouse ? true,
      mdns ? true,
      firewall ? true,
      publish ? [ ],
    }:
    { nodes, ... }:
    {
      imports = [ modules.${version} ];
      systemd.tmpfiles.rules = [
        "d /var/lib/compadrix 0755 compadrix compadrix -"
        "C /var/lib/compadrix/identity.key 0600 compadrix compadrix - ${./test + "/${keyFile.${name}}.key"}"
      ];
      services.compadrix = {
        member.enable = true;
        replicate = "always";
        openFirewall = firewall;
        inherit mdns publish;
        upstreamCaches = [ ];
        members = {
          a = {
            key = keys.a;
            accept = [
              "myapp"
              "big"
              "flaky"
            ];
          };
          b = {
            key = keys.b;
            accept = [
              "myapp"
              "big"
              "flaky"
            ];
          };
          c.key = keys.c;
          d.key = keys.d;
          e = {
            key = keys.e;
            accept = [ "legacy" ];
          };
          f.key = keys.f;
        };
        lighthouses = pkgs.lib.optionalAttrs lighthouse {
          main = {
            url = "http://${nodes.lighthouse.networking.primaryIPAddress}:3340";
            key = keys.lighthouse;
          };
        };
      };
      nix.settings.substituters = pkgs.lib.mkForce [ ];
      nix.settings.narinfo-cache-negative-ttl = 0;
      environment.etc = pkgs.lib.mapAttrs' (file: text: {
        name = "builds/${file}";
        value.text = text;
      }) builds;
    };
in
pkgs.testers.runNixOSTest {
  name = "compadrix-chaos";

  nodes.lighthouse = {
    imports = [ modules.current ];
    systemd.tmpfiles.rules = [
      "d /var/lib/compadrix-lighthouse 0755 compadrix compadrix -"
      "C /var/lib/compadrix-lighthouse/identity.key 0600 compadrix compadrix - ${./test/lighthouse.key}"
    ];
    services.compadrix.lighthouse = {
      enable = true;
      tls.enable = false;
      httpBind = "0.0.0.0:3340";
    };
    networking.firewall.allowedTCPPorts = [ 3340 ];
  };

  nodes.a = member {
    name = "a";
    publish = [
      "myapp"
      "big"
      "flaky"
    ];
  };
  nodes.b = member {
    name = "b";
    mdns = false;
    publish = [
      "myapp"
      "big"
      "flaky"
    ];
  };
  nodes.c = member {
    name = "c";
    lighthouse = false;
  };
  nodes.d = {
    imports = [
      (member {
        name = "d";
        mdns = false;
        firewall = false;
      })
    ];
    # This one loses power in the test: keep its store on disk, as a real
    # machine does, instead of in memory.
    virtualisation.writableStoreUseTmpfs = false;
  };
  nodes.e = member {
    name = "e";
    version = "1.8.2";
    publish = [ "legacy" ];
  };
  nodes.f = member {
    name = "f";
    version = "1.7.1";
  };

  testScript =
    { nodes, ... }:
    ''
      import json
      import time

      address = {
          "lighthouse": "${nodes.lighthouse.networking.primaryIPAddress}",
          "a": "${nodes.a.networking.primaryIPAddress}",
      }
      members = {"a": a, "b": b, "c": c, "d": d, "e": e, "f": f}
      current = [a, b, c, d]
      broke = []

      def attempt(what, body):
          """Run one attempt; note what broke and carry on."""
          try:
              with subtest(what):
                  body()
          except Exception as error:  # noqa: BLE001
              text = str(error).strip().splitlines()[-1][:300] if str(error).strip() else repr(error)
              broke.append((what, text))
              print(f"### BROKE: {what}: {text}")

      def status(machine):
          return json.loads(machine.succeed("compadrix status --json || true"))

      def connected(machine):
          return {m["name"]: m["connected"] for m in status(machine)["members"]}

      def build(machine, file):
          return machine.succeed(f"nix-build /etc/builds/{file} --no-out-link").strip()

      def arrives(machine, path, within=180):
          machine.wait_until_succeeds(f"test -e {path}", timeout=within)

      def pins(machine, name):
          return int(machine.succeed(
              f"ls /var/lib/compadrix/replicas/*/ 2>/dev/null | grep -c -- '-{name}$' || true"
          ).strip())

      def alive(machine):
          machine.succeed("systemctl is-active compadrix.socket")
          machine.succeed("curl -sf --max-time 20 http://127.0.0.1:37515/nix-cache-info >/dev/null")

      start_all()
      lighthouse.wait_for_unit("compadrix-lighthouse.service")
      for machine in members.values():
          machine.wait_for_unit("compadrix.service")

      # 1 ----------------------------------------------------------------
      def mesh():
          time.sleep(45)
          table = {name: connected(machine) for name, machine in members.items() if name != "f"}
          for name, row in table.items():
              print(name, row)
          expect = [("a", "b"), ("a", "c"), ("a", "d"), ("a", "e"), ("b", "d"), ("b", "e"), ("d", "e")]
          missing = [pair for pair in expect if not (table[pair[0]].get(pair[1]) or table[pair[1]].get(pair[0]))]
          assert not missing, f"not connected: {missing}"
      attempt("members with different settings find each other", mesh)

      # 2 ----------------------------------------------------------------
      paths = {}
      def first_build():
          paths["v1"] = build(a, "myapp-1.nix")
          for name in ("b", "c", "d", "e"):
              arrives(members[name], paths["v1"])
      attempt("a build reaches members on every kind of connection, and the 1.8.2 one", first_build)

      def old_stays_out():
          assert f.succeed(f"test -e {paths['v1']} && echo yes || echo no").strip() == "no"
          # A 1.7.1 member hangs up without saying why, so from here it is
          # either "incompatible" (it dialed first) or "turned away".
          told = {m["name"]: m for m in status(a)["members"]}["f"]
          assert told.get("incompatible") or "turned this machine away" in told.get("last_error", ""), told
          f.succeed("systemctl is-active compadrix.service")
      attempt("the 1.7.1 member is told apart and gets nothing", old_stays_out)

      # 3 ----------------------------------------------------------------
      def newer_version():
          paths["v2"] = build(b, "myapp-2.nix")
          for name in ("a", "c", "d", "e"):
              arrives(members[name], paths["v2"])
          for name in ("c", "d"):
              members[name].wait_until_succeeds(
                  "test \"$(ls /var/lib/compadrix/replicas/*/ 2>/dev/null | grep -c -- '-myapp-1.0$' || true)\" = 0",
                  timeout=120,
              )
      attempt("a newer version from another builder replaces the copies of the older one", newer_version)

      def older_version():
          paths["old"] = build(a, "myapp-old.nix")
          a.wait_until_succeeds("compadrix published | grep -q myapp-0.9", timeout=60)
          time.sleep(40)
          for name in ("b", "c", "d"):
              assert pins(members[name], "myapp-0.9") == 0, f"{name} copied the older version"
      attempt("an older version published later is not copied", older_version)

      # 4 ----------------------------------------------------------------
      def from_the_old_member():
          paths["legacy"] = build(e, "legacy.nix")
          for name in ("a", "b", "d"):
              arrives(members[name], paths["legacy"])
      attempt("a build made on the 1.8.2 member reaches the current ones", from_the_old_member)

      # 5 ----------------------------------------------------------------
      def partition():
          c.block()
          paths["v3"] = build(a, "myapp-3.nix")
          arrives(d, paths["v3"])
          time.sleep(20)
          c.unblock()
          arrives(c, paths["v3"], within=300)
      attempt("a member cut off while a build is published gets it after it is back", partition)

      # 6 ----------------------------------------------------------------
      def lighthouse_restart_mid_transfer():
          paths["big1"] = build(a, "big-1.nix")
          d.wait_until_succeeds("journalctl -u compadrix.service | grep -q 'fetching path=big-1.0'", timeout=120)
          lighthouse.succeed("systemctl restart compadrix-lighthouse.service")
          arrives(d, paths["big1"], within=420)
          assert d.succeed(f"stat -c %s {paths['big1']}").strip() == a.succeed(f"stat -c %s {paths['big1']}").strip()
      attempt("the lighthouse restarts while a large build is relayed", lighthouse_restart_mid_transfer)

      def receiver_killed_mid_transfer():
          paths["big2"] = build(a, "big-2.nix")
          c.wait_until_succeeds("journalctl -u compadrix.service | grep -q 'fetching path=big-2.0'", timeout=120)
          c.succeed("systemctl kill --signal=SIGKILL compadrix.service")
          time.sleep(5)
          alive(c)
          arrives(c, paths["big2"], within=300)
      attempt("the receiving daemon is killed in the middle of a copy", receiver_killed_mid_transfer)

      # 7 ----------------------------------------------------------------
      def damaged_state():
          b.succeed(
              "systemctl stop compadrix.socket compadrix.service",
              "cd /var/lib/compadrix && for f in seen.json last-seen.json manifest.bin seen-versions.json replicas/in-use.json known/*; do"
              " [ -e \"$f\" ] && head -c 37 /dev/urandom > \"$f\"; done; true",
              "systemctl start compadrix.socket compadrix.service",
          )
          alive(b)
          b.wait_until_succeeds("compadrix published | grep -q myapp-2.0", timeout=60)
      attempt("derived state files are overwritten with rubbish", damaged_state)

      def damaged_roots():
          before = b.succeed("compadrix published").strip()
          b.succeed(
              "systemctl stop compadrix.socket compadrix.service",
              "cp /var/lib/compadrix/roots.json /root/roots.json.good",
              "head -c 50 /dev/urandom > /var/lib/compadrix/roots.json",
              "systemctl start compadrix.socket",
          )
          try:
              alive(b)
          finally:
              b.succeed(
                  "systemctl stop compadrix.socket compadrix.service || true",
                  "cp /root/roots.json.good /var/lib/compadrix/roots.json",
                  "chown compadrix:compadrix /var/lib/compadrix/roots.json",
                  "systemctl start compadrix.socket compadrix.service",
              )
              b.wait_until_succeeds("curl -sf http://127.0.0.1:37515/nix-cache-info >/dev/null", timeout=60)
          assert before
      attempt("the list of published builds is overwritten with rubbish", damaged_roots)

      # 8 ----------------------------------------------------------------
      def rubbish_on_the_wire():
          c.succeed(
              f"for i in $(seq 40); do head -c $((RANDOM % 1400 + 1)) /dev/urandom > /dev/udp/{address['a']}/37516; done",
              f"for i in $(seq 10); do (exec 3<>/dev/tcp/{address['lighthouse']}/3340; head -c 600 /dev/urandom >&3; exec 3>&-) || true; done",
              "curl -s --max-time 10 \"http://127.0.0.1:37515/$(head -c 3000 /dev/zero | tr '\\0' a).narinfo\" >/dev/null || true",
              "curl -s --max-time 10 http://127.0.0.1:37515/nar/../../etc/passwd >/dev/null || true",
              "curl -s --max-time 10 'http://127.0.0.1:37515/compadrix/status?live&x=%00%ff' >/dev/null || true",
          )
          alive(a)
          alive(c)
          lighthouse.succeed("systemctl is-active compadrix-lighthouse.service")
          assert connected(a).get("b"), "a lost b"
      attempt("random bytes and odd requests are thrown at the daemons", rubbish_on_the_wire)

      # 9 ----------------------------------------------------------------
      def churn():
          path = paths["v3"]
          for _ in range(12):
              a.succeed(f"compadrix unpublish {path}; compadrix publish {path}")
          a.succeed("compadrix published | grep -q myapp-3.0")
          d.wait_until_succeeds(
              "test \"$(ls /var/lib/compadrix/replicas/*/ 2>/dev/null | grep -c -- '-myapp-3.0$' || true)\" = 1",
              timeout=180,
          )
          seen = {m["name"]: m for m in status(d)["members"]}["a"]
          assert seen["publishes"] == len(a.succeed("compadrix published").split()), seen
      attempt("a build is unpublished and published again many times in a row", churn)

      # 10 ---------------------------------------------------------------
      def same_path_other_contents():
          # Off the network for its build, or it would be offered a's
          # build and fetch it instead of building.
          b.block()
          paths["flaky"] = build(a, "flaky.nix")
          assert build(b, "flaky.nix") == paths["flaky"]
          b.unblock()
          assert a.succeed(f"cat {paths['flaky']}") != b.succeed(f"cat {paths['flaky']}")
          arrives(d, paths["flaky"], within=240)
          print("d has", d.succeed(f"cat {paths['flaky']}").strip(),
                "a built", a.succeed(f"cat {paths['flaky']}").strip(),
                "b built", b.succeed(f"cat {paths['flaky']}").strip())
          failed = int(d.succeed("journalctl -u compadrix.service | grep -c 'could not copy a published build' || true").strip())
          assert failed <= 2, f"d kept failing to copy: {failed} times"
          alive(d)
      attempt("two builders publish the same path with different contents", same_path_other_contents)

      # 11 ---------------------------------------------------------------
      def power_cut():
          held = pins(d, "myapp-3.0")
          d.crash()
          d.start()
          d.wait_for_unit("compadrix.service")
          alive(d)
          assert pins(d, "myapp-3.0") == held, "copies changed over a power cut"
          # What was written to disk is still there, or is fetched again.
          arrives(d, paths["v3"], within=240)
          d.wait_until_succeeds("compadrix status --json | grep -q '\"connected\": true'", timeout=180)
      attempt("a member loses power and comes back", power_cut)

      def garbage_collection():
          d.succeed("nix-collect-garbage >/dev/null 2>&1 || true")
          d.succeed(f"test -e {paths['v3']}")
          alive(d)
      attempt("garbage collection on a member that holds copies", garbage_collection)

      # 12 ---------------------------------------------------------------
      def clock_jump():
          c.succeed("systemctl stop systemd-timesyncd.service || true; date -s '+3 days' >/dev/null")
          c.succeed("systemctl restart compadrix.service")
          alive(c)
          c.wait_until_succeeds("compadrix status --json | grep -q '\"connected\": true'", timeout=180)
          c.succeed("date -s '-3 days' >/dev/null")
      attempt("a member's clock is three days ahead", clock_jump)

      # 13 ---------------------------------------------------------------
      def withdraw_everything():
          for machine, names in ((a, "myapp big flaky"), (b, "myapp big flaky"), (e, "legacy")):
              machine.succeed(f"for n in {names}; do compadrix unpublish $n || true; done")
          for name in ("c", "d"):
              members[name].wait_until_succeeds(
                  "test \"$(ls /var/lib/compadrix/replicas/*/ 2>/dev/null | grep -c . || true)\" = 0",
                  timeout=240,
              )
      attempt("everything is withdrawn everywhere", withdraw_everything)

      # ------------------------------------------------------------------
      def still_standing():
          for name, machine in members.items():
              machine.succeed("systemctl is-active compadrix.socket")
              crashes = machine.succeed(
                  "journalctl -b -u compadrix.service | grep -ci 'panicked\\|core dumped\\|segfault' || true"
              ).strip()
              assert crashes == "0", f"{name}: the daemon crashed {crashes} time(s)"
          lighthouse.succeed("systemctl is-active compadrix-lighthouse.service")
      attempt("nothing crashed along the way", still_standing)

      for name, machine in members.items():
          print(f"--- {name}: warnings and errors")
          print(machine.succeed(
              "journalctl -b -u compadrix.service --no-pager | grep -E ' (WARN|ERROR) ' | cut -c1-260"
              " | sed -E 's/^[A-Za-z]+ [0-9]+ [0-9:]+ //' | sort | uniq -c | sort -rn | head -n 12 || true"
          ))

      print(f"\n=== {len(broke)} of the attempts broke something ===")
      for what, why in broke:
          print(f"  - {what}\n      {why}")
      assert not broke, f"{len(broke)} attempts broke something"
    '';
}
