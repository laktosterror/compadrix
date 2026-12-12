# Four machines: a lighthouse, a builder and two other nodes. Nodes only
# know each other's keys, so they have to meet through the lighthouse.
{ self, pkgs }:

let
  keys = {
    lighthouse = "cpx1p3xfxztwhpvjbqmf4qu5s2ixq5tpnomjvyk72yyounia3x6ehrqpml22kzcc4zaizcg4t76xvtwub3pmuwebtx7h3jam5af2wtv5xui";
    builder = "cpx1bsgpkerokssxvvxmltya2tmatbuyfbsxtdadvmmdoqjzkyvn6jvn2uctqrqg46xktlrn2y2dptyefrcsky6jor2cn7setnekijuvtcy";
    hub = "cpx13uyxbrvqzoxotioidwjwkzvzcri2m7l6fhywbvz3gfvxl2jxjeyt4kqqscgyhxf3jhn5b5nhgjpasgeko4izivim5qrydr2c5ojgrzq";
    laptop = "cpx17lj4i2v7lifuaujjkarldaxhmglln6qfq4jaxwba7revbhse7phnryawzmzpyux4nocorv72vlpbdu3d46dmxrclr3kmbfu6z34nn4i";
    homeLighthouse = "cpx1d46yrymzhaffr5d3tfcic3ut4hvwdtbs3dn4hgttb7ey5cwn4q6h5cj2brxxm6sxe5nndfojjkoalu7uhfmjwlryh3ewr423jpuufhi";
  };
  token = pkgs.writeText "compadrix-test-token" "vm-test-token";

  # Fixed test identities, so keys are known when the config is evaluated.
  identityIn = dir: name: {
    systemd.tmpfiles.rules = [
      "d ${dir} 0755 compadrix compadrix -"
      "C ${dir}/identity.key 0600 compadrix compadrix - ${./test + "/${name}.key"}"
    ];
  };
  identity = identityIn "/var/lib/compadrix";
  lighthouseIdentity = identityIn "/var/lib/compadrix-lighthouse";

  # What every node host shares: the same node list and lighthouse.
  shared =
    { nodes, ... }:
    {
      imports = [ self.nixosModules.default ];
      services.compadrix = {
        member.enable = true;
        mdns = false; # force discovery through the lighthouses
        members.builder = {
          key = keys.builder;
          accept = [ "myapp" ];
        };
        members.hub.key = keys.hub;
        members.laptop.key = keys.laptop;
        # Two lighthouses: a machine that is only that, and one that is
        # also a member.
        lighthouses.vps = {
          url = "http://${nodes.lighthouse.networking.primaryIPAddress}:3340";
          key = keys.lighthouse;
          tokenFile = token;
        };
        lighthouses.home = {
          url = "http://${nodes.hub.networking.primaryIPAddress}:3340";
          key = keys.homeLighthouse;
          tokenFile = token;
        };
      };
      # No internet in the test network.
      nix.settings.substituters = pkgs.lib.mkForce [ ];
      nix.settings.narinfo-cache-negative-ttl = 0;
      # A hardened host: only root may talk to the Nix daemon by default.
      nix.settings.allowed-users = [ "root" ];
    };

  # A package in two steps, as crane makes of a Rust program: the slow
  # part, which depends only on the dependencies, and the last step, which
  # changes with every commit.
  engine = version: ''
    let
      deps = derivation {
        name = "myapp-engine-deps-1.0";
        system = builtins.currentSystem;
        builder = "/bin/sh";
        args = [ "-c" "echo the slow part > $out" ];
      };
    in
    derivation {
      name = "myapp-engine-${version}";
      system = builtins.currentSystem;
      builder = "/bin/sh";
      args = [ "-c" "read slow < ${"$"}{deps}; echo $slow, then commit ${version} > $out" ];
    }
  '';

  build = name: ''
    derivation {
      name = "${name}";
      system = builtins.currentSystem;
      builder = "/bin/sh";
      args = [ "-c" "echo hello from ${name} > $out" ];
    }
  '';
in
pkgs.testers.runNixOSTest {
  name = "compadrix";

  nodes.lighthouse = {
    imports = [
      self.nixosModules.default
      (identity "lighthouse")
    ];
    # Set up the older way (`enable` + `mode`): it must keep working, and
    # keep its identity where it always was.
    services.compadrix = {
      enable = true;
      mode = "lighthouse";
      lighthouse = {
        tls.enable = false; # plain HTTP: no certificate authority in the test
        httpBind = "0.0.0.0:3340";
        tokenFile = token;
      };
    };
    networking.firewall.allowedTCPPorts = [ 3340 ];
  };

  nodes.builder = {
    imports = [
      shared
      (identity "builder")
    ];
    services.compadrix = {
      publish = [ "myapp" ];
      upstreamCaches = [ ];
      openFirewall = true;
    };
    environment.etc."myapp.nix".text = build "myapp-0.1.0";
    environment.etc."tools.nix".text = build "myapp-tools-0.1.0";
    environment.etc."other.nix".text = build "secret-project-1.0";
    environment.etc."engine.nix".text = engine "1.0";
  };

  # Stays up (a VM has no battery) and re-shares what it fetched.
  # A member that is also a lighthouse and keeps a copy of everything: the
  # always-on machine of the group.
  nodes.hub = {
    imports = [
      shared
      (identity "hub")
      (lighthouseIdentity "home-lighthouse")
    ];
    # The same name and version as the builder's package, but another
    # build: what two machines with different lock files end up with.
    environment.etc."twin.nix".text = ''
      derivation {
        name = "myapp-0.1.0";
        system = builtins.currentSystem;
        builder = "/bin/sh";
        args = [ "-c" "echo built from other inputs > $out" ];
      }
    '';
    services.compadrix = {
      openFirewall = true;
      replicate = "always";
      lighthouse = {
        enable = true;
        tls.enable = false;
        httpBind = "0.0.0.0:3340";
        tokenFile = token;
      };
    };
    networking.firewall.allowedTCPPorts = [ 3340 ];
  };

  # Shares only while fetching, to exercise idle exit.
  nodes.laptop = {
    imports = [
      shared
      (identity "laptop")
    ];
    # A commit further than the builder.
    environment.etc."engine.nix".text = engine "1.1";
    services.compadrix = {
      stayAwake = "never";
      idleTimeout = 10;
      replicate = "off";
    };
  };

  testScript = ''
    start_all()

    lighthouse.wait_for_unit("compadrix-lighthouse.service")
    lighthouse.wait_for_open_port(3340)
    assert "${keys.lighthouse}" in lighthouse.succeed("compadrix identity --lighthouse")
    # A lighthouse alone is not a member: no local cache, no Nix settings.
    lighthouse.fail("systemctl cat compadrix.service")

    # The machine that is both runs two services with two identities.
    hub.wait_for_unit("compadrix-lighthouse.service")
    hub.wait_for_open_port(3340)
    assert "${keys.homeLighthouse}" in hub.succeed("compadrix identity --lighthouse")
    assert "${keys.hub}" in hub.succeed("compadrix identity")

    builder.wait_for_unit("compadrix.service")
    assert "${keys.builder}" in builder.succeed("compadrix identity")
    hub.wait_for_unit("compadrix.service")
    laptop.wait_for_unit("compadrix.socket")

    with subtest("the build hook publishes matching packages only"):
        out = builder.succeed("nix-build /etc/myapp.nix --no-out-link").strip()
        tools = builder.succeed("nix-build /etc/tools.nix --no-out-link").strip()
        other = builder.succeed("nix-build /etc/other.nix --no-out-link").strip()
        builder.wait_until_succeeds("compadrix published | grep -q myapp-tools")
        builder.succeed("compadrix published | grep -q myapp-0.1.0")
        builder.fail("compadrix published | grep -q secret-project")

    with subtest("unpublishing withdraws a build"):
        builder.succeed(f"compadrix unpublish {tools}")
        builder.fail("compadrix published | grep -q myapp-tools")
        builder.succeed("compadrix published | grep -q myapp-0.1.0")

    with subtest("a member that is up copies a published build unasked, through the pinned lighthouse"):
        # Nobody asks for it on the hub: the builder announces the
        # build and the hub fetches and keeps a copy.
        hub.wait_until_succeeds(f"test -e {out}", timeout=180)
        hub.succeed("ls /var/lib/compadrix/replicas/*/ | grep -q myapp-0.1.0")
        hub.succeed(f"grep -q 'hello from myapp' {out}")
        status = hub.succeed("compadrix status --json")
        print(status)
        assert '"verified"' in status, "lighthouse identity was not verified"
        # Members and lighthouses say which version they run.
        import json
        report = json.loads(status)
        proven = [l for l in report["lighthouses"] if l["identity"] == "verified"]
        assert proven, "no lighthouse was verified"
        for entry in proven:
            assert entry.get("version") == report["version"], entry
        told = {m["name"]: m.get("version") for m in report["members"]}
        assert told["builder"] == report["version"], told
        assert "VERSION" in hub.succeed("compadrix status")

    with subtest("a copy that comes into use is reported"):
        held = json.loads(hub.succeed("compadrix status --json"))["copies"]
        mine = [c for c in held if c["build"] == "myapp-0.1.0"]
        assert [(c["from"], c["in_use"]) for c in mine] == [("builder", False)], held
        hub.fail("journalctl -u compadrix.service | grep -q 'a copied build is now in use'")
        # As a new system generation would: something lasting refers to it.
        hub.succeed(f"nix-store --add-root /root/uses-myapp --realise {out}")
        # What a switch to a new configuration starts.
        hub.succeed("systemctl start compadrix-usage.service")
        hub.wait_until_succeeds(
            "journalctl -u compadrix.service | grep 'a copied build is now in use' | grep -q myapp-0.1.0",
            timeout=60,
        )
        assert "1 in use from builder: myapp-0.1.0" in hub.succeed("compadrix status")
        # Reported once, not on every look.
        hub.succeed("systemctl start compadrix-usage.service")
        assert hub.succeed("journalctl -u compadrix.service | grep -c 'a copied build is now in use'").strip() == "1"

    with subtest("a build that duplicates a member's under the same name says why"):
        twin = hub.succeed("nix-build /etc/twin.nix --no-out-link").strip()
        assert twin != out and twin.endswith("-myapp-0.1.0"), twin
        hub.wait_until_succeeds(
            "journalctl -u compadrix.service | grep 'built here although a member has a build with the same name and version'"
            " | grep -q 'member=builder'",
            timeout=60,
        )

    with subtest("compadrix why says what makes two builds of one name differ"):
        # The hub holds the builder's build as a copy and its own twin.
        assert "The same build" in hub.succeed("compadrix why myapp")
        told = hub.succeed(f"sudo -u nobody compadrix why {twin}")
        assert "myapp-0.1.0 from builder" in told, told
        assert f"here   {twin}" in told and f"there  {out}" in told, told
        assert "Same inputs, different settings" in told, told
        found = json.loads(hub.succeed(f"compadrix why --json {twin}"))["findings"]
        assert [f["comparison"]["reason"] for f in found] == ["settings"], found
        assert "no member offers" in hub.succeed("compadrix why nosuchthing")

    with subtest("any user may list what is published; only root may change it"):
        builder.succeed("sudo -u nobody compadrix published | grep -q myapp-0.1.0")
        refused = builder.fail("sudo -u nobody compadrix unpublish myapp 2>&1")
        assert "needs root" in refused, refused
        builder.succeed("compadrix published | grep -q myapp-0.1.0")

    with subtest("unpublished builds are not shared"):
        hub.fail(f"nix-store --realise {other}")
        # The withdrawn build: asked for on the member that keeps no copies.
        laptop.wait_for_unit("compadrix-init.service")
        laptop.fail(f"nix-store --realise {tools}")

    with subtest("the slow part of a build is shared when the last step differs"):
        engine = builder.succeed("nix-build /etc/engine.nix --no-out-link").strip()
        builder.wait_until_succeeds("compadrix published | grep -q myapp-engine-deps-1.0", timeout=60)
        builder.wait_until_succeeds("compadrix published | grep -q myapp-engine-1.0", timeout=60)
        # The laptop is a commit further: its build is another one, and
        # only the last step is made there.
        newer = laptop.succeed("nix-build /etc/engine.nix --no-out-link 2>&1 | tee /dev/stderr | tail -n 1").strip()
        assert newer != engine and newer.endswith("-myapp-engine-1.1"), newer
        assert laptop.succeed(f"cat {newer}").strip() == "the slow part, then commit 1.1"
        laptop.succeed("journalctl -u compadrix.service | grep -q 'fetching path=myapp-engine-deps-1.0'")
        laptop.fail("journalctl -u compadrix.service | grep -q 'fetching path=myapp-engine-1'")
        assert "not the same version" in laptop.succeed("compadrix why myapp-engine")

    with subtest("a published build outside the accept list is not fetched"):
        # The builder shares it explicitly, but nodes accept only myapp.
        builder.succeed(f"compadrix publish {other}")
        hub.wait_until_succeeds("compadrix status --json | grep -q '\"publishes\": 4'", timeout=120)
        hub.fail(f"nix-store --realise {other}")

    with subtest("a node re-shares what it fetched once the builder is gone"):
        builder.shutdown()
        # One of the two lighthouses goes too: the remaining one, on the
        # machine that holds the copy, must be enough.
        lighthouse.shutdown()
        laptop.fail(f"test -e {out}")
        laptop.wait_until_succeeds(f"nix-store --realise {out}", timeout=180)
        laptop.succeed(f"grep -q 'hello from myapp' {out}")

    with subtest("an idle node exits and its socket wakes it"):
        laptop.wait_until_fails("systemctl is-active compadrix.service", timeout=120)
        laptop.succeed("curl -sf http://127.0.0.1:37515/nix-cache-info | grep -q Priority")

    with subtest("restarting service and socket together hands over the sockets"):
        # What a configuration switch does when the daemon's config changed.
        hub.succeed("systemctl restart compadrix.service compadrix.socket")
        hub.succeed("systemctl is-active compadrix.service compadrix.socket")
        # Starting the service alone must bring its sockets along.
        hub.succeed("systemctl stop compadrix.socket compadrix.service")
        hub.succeed("systemctl start compadrix.service")
        hub.succeed("systemctl is-active compadrix.service compadrix.socket")
        hub.succeed("curl -sf http://127.0.0.1:37515/nix-cache-info | grep -q Priority")
        hub.succeed("compadrix published")
        hub.fail("journalctl -u compadrix.service -b | grep -q 'Address already in use'")
        hub.fail("systemctl is-failed compadrix.service compadrix.socket")

    with subtest("first-time setup restarts a running nix-daemon without hanging"):
        # As on a first deploy to a running system: nix-daemon is active
        # when compadrix-init creates the key it has to trust.
        hub.succeed("systemctl start nix-daemon.service")
        before = hub.succeed("systemctl show -P MainPID nix-daemon.service").strip()
        hub.succeed("touch /var/lib/compadrix/nix.conf.new")
        hub.succeed("timeout 60 systemctl restart compadrix-init.service")
        hub.succeed("test ! -e /var/lib/compadrix/nix.conf.new")
        hub.wait_until_succeeds(
            f"pid=$(systemctl show -P MainPID nix-daemon.service); test \"$pid\" != 0 -a \"$pid\" != {before}",
            timeout=60,
        )
  '';
}
