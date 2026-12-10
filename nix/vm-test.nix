# Four machines: a lighthouse, a publisher and two other nodes. Nodes only
# know each other's keys, so they have to meet through the lighthouse.
{ self, pkgs }:

let
  keys = {
    lighthouse = "cpx1p3xfxztwhpvjbqmf4qu5s2ixq5tpnomjvyk72yyounia3x6ehrqpml22kzcc4zaizcg4t76xvtwub3pmuwebtx7h3jam5af2wtv5xui";
    publisher = "cpx1bsgpkerokssxvvxmltya2tmatbuyfbsxtdadvmmdoqjzkyvn6jvn2uctqrqg46xktlrn2y2dptyefrcsky6jor2cn7setnekijuvtcy";
    client = "cpx13uyxbrvqzoxotioidwjwkzvzcri2m7l6fhywbvz3gfvxl2jxjeyt4kqqscgyhxf3jhn5b5nhgjpasgeko4izivim5qrydr2c5ojgrzq";
    client2 = "cpx17lj4i2v7lifuaujjkarldaxhmglln6qfq4jaxwba7revbhse7phnryawzmzpyux4nocorv72vlpbdu3d46dmxrclr3kmbfu6z34nn4i";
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
        members.publisher = {
          key = keys.publisher;
          accept = [ "myapp" ];
        };
        members.client.key = keys.client;
        members.client2.key = keys.client2;
        # Two lighthouses: a machine that is only that, and one that is
        # also a member.
        lighthouses.vps = {
          url = "http://${nodes.lighthouse.networking.primaryIPAddress}:3340";
          key = keys.lighthouse;
          tokenFile = token;
        };
        lighthouses.home = {
          url = "http://${nodes.client.networking.primaryIPAddress}:3340";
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

  nodes.publisher = {
    imports = [
      shared
      (identity "publisher")
    ];
    services.compadrix = {
      publish = [ "myapp" ];
      upstreamCaches = [ ];
      openFirewall = true;
    };
    environment.etc."myapp.nix".text = build "myapp-0.1.0";
    environment.etc."tools.nix".text = build "myapp-tools-0.1.0";
    environment.etc."other.nix".text = build "secret-project-1.0";
  };

  # Stays up (a VM has no battery) and re-shares what it fetched.
  # A member that is also a lighthouse and keeps a copy of everything: the
  # always-on machine of the group.
  nodes.client = {
    imports = [
      shared
      (identity "client")
      (lighthouseIdentity "home-lighthouse")
    ];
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
  nodes.client2 = {
    imports = [
      shared
      (identity "client2")
    ];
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
    client.wait_for_unit("compadrix-lighthouse.service")
    client.wait_for_open_port(3340)
    assert "${keys.homeLighthouse}" in client.succeed("compadrix identity --lighthouse")
    assert "${keys.client}" in client.succeed("compadrix identity")

    publisher.wait_for_unit("compadrix.service")
    assert "${keys.publisher}" in publisher.succeed("compadrix identity")
    client.wait_for_unit("compadrix.service")
    client2.wait_for_unit("compadrix.socket")

    with subtest("the build hook publishes matching packages only"):
        out = publisher.succeed("nix-build /etc/myapp.nix --no-out-link").strip()
        tools = publisher.succeed("nix-build /etc/tools.nix --no-out-link").strip()
        other = publisher.succeed("nix-build /etc/other.nix --no-out-link").strip()
        publisher.wait_until_succeeds("compadrix published | grep -q myapp-tools")
        publisher.succeed("compadrix published | grep -q myapp-0.1.0")
        publisher.fail("compadrix published | grep -q secret-project")

    with subtest("unpublishing withdraws a build"):
        publisher.succeed(f"compadrix unpublish {tools}")
        publisher.fail("compadrix published | grep -q myapp-tools")
        publisher.succeed("compadrix published | grep -q myapp-0.1.0")

    with subtest("a member that is up copies a published build unasked, through the pinned lighthouse"):
        # Nobody asks for it on the client: the publisher announces the
        # build and the client fetches and keeps a copy.
        client.wait_until_succeeds(f"test -e {out}", timeout=180)
        client.succeed("ls /var/lib/compadrix/replicas/*/ | grep -q myapp-0.1.0")
        client.succeed(f"grep -q 'hello from myapp' {out}")
        status = client.succeed("compadrix status --json")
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
        assert told["publisher"] == report["version"], told
        assert "VERSION" in client.succeed("compadrix status")

    with subtest("a copy that comes into use is reported"):
        held = json.loads(client.succeed("compadrix status --json"))["copies"]
        mine = [c for c in held if c["build"] == "myapp-0.1.0"]
        assert [(c["from"], c["in_use"]) for c in mine] == [("publisher", False)], held
        client.fail("journalctl -u compadrix.service | grep -q 'a copied build is now in use'")
        # As a new system generation would: something lasting refers to it.
        client.succeed(f"nix-store --add-root /root/uses-myapp --realise {out}")
        # What a switch to a new configuration starts.
        client.succeed("systemctl start compadrix-usage.service")
        client.wait_until_succeeds(
            "journalctl -u compadrix.service | grep 'a copied build is now in use' | grep -q myapp-0.1.0",
            timeout=60,
        )
        assert "1 in use: myapp-0.1.0 from publisher" in client.succeed("compadrix status")
        # Reported once, not on every look.
        client.succeed("systemctl start compadrix-usage.service")
        assert client.succeed("journalctl -u compadrix.service | grep -c 'a copied build is now in use'").strip() == "1"

    with subtest("unpublished builds are not shared"):
        client.fail(f"nix-store --realise {other}")
        # The withdrawn build: asked for on the member that keeps no copies.
        client2.wait_for_unit("compadrix-init.service")
        client2.fail(f"nix-store --realise {tools}")

    with subtest("a published build outside the accept list is not fetched"):
        # The publisher shares it explicitly, but nodes accept only myapp.
        publisher.succeed(f"compadrix publish {other}")
        client.wait_until_succeeds("compadrix status --json | grep -q '\"publishes\": 2'", timeout=120)
        client.fail(f"nix-store --realise {other}")

    with subtest("a node re-shares what it fetched once the publisher is gone"):
        publisher.shutdown()
        # One of the two lighthouses goes too: the remaining one, on the
        # machine that holds the copy, must be enough.
        lighthouse.shutdown()
        client2.fail(f"test -e {out}")
        client2.wait_until_succeeds(f"nix-store --realise {out}", timeout=180)
        client2.succeed(f"grep -q 'hello from myapp' {out}")

    with subtest("an idle node exits and its socket wakes it"):
        client2.wait_until_fails("systemctl is-active compadrix.service", timeout=120)
        client2.succeed("curl -sf http://127.0.0.1:37515/nix-cache-info | grep -q Priority")

    with subtest("restarting service and socket together hands over the sockets"):
        # What a configuration switch does when the daemon's config changed.
        client.succeed("systemctl restart compadrix.service compadrix.socket")
        client.succeed("systemctl is-active compadrix.service compadrix.socket")
        # Starting the service alone must bring its sockets along.
        client.succeed("systemctl stop compadrix.socket compadrix.service")
        client.succeed("systemctl start compadrix.service")
        client.succeed("systemctl is-active compadrix.service compadrix.socket")
        client.succeed("curl -sf http://127.0.0.1:37515/nix-cache-info | grep -q Priority")
        client.succeed("compadrix published")
        client.fail("journalctl -u compadrix.service -b | grep -q 'Address already in use'")
        client.fail("systemctl is-failed compadrix.service compadrix.socket")

    with subtest("first-time setup restarts a running nix-daemon without hanging"):
        # As on a first deploy to a running system: nix-daemon is active
        # when compadrix-init creates the key it has to trust.
        client.succeed("systemctl start nix-daemon.service")
        before = client.succeed("systemctl show -P MainPID nix-daemon.service").strip()
        client.succeed("touch /var/lib/compadrix/nix.conf.new")
        client.succeed("timeout 60 systemctl restart compadrix-init.service")
        client.succeed("test ! -e /var/lib/compadrix/nix.conf.new")
        client.wait_until_succeeds(
            f"pid=$(systemctl show -P MainPID nix-daemon.service); test \"$pid\" != 0 -a \"$pid\" != {before}",
            timeout=60,
        )
  '';
}
