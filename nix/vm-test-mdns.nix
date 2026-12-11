# Members on one local network and nothing else: no lighthouse and no
# configured addresses, so mDNS is the only way they can find each other.
# As in every test VM, the default route points at an isolated management
# interface and the shared network is a second one, so this also checks
# that mDNS does not depend on the default route.
{ self, pkgs }:

let
  keys = {
    builder = "cpx1bsgpkerokssxvvxmltya2tmatbuyfbsxtdadvmmdoqjzkyvn6jvn2uctqrqg46xktlrn2y2dptyefrcsky6jor2cn7setnekijuvtcy";
    laptop = "cpx13uyxbrvqzoxotioidwjwkzvzcri2m7l6fhywbvz3gfvxl2jxjeyt4kqqscgyhxf3jhn5b5nhgjpasgeko4izivim5qrydr2c5ojgrzq";
    closed = "cpx17lj4i2v7lifuaujjkarldaxhmglln6qfq4jaxwba7revbhse7phnryawzmzpyux4nocorv72vlpbdu3d46dmxrclr3kmbfu6z34nn4i";
    stranger = "cpx1d46yrymzhaffr5d3tfcic3ut4hvwdtbs3dn4hgttb7ey5cwn4q6h5cj2brxxm6sxe5nndfojjkoalu7uhfmjwlryh3ewr423jpuufhi";
  };

  build = name: ''
    derivation {
      name = "${name}";
      system = builtins.currentSystem;
      builder = "/bin/sh";
      args = [ "-c" "echo hello from ${name} > $out" ];
    }
  '';

  member = name: {
    imports = [ self.nixosModules.default ];
    systemd.tmpfiles.rules = [
      "d /var/lib/compadrix 0755 compadrix compadrix -"
      "C /var/lib/compadrix/identity.key 0600 compadrix compadrix - ${./test + "/${name}.key"}"
    ];
    services.compadrix = {
      member.enable = true;
      replicate = "always";
      members.builder = {
        key = keys.builder;
        accept = [ "myapp" ];
      };
      members.laptop.key = keys.laptop;
      members.closed.key = keys.closed;
    };
    nix.settings.substituters = pkgs.lib.mkForce [ ];
    nix.settings.narinfo-cache-negative-ttl = 0;
  };
in
pkgs.testers.runNixOSTest {
  name = "compadrix-mdns";

  nodes.builder = {
    imports = [ (member "publisher") ];
    services.compadrix = {
      publish = [ "myapp" ];
      upstreamCaches = [ ];
      openFirewall = true;
    };
    environment.etc."myapp.nix".text = build "myapp-0.1.0";
    environment.etc."later.nix".text = build "myapp-0.2.0";
  };

  nodes.laptop = {
    imports = [ (member "client") ];
    services.compadrix.openFirewall = true;
  };

  # A newcomer: it has been given the builder's key, but nobody has added
  # its own key yet.
  nodes.stranger = {
    imports = [ self.nixosModules.default ];
    systemd.tmpfiles.rules = [
      "d /var/lib/compadrix 0755 compadrix compadrix -"
      "C /var/lib/compadrix/identity.key 0600 compadrix compadrix - ${./test/home-lighthouse.key}"
    ];
    services.compadrix = {
      member.enable = true;
      openFirewall = true;
      members.builder = {
        key = keys.builder;
        accept = [ "myapp" ];
      };
    };
    nix.settings.substituters = pkgs.lib.mkForce [ ];
  };

  # A member whose firewall was left shut.
  nodes.closed = {
    imports = [ (member "client2") ];
  };

  testScript = ''
    start_all()
    builder.wait_for_unit("compadrix.service")
    laptop.wait_for_unit("compadrix.service")
    closed.wait_for_unit("compadrix.service")
    stranger.wait_for_unit("compadrix.service")

    with subtest("members find each other on the local network with mDNS alone"):
        laptop.wait_until_succeeds(
            "journalctl -u compadrix.service | grep 'found a member on the local network (mDNS)' | grep -q builder",
            timeout=120,
        )
        builder.wait_until_succeeds(
            "journalctl -u compadrix.service | grep 'found a member on the local network (mDNS)' | grep -q laptop",
            timeout=120,
        )

    with subtest("a build travels over the connection mDNS made"):
        out = builder.succeed("nix-build /etc/myapp.nix --no-out-link").strip()
        laptop.wait_until_succeeds(f"test -e {out}", timeout=180)
        laptop.succeed(f"grep -q 'hello from myapp-0.1.0' {out}")
        status = laptop.succeed("compadrix status --json")
        print(status)
        assert '"path": "direct"' in status, "not connected directly"
        assert '"lighthouses": []' in status, "a lighthouse was configured"

    with subtest("a newcomer's key can be read off the list of unknown machines"):
        # It knocked on the builder, which checked its signature and noted
        # what it calls itself.
        builder.wait_until_succeeds("compadrix seen | grep -q 'key checked'", timeout=120)
        listed = builder.succeed("compadrix seen")
        print(listed)
        assert 'stranger = { key = "${keys.stranger}"; };' in listed, listed
        assert "1 machine that is not a member was seen" in builder.succeed("compadrix status || true")
        # The laptop was not approached: it only saw the announcement.
        laptop.wait_until_succeeds("compadrix seen | grep -q ${keys.stranger}", timeout=120)
        assert "not checked" in laptop.succeed("compadrix seen")
        # Being listed gives the newcomer nothing.
        stranger.succeed("compadrix status --json | grep -q '\"connected\": false'")
        stranger.fail(f"test -e {out}")

    with subtest("a member with a closed firewall is seen but cannot be reached"):
        # It announces itself, so the others see it, but nothing can
        # reach it and it hears no announcements: it stays alone.
        builder.wait_until_succeeds(
            "journalctl -u compadrix.service | grep 'found a member on the local network (mDNS)' | grep -q closed",
            timeout=120,
        )
        closed.fail("journalctl -u compadrix.service | grep -q 'found a member on the local network'")
        status = closed.succeed("compadrix status --json")
        assert '"connected": true' not in status, "reached a member through a closed firewall"
        closed.fail(f"test -e {out}")

    with subtest("a network that comes up later is picked up"):
        # As when Wi-Fi joins after the daemon has started.
        active = "journalctl -u compadrix.service | grep '(mDNS) is active on' | tail -n 1"
        laptop.succeed(f"{active} | grep -q 192.168.1.")
        laptop.succeed("ip link set eth1 down")
        laptop.wait_until_succeeds(f"{active} | grep -vq 192.168.1.", timeout=60)
        laptop.succeed("ip link set eth1 up")
        laptop.wait_until_succeeds(f"{active} | grep -q 192.168.1.", timeout=60)
        later = builder.succeed("nix-build /etc/later.nix --no-out-link").strip()
        try:
            laptop.wait_until_succeeds(f"test -e {later}", timeout=240)
        except Exception:
            print(laptop.succeed("compadrix status --json; ip -br addr; ip route"))
            print(builder.succeed("compadrix status --json"))
            raise

    with subtest("only the latest build of a package is kept as a copy"):
        replicas = "ls /var/lib/compadrix/replicas/*/"
        laptop.wait_until_succeeds(f"{replicas} | grep -q myapp-0.2.0", timeout=60)
        laptop.wait_until_fails(f"{replicas} | grep -q myapp-0.1.0", timeout=60)
        # The older build is still published and fetched when asked for.
        builder.succeed("compadrix published | grep -q myapp-0.1.0")
  '';
}
