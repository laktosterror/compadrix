# Members on one local network and nothing else: no lighthouse and no
# configured addresses, so mDNS is the only way they can find each other.
{ self, pkgs }:

let
  keys = {
    builder = "cpx1bsgpkerokssxvvxmltya2tmatbuyfbsxtdadvmmdoqjzkyvn6jvn2uctqrqg46xktlrn2y2dptyefrcsky6jor2cn7setnekijuvtcy";
    laptop = "cpx13uyxbrvqzoxotioidwjwkzvzcri2m7l6fhywbvz3gfvxl2jxjeyt4kqqscgyhxf3jhn5b5nhgjpasgeko4izivim5qrydr2c5ojgrzq";
    closed = "cpx17lj4i2v7lifuaujjkarldaxhmglln6qfq4jaxwba7revbhse7phnryawzmzpyux4nocorv72vlpbdu3d46dmxrclr3kmbfu6z34nn4i";
  };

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
    # mDNS goes out on the interface the multicast route points at. In a
    # test VM the default route is an isolated management interface, so
    # point multicast at the shared network instead.
    networking.interfaces.eth1.ipv4.routes = [
      {
        address = "224.0.0.0";
        prefixLength = 4;
      }
    ];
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
    environment.etc."myapp.nix".text = ''
      derivation {
        name = "myapp-0.1.0";
        system = builtins.currentSystem;
        builder = "/bin/sh";
        args = [ "-c" "echo hello from myapp > $out" ];
      }
    '';
  };

  nodes.laptop = {
    imports = [ (member "client") ];
    services.compadrix.openFirewall = true;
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
        laptop.succeed(f"grep -q 'hello from myapp' {out}")
        status = laptop.succeed("compadrix status --json")
        print(status)
        assert '"path": "direct"' in status, "not connected directly"
        assert '"lighthouses": []' in status, "a lighthouse was configured"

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
  '';
}
