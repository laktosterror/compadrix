# Five members on one network, no lighthouse. Two of them build the same
# package, so both publish the very same store path. The other three take a
# copy ahead of time. Checks that the path is fetched once per machine, that
# it stays held while either builder still publishes it, and that it can
# still be had from the others once both builders are gone.
{ self, pkgs }:

let
  keys = {
    builder1 = "cpx1bsgpkerokssxvvxmltya2tmatbuyfbsxtdadvmmdoqjzkyvn6jvn2uctqrqg46xktlrn2y2dptyefrcsky6jor2cn7setnekijuvtcy";
    builder2 = "cpx13uyxbrvqzoxotioidwjwkzvzcri2m7l6fhywbvz3gfvxl2jxjeyt4kqqscgyhxf3jhn5b5nhgjpasgeko4izivim5qrydr2c5ojgrzq";
    third = "cpx17lj4i2v7lifuaujjkarldaxhmglln6qfq4jaxwba7revbhse7phnryawzmzpyux4nocorv72vlpbdu3d46dmxrclr3kmbfu6z34nn4i";
    fourth = "cpx1d46yrymzhaffr5d3tfcic3ut4hvwdtbs3dn4hgttb7ey5cwn4q6h5cj2brxxm6sxe5nndfojjkoalu7uhfmjwlryh3ewr423jpuufhi";
    fifth = "cpx1p3xfxztwhpvjbqmf4qu5s2ixq5tpnomjvyk72yyounia3x6ehrqpml22kzcc4zaizcg4t76xvtwub3pmuwebtx7h3jam5af2wtv5xui";
  };
  keyFile = {
    builder1 = "builder";
    builder2 = "hub";
    third = "laptop";
    fourth = "home-lighthouse";
    fifth = "lighthouse";
  };

  member = name: {
    imports = [ self.nixosModules.default ];
    systemd.tmpfiles.rules = [
      "d /var/lib/compadrix 0755 compadrix compadrix -"
      "C /var/lib/compadrix/identity.key 0600 compadrix compadrix - ${./test + "/${keyFile.${name}}.key"}"
    ];
    services.compadrix = {
      member.enable = true;
      openFirewall = true;
      replicate = "always";
      # One shared list: both builders are trusted for the package.
      members = builtins.mapAttrs (
        other: key:
        { inherit key; }
        // pkgs.lib.optionalAttrs (pkgs.lib.hasPrefix "builder" other) { accept = [ "myapp" ]; }
      ) keys;
    };
    nix.settings.substituters = pkgs.lib.mkForce [ ];
    nix.settings.narinfo-cache-negative-ttl = 0;
    # Every machine can build the package itself: the same derivation, and
    # so the same store path, everywhere.
    environment.etc."myapp.nix".text = ''
      derivation {
        name = "myapp-1.0";
        system = builtins.currentSystem;
        builder = "/bin/sh";
        args = [ "-c" "echo hello from myapp > $out" ];
      }
    '';
  };

  builder = name: {
    imports = [ (member name) ];
    services.compadrix = {
      publish = [ "myapp" ];
      upstreamCaches = [ ];
    };
  };
in
pkgs.testers.runNixOSTest {
  name = "compadrix-five";

  nodes.builder1 = builder "builder1";
  nodes.builder2 = builder "builder2";
  nodes.third = member "third";
  nodes.fourth = member "fourth";
  nodes.fifth = member "fifth";

  testScript = ''
    import json

    everyone = [builder1, builder2, third, fourth, fifth]
    others = [third, fourth, fifth]
    start_all()
    for machine in everyone:
        machine.wait_for_unit("compadrix.service")

    pins = "ls /var/lib/compadrix/replicas/*/ 2>/dev/null | grep -c myapp-1.0 || true"
    fetches = "journalctl -u compadrix.service | grep -c 'fetching path=myapp-1.0' || true"

    def copies(machine):
        report = json.loads(machine.succeed("compadrix status --json || true"))
        return sorted((c["build"], c["from"]) for c in report.get("copies", []))

    with subtest("two members build the same package"):
        # Two members only build the same thing when the second cannot
        # reach the first while it builds: otherwise Nix asks, is offered
        # the first one's build, and fetches it, which is the point of
        # compadrix. So the second builder is off the network for its build.
        builder2.block()
        out = builder1.succeed("nix-build /etc/myapp.nix --no-out-link").strip()
        assert builder2.succeed("nix-build /etc/myapp.nix --no-out-link", timeout=300).strip() == out
        builder2.unblock()
        for machine in (builder1, builder2):
            machine.wait_until_succeeds("compadrix published | grep -q myapp-1.0", timeout=60)
        # Back on the network, the second builder is heard from again.
        third.wait_until_succeeds(
            "compadrix status --json | grep -A12 '\"name\": \"builder2\"' | grep -q '\"publishes\": 1'",
            timeout=240,
        )

    with subtest("the other three each take a copy, fetched once"):
        for machine in others:
            machine.wait_until_succeeds(f"test -e {out}", timeout=240)
            machine.succeed(f"grep -q 'hello from myapp' {out}")
        for machine in others:
            # Held on behalf of both builders: either may withdraw it.
            machine.wait_until_succeeds(f"test \"$({pins})\" = 2", timeout=180)
            assert machine.succeed(fetches).strip() == "1", machine.succeed(
                "journalctl -u compadrix.service --no-pager | tail -n 40"
            )
            assert copies(machine) == [("myapp-1.0", "builder1"), ("myapp-1.0", "builder2")], copies(machine)

    with subtest("the builders do not fetch what they built themselves"):
        for machine in (builder1, builder2):
            assert machine.succeed(fetches).strip() == "0"
            # Nor do they count their own build as a copy of the other's,
            # whichever of the two happened to publish first.
            machine.wait_until_succeeds(f"test \"$({pins})\" = 0", timeout=60)
            assert copies(machine) == [], copies(machine)
            print(machine.succeed("compadrix status || true"))
        print(third.succeed("compadrix status || true"))

    with subtest("a copy stays while one of the builders still publishes it"):
        builder1.succeed("compadrix unpublish myapp")
        for machine in others:
            machine.wait_until_succeeds(f"test \"$({pins})\" = 1", timeout=180)
            assert copies(machine) == [("myapp-1.0", "builder2")], copies(machine)
            machine.succeed(f"test -e {out}")

    with subtest("with both builders gone, the others still supply it"):
        builder1.shutdown()
        builder2.shutdown()
        # One machine loses its copy altogether.
        fifth.succeed(
            "rm -f /var/lib/compadrix/replicas/*/*myapp-1.0",
            f"nix-store --delete {out}",
        )
        fifth.fail(f"test -e {out}")
        fifth.wait_until_succeeds(f"nix-store --realise {out}", timeout=240)
        fifth.succeed(f"grep -q 'hello from myapp' {out}")
        fifth.succeed("journalctl -u compadrix.service | grep 'fetching path=myapp-1.0' | tail -n 1 | grep -Eq 'from=(third|fourth)'")

    with subtest("a machine never depends on the others"):
        fifth.succeed("grep -q '^fallback = true' /etc/nix/nix.conf")
        # The members that hold the build stop answering without going
        # away: they still look like sources. The build is needed again.
        fifth.succeed(
            "rm -f /var/lib/compadrix/replicas/*/*myapp-1.0",
            f"nix-store --delete {out}",
        )
        for machine in (third, fourth):
            machine.succeed("systemctl kill --signal=SIGSTOP compadrix.service")
        # Nix is told the build can be fetched, the fetch fails, and it
        # builds the package here instead of giving up.
        assert fifth.succeed("nix-build /etc/myapp.nix --no-out-link", timeout=300).strip() == out
        fifth.succeed(f"grep -q 'hello from myapp' {out}")
        for machine in (third, fourth):
            machine.succeed("systemctl kill --signal=SIGCONT compadrix.service")

    with subtest("copies are let go when their member has been away too long"):
        held = int(third.succeed(pins).strip())
        assert held >= 1, held
        # As if builder2 had last been seen forty days ago.
        third.succeed(
            "systemctl stop compadrix.socket compadrix.service",
            "sed -i -E 's/(\"${keys.builder2}\":)[0-9]+/\\11/' /var/lib/compadrix/last-seen.json",
            "grep -q '\"${keys.builder2}\":1[,}]' /var/lib/compadrix/last-seen.json",
            "systemctl start compadrix.socket compadrix.service",
        )
        third.wait_until_succeeds(f"test \"$({pins})\" = 0", timeout=180)
        third.succeed("journalctl -u compadrix.service | grep -q 'has not been seen for too long'")
        # Only the pin went: the build is still there until Nix collects it.
        third.succeed(f"test -e {out}")
  '';
}
