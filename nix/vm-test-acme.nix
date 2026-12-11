# A lighthouse that gets its certificate through ACME, as it would from
# Let's Encrypt, here from a local test authority (pebble). Checks that the
# certificate reaches the lighthouse, that a member accepts it, and that
# the lighthouse comes back with the new certificate after a renewal.
{ self, pkgs }:

let
  keys = {
    lighthouse = "cpx1p3xfxztwhpvjbqmf4qu5s2ixq5tpnomjvyk72yyounia3x6ehrqpml22kzcc4zaizcg4t76xvtwub3pmuwebtx7h3jam5af2wtv5xui";
    other = "cpx1bsgpkerokssxvvxmltya2tmatbuyfbsxtdadvmmdoqjzkyvn6jvn2uctqrqg46xktlrn2y2dptyefrcsky6jor2cn7setnekijuvtcy";
  };
  acmeSupport = "${pkgs.path}/nixos/tests/common/acme";
  domain = "lh.test";
  # Where the member keeps the test authority's root, fetched at run time:
  # pebble makes a new one every time it starts.
  issuerRoot = "/etc/issuer-root.pem";
  names =
    { nodes, ... }:
    {
      networking.hosts = {
        ${nodes.acme.networking.primaryIPAddress} = [ "acme.test" ];
        ${nodes.lighthouse.networking.primaryIPAddress} = [ domain ];
      };
    };
in
pkgs.testers.runNixOSTest {
  name = "compadrix-acme";

  nodes.acme = {
    imports = [ "${acmeSupport}/server" ];
  };

  nodes.lighthouse = {
    imports = [
      self.nixosModules.default
      "${acmeSupport}/client"
      names
    ];
    systemd.tmpfiles.rules = [
      "d /var/lib/compadrix-lighthouse 0755 compadrix compadrix -"
      "C /var/lib/compadrix-lighthouse/identity.key 0600 compadrix compadrix - ${./test/lighthouse.key}"
    ];
    services.compadrix = {
      lighthouse.enable = true;
      lighthouse.domain = domain;
      openFirewall = true;
    };
    # How this machine answers the authority's challenge; the module leaves
    # that choice to the administrator.
    security.acme.certs.${domain}.listenHTTP = ":80";
    networking.firewall.allowedTCPPorts = [ 80 ];
  };

  nodes.member = {
    imports = [
      self.nixosModules.default
      names
    ];
    services.compadrix = {
      member.enable = true;
      mdns = false;
      members.other.key = keys.other;
      lighthouses.main = {
        url = "https://${domain}";
        key = keys.lighthouse;
        caFile = issuerRoot;
      };
    };
    nix.settings.substituters = pkgs.lib.mkForce [ ];
    environment.systemPackages = [ pkgs.openssl ];
  };

  testScript = ''
    import json

    start_all()
    acme.wait_for_unit("pebble.service")
    acme.wait_for_open_port(443)

    cert = "/var/lib/acme/${domain}/fullchain.pem"
    issued = f"openssl x509 -in {cert} -noout -issuer | grep -qi pebble"

    with subtest("the lighthouse obtains a certificate and serves it"):
        lighthouse.succeed("command -v openssl || true")
        lighthouse.wait_until_succeeds(
            f"${pkgs.openssl}/bin/{issued}", timeout=180
        )
        # The lighthouse user reads the key through its group.
        lighthouse.succeed("sudo -u compadrix test -r /var/lib/acme/${domain}/key.pem")
        lighthouse.wait_for_unit("compadrix-lighthouse.service")
        served = (
            "openssl s_client -connect ${domain}:443 -servername ${domain} </dev/null 2>/dev/null"
            " | openssl x509 -noout -issuer | grep -qi pebble"
        )
        member.wait_until_succeeds(served, timeout=120)

    with subtest("a member accepts the certificate and verifies the lighthouse"):
        member.succeed(
            "curl -sfk https://acme.test:15000/roots/0 > ${issuerRoot}",
            "systemctl restart compadrix.service",
        )

        def verified(_):
            report = json.loads(member.succeed("compadrix status --json || true"))
            states = [(l["connected"], l["identity"]) for l in report["lighthouses"]]
            print(states)
            return states == [(True, "verified")]

        retry(verified, timeout_seconds=120)

    with subtest("after a renewal the lighthouse comes back with the certificate"):
        # The renewal job ends by restarting the lighthouse. That step is in
        # a script the unit runs, so look there.
        unit = lighthouse.succeed("systemctl cat 'acme-order-renew-${domain}.service'")
        found = lighthouse.succeed(
            "for f in $(systemctl cat 'acme-order-renew-${domain}.service' | grep -o '/nix/store/[^ ;\"]*' | sort -u); do"
            " grep -rls 'try-reload-or-restart compadrix-lighthouse.service' \"$f\" || true; done"
        ).strip()
        if not found:
            print(unit)
        assert found, "the renewal does not restart the lighthouse"

        before = lighthouse.succeed("systemctl show -P MainPID compadrix-lighthouse.service").strip()
        lighthouse.succeed("systemctl try-reload-or-restart compadrix-lighthouse.service")
        lighthouse.wait_for_unit("compadrix-lighthouse.service")
        after = lighthouse.succeed("systemctl show -P MainPID compadrix-lighthouse.service").strip()
        assert after != before and after != "0", (before, after)
        member.wait_until_succeeds(served, timeout=60)
        # The member noticed the lighthouse going away and had it prove its
        # identity again, instead of trusting the proof from before.
        member.wait_until_succeeds(
            "test $(journalctl -u compadrix.service | grep -c 'lighthouse proved its identity') -ge 2",
            timeout=120,
        )
        retry(verified, timeout_seconds=120)
  '';
}
