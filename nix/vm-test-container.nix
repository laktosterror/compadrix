# The lighthouse container image, run with podman on a host that does not
# use the compadrix module for it. A member pins and verifies it.
{ self, pkgs }:

let
  keys = {
    lighthouse = "cpx1p3xfxztwhpvjbqmf4qu5s2ixq5tpnomjvyk72yyounia3x6ehrqpml22kzcc4zaizcg4t76xvtwub3pmuwebtx7h3jam5af2wtv5xui";
    other = "cpx1bsgpkerokssxvvxmltya2tmatbuyfbsxtdadvmmdoqjzkyvn6jvn2uctqrqg46xktlrn2y2dptyefrcsky6jor2cn7setnekijuvtcy";
  };
  image = self.packages.${pkgs.stdenv.hostPlatform.system}.lighthouse-image;
  domain = "lh.test";
  certRoot = "/etc/lighthouse-cert.pem";
in
pkgs.testers.runNixOSTest {
  name = "compadrix-container";

  nodes.host = {
    virtualisation.podman.enable = true;
    virtualisation.diskSize = 4096;
    virtualisation.oci-containers = {
      backend = "podman";
      containers.lighthouse = {
        image = "compadrix-lighthouse:${image.imageTag}";
        imageFile = image;
        ports = [
          "443:8443/tcp"
          "7842:7842/udp"
        ];
        volumes = [
          "/var/lib/lighthouse:/data"
          "/var/lib/lighthouse-certs:/certs:ro"
        ];
      };
    };
    # State with a known identity, and a certificate for the domain: on a
    # real host these come from a volume and from the administrator.
    systemd.tmpfiles.rules = [
      "d /var/lib/lighthouse 0755 1000 1000 -"
      "C /var/lib/lighthouse/identity.key 0600 1000 1000 - ${./test/lighthouse.key}"
      "d /var/lib/lighthouse-certs 0755 1000 1000 -"
    ];
    systemd.services.lighthouse-cert = {
      wantedBy = [ "multi-user.target" ];
      before = [ "podman-lighthouse.service" ];
      requiredBy = [ "podman-lighthouse.service" ];
      serviceConfig = {
        Type = "oneshot";
        RemainAfterExit = true;
      };
      script = ''
        cd /var/lib/lighthouse-certs
        [ -e key.pem ] || ${pkgs.openssl}/bin/openssl req -x509 -newkey ec \
          -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 30 \
          -subj "/CN=${domain}" -addext "subjectAltName=DNS:${domain}" \
          -addext "basicConstraints=critical,CA:FALSE" \
          -keyout key.pem -out fullchain.pem
        chown 1000:1000 key.pem fullchain.pem
      '';
    };
    networking.firewall.allowedTCPPorts = [ 443 ];
    networking.firewall.allowedUDPPorts = [ 7842 ];
  };

  nodes.member =
    { nodes, ... }:
    {
      imports = [ self.nixosModules.default ];
      networking.hosts.${nodes.host.networking.primaryIPAddress} = [ domain ];
      services.compadrix = {
        member.enable = true;
        mdns = false;
        members.other.key = keys.other;
        lighthouses.main = {
          url = "https://${domain}";
          key = keys.lighthouse;
          caFile = certRoot;
        };
      };
      nix.settings.substituters = pkgs.lib.mkForce [ ];
    };

  testScript = ''
    import json

    start_all()
    host.wait_for_unit("podman-lighthouse.service")
    host.wait_for_open_port(443)

    with subtest("the container says which identity it runs with"):
        shown = host.succeed("podman exec lighthouse compadrix identity").strip()
        assert shown == "${keys.lighthouse}", shown
        # It does not run as root.
        assert host.succeed("podman exec lighthouse compadrix --version")
        assert "1000" in host.succeed("podman inspect lighthouse --format '{{.Config.User}}'")

    with subtest("a member verifies the lighthouse in the container"):
        member.succeed("cat > ${certRoot} <<'PEM'\n" + host.succeed("cat /var/lib/lighthouse-certs/fullchain.pem") + "PEM")
        member.succeed("systemctl restart compadrix.service")

        def verified(_):
            report = json.loads(member.succeed("compadrix status --json || true"))
            states = [(l["connected"], l["identity"], l.get("version")) for l in report["lighthouses"]]
            print(states)
            return states == [(True, "verified", report["version"])]

        try:
            retry(verified, timeout_seconds=180)
        except Exception:
            print(host.succeed("podman logs lighthouse 2>&1 | tail -n 40; podman port lighthouse; ss -tulnp | grep -E ':443|:7842' || true"))
            print(member.succeed("curl -sv --cacert ${certRoot} https://${domain}/ 2>&1 | tail -n 15 || true"))
            raise
        # The member learned its address over UDP from the container.
        reach = json.loads(member.succeed("compadrix status --json || true"))["reach"]
        assert reach["checked"] and reach["udp_v4"], reach
  '';
}
