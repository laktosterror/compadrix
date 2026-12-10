# A container image that runs a compadrix lighthouse, for hosts that are
# not NixOS. Load the result with `docker load < result` (or podman).
#
#   /data    identity and state; keep it on a volume
#   /certs   fullchain.pem and key.pem for the lighthouse's domain
#
# Inside the container it listens on 8443/tcp (HTTPS relay), 7842/udp
# (address discovery) and 3340/tcp (plain HTTP relay), as uid 1000. To
# change anything, mount your own file over /etc/compadrix/lighthouse.json.
{
  dockerTools,
  writeTextDir,
  compadrix,
}:

let
  config = writeTextDir "etc/compadrix/lighthouse.json" (
    builtins.toJSON {
      mode = "lighthouse";
      state_dir = "/data";
      lighthouse = {
        http_bind = "0.0.0.0:3340";
        tls = {
          cert = "/certs/fullchain.pem";
          key = "/certs/key.pem";
          https_bind = "0.0.0.0:8443";
          quic_bind = "0.0.0.0:7842";
        };
      };
    }
  );
in
dockerTools.buildLayeredImage {
  name = "compadrix-lighthouse";
  tag = compadrix.version;
  contents = [
    compadrix
    config
  ];
  # The state directory belongs to the user the lighthouse runs as; a new
  # volume mounted there takes that over.
  fakeRootCommands = ''
    mkdir -p data certs
    chown 1000:1000 data
  '';
  config = {
    Entrypoint = [
      "/bin/compadrix"
    ];
    Cmd = [
      "daemon"
      "--config"
      "/etc/compadrix/lighthouse.json"
    ];
    User = "1000:1000";
    Env = [ "COMPADRIX_STATE_DIR=/data" ];
    # Links the published image to the repository on the registry.
    Labels = {
      "org.opencontainers.image.source" = "https://github.com/laktosterror/compadrix";
      "org.opencontainers.image.description" = "compadrix lighthouse";
      "org.opencontainers.image.licenses" = "MIT";
    };
    Volumes = {
      "/data" = { };
    };
    ExposedPorts = {
      "8443/tcp" = { };
      "7842/udp" = { };
      "3340/tcp" = { };
    };
  };
}
