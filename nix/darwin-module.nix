# nix-darwin module. Untested: written against the nix-darwin option set
# but never run on macOS. Members only; run the lighthouse on NixOS.
self:
{
  config,
  lib,
  pkgs,
  ...
}:

let
  cfg = config.services.compadrix;
  inherit (lib) mkOption mkIf mkMerge types;
  shared = import ./options.nix { inherit lib cfg; };

  stateDir = "/var/lib/compadrix";
  hookSocket = "${stateDir}/hook.sock";
  configFile = pkgs.writeText "compadrix.json" (
    builtins.toJSON (shared.nodeSettings { inherit stateDir hookSocket; })
  );
  hook = pkgs.writeShellScript "compadrix-post-build-hook" ''
    exec ${lib.getExe cfg.package} hook --socket ${hookSocket}
  '';
in
{
  # `nodes` is the old name of `members`.
  imports = [
    (lib.mkRenamedOptionModule
      [ "services" "compadrix" "nodes" ]
      [ "services" "compadrix" "members" ]
    )
  ];

  options.services.compadrix =
    removeAttrs shared [ "nodeSettings" ]
    // {
      package = mkOption {
        type = types.package;
        default = self.packages.${pkgs.stdenv.hostPlatform.system}.compadrix;
        description = "The compadrix package.";
      };
      idleTimeout = mkOption {
        type = types.nullOr types.ints.positive;
        # launchd keeps the daemon alive; there is no socket activation here.
        default = null;
        description = "Exit after this many idle seconds.";
      };
    };

  config = mkIf cfg.enable (mkMerge [
    {
      environment.systemPackages = [ cfg.package ];

      launchd.daemons.compadrix = {
        path = [ config.nix.package ];
        script = ''
          mkdir -p ${stateDir}
          ${lib.getExe cfg.package} init --state-dir ${stateDir}
          exec ${lib.getExe cfg.package} daemon --config ${configFile}
        '';
        serviceConfig = {
          KeepAlive = true;
          RunAtLoad = true;
          StandardErrorPath = "/var/log/compadrix.log";
        };
      };

      nix.settings.extra-substituters = [ "http://127.0.0.1:${toString cfg.port}" ];
      # Nix remembers for an hour that a cache did not have a build; a
      # build published a few minutes later would be compiled here anyway.
      nix.settings.narinfo-cache-negative-ttl = lib.mkDefault 60;
      nix.extraOptions = ''
        !include ${stateDir}/nix.conf
      '';
    }
    (mkIf (cfg.publish != [ ]) {
      nix.settings.post-build-hook = hook;
    })
  ]);
}
