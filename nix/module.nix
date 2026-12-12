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
  lh = cfg.lighthouse;

  # A machine can be a member, a lighthouse, or both. Each role has its own
  # service, state directory and identity.
  runMember = cfg.member.enable;
  runLighthouse = lh.enable;

  stateDir = "/var/lib/compadrix";
  hookSocket = "/run/compadrix-hook.sock";
  memberCredentials = "/run/credentials/compadrix.service";
  lighthouseCredentials = "/run/credentials/compadrix-lighthouse.service";

  memberConfig = pkgs.writeText "compadrix.json" (
    builtins.toJSON (
      shared.nodeSettings {
        inherit stateDir hookSocket;
        # Secrets reach the unprivileged service through systemd credentials.
        credential = name: _: "${memberCredentials}/${name}";
      }
    )
  );

  lighthouseConfig = pkgs.writeText "compadrix-lighthouse.json" (
    builtins.toJSON {
      mode = "lighthouse";
      state_dir = lh.stateDir;
      lighthouse = {
        http_bind = lh.httpBind;
        max_connections_per_ip = lh.maxConnectionsPerIp;
      }
      // lib.optionalAttrs lh.tls.enable {
        tls = {
          cert = lh.tls.certFile;
          key = lh.tls.keyFile;
          https_bind = "[::]:${toString lh.tls.port}";
          quic_bind = "[::]:${toString lh.tls.quicPort}";
        };
      }
      // lib.optionalAttrs (lh.rateLimit != null) { rate_limit_bytes_per_sec = lh.rateLimit; }
      // lib.optionalAttrs (lh.quota != null) { quota_bytes_per_day = lh.quota; }
      // lib.optionalAttrs (lh.tokenFile != null) {
        token_file = "${lighthouseCredentials}/relay-token";
      };
    }
  );

  hook = pkgs.writeShellScript "compadrix-post-build-hook" ''
    exec ${lib.getExe cfg.package} hook --socket ${hookSocket}
  '';

  hardening = {
    NoNewPrivileges = true;
    ProtectSystem = "strict";
    ProtectHome = true;
    PrivateTmp = true;
    PrivateDevices = true;
    ProtectKernelTunables = true;
    ProtectKernelModules = true;
    ProtectControlGroups = true;
    RestrictAddressFamilies = [
      "AF_INET"
      "AF_INET6"
      "AF_UNIX"
      "AF_NETLINK"
    ];
    RestrictNamespaces = true;
    LockPersonality = true;
    SystemCallArchitectures = "native";
  };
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
        defaultText = lib.literalExpression "compadrix.packages.\${system}.compadrix";
        description = "The compadrix package.";
      };

      mode = mkOption {
        type = types.enum [
          "member"
          "lighthouse"
        ];
        default = "member";
        description = ''
          Older way to choose the role, together with {option}`enable`:
          `enable = true` with `mode = "member"` is {option}`member.enable`,
          and with `mode = "lighthouse"` is {option}`lighthouse.enable`.
          Prefer the two switches; with them a machine can be both.
        '';
      };

      member.enable = mkOption {
        type = types.bool;
        default = cfg.enable && cfg.mode == "member";
        defaultText = lib.literalExpression ''enable && mode == "member"'';
        description = ''
          Run a member on this machine: it fetches builds from the other
          members, re-shares what it holds, and publishes its own builds of
          the packages in {option}`publish`.
        '';
      };

      openFirewall = mkOption {
        type = types.bool;
        default = false;
        description = "Open the ports a member needs, or the relay ports of a lighthouse.";
      };

      idleTimeout = mkOption {
        type = types.nullOr types.ints.positive;
        default = 300;
        description = ''
          Idle seconds after which the daemon exits, when {option}`stayAwake`
          allows it. Its sockets start it again on demand.
        '';
      };

      lighthouse = {
        enable = mkOption {
          type = types.bool;
          default = cfg.enable && cfg.mode == "lighthouse";
          defaultText = lib.literalExpression ''enable && mode == "lighthouse"'';
          description = ''
            Run a lighthouse on this machine: the relay that lets members on
            different networks reach each other. Independent of
            {option}`member.enable`; a machine can be both.
          '';
        };
        stateDir = mkOption {
          type = types.str;
          default =
            if cfg.enable && cfg.mode == "lighthouse" then "/var/lib/compadrix" else "/var/lib/compadrix-lighthouse";
          defaultText = lib.literalExpression ''"/var/lib/compadrix-lighthouse"'';
          description = ''
            Where the lighthouse keeps its identity. A lighthouse set up with
            the older `mode = "lighthouse"` keeps using `/var/lib/compadrix`,
            so its identity does not change.
          '';
        };
        domain = mkOption {
          type = types.nullOr types.str;
          default = null;
          example = "lh.example.net";
          description = "Public DNS name of the lighthouse.";
        };
        tls = {
          enable = mkOption {
            type = types.bool;
            default = true;
            description = ''
              Serve the relay over HTTPS. Without TLS there is no QUIC
              address discovery, so only disable this for testing.
            '';
          };
          acme = mkOption {
            type = types.bool;
            default = true;
            description = "Obtain the certificate for {option}`domain` through `security.acme`.";
          };
          certFile = mkOption {
            type = types.path;
            default = "${config.security.acme.certs.${lh.domain}.directory}/fullchain.pem";
            defaultText = lib.literalExpression ''"''${config.security.acme.certs.''${domain}.directory}/fullchain.pem"'';
            description = "TLS certificate chain (PEM).";
          };
          keyFile = mkOption {
            type = types.path;
            default = "${config.security.acme.certs.${lh.domain}.directory}/key.pem";
            defaultText = lib.literalExpression ''"''${config.security.acme.certs.''${domain}.directory}/key.pem"'';
            description = "TLS private key (PEM).";
          };
          port = mkOption {
            type = types.port;
            default = 443;
            description = "HTTPS port of the relay.";
          };
          quicPort = mkOption {
            type = types.port;
            default = 7842;
            description = "UDP port for QUIC address discovery.";
          };
        };
        httpBind = mkOption {
          type = types.str;
          default = "127.0.0.1:3340";
          description = "Plain HTTP listener of the relay.";
        };
        rateLimit = mkOption {
          type = types.nullOr types.ints.positive;
          default = 10 * 1024 * 1024;
          description = "Relay rate limit per member in bytes per second.";
        };
        quota = mkOption {
          type = types.nullOr types.ints.positive;
          default = 5 * 1024 * 1024 * 1024;
          description = "Bytes each source address may relay per UTC day.";
        };
        maxConnectionsPerIp = mkOption {
          type = types.nullOr types.ints.positive;
          default = 16;
          description = "Concurrent connections allowed per source address.";
        };
        tokenFile = mkOption {
          type = types.nullOr types.path;
          default = null;
          description = ''
            File with a shared token every member must present. Give members
            the same token through `lighthouses.<name>.tokenFile`.
          '';
        };
      };
    };

  config = mkIf (runMember || runLighthouse) (mkMerge [
    {
      users.users.compadrix = {
        isSystemUser = true;
        group = "compadrix";
        home = stateDir;
      };
      users.groups.compadrix = { };

      environment.systemPackages = [ cfg.package ];
    }

    (mkIf runMember {
      warnings =
        lib.optional (lib.any (n: n.publish) (lib.attrValues cfg.members))
          "services.compadrix.members.<name>.publish is deprecated: list the accepted packages in `accept` (`accept = [ \"*\" ]` keeps the old behaviour).";

      # Create the identity and the local Nix key before anything needs them.
      systemd.services.compadrix-init = {
        description = "compadrix identity and key setup";
        wantedBy = [ "multi-user.target" ];
        before = [
          "nix-daemon.service"
          "compadrix.service"
        ];
        serviceConfig = {
          Type = "oneshot";
          RemainAfterExit = true;
          User = "compadrix";
          Group = "compadrix";
          StateDirectory = "compadrix";
          StateDirectoryMode = "0755";
          ExecStart = "${lib.getExe cfg.package} init --state-dir ${stateDir}";
          # The Nix daemon reads its configuration once: restart it when the
          # key it has to trust has just been created. The restart must only
          # be queued: nix-daemon is ordered after this unit, so waiting for
          # it here would deadlock.
          ExecStartPost = "+${pkgs.writeShellScript "compadrix-reload-nix" ''
            if [ -e ${stateDir}/nix.conf.new ]; then
              rm -f ${stateDir}/nix.conf.new
              ${config.systemd.package}/bin/systemctl --no-block try-restart nix-daemon.service || true
            fi
          ''}";
        }
        // hardening;
      };

      # Run on every switch to a new configuration: asks the daemon which of
      # the builds it copied from other members the system now uses, so the
      # journal says when a copy saved a download or a build. Nix itself is
      # silent about paths that are already in the store.
      systemd.services.compadrix-usage = {
        description = "compadrix: note which copied builds are now in use";
        wantedBy = [ "sysinit-reactivation.target" ];
        after = [ "compadrix.socket" ];
        serviceConfig = {
          Type = "oneshot";
          User = "compadrix";
          Group = "compadrix";
          # Never fail a switch over this.
          ExecStart = "-${lib.getExe cfg.package} status --json";
          StandardOutput = "null";
          StandardError = "null";
          TimeoutStartSec = 60;
        };
      };

      # Started at boot so the member shares what it has. When it exits
      # (idle on battery) the sockets bring it back: Nix asking for a path,
      # or a finished build to publish.
      systemd.services.compadrix = {
        description = "compadrix member";
        wantedBy = [ "multi-user.target" ];
        after = [
          "network-online.target"
          "compadrix-init.service"
          "compadrix.socket"
        ];
        wants = [ "network-online.target" ];
        # The daemon gets its sockets from systemd and, as an unprivileged
        # user, cannot create the hook socket itself: the socket unit must
        # always be up first, also when both are restarted together.
        requires = [
          "compadrix-init.service"
          "compadrix.socket"
        ];
        # nix for store access.
        path = [ config.nix.package ];
        serviceConfig = {
          Type = "notify";
          ExecStart = "${lib.getExe cfg.package} daemon --config ${memberConfig}";
          User = "compadrix";
          Group = "compadrix";
          StateDirectory = "compadrix";
          StateDirectoryMode = "0755";
          LoadCredential = lib.mapAttrsToList (name: l: "lighthouse-token-${name}:${l.tokenFile}") (
            lib.filterAttrs (_: l: l.tokenFile != null) cfg.lighthouses
          );
          Restart = "on-failure";
          RestartSec = 5;
        }
        // hardening;
      };
      systemd.sockets.compadrix = {
        description = "compadrix sockets";
        wantedBy = [ "sockets.target" ];
        # Order matters: the daemon expects the substituter first.
        listenStreams = [
          "127.0.0.1:${toString cfg.port}"
          hookSocket
        ];
        socketConfig = {
          SocketUser = "compadrix";
          SocketGroup = "compadrix";
          SocketMode = "0660";
        };
      };

      # Nix asks the local daemon; the key it signs with never leaves this
      # machine and is picked up through the include below.
      nix.settings.extra-substituters = [ "http://127.0.0.1:${toString cfg.port}" ];
      nix.extraOptions = ''
        !include ${stateDir}/nix.conf
      '';
      # A machine never depends on the others. If a member offers a build
      # and the download then fails (it went away, the network dropped),
      # Nix must build it here instead of giving up, which is what it does
      # by default when a substitute fails.
      nix.settings.fallback = lib.mkDefault true;
      # Nix remembers for an hour that a cache did not have a build. A
      # build a member publishes a few minutes after this machine asked
      # would be compiled here all the same. A minute is long enough to
      # keep one rebuild from asking twice.
      nix.settings.narinfo-cache-negative-ttl = lib.mkDefault 60;
      # The daemon runs as its own user and asks Nix about store paths and
      # GC roots. On hosts that restrict `allowed-users` it must be let in;
      # `extra-` appends to that list instead of replacing it.
      nix.settings.extra-allowed-users = [ "compadrix" ];

      # So `compadrix publish` and friends find the daemon.
      environment.variables.COMPADRIX_HOOK_SOCKET = hookSocket;

      # Plugging in the charger brings a sleeping member back to share.
      services.udev.extraRules = mkIf (cfg.stayAwake == "on-ac") ''
        SUBSYSTEM=="power_supply", ATTR{type}=="Mains", ATTR{online}=="1", RUN+="${config.systemd.package}/bin/systemctl start --no-block compadrix.service"
      '';

      networking.firewall.allowedUDPPorts = mkIf cfg.openFirewall (
        [ cfg.peerPort ] ++ lib.optional cfg.mdns 5353
      );
    })

    # Every member hears of its own builds: one that publishes shares
    # them, and any member can then say when it had to build something a
    # member already has under the same name (different inputs), which is
    # the usual reason for a build where a fetch was expected.
    (mkIf runMember {
      nix.settings.post-build-hook = hook;
    })

    (mkIf runLighthouse {
      assertions = [
        {
          assertion = !lh.tls.enable || !lh.tls.acme || lh.domain != null;
          message = "services.compadrix.lighthouse.domain must be set to obtain a certificate.";
        }
        {
          assertion = lib.hasPrefix "/var/lib/" lh.stateDir;
          message = "services.compadrix.lighthouse.stateDir must be a directory directly under /var/lib.";
        }
      ];

      systemd.services.compadrix-lighthouse = {
        description = "compadrix lighthouse";
        wantedBy = [ "multi-user.target" ];
        after = [ "network-online.target" ];
        wants = [ "network-online.target" ];
        serviceConfig = {
          Type = "notify";
          ExecStart = "${lib.getExe cfg.package} daemon --config ${lighthouseConfig}";
          User = "compadrix";
          Group = "compadrix";
          StateDirectory = lib.removePrefix "/var/lib/" lh.stateDir;
          StateDirectoryMode = "0755";
          LoadCredential = lib.optional (lh.tokenFile != null) "relay-token:${lh.tokenFile}";
          Restart = "on-failure";
          RestartSec = 5;
          AmbientCapabilities = [ "CAP_NET_BIND_SERVICE" ];
          CapabilityBoundingSet = [ "CAP_NET_BIND_SERVICE" ];
        }
        // hardening;
      };

      security.acme.certs = mkIf (lh.tls.enable && lh.tls.acme) {
        ${lh.domain} = {
          group = "compadrix";
          reloadServices = [ "compadrix-lighthouse.service" ];
        };
      };

      networking.firewall = mkIf cfg.openFirewall {
        allowedTCPPorts = lib.optional lh.tls.enable lh.tls.port;
        allowedUDPPorts = lib.optional lh.tls.enable lh.tls.quicPort;
      };
    })
  ]);
}
