# Options shared by the NixOS and nix-darwin modules.
{ lib, cfg }:

let
  inherit (lib) mkEnableOption mkOption types;
in
{
  enable = mkEnableOption "compadrix, a peer-to-peer Nix binary cache for your own packages";

  members = mkOption {
    default = { };
    description = ''
      The other members this one trusts. Adding a member and its key here is all it takes to
      trust it. A host ignores its own entry, so the same set can be
      imported everywhere.
    '';
    type = types.attrsOf (
      types.submodule {
        options = {
          key = mkOption {
            type = types.strMatching "cpx1[a-z2-7]+";
            description = "Identity printed by `compadrix identity` on that host.";
          };
          accept = mkOption {
            type = types.listOf types.str;
            default = [ ];
            example = [
              "myapp"
              "mytool"
            ];
            description = ''
              Packages accepted when this member built and signed them. A name
              matches as in {option}`services.compadrix.publish`; `*` is a
              wildcard, and `[ "*" ]` accepts everything the member signs.
              Empty: nothing this member builds is accepted. Matching is
              strict: a dependency with another name must be listed too.
            '';
          };
          publish = mkOption {
            type = types.bool;
            default = false;
            visible = false;
            description = "Deprecated: use `accept = [ \"*\" ]`.";
          };
          addrs = mkOption {
            type = types.listOf types.str;
            default = [ ];
            example = [ "192.168.1.10:37516" ];
            description = "Optional known `ip:port` addresses of the member.";
          };
        };
      }
    );
  };

  lighthouses = mkOption {
    default = { };
    description = "Lighthouses used to reach members on other networks.";
    type = types.attrsOf (
      types.submodule {
        options = {
          url = mkOption {
            type = types.str;
            example = "https://lh.example.net";
            description = "URL of the lighthouse.";
          };
          key = mkOption {
            type = types.nullOr (types.strMatching "cpx1[a-z2-7]+");
            default = null;
            description = ''
              Identity printed by `compadrix identity` on the lighthouse.
              When set, the lighthouse must prove it holds this key before
              any member is dialed through it.
            '';
          };
          tokenFile = mkOption {
            type = types.nullOr types.path;
            default = null;
            description = "File with the shared access token, if the lighthouse requires one.";
          };
          caFile = mkOption {
            type = types.nullOr types.path;
            default = null;
            description = "Extra CA certificate (PEM) to trust for this lighthouse.";
          };
        };
      }
    );
  };

  publish = mkOption {
    type = types.listOf types.str;
    default = [ ];
    example = [
      "myapp"
      "mytool"
    ];
    description = ''
      Package names this member publishes. A build output is
      published when its name is `<name>` or starts with `<name>-`,
      together with the paths in its closure that carry one of these names
      (for example `<name>-deps`) and are not available upstream. A name
      containing `*` is a wildcard over the whole name.
    '';
  };

  publishDependencies = mkOption {
    type = types.bool;
    default = false;
    description = ''
      Also share the paths a published build depends on that have other
      names and are not available upstream, such as fetched sources or a
      toolchain from another cache. Off by default: only paths that carry
      one of the {option}`publish` names are shared. Members only accept
      the names they list, so they would need those names in `accept` too.
    '';
  };

  keepGenerations = mkOption {
    type = types.nullOr types.ints.positive;
    default = null;
    example = 3;
    description = "Keep only the newest N published builds per package. `null` keeps all.";
  };

  upstreamKeys = mkOption {
    type = types.listOf types.str;
    default = [ "cache.nixos.org-1" ];
    description = "Paths signed by keys with these names are never published.";
  };

  upstreamCaches = mkOption {
    type = types.listOf types.str;
    default = [ "https://cache.nixos.org" ];
    description = ''
      Binary caches asked whether a path without an upstream signature is
      available upstream anyway; such paths are not published.
    '';
  };

  port = mkOption {
    type = types.port;
    default = 37515;
    description = "Local (loopback) port of the substituter Nix talks to.";
  };

  peerPort = mkOption {
    type = types.port;
    default = 37516;
    description = "UDP port this member accepts connections from other members on.";
  };

  mdns = mkOption {
    type = types.bool;
    default = true;
    description = "Find other members on the local network, and be found, with mDNS.";
  };

  maxDownloads = mkOption {
    type = types.ints.positive;
    default = 4;
    description = "Concurrent downloads from other members.";
  };



  replicate = mkOption {
    type = types.enum [
      "off"
      "on-ac"
      "always"
    ];
    default = "off";
    description = ''
      When this member fetches a copy of builds that other members announce,
      so it has them already and can serve them after the builder has gone
      away. `off` only fetches what the local Nix asks for; `on-ac` also
      copies while on mains power; `always` suits a machine that is always
      on and keeps the latest builds available for the others. Only builds accepted from the announcing member are
      copied, and copies are dropped when it withdraws them.
    '';
  };

  keepCopiesDays = mkOption {
    type = types.nullOr types.ints.positive;
    default = 30;
    description = ''
      How many days copies of a member's builds are kept after that member
      was last seen. After that they are unpinned, and Nix removes them at
      its next garbage collection unless this machine uses them itself.
      `null` keeps them for as long as the member lists them.
    '';
  };

  replicateOnly = mkOption {
    type = types.listOf types.str;
    default = [ ];
    example = [ "myapp" ];
    description = ''
      Package names to copy. Empty copies everything accepted. Use it to
      leave out large artifacts such as `myapp-deps`.
    '';
  };

  stayAwake = mkOption {
    type = types.enum [
      "on-ac"
      "always"
      "never"
    ];
    default = "on-ac";
    description = ''
      When the daemon keeps running, and sharing with other members, although
      nothing is happening. `on-ac` stays up on mains power and exits when
      idle on battery; `never` shares only while this machine is fetching.
    '';
  };

  # The member's rendered configuration (not for a lighthouse).
  nodeSettings =
    {
      stateDir,
      hookSocket,
      credential ? (name: file: file),
    }:
    {
      inherit (cfg) publish mdns;
      publish_dependencies = cfg.publishDependencies;
      mode = "member";
      state_dir = stateDir;
      listen = "127.0.0.1:${toString cfg.port}";
      members = lib.mapAttrs (_: n: {
        inherit (n) key addrs;
        # `publish = true` is the old spelling of `accept = [ "*" ]`.
        accept = lib.unique (n.accept ++ lib.optional n.publish "*");
      }) cfg.members;
      lighthouses = lib.mapAttrs (
        name: l:
        {
          inherit (l) url;
        }
        // lib.optionalAttrs (l.key != null) { inherit (l) key; }
        // lib.optionalAttrs (l.tokenFile != null) {
          token_file = credential "lighthouse-token-${name}" l.tokenFile;
        }
        // lib.optionalAttrs (l.caFile != null) { ca_file = toString l.caFile; }
      ) cfg.lighthouses;
      upstream_keys = cfg.upstreamKeys;
      upstream_caches = cfg.upstreamCaches;
      max_downloads = cfg.maxDownloads;
      hook_socket = hookSocket;
    }
    // lib.optionalAttrs (cfg.keepGenerations != null) { keep_generations = cfg.keepGenerations; }
    // {
      bind = "0.0.0.0:${toString cfg.peerPort}";
      stay_awake = cfg.stayAwake;
      replicate = cfg.replicate;
      replicate_only = cfg.replicateOnly;
      keep_copies_days = cfg.keepCopiesDays;
    }
    // lib.optionalAttrs (cfg.idleTimeout != null) { idle_timeout_secs = cfg.idleTimeout; };
}
