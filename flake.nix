{
  description = "compadrix — a peer-to-peer Nix binary cache for your own packages";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  inputs.crane.url = "github:ipetkov/crane";

  outputs =
    {
      self,
      nixpkgs,
      crane,
    }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "aarch64-darwin"
      ];
      forAllSystems = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
      build = pkgs: pkgs.callPackage ./nix/package.nix { craneLib = crane.mkLib pkgs; };
    in
    {
      packages = forAllSystems (
        pkgs:
        let
          built = build pkgs;
        in
        {
          compadrix = built.package;
          default = built.package;
          # The compiled dependencies. Publishing these with compadrix
          # itself lets other machines skip compiling them.
          compadrix-deps = built.cargoArtifacts;
        }
        // nixpkgs.lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux {
          # A lighthouse as a container image, for hosts that are not NixOS.
          lighthouse-image = pkgs.callPackage ./nix/lighthouse-image.nix {
            compadrix = built.package;
          };
        }
      );

      checks = forAllSystems (
        pkgs:
        let
          built = build pkgs;
        in
        {
          compadrix = built.package;
          inherit (built) tests clippy;
        }
        // nixpkgs.lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux {
          # Needs KVM to run in reasonable time.
          vm = import ./nix/vm-test.nix { inherit self pkgs; };
          vm-mdns = import ./nix/vm-test-mdns.nix { inherit self pkgs; };
          vm-acme = import ./nix/vm-test-acme.nix { inherit self pkgs; };
          vm-container = import ./nix/vm-test-container.nix { inherit self pkgs; };
          vm-five = import ./nix/vm-test-five.nix { inherit self pkgs; };
        }
      );

      # Trying to break things on purpose; see nix/chaos.nix.
      chaos.x86_64-linux = import ./nix/chaos.nix {
        inherit self crane;
        pkgs = nixpkgs.legacyPackages.x86_64-linux;
      };

      nixosModules = rec {
        compadrix = import ./nix/module.nix self;
        default = compadrix;
      };

      darwinModules = rec {
        compadrix = import ./nix/darwin-module.nix self;
        default = compadrix;
      };

      devShells = forAllSystems (pkgs: {
        default = pkgs.mkShell {
          inputsFrom = [ self.packages.${pkgs.stdenv.hostPlatform.system}.compadrix ];
          packages = with pkgs; [
            clippy
            rustfmt
            rust-analyzer
          ];
        };
      });

      formatter = forAllSystems (pkgs: pkgs.nixfmt-rfc-style);
    };
}
