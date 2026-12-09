# Built with crane so dependencies are compiled once and cached: a change to
# compadrix's own code only rebuilds the workspace crates.
{
  lib,
  craneLib,
  pkg-config,
  zstd,
}:

let
  cargoToml = lib.importTOML ../Cargo.toml;

  common = {
    pname = "compadrix";
    version = cargoToml.workspace.package.version;

    src = lib.fileset.toSource {
      root = ../.;
      fileset = lib.fileset.unions [
        ../Cargo.toml
        ../Cargo.lock
        ../crates
      ];
    };
    strictDeps = true;

    nativeBuildInputs = [ pkg-config ];
    buildInputs = [ zstd ];
  };

  # Every dependency, for both the build and the tests. Rebuilt only when
  # Cargo.lock or a Cargo.toml changes.
  cargoArtifacts = craneLib.buildDepsOnly common;

  package = craneLib.buildPackage (
    common
    // {
      inherit cargoArtifacts;
      # Tests run as their own check (see `tests`), not on every build.
      doCheck = false;

      meta = {
        description = "Peer-to-peer Nix binary cache for your own packages";
        homepage = "https://github.com/laktosterror/compadrix";
        license = lib.licenses.mit;
        mainProgram = "compadrix";
        platforms = lib.platforms.linux ++ lib.platforms.darwin;
      };
    }
  );

  tests = craneLib.cargoTest (common // { inherit cargoArtifacts; });

  clippy = craneLib.cargoClippy (
    common
    // {
      inherit cargoArtifacts;
      cargoClippyExtraArgs = "--all-targets -- --deny warnings";
    }
  );
in
{
  inherit
    package
    cargoArtifacts
    tests
    clippy
    ;
}
