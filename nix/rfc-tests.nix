{
  pkgs,
  craneLib,
  stdenv,
  src,
  rustToolchain,
  llvmPackages,
  karamel,
  evercryptDist,
}:
let
  # The large server libtest and the integration targets share the runner's memory.
  serverCommand = "cargo test --locked --jobs 1 --package aegaeon-server rfc_tests --no-fail-fast --no-run";
  joseCommand = "cargo test --locked --package aegaeon-jose --test rfc7520_vectors --no-run";
  common = import ./rust-test-environment.nix {
    inherit
      pkgs
      stdenv
      src
      llvmPackages
      karamel
      evercryptDist
      ;
  };
  cargoArtifacts = craneLib.buildDepsOnly (
    common
    // {
      pname = "aegaeon-rfc-test-dependencies";
      # Crane's dummy source omits auto-discovered integration targets. The
      # library-test target compiles this package's same dev dependencies;
      # the final derivation below builds every selected real RFC target.
      buildPhaseCargoCommand = "cargo test --locked -p aegaeon-server --lib --no-run";
      doCheck = false;
    }
  );
  identity = pkgs.writeText "rfc-test-build.json" (
    builtins.toJSON {
      schema_version = 1;
      source = toString src;
      cargo = "${rustToolchain}/bin/cargo";
      rustc = "${rustToolchain}/bin/rustc";
      target = stdenv.hostPlatform.config;
      native_cc = "${llvmPackages.clang}/bin/cc";
      native_ar = "${llvmPackages.bintools}/bin/ar";
      evercrypt = toString evercryptDist;
      server_command = serverCommand;
      jose_command = joseCommand;
    }
  );
in
craneLib.mkCargoDerivation (
  common
  // {
    pname = "aegaeon-rfc-tests";
    inherit cargoArtifacts;
    buildPhaseCargoCommand = ''
      mkdir rfc-build
      cargo metadata --locked --no-deps --format-version=1 > rfc-build/metadata.json
      ${serverCommand} --message-format=json-render-diagnostics > rfc-build/server.jsonl
      cargo test --locked --package aegaeon-server --doc rfc_tests -- --list > rfc-build/doc-list.txt
      ${joseCommand} --message-format=json-render-diagnostics > rfc-build/jose.jsonl
    '';
    checkPhaseCargoCommand = "";
    installPhaseCommand = ''
      ${pkgs.python3}/bin/python3 scripts/validation/rfc_test_package.py \
        install rfc-build ${identity} "$out"
    '';
    doCheck = false;
    doInstallCargoArtifacts = false;
    dontStrip = true;
    dontPatchELF = true;
  }
)
