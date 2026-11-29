args@{ pkgs, src, ... }:
let
  inherit (pkgs) lib;
  testSource = import ./workspace-check-source.nix {
    inherit lib;
    source = src;
  };
  compilationSource = import ./workspace-test-compilation-source.nix {
    inherit lib;
    source = testSource;
    # Keep the original unpack directory for embedded CARGO_MANIFEST_DIR paths.
    name = src.name or "source";
  };
in
(import ./server-test-package.nix (args // { src = compilationSource; })) {
  pname = "aegaeon-database-tests";
  dependencyName = "aegaeon-database-test-dependencies";
  command = "cargo test --locked -p aegaeon-server --lib --test dcr_database_test --no-run";
  # Crane's dummy source omits auto-discovered integration targets. Compile the
  # same dev dependencies through the library; the final build includes both targets.
  dependencyCommand = "cargo test --locked -p aegaeon-server --lib --no-run";
  identityName = "database-test-build.json";
  buildLog = "database-build.jsonl";
  installer = "scripts/validation/database_test_package.py";
}
