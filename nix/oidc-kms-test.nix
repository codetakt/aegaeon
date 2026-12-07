args:
let
  compile = "cargo test --locked -p aegaeon-server --features kms-aws --lib --no-run";
in
(import ./server-test-package.nix args) {
  pname = "aegaeon-oidc-kms-test";
  dependencyName = "aegaeon-oidc-kms-test-dependencies";
  dependencyCommand = compile;
  # Keep file and line information for failures in the large server test binary.
  command = compile + " --config 'profile.test.package.aegaeon-server.debug=\"line-tables-only\"'";
  identityName = "oidc-kms-build.json";
  buildLog = "kms-build.jsonl";
  installer = "scripts/validation/oidc_kms_test_package.py";
}
