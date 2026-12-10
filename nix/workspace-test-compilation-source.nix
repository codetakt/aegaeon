# The fixture guard reads the workflows at runtime. The packaged runtime,
# browser, catalog upgrade and restore checks load their drivers at execution.
{
  lib,
  source,
  name ? "aegaeon-workspace-check-source",
}:
lib.cleanSourceWith {
  src = source;
  # Preserve the build directory used by compile-time CARGO_MANIFEST_DIR paths.
  inherit name;
  filter =
    path: type:
    let
      root = source.origSrc or source;
      relative = lib.removePrefix "${toString root}/" (toString path);
    in
    !(
      type == "regular"
      && builtins.elem relative [
        # The database completeness job also loads its driver at execution.
        "scripts/validation/database_production_partition.py"
        "tests/lti/packaged_runtime.py"
        "tests/organizations/catalog_upgrade.py"
        "tests/organizations/hosted_journey.py"
        "tests/organizations/hosted_mailbox.mjs"
        "tests/organizations/restore_content.py"
      ]
    )
    && !(builtins.elem relative [
      ".github/workflows/ci.yml"
      ".github/workflows/oidf-conformance.yml"
      ".github/workflows/performance.yml"
      ".github/workflows/verification.yml"
    ]);
}
