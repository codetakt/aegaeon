# The fixture guard reads the workflows at runtime. The packaged Organizations
# browser check imports its Python driver. Both consumers retain their inputs.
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
    !(type == "regular" && relative == "tests/organizations/hosted_journey.py")
    && !(builtins.elem relative [
      ".github/workflows/ci.yml"
      ".github/workflows/oidf-conformance.yml"
      ".github/workflows/performance.yml"
      ".github/workflows/verification.yml"
    ]);
}
