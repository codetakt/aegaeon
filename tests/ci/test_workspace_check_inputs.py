"""Check Rust workspace input identity with actual Nix sources and mutation fixtures."""

from __future__ import annotations

# ruff: noqa: PT009 - retain unittest discovery and assertions under -O.
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from typing import ClassVar, TypedDict, cast

ROOT = Path(__file__).resolve().parents[2]
EXCLUDED = ("docs/automation", "scripts/ci", "tests/ci")
EXECUTION_DRIVERS = (
    "scripts/validation/database_production_partition.py",
    "tests/lti/packaged_runtime.py",
    "tests/organizations/catalog_upgrade.py",
    "tests/organizations/hosted_journey.py",
    "tests/organizations/hosted_mailbox.mjs",
    "tests/organizations/restore_content.py",
)
RUNTIME_WORKFLOWS = (
    ".github/workflows/ci.yml",
    ".github/workflows/oidf-conformance.yml",
    ".github/workflows/performance.yml",
    ".github/workflows/verification.yml",
)
RETAINED = (
    "Cargo.toml",
    "Cargo.lock",
    "rust-toolchain.toml",
    ".cargo/config.toml",
    "crates/server/src/lib.rs",
    "crates/server/tests/process_local_runtime_state_guard_test.rs",
    "crates/jose/src/jws.rs",
    "crates/jose/tests/rfc7520_vectors.rs",
    "crates/ffi/build.rs",
    "crates/ffi/cbindgen.toml",
    "c/crypto_bridge.c",
    "include/jwe.h",
    "generated/everparse/DCR.c",
    "generated/lowstar/jose/runtime.c",
    "artifacts/karamel/runtime.c",
    "tests/fixtures/verified-core/manifest.json",
    "tests/fixtures/verified-core/verified_core.wasm",
    "tests/lti/catalog-upgrade-baseline.json",
    "tests/organizations/legacy-store-continuity.sql",
    "spec/subject-ownership/atlas-prefix-hashes.v1.json",
    "scripts/validation/database_test_package.py",
    "tests/vectors/jws.json",
    "tests/conformance/jose_vector_test.py",
    "tests/constant_time/run_contract.py",
    "scripts/flake/prepare_jose_dependencies.sh",
    "scripts/flake/verify_jose_check.sh",
    "scripts/extraction/run_everparse_batch.sh",
    "db/migrations/input.sql",
    "nix/jose-check.nix",
    "nix/workspace-check-source.nix",
    "flake.nix",
    "flake.lock",
    *RUNTIME_WORKFLOWS,
    *EXECUTION_DRIVERS,
    "ci/check-ownership.json",
    "docs/verification/claims.md",
    "docs/configurations/environment/runtime.md",
    "docs/performance/README.md",
    "docs/program-management/roadmaps/summary/current-program-summary.md",
    "README.md",
)


class SourceResult(TypedDict):
    fixtures: dict[str, str]
    compilation_fixtures: dict[str, str]
    compilation_source: str
    database_compilation_matches: bool
    uses_test_build: bool
    actual: dict[str, str]
    parent: str
    strict_alias_equal: bool


def nix_string(value: str | Path) -> str:
    return json.dumps(str(value)).replace("${", r"\${")


def evaluate(expression: str) -> SourceResult:
    nix = shutil.which("nix")
    if nix is None:
        message = "Nix is required to check the workspace check source boundary"
        raise RuntimeError(message)
    result = subprocess.run(  # noqa: S603 - pinned local Nix expression and owned fixtures
        [nix, "eval", "--impure", "--json", "--expr", expression],
        cwd=ROOT,
        check=True,
        capture_output=True,
        text=True,
        timeout=120,
    )
    return cast("SourceResult", json.loads(result.stdout))


class WorkspaceCheckInputTests(unittest.TestCase):
    temporary: ClassVar[tempfile.TemporaryDirectory[str]]
    sources: ClassVar[dict[str, str]]
    compilation_sources: ClassVar[dict[str, str]]
    compilation_source: ClassVar[Path]
    database_compilation_matches: ClassVar[bool]
    uses_test_build: ClassVar[bool]
    actual_sources: ClassVar[dict[str, Path]]
    parent_source: ClassVar[Path]
    strict_alias_equal: ClassVar[bool]
    additions: ClassVar[tuple[str, ...]]

    @classmethod
    def setUpClass(cls) -> None:
        cls.temporary = tempfile.TemporaryDirectory(prefix="workspace-check-inputs-")
        cls.addClassCleanup(cls.temporary.cleanup)
        root = Path(cls.temporary.name)
        fixtures: dict[str, str] = {}

        def fixture(name: str, changes: dict[str, bytes | None]) -> None:
            directory = root / name
            files: dict[str, bytes | None] = dict.fromkeys(RETAINED, b"retained baseline\n")
            files.update({prefix + "/entry": b"CI baseline\n" for prefix in EXCLUDED})
            files["upstream-omitted/entry"] = b"filtered by the parent\n"
            files.update(changes)
            for relative, value in files.items():
                if value is not None:
                    path = directory / relative
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_bytes(value)
            fixtures[name] = str(directory)

        fixture("baseline", {})
        for driver in EXECUTION_DRIVERS:
            name = f"linked-{Path(driver).stem}"
            fixture(name, {driver: None})
            link = Path(fixtures[name]) / driver
            link.symlink_to(
                os.path.relpath(
                    Path(fixtures[name]) / "tests/organizations/legacy-store-continuity.sql",
                    link.parent,
                )
            )
        for index, prefix in enumerate(EXCLUDED):
            fixture(f"excluded-change-{index}", {prefix + "/entry": b"changed\n"})
            fixture(f"excluded-add-{index}", {prefix + "/new/nested": b"new\n"})
            fixture(f"excluded-delete-{index}", {prefix + "/entry": None})
        for index, path in enumerate(RETAINED):
            fixture(f"retained-change-{index}", {path: b"changed\n"})
            fixture(f"retained-delete-{index}", {path: None})
        cls.additions = (
            "new-input/data",
            "docs/automation-extra/input",
            "scripts/circuit/input",
            "docs/new/input",
            "tests/circuit/input",
            "crates/new/src/lib.rs",
            "generated/openapi/new.json",
            ".cargo/extra-config.toml",
            ".github/workflows/new.yml",
            ".github/workflows/performance.yml.extra",
            *(driver + ".bak" for driver in EXECUTION_DRIVERS),
        )
        for index, path in enumerate(cls.additions):
            fixture(f"retained-add-{index}", {path: b"new\n"})
        fixture("parent-change", {"upstream-omitted/entry": b"new\n"})
        expression = f"""
          let
            flake = builtins.getFlake {nix_string("git+file://" + str(ROOT))};
            lib = flake.inputs.nixpkgs.lib;
            fixtures = builtins.fromJSON {nix_string(json.dumps(fixtures))};
            sourceFor = path: import {nix_string(ROOT / "nix/workspace-check-source.nix")} {{
              inherit lib;
              source = lib.cleanSourceWith {{
                src = builtins.toPath path;
                filter = candidate: _type:
                  let relative = lib.removePrefix (path + "/") (toString candidate);
                  in relative != "upstream-omitted" &&
                    !(lib.hasPrefix "upstream-omitted/" relative);
              }};
            }};
            compilationFor = source:
              import {nix_string(ROOT / "nix/workspace-test-compilation-source.nix")} {{
                inherit lib source;
              }};
            tests = flake.checks.${{builtins.currentSystem}}.tests;
          in {{
            fixtures = builtins.mapAttrs (_: path: toString (sourceFor path)) fixtures;
            compilation_fixtures = builtins.mapAttrs
              (_: path: toString (compilationFor (sourceFor path))) fixtures;
            compilation_source = toString tests.testBuild.src;
            database_compilation_matches =
              toString flake.packages.${{builtins.currentSystem}}.database-tests.src ==
              toString (builtins.path {{ path = tests.testBuild.src; name = "source"; }});
            uses_test_build = tests.cargoArtifacts.drvPath == tests.testBuild.drvPath;
            strict_alias_equal =
              flake.packages.${{builtins.currentSystem}}.lint-rust-strict-packages.drvPath ==
              flake.checks.${{builtins.currentSystem}}.rust-strict-packages.drvPath;
            parent = toString flake.checks.${{builtins.currentSystem}}.fmt.src;
            actual = builtins.mapAttrs (_: value: toString value.src)
              (lib.getAttrs [ "clippy" "rust-strict-packages" "tests" ]
                flake.checks.${{builtins.currentSystem}});
          }}
        """
        cls._set_results(evaluate(expression))

    @classmethod
    def _set_results(cls, result: SourceResult) -> None:
        cls.database_compilation_matches = result["database_compilation_matches"]
        cls.sources = result["fixtures"]
        cls.compilation_sources = result["compilation_fixtures"]
        cls.compilation_source = Path(result["compilation_source"])
        cls.uses_test_build = result["uses_test_build"]
        cls.strict_alias_equal = result["strict_alias_equal"]
        cls.parent_source = Path(result["parent"])
        cls.actual_sources = {name: Path(path) for name, path in result["actual"].items()}

    def test_database_package_uses_the_same_files_in_its_original_build_directory(self) -> None:
        self.assertTrue(self.database_compilation_matches)

    def test_actual_package_uses_the_boundary_and_retains_required_sources(self) -> None:
        self.assertTrue(self.strict_alias_equal)
        self.assertEqual(set(self.actual_sources), {"clippy", "rust-strict-packages", "tests"})
        self.assertEqual(len(set(self.actual_sources.values())), 1)
        actual_source = self.actual_sources["tests"]
        for path in EXCLUDED:
            with self.subTest(path=path):
                self.assertFalse((actual_source / path).exists())
        required = (
            "Cargo.toml",
            "Cargo.lock",
            "rust-toolchain.toml",
            ".cargo/config.toml",
            "crates/server/src/lib.rs",
            "crates/server/tests/process_local_runtime_state_guard_test.rs",
            "crates/jose/src/jws.rs",
            "crates/jose/tests/rfc7520_vectors.rs",
            "crates/ffi/build.rs",
            "crates/ffi/cbindgen.toml",
            "c/crypto_bridge.c",
            "include/jwe.h",
            "generated/everparse/DCR.c",
            "tests/fixtures/verified-core/manifest.json",
            "tests/fixtures/verified-core/verified_core.wasm",
            "tests/conformance/jose_vector_test.py",
            "tests/constant_time/run_contract.py",
            "scripts/flake/prepare_jose_dependencies.sh",
            "scripts/flake/verify_jose_check.sh",
            "scripts/extraction/run_everparse_batch.sh",
            "nix/jose-check.nix",
            "nix/workspace-check-source.nix",
            "flake.nix",
            "flake.lock",
            ".github/workflows/verification.yml",
            "README.md",
            "docs/configurations/environment/README.md",
            "docs/performance/README.md",
            "docs/program-management/roadmaps/summary/current-program-summary.md",
            "db/migrations/atlas.sum",
        )
        for path in required:
            with self.subTest(path=path):
                self.assertEqual((actual_source / path).read_bytes(), (ROOT / path).read_bytes())
        # Compare every parent-admitted file, including dynamic Rust guard inputs.
        expected = {
            path.relative_to(self.parent_source)
            for path in self.parent_source.rglob("*")
            if path.is_file() or path.is_symlink()
        }
        expected = {
            relative
            for relative in expected
            if not any(
                relative == Path(prefix) or Path(prefix) in relative.parents for prefix in EXCLUDED
            )
        }
        actual = {
            path.relative_to(actual_source)
            for path in actual_source.rglob("*")
            if path.is_file() or path.is_symlink()
        }
        self.assertEqual(actual, expected)
        for relative in expected:
            with self.subTest(path=relative):
                self.assertEqual(
                    (actual_source / relative).is_symlink(),
                    (self.parent_source / relative).is_symlink(),
                )
                if (self.parent_source / relative).is_symlink():
                    self.assertEqual(
                        (actual_source / relative).readlink(),
                        (self.parent_source / relative).readlink(),
                    )
                else:
                    self.assertEqual(
                        (actual_source / relative).read_bytes(),
                        (self.parent_source / relative).read_bytes(),
                    )

    def test_ci_changes_additions_and_deletions_preserve_source_identity(self) -> None:
        for index, prefix in enumerate(EXCLUDED):
            for operation in ("change", "add", "delete"):
                with self.subTest(prefix=prefix, operation=operation):
                    self.assertEqual(
                        self.sources[f"excluded-{operation}-{index}"], self.sources["baseline"]
                    )

    def test_build_and_runtime_input_changes_and_deletions_invalidate(self) -> None:
        for index, path in enumerate(RETAINED):
            for operation in ("change", "delete"):
                with self.subTest(path=path, operation=operation):
                    self.assertNotEqual(
                        self.sources[f"retained-{operation}-{index}"], self.sources["baseline"]
                    )

    def test_unknown_and_near_prefix_additions_are_retained(self) -> None:
        for index, path in enumerate(self.additions):
            with self.subTest(path=path):
                self.assertNotEqual(self.sources[f"retained-add-{index}"], self.sources["baseline"])
                self.assertEqual(
                    (Path(self.sources[f"retained-add-{index}"]) / path).read_bytes(), b"new\n"
                )

    def test_composition_preserves_parent_filter_and_retained_bytes(self) -> None:
        baseline = Path(self.sources["baseline"])
        self.assertEqual(self.sources["parent-change"], self.sources["baseline"])
        for path in RETAINED:
            with self.subTest(path=path):
                self.assertEqual((baseline / path).read_bytes(), b"retained baseline\n")
        for path in (*EXCLUDED, "upstream-omitted"):
            with self.subTest(path=path):
                self.assertFalse((baseline / path).exists())

    def test_runtime_only_changes_reuse_compilation_and_invalidate_execution(self) -> None:
        for index, path in enumerate(RETAINED):
            for operation in ("change", "delete"):
                with self.subTest(path=path, operation=operation):
                    changed = self.compilation_sources[f"retained-{operation}-{index}"]
                    baseline = self.compilation_sources["baseline"]
                    if path in (*RUNTIME_WORKFLOWS, *EXECUTION_DRIVERS):
                        self.assertEqual(changed, baseline)
                    else:
                        self.assertNotEqual(changed, baseline)
                    self.assertNotEqual(
                        self.sources[f"retained-{operation}-{index}"], self.sources["baseline"]
                    )
        for index, path in enumerate(self.additions):
            with self.subTest(addition=path):
                self.assertNotEqual(
                    self.compilation_sources[f"retained-add-{index}"],
                    self.compilation_sources["baseline"],
                )

    def test_execution_driver_symlinks_remain_compilation_inputs(self) -> None:
        for driver in EXECUTION_DRIVERS:
            with self.subTest(driver=driver):
                source = Path(self.compilation_sources[f"linked-{Path(driver).stem}"])
                self.assertNotEqual(str(source), self.compilation_sources["baseline"])
                target = source / "tests/organizations/legacy-store-continuity.sql"
                self.assertTrue((source / driver).samefile(target))
                self.assertTrue((source / driver).is_symlink())

    def test_actual_compilation_retains_every_other_runtime_input(self) -> None:
        self.assertTrue(self.uses_test_build)
        runtime = self.actual_sources["tests"]
        expected = {
            path.relative_to(runtime)
            for path in runtime.rglob("*")
            if (path.is_file() or path.is_symlink())
            and path.relative_to(runtime).as_posix() not in RUNTIME_WORKFLOWS
            and (path.relative_to(runtime).as_posix() not in EXECUTION_DRIVERS or path.is_symlink())
        }
        actual = {
            path.relative_to(self.compilation_source)
            for path in self.compilation_source.rglob("*")
            if path.is_file() or path.is_symlink()
        }
        self.assertEqual(actual, expected)
        # Compile-time CARGO_MANIFEST_DIR paths must also work in the runner.
        self.assertEqual(self.compilation_source.name[33:], runtime.name[33:])
        for relative in expected:
            with self.subTest(path=relative):
                compiled = self.compilation_source / relative
                original = runtime / relative
                self.assertEqual(compiled.is_symlink(), original.is_symlink())
                if original.is_symlink():
                    self.assertEqual(compiled.readlink(), original.readlink())
                else:
                    self.assertEqual(compiled.read_bytes(), original.read_bytes())
                    self.assertEqual(compiled.stat().st_mode, original.stat().st_mode)
        for path in (*EXCLUDED, "upstream-omitted", *RUNTIME_WORKFLOWS, *EXECUTION_DRIVERS):
            with self.subTest(excluded=path):
                self.assertFalse((Path(self.compilation_sources["baseline"]) / path).exists())


if __name__ == "__main__":
    unittest.main()
