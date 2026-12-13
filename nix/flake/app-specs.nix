{
  lib,
  pkgs,
  mkAppSpec,
  devTools,
  asanDevTools,
  sharedCompilerRt,
  verificationTools,
  verificationRuntimeInputs,
  dockerRuntimeInputs,
  rustToolchain,
  kani',
  verificationFstar,
  verificationZ3,
  karamel,
  everparse,
  python',
}:
let
  perfRuntimeInputs = devTools ++ [ karamel ];
  extractionRuntimeInputs = builtins.filter (
    input: input != pkgs.cargo-vet
  ) verificationRuntimeInputs;

  cargoStageRuntimeInputs =
    tools:
    [
      rustToolchain
      pkgs.stdenv.cc
    ]
    ++ tools
    ++ (with pkgs; [
      bash
      python3
      git
      coreutils
      findutils
    ]);

  perfApps = {
    perf-bench = mkAppSpec {
      binName = "aegaeon-perf-bench";
      description = "Run cargo bench.";
      runtimeInputs = perfRuntimeInputs;
      script = ../../scripts/flake/perf_bench.sh;
    };
    perf-coverage = mkAppSpec {
      binName = "aegaeon-perf-coverage";
      description = "Run coverage with llvm-cov.";
      runtimeInputs = perfRuntimeInputs;
      script = ../../scripts/flake/perf_coverage.sh;
    };
    perf-load = mkAppSpec {
      binName = "aegaeon-perf-load";
      description = "Run performance load tests.";
      runtimeInputs = perfRuntimeInputs ++ (with pkgs; [ curl ]);
      script = ../../scripts/flake/perf_load.sh;
    };
  };

  securityApps = {
    security-suite = mkAppSpec {
      binName = "aegaeon-security";
      description = "Run the security suite.";
      runtimeInputs =
        verificationRuntimeInputs
        ++ (with pkgs; [
          stdenv.cc
          lsof
        ]);
      script = ../../scripts/flake/security_suite.sh;
    };
    security-runtime-tests = mkAppSpec {
      binName = "aegaeon-security-runtime-tests";
      description = "Run the security suite's runtime tests and resource metrics check.";
      runtimeInputs = cargoStageRuntimeInputs (
        with pkgs;
        [
          karamel
          pkg-config
          llvmPackages.bintools
          gnugrep
          gnused
          curl
          lsof
        ]
      );
      script = ../../scripts/flake/security_suite.sh;
    };
    security-supply-chain = mkAppSpec {
      binName = "aegaeon-security-supply-chain";
      description = "Run Cargo Deny and Cargo Audit for the security suite.";
      runtimeInputs = cargoStageRuntimeInputs [
        pkgs.cargo-deny
        pkgs.cargo-audit
      ];
      script = ../../scripts/flake/security_suite.sh;
    };
    security-jose-boundaries = mkAppSpec {
      binName = "aegaeon-security-jose-boundaries";
      description = "Run the JOSE boundary stage of the security suite.";
      runtimeInputs = cargoStageRuntimeInputs (
        with pkgs;
        [
          karamel
          pkg-config
          llvmPackages.bintools
          gnugrep
          gnused
        ]
      );
      script = ../../scripts/flake/security_suite.sh;
    };
    security-fuzz = mkAppSpec {
      binName = "aegaeon-security-fuzz";
      description = "Run the security suite's fuzz smoke tests.";
      runtimeInputs = with pkgs; [
        rustToolchain
        cargo-fuzz
        llvmPackages_20.clang
        karamel
        pkg-config
        bash
        python3
        git
        coreutils
        findutils
        gnugrep
        gnused
      ];
      script = ../../scripts/flake/security_suite.sh;
    };
    security-cargo-vet = mkAppSpec {
      binName = "aegaeon-security-cargo-vet";
      description = "Run the Cargo Vet stage of the security suite.";
      runtimeInputs = cargoStageRuntimeInputs [ pkgs.cargo-vet ];
      script = ../../scripts/flake/security_suite.sh;
    };
    security-geiger-stage = mkAppSpec {
      binName = "aegaeon-security-geiger-stage";
      description = "Run the Cargo Geiger stage of the security suite.";
      runtimeInputs = cargoStageRuntimeInputs (
        with pkgs;
        [
          cargo-geiger
          jq
          karamel
          pkg-config
          llvmPackages.clang
          llvmPackages.bintools
          gnugrep
          gnused
        ]
      );
      script = ../../scripts/flake/security_suite.sh;
    };
    security-geiger = mkAppSpec {
      binName = "aegaeon-security-geiger";
      description = "Run cargo geiger with filtered output.";
      script = ../../scripts/flake/security_geiger.sh;
    };
    security-sbom = mkAppSpec {
      binName = "aegaeon-security-sbom";
      description = "Run SBOM scan.";
      script = ../../scripts/flake/security_sbom.sh;
    };
    security-sbom-stage = mkAppSpec {
      binName = "aegaeon-security-sbom-stage";
      description = "Run the SBOM stage of the security suite.";
      runtimeInputs = cargoStageRuntimeInputs [ ];
      script = ../../scripts/flake/security_suite.sh;
    };
    security-udeps = mkAppSpec {
      binName = "aegaeon-security-udeps";
      description = "Check the workspace for unused dependencies.";
      runtimeInputs = cargoStageRuntimeInputs (
        with pkgs;
        [
          cargo-udeps
          karamel
          pkg-config
          llvmPackages.bintools
          gnugrep
          gnused
        ]
      );
      script = ../../scripts/flake/security_suite.sh;
    };
    sanitizer-smoke = mkAppSpec {
      binName = "aegaeon-sanitizer-smoke";
      description = "Run sanitizer smoke tests.";
      runtimeInputs =
        asanDevTools
        ++ (with pkgs; [
          sharedCompilerRt
          gcc
        ]);
      script = ../../scripts/flake/sanitizer_smoke.sh;
    };
    security-sanitizers = mkAppSpec {
      binName = "aegaeon-security-sanitizers";
      description = "Run the security suite's sanitizer stage.";
      # The nested asan shell supplies the sanitizer compiler and runtime.
      # Keep the outer launcher's compiler wrapper consistent with the full suite.
      runtimeInputs = with pkgs; [
        llvmPackages_20.clang
        bash
        python3
        git
        coreutils
        findutils
      ];
      script = ../../scripts/flake/security_suite.sh;
    };
  };

  verificationApps = {
    verify-full = mkAppSpec {
      binName = "aegaeon-verify-full";
      description = "Run full verification pipeline.";
      runtimeInputs = with pkgs; [
        nix
        git
      ];
      script = ../../scripts/flake/verify_full.sh;
    };
    verify-lowstar = mkAppSpec {
      binName = "aegaeon-verify-lowstar";
      description = "Run Low* verification.";
      runtimeInputs = extractionRuntimeInputs;
      script = ../../scripts/flake/verify_lowstar.sh;
    };
    verify-kani = mkAppSpec {
      binName = "verify-kani";
      description = "Run Kani verification harnesses.";
      runtimeInputs = with pkgs; [
        bash
        coreutils
        findutils
        gnugrep
        gawk
        gnused
        which
        kani'
        python'
        rustToolchain
        verificationFstar
        verificationZ3
        karamel
        everparse
        llvmPackages.clang
        llvmPackages.bintools
      ];
      script = ../../scripts/flake/verify_kani_cli.sh;
    };
    verify-jose = mkAppSpec {
      binName = "verify-jose";
      description = "Run JOSE conformance tests.";
      runtimeInputs = verificationRuntimeInputs;
      script = ../../scripts/flake/verify_jose_cli.sh;
    };
  };

  devApps = {
    dev-server = mkAppSpec {
      binName = "aegaeon-dev-server";
      description = "Run the dev server.";
      script = ../../scripts/flake/dev_server.sh;
    };
    build-verified-core = mkAppSpec {
      binName = "aegaeon-build-verified-core";
      description = "Build verified-core WASM artifacts.";
      runtimeInputs = verificationRuntimeInputs;
      script = ../../scripts/flake/build_verified_core.sh;
    };
    dev-services-up = mkAppSpec {
      binName = "aegaeon-dev-services-up";
      description = "Start dev services via docker compose.";
      runtimeInputs = dockerRuntimeInputs;
      script = ../../scripts/flake/dev_services_up.sh;
    };
    dev-services-down = mkAppSpec {
      binName = "aegaeon-dev-services-down";
      description = "Stop dev services via docker compose.";
      runtimeInputs = dockerRuntimeInputs;
      script = ../../scripts/flake/dev_services_down.sh;
    };
    server-container-integration = mkAppSpec {
      binName = "aegaeon-server-container-integration";
      description = "Run server Redis/Postgres ignored integration tests against local containers.";
      runtimeInputs = dockerRuntimeInputs;
      script = ../../scripts/tests/run_server_container_integration.sh;
    };
    dev-watch = mkAppSpec {
      binName = "aegaeon-dev-watch";
      description = "Run cargo watch for dev.";
      script = ../../scripts/flake/dev_watch.sh;
    };
  };

  dockerApps = {
    docker-build = mkAppSpec {
      binName = "aegaeon-docker-build";
      description = "Build the Docker image.";
      runtimeInputs =
        devTools
        ++ (with pkgs; [
          docker-client
          nix
          gzip
        ]);
      script = ../../scripts/flake/docker_build.sh;
    };
    docker-run = mkAppSpec {
      binName = "aegaeon-docker-run";
      description = "Run the Docker image.";
      runtimeInputs = devTools ++ (with pkgs; [ docker-client ]);
      script = ../../scripts/flake/docker_run.sh;
    };
  };

  toolingApps = {
    lint-server-clippy-inventory = mkAppSpec {
      binName = "aegaeon-lint-server-clippy-inventory";
      description = "Run the aegaeon-server Clippy inventory regression gate.";
      runtimeInputs = devTools ++ [ karamel ];
      script = ../../scripts/flake/lint_server_clippy_inventory.sh;
    };
    everparse = mkAppSpec {
      binName = "everparse";
      description = "Run EverParse CLI.";
      runtimeInputs = [
        everparse
        verificationFstar
        karamel
        verificationZ3
      ];
      script = ../../scripts/flake/everparse_cli.sh;
    };
    karamel = mkAppSpec {
      binName = "karamel";
      description = "Run KaRaMeL CLI.";
      runtimeInputs = [
        karamel
        verificationFstar
        verificationZ3
      ];
      script = ../../scripts/flake/karamel_cli.sh;
    };
  };
in
lib.attrsets.mergeAttrsList [
  perfApps
  securityApps
  verificationApps
  devApps
  dockerApps
  toolingApps
]
