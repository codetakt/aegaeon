{
  pkgs,
  nodejsRuntime,
  lib,
  cargoArtifacts,
  devTools,
  asanDevTools,
  verificationTools,
  pre-commit-check,
  commonShellHook,
  kaniShellHook,
  guardedPreCommitShellHook,
  sharedCompilerRt,
  llvmPackages,
  rustToolchain,
  haclStar,
  karamel,
  everparse,
  verificationFstar,
  verificationZ3,
  asanRuntimeLibDir,
}:
let
  toolPathShellHook = ''
    export AEG_TOOL_PATH="${karamel}/bin:${verificationFstar}/bin:${everparse}/bin:${verificationZ3}/bin"
    export AEG_TOOL_PATH="$AEG_TOOL_PATH:${llvmPackages.bintools}/bin:${llvmPackages.clang}/bin"
    export AEG_TOOL_PATH="$AEG_TOOL_PATH:${rustToolchain}/bin"
    export PATH="$AEG_TOOL_PATH:$PATH"
  '';
in
rec {
  sbom-scan = pkgs.mkShell {
    packages = [
      rustToolchain
      pkgs.cargo-cyclonedx
      pkgs.grype
      pkgs.trivy
      pkgs.jq
      pkgs.git
      pkgs.python3
      pkgs.bash
      pkgs.coreutils
    ];
  };

  typescript = pkgs.mkShellNoCC {
    packages = [ nodejsRuntime ];
  };

  sdk-validation = pkgs.mkShellNoCC {
    packages = [
      nodejsRuntime
      (pkgs.python3.withPackages (ps: [ ps.jsonschema ]))
    ];
  };

  # Only the helper workers run native compiler fixtures. Keep the same
  # Python interpreter and Git in the jobs that produce and join receipts.
  ci-helper-accounting = pkgs.mkShellNoCC {
    packages = with pkgs; [
      python3
      gitMinimal
      bash
    ];
  };

  docs-metadata = pkgs.mkShellNoCC {
    inputsFrom = [ ci-helper-accounting ];
    packages = with pkgs; [
      markdownlint-cli2
      commitlint
    ];
  };

  docs = pkgs.mkShellNoCC {
    packages = with pkgs; [
      # Expose the pinned compiler without its setup hook changing the compiler
      # environment used by unrelated CI helper fixtures.
      (runCommand "ci-helper-native-tools" { } ''
        mkdir -p "$out/bin"
        ln -s ${pkgs.stdenv.cc}/bin/cc "$out/bin/cc"
        ln -s ${pkgs.stdenv.cc}/bin/gcc "$out/bin/gcc"
        ln -s ${llvmPackages.clang}/bin/clang "$out/bin/clang"
        ln -s ${pkgs.stdenv.cc}/bin/c++ "$out/bin/c++"
        ln -s ${pkgs.stdenv.cc.bintools}/bin/ar "$out/bin/ar"
      '')
      (python3.withPackages (pythonPackages: [
        pythonPackages.pyyaml
        pythonPackages.jsonschema
        pythonPackages.pytest
      ]))
      markdownlint-cli2
      commitlint
      gitMinimal
      gnupg
      bash
      jq
      ripgrep
    ];
  };

  integrity = pkgs.mkShellNoCC {
    packages = with pkgs; [
      (python3.withPackages (ps: [
        ps.pyyaml
        ps.jsonschema
        ps.pytest
        ps.pyjwt
      ]))
      ruff
      mypy
      jq
      ripgrep
    ];
  };

  ci-tools = pkgs.mkShellNoCC {
    # Core's direct commands inspect source/metadata. Compilation and proofs
    # run in their own derivations; do not import cargoArtifacts or shell hooks
    # that also pull extraction, Kani and the interactive development tools.
    packages = lib.unique (
      pre-commit-check.enabledPackages
      ++ (with pkgs; [
        pre-commit
        nodejsRuntime
        gitMinimal
        bash
        coreutils
        gnused
        gnugrep
        findutils
        diffutils
        jq
        nixfmt-tree
        statix
        deadnix
        actionlint
        shellcheck
        markdownlint-cli2
        commitlint
      ])
    );
    shellHook = guardedPreCommitShellHook {
      repoNames = [
        "aegaeon"
        "aegaeon-server-ci"
      ];
      marker = "Cargo.toml";
    } pre-commit-check.shellHook;
  };

  lint = pkgs.mkShellNoCC {
    inputsFrom = [ ci-tools ];
    # The release-subject check reads workflow YAML and runs cargo metadata.
    packages = [
      (pkgs.python3.withPackages (ps: [ ps.pyyaml ]))
      rustToolchain
    ];
  };

  release-server = pkgs.mkShell {
    inputsFrom = [ cargoArtifacts ];
    packages = [
      rustToolchain
      pkgs.cmake
      llvmPackages.libclang
    ];
    shellHook = ''
      export PATH="${karamel}/bin:${llvmPackages.bintools}/bin:${llvmPackages.clang}/bin:${rustToolchain}/bin:$PATH"
      export CC="${llvmPackages.clang}/bin/clang" CXX="${llvmPackages.clang}/bin/clang++"
      export AR="${llvmPackages.bintools}/bin/ar" LD="${llvmPackages.bintools}/bin/ld.lld"
      # Cargo can inherit a target-specific linker independently of CC.
      export CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER="$CC"
      export CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_AR="$AR"
      pkg-config --print-errors --exists mbedtls libsodium evercrypt || exit 1
    '';
  };

  ci = pkgs.mkShell {
    AEGAEON_CHROMIUM = lib.optionalString pkgs.stdenv.hostPlatform.isLinux "${pkgs.chromium}/bin/chromium";
    inputsFrom = [ cargoArtifacts ];
    CC = "${pkgs.stdenv.cc}/bin/cc";
    CXX = "${pkgs.stdenv.cc}/bin/c++";
    packages = lib.unique (
      devTools
      ++ pre-commit-check.enabledPackages
      ++ (with pkgs; [
        pre-commit
        llvmPackages.clang
        llvmPackages.bintools
        llvmPackages.libclang
      ])
    );
    shellHook =
      commonShellHook
      + kaniShellHook
      + guardedPreCommitShellHook {
        repoNames = [
          "aegaeon"
          "aegaeon-server-ci"
        ];
        marker = "Cargo.toml";
      } pre-commit-check.shellHook
      + toolPathShellHook
      + ''
        echo "Loaded Aegaeon CI environment"
      '';
  };

  default = pkgs.mkShell {
    inputsFrom = [ cargoArtifacts ];
    CC = "${pkgs.stdenv.cc}/bin/cc";
    CXX = "${pkgs.stdenv.cc}/bin/c++";
    packages = lib.unique (
      devTools
      ++ verificationTools
      ++ pre-commit-check.enabledPackages
      ++ (with pkgs; [
        pre-commit
        llvmPackages.clang
        llvmPackages.bintools
        llvmPackages.libclang
      ])
    );
    shellHook =
      commonShellHook
      + guardedPreCommitShellHook {
        repoNames = [
          "aegaeon"
          "aegaeon-server-ci"
        ];
        marker = "Cargo.toml";
      } pre-commit-check.shellHook
      + toolPathShellHook
      + ''
        echo \
          "Loaded Aegaeon dev environment (Rust nightly ${rustToolchain.version}," \
          "clang ${llvmPackages.clang.version})"
      '';
  };

  asan = pkgs.mkShell {
    inputsFrom = [ cargoArtifacts ];
    CC = "${pkgs.stdenv.cc}/bin/cc";
    CXX = "${pkgs.stdenv.cc}/bin/c++";
    packages = lib.unique (
      asanDevTools
      ++ [
        sharedCompilerRt
        llvmPackages.clang
        llvmPackages.bintools
        llvmPackages.libclang
      ]
    );
    shellHook =
      commonShellHook
      + kaniShellHook
      + toolPathShellHook
      + ''
        export SANITIZER_RUNTIME_DIR='${asanRuntimeLibDir}'
        export ASAN_DIR="$SANITIZER_RUNTIME_DIR"
        unset RUSTFLAGS
        unset RUSTDOCFLAGS
        export SANITIZER_RUSTFLAGS=\
          "-C target-feature=-avx2,-avx512ifma,-avx512vl,-avx512f,-avx512bw,-avx512dq"
        echo \
          "Loaded Aegaeon ASan dev environment" \
          "(fenix ASan toolchain + static ASan runtime, clang ${llvmPackages.clang.version})"
        echo \
          "Use scripts/sanitizers/run_sanitizers.sh" \
          "or SANITIZER_RUSTFLAGS when instrumentation is required"
      '';
  };

  verification = pkgs.mkShell {
    inputsFrom = [ cargoArtifacts ];
    CC = "${pkgs.stdenv.cc}/bin/cc";
    CXX = "${pkgs.stdenv.cc}/bin/c++";
    packages = lib.unique (
      verificationTools
      ++ (with pkgs; [
        openssl
        mbedtls
        pkg-config
        rustToolchain
        haclStar
        karamel
        llvmPackages.clang
        llvmPackages.bintools
        llvmPackages.libclang
      ])
    );
    shellHook =
      commonShellHook
      + kaniShellHook
      + toolPathShellHook
      + ''
        echo "Loaded Aegaeon verification environment"
      '';
  };
}
