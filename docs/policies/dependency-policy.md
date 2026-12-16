# Dependency Policy & Supply-Chain Checks

Last updated: 2026-12-16

Status: current implementation baseline

Owner: Governance

Audience: contributors, maintainers

## Ownership
- Owner: Security/Verification
- Review by: Platform/CI

## Current Gates
- `cargo deny`: enforced via `nix run .#security-suite` (first stage) and `nix flake check` (`verify-cargo-deny`).
  - Blocks releases when RustSec advisories, disallowed licenses, banned crates, or untrusted sources are present.
- `cargo audit`: bundled with `nix run .#security-suite` for advisory sanity alongside `cargo deny`.
- `cargo vet`: initialized (current exempt count ~391) and available via `nix run .#security-suite` (soft gate) or `nix develop -c cargo vet check`; cache pinned to workspace-local `.cargo-vet-cache` for sandbox compatibility.
- `cargo geiger`: executed from `scripts/security/run_security_suite.sh` (non-blocking). Per-crate results are written to `artifacts/security/latest/geiger/<crate>.txt` so we can diff unsafe usage over time. When running inside a restricted network, ensure the crate indices/artifacts are already fetched (`cargo fetch` or vendoring) or set `CARGO_NET_OFFLINE=false` temporarily; missing registries will otherwise surface as warnings in the log instead of metrics.

The aggregated helper `nix run .#security-suite` captures combined logs under `artifacts/security/latest/summary/security.log` while preserving individual error codes for deny/audit.

### Geiger Log Normalization
- Source of truth: gate results plus filtered report outputs (`*.gate.*`, `*.report.raw.txt`, `*.report.txt`).
- Debug-only: unfiltered outputs (`*.gate.full.txt`, `*.report.full.txt`) are kept for triage and should not be treated as gate failures.
- Noise filtering is controlled by:
  - `GEIGER_FILTER_RAW=1` (default) to filter known non-actionable warnings from raw logs.
  - `GEIGER_KEEP_FULL=1` (default) to retain the unfiltered logs for diagnostics.
- `scripts/security/run_geiger.sh` uses a dedicated `CARGO_HOME` and writes a `config.toml` that pins the crates.io index/protocol to reduce registry source mismatches.

## Rustix advisory repair — 2026-11-11

The product and fuzz lockfiles update `rustix 1.1.2` to `1.1.6` for
[RUSTSEC-2026-0486](https://rustsec.org/advisories/RUSTSEC-2026-0486).
The server's minimum version is now `1.1.6`; the required transitive
`linux-raw-sys` update is `0.11.0` to `0.12.1`. Other package versions and
unrelated dependency edges are preserved. Advisory, license, source and ban
policies remain unchanged.

The retained Cargo Vet imports and frozen checks report 47 existing missing
versions in each of the product and fuzz graphs, plus the two updated versions:
`rustix 1.1.6` and `linux-raw-sys 0.12.1`, both missing `safe-to-deploy` coverage.
No audit, exemption, publisher trust or weaker criterion is added. Reviewing the
upstream advisory fix and affected integration code is not an independent source
audit of either complete crate. Security/Verification owns these two entries in
the existing audit backlog; their independent assessment remains due before
release. Phase 1 remains non-blocking, and neither graph is fully vetted.

## Quinn advisory repair — 2026-11-15

The product and fuzz lockfiles update `quinn-proto 0.11.18` to `0.11.19`
and `quinn-udp 0.5.14` to `0.5.16`. These versions address
[RUSTSEC-2026-0523](https://rustsec.org/advisories/RUSTSEC-2026-0523.html),
[RUSTSEC-2026-0524](https://rustsec.org/advisories/RUSTSEC-2026-0524.html)
and [RUSTSEC-2026-0538](https://rustsec.org/advisories/RUSTSEC-2026-0538.html).
Other package versions and dependency edges are preserved. The updated crates'
Rust 1.85 minimum is supported by the pinned toolchain. Advisory, license,
source and ban policies remain unchanged.

The retained Cargo Vet imports report 49 existing missing versions in each
product and fuzz graph, plus `quinn-proto 0.11.19` and `quinn-udp 0.5.16`,
both missing `safe-to-deploy` coverage. No audit, exemption, publisher trust
or weaker criterion is added. Security/Verification owns these two additions
to the existing audit backlog; their independent assessment remains due before
release. Advisory repair and source-diff inspection do not constitute a complete
crate audit. Phase 1 remains non-blocking, and neither graph is fully vetted.

## Dalek advisory repair — 2026-11-29

The workspace and fuzz lockfiles use `curve25519-dalek 5.1.0` for
RUSTSEC-2026-0620. The FFI, JOSE tests and load generator now use
`ed25519-dalek 3.0.0` to select the fixed curve implementation. The JOSE
tests draw their signing seeds from the operating system.
[RustSec advisory](https://rustsec.org/advisories/RUSTSEC-2026-0620.html).

With the retained Cargo Vet imports, the workspace and fuzz each report
55 missing versions, up from 51. Security/Verification owns the independent
`safe-to-deploy` review of `curve25519-dalek 5.1.0`, `ed25519 3.0.0`,
`ed25519-dalek 3.0.0` and `fiat-crypto 0.3.0` in the existing release
audit backlog. Six exemptions for versions removed from all five lockfiles
were retired. The sanitizer graph passes its locked check.
[Release audit](https://github.com/codetakt/aegaeon/issues/220).

## JSON dependency advisory repair — 2026-12-07

The workspace, fuzz targets and sanitizer smoke test require `serde_json 1.0.157`
for [RUSTSEC-2026-0649](https://github.com/RustSec/advisory-db/blob/a582f54e1832759f5334c62b7fe87d1b04359174/crates/serde_json/RUSTSEC-2026-0649.md).
Their lockfiles select the compatible floating-point formatter `zmij 1.0.21`.
The pure and Kani lockfiles do not use either package.

The existing crate-specific publisher policy covers `serde_json 1.0.157`.
For `zmij`, the existing Mozilla import supplies a full `safe-to-deploy` audit of
1.0.20 and a reviewed delta to 1.0.21. The retained records cover the selected
version in the product, fuzz and sanitizer graphs. The human release review
remains tracked in [#220](https://github.com/codetakt/aegaeon/issues/220).

## Hosted PNG assets

The product and fuzz lockfiles select `png 0.18.1` and `fdeflate 0.3.7`
for the hosted image upload route. Both crates forbid unsafe code. The route
checks dimensions and scanline length before allocating pixels. It limits input,
decoded working buffers and the newly encoded PNG separately. The published
image contains the canonical pixels and its digest covers those exact bytes.

The configured audit sources do not currently cover the complete `png 0.18.1`
release. An independent published delta covers `0.18.0-rc` through `0.18.1`
and is available for the Security/Verification release review in #220.
[PNG delta audit](https://github.com/Ortham/supply-chain/blob/8bf8f1fcd1a61c77d6deb00730c80d95d31a27c1/audits.toml)

## Planned `cargo vet` Rollout
1. **Bootstrap**
   - Keep `cargo-vet` available in the flake dev shell (`cargo-vet` binary).
   - Run `cargo vet init` to generate `supply-chain/` manifests (config, audits, imports) and commit them.
   - Trust upstream review sources (e.g., `rust-secure-code/cargo-vet`).
2. **Phase 1 – Warning Mode**
   - Execute `cargo vet check` in CI (non-blocking) focusing on high-risk crates (crypto, HTTP, FFI).
   - Track unaudited dependencies using `cargo vet suggest`; document owners and mitigation deadlines here.
3. **Phase 2 – Enforcement**
   - Turn the warning into a hard gate: `cargo vet check` must pass before merge/release.
   - Use `cargo vet diff` during PRs to surface new dependency additions and require audit entries.
   - Update `supply-chain/audits.toml` with internal or trusted third-party reviews.

## Imported Audit Compatibility (bytecode-alliance)
Some upstream audit files (notably `bytecode-alliance`) use newer cargo-vet schema features
such as `[[wildcard-audits]]`. When our cargo-vet binary is too old, the import yields
`Ignored invalid audits` warnings. To keep imports compatible:

1. Pin a newer cargo-vet in the flake dev shell (currently `0.10.2-git-e496a28`).
2. Keep `supply-chain/config.toml` at the supported major/minor (currently `version = "0.10"`).
3. Run `nix develop .#default --command cargo vet regenerate imports` and then
   `nix develop .#default --command cargo vet check` to refresh `imports.lock`.

If the warning reappears, confirm the flake is providing the newer cargo-vet and re-run step 3.
If warnings persist after a regeneration with the pinned cargo-vet, record the status here and
treat the warning as informational (do not block) while `cargo vet check` remains otherwise clean.
Re-evaluate once cargo-vet is upgraded or the upstream audit schema stabilizes.
As of 2026-02-06, the dev shell pin above clears the invalid-audit warnings after regeneration.
If they reappear, record the new upstream revision and keep the gate non-blocking until resolved.

## Operational Checklist
- Update this file whenever new unaudited dependencies or exceptions are introduced.
- Review outstanding unaudited entries on every release candidate.
- Ensure CI workflows (`security.yml`, `compliance.yml`) execute the final `cargo vet` gate once enforcement is enabled.
- After adding or removing audits, run `cargo vet prune` to keep `imports.lock` minimal.

## Phase 1 Tracking: High-Risk Audit Completion (2026-01-27)
The initial high-risk backlog is now audited and recorded in `supply-chain/audits.toml`.
Keep these helpers up to date when reviewing new high-risk crates:

- Inspection links (diff.rs): generated as **summary.md** under `artifacts/security/latest/vet/inspect/`.
  - Generate with `scripts/security/vet_inspect_links.sh` (non-interactive).
- Source triage (unsafe/build.rs/proc-macro counts): generated as **source_triage.md** under `artifacts/security/latest/vet/inspect/`.
  - Generate with `scripts/security/vet_source_triage.sh`.

## Frozen Cargo Vet Review — 2026-10-13

The fresh product and fuzz graphs initially had 18 and 17 unvetted versions
respectively (20 distinct versions across both graphs). Nineteen source reviews
are now recorded with explicit AI authorship and archive digests in the
[review record](dependency-audits/2026-10-13.md). The remaining dependency,
`csv 1.4.0`, was removed after a reproducible invariant failure. The importer now
uses the already reviewed `csv-core 0.1.13` directly, with checked UTF-8 conversion
and preserved quoting, trimming and fixed-column behavior. The original `csv`
archive is not certified.

At the frozen reviewed source recorded below, all three manifests passed fresh
and `--locked --frozen` Cargo Vet checks with zero unvetted dependencies under
the existing policy:

| Manifest | Fully audited | Partially audited | With exemptions |
| --- | ---: | ---: | ---: |
| Product workspace | 329 | 13 | 107 |
| Fuzz workspace | 282 | 19 | 76 |
| Sanitizer helper | 11 | 0 | 0 |

These results resolved that version's missing-review backlog; they do not remove
existing exemptions, publisher trust or audit-base qualifications. No new
exemption, publisher trust or weaker criterion was introduced. Phase 1 remains
non-blocking; broader review and enforcement work below remains separate.

Those three lockfiles also passed Cargo Audit against RustSec revision
`57dcc0f2192e025138907a495c1ac9a7e1e3e123` with zero reported vulnerabilities
under the unchanged `RUSTSEC-2023-0071` ignore policy. Product and fuzz retain
informational warnings for unmaintained `rustls-pemfile 2.2.0` and yanked
`spin 0.9.8`; passing this check does not resolve those warnings.

Imports are pruned per manifest while preserving exemptions and local audits,
then their union is retained for the shared store. Validate all three manifests
with `--locked --frozen` after updating this lock; do not prune only the helper
manifest and commit its reduced lock as the workspace evidence.

## Integration reconciliation — 2026-10-27

Main `b212ec3be4b9aaa52439c215d6ba984561d85f30` contains later dependency
updates. Their source versions are not covered merely because the earlier
graph passed. Integration preserves those updates and removes only the unused
`csv` wrapper from the workspace and fuzz lockfiles.

Fresh execution of frozen Cargo Vet checks against that main baseline reports
85 missing product versions and 71 missing fuzz versions. With the retained
reviews/import lock and checked CSV adapter, both graphs report 37 missing
versions; the sanitizer helper passes. No previously satisfied version becomes
missing in this comparison. These are audit-coverage outcomes, not reports of
37 demonstrated vulnerabilities, and neither product nor fuzz is fully vetted.

The original source reviews retain their exact version, authorship, evidence
and limitations. No new exemption, trust grant, criterion change or check
waiver is added. Phase 1's existing non-blocking reporting behavior is unchanged.
Issue #220 requires attributable human acceptance of the exact release candidate;
its review must reconcile the remaining versions, inherited audit bases and
subsequent graph changes. The historical zero-backlog result is not current
release evidence, and successful ordinary CI cannot substitute for that review.

## Organizations CI dependency repair — 2026-11-05

PR #295's dependency-policy and supply-chain jobs detected
[RUSTSEC-2026-0441](https://rustsec.org/advisories/RUSTSEC-2026-0441.html), the
informational advisory for the unmaintained `pin-utils` crate. The product and
fuzz lockfiles update futures core/io/macro/sink/task/util from 0.3.31 to 0.3.34
and hyper-util from 0.1.17 to 0.1.18. The latter requires Hyper at least 1.8;
the resolved graph uses Hyper 1.12.0 and want 0.3.2. The futures macro update adds
syn 3.0.9 alongside the retained syn 2 version. Cryptographic dependency versions,
audit imports, criteria, trust and exemptions are unchanged.

These changes remove `pin-utils` from the default product/fuzz dependency graph;
both locked Cargo Deny checks pass. Optional AWS Smithy dependencies still retain
`pin-utils` in the lockfiles. This repair does not qualify that optional feature
graph or waive its advisory. The new versions require their own review; prior
version audits do not transfer automatically.

Frozen Cargo Vet checks against the unchanged pre-repair graph reproduce 37
unvetted versions. The product and fuzz candidates each report 47: the same 37
plus the ten new versions listed above. Source diffs and build evidence are
retained for the integration review. This is not a full Cargo Vet discharge or
human acceptance. Security/Verification must reconcile all 47 versions and the
optional AWS graph with the exact release candidate under issue #220 before
Release Engineering publishes a release. The existing Phase 1 soft gate remains;
no new exemption or approval exception is introduced.

## AWS SDK JSON advisory — 2026-12-10

The product lockfile selects `aws-smithy-json 0.62.7` for the optional KMS
feature. With advisory database revision `94bf588e60c2b4779286058de56a44d65725d6ec`,
Cargo Audit reports [RUSTSEC-2026-0661](https://rustsec.org/advisories/RUSTSEC-2026-0661.html)
on 0.62.5 and zero vulnerabilities on the updated product, fuzz and sanitizer lockfiles.

The shared Cargo Vet lock retains publisher records for six updated versions
under existing trust entries. Two new transitive dependencies,
`aws-smithy-runtime-api-macros 1.0.0` and `aws-smithy-schema 0.1.0`, need
source review under #220. The frozen product graph has 59 missing versions
after the update and had 57 before it. Fuzz has the same 57 missing versions
on both revisions, and all 11 sanitizer dependencies pass the frozen check.

## ECDSA dependency update — 2026-12-16

The workspace and fuzz graphs use `ecdsa` through `p256`. RustSec
[withdrew RUSTSEC-2026-0675](https://github.com/RustSec/advisory-db/commit/e6a4960f44887d97ef7978baf51dbfcb12c89ef2)
on December 15. Updating both lockfiles removes the yanked releases
`ecdsa 0.17.0` and `crypto-bigint 0.7.6`.

The retained Cargo Vet imports leave 59 workspace versions and 57 fuzz
versions unvetted before and after this change. Security/Verification
must review `ecdsa 0.17.1`, `elliptic-curve 0.14.3`, `crypto-bigint 0.7.12`
and `ctutils 0.4.9` for `safe-to-deploy` before the next release under
[#220](https://github.com/codetakt/aegaeon/issues/220).

## Human review required before the next release

[Issue #220](https://github.com/codetakt/aegaeon/issues/220) is an open release
gate for the 2026-10-13 dependency audits and CSV replacement. Integration may
proceed after Codex review and the normal required CI / merge queue checks.
The next Aegaeon release, including a prerelease, must wait for a named human's
recorded review and acceptance of the exact release candidate.

Security/Verification owns the review and retained evidence handoff. Release
Engineering must verify acceptance before tagging, dispatching a release workflow
or publishing artifacts. The issue defines the review scope, inherited trust and
exemption qualifications, source/evidence checks and closure criteria. AI review,
CI success and PR merge do not close it. This is a documented manual release gate;
existing release workflows do not automatically enforce the issue state.

The [audit record](dependency-audits/2026-10-13.md#evidence-seal-and-release-disposition)
identifies the immutable evidence manifests. Their integrity commitments do not
constitute human or independent organizational approval. Reconcile any later
dependency changes with the release candidate before human acceptance.

## Historical cargo-vet Findings (Triage Log, 2026-02-13)
This list captures the non-blocking `cargo vet check` findings from `security-suite`.
We keep the triage here until the corresponding audits or trust entries are recorded.

Notes:
- Recorded run: `cargo vet check` passes (335 fully audited, 5 partially audited, 116 exempted).
- Phase 2 dependency additions (AWS SDK, platform crates, loadtest deps) introduced 66 unvetted
  dependencies on 2026-02-13. Resolved via publisher trust entries + exemptions (see below).
- `cargo vet prune` run to remove unnecessary imports.
- `cargo vet check (dev-tools/sanitizer-smoke)` succeeded; it only warned about running
  `cargo vet prune`.
- Recorded fuzz run: `cargo vet check (fuzz)` is clean after Action C audits (2026-02-06).

### Publisher Trust Entries Added (2026-02-13)
The following publishers are now trusted for all their crates (already trusted by isrg, mozilla,
bytecode-alliance, and/or zcash):
- `kennykerr` — Windows platform crates (windows, windows-sys, windows-targets, windows_* arch)
- `seanmonstar` — HTTP networking (hyper, h2, reqwest, tower, http-body, http-body-util, hyper-util)
- `dtolnay` — Rust core (syn, quote, proc-macro2, serde_json, serde_path_to_error, semver, thiserror)
- `Darksonn` (Alice Ryhl) — Async runtime (tokio, bytes, slab, tokio-util, tokio-macros)
- `alexcrichton` — WASM/system (openssl-probe, wasm-bindgen-*, web-sys)
- `rust-lang-owner` — Rust project (libc, cc, cmake)
- `cuviper` (Josh Stone) — num-bigint
- `aws-sdk-rust-ci` — AWS SDK crates (aws-config, aws-sdk-*, aws-smithy-*, aws-runtime, aws-sigv4, aws-types)
- `djc` — TLS (rustls-native-certs, hyper-rustls, tokio-rustls, quinn, rcgen)
- `cpu` — TLS (rustls, rustls-webpki, rustls-pemfile)
- `ctz` — TLS (rustls, sct, webpki-roots)

### Exemptions Added (2026-02-13)
28 remaining unvetted dependencies exempted (pending deeper review):
- Platform: schannel, security-framework (2 versions), security-framework-sys, winapi, winapi-*-gnu, ntapi
- SIMD: base64-simd, vsimd, outref
- Concurrency: crossbeam-channel, crossbeam-deque, crossbeam-epoch
- Loadtest/bench: hdrhistogram, sysinfo, criterion, criterion-plot, plotters, plotters-backend, plotters-svg, half, hermit-abi
- Misc: bytes-utils, crc32fast, getrandom 0.3.4, xmlparser, yasna

### Unvetted (safe-to-deploy)
- (none; cleared via trust entries + exemptions on 2026-02-13)

### Unvetted (safe-to-run)
- (none)

### Phase 1 Trust Entries — Deeper Review Pending
The following trusted publishers were added as Phase 1 trust entries to reduce the audit
backlog. They require deeper review before the trust expiry date:
- `stringprep` (user-id 5) — expires **2027-01-27**
- `unicode-properties` (user-id 1139) — expires **2027-01-27**

Both entries have `notes = "Phase 1 trust to reduce audit backlog; pending deeper review"`.
Schedule deeper review before 2027-01-01.

### Proposed Actions
- Action C completed on 2026-02-06; audits recorded in `supply-chain/audits.toml`.
- Action D completed on 2026-02-13; trust entries + exemptions for Phase 2 additions.
- Diff/inspect artefacts are retained under `artifacts/security/latest/vet/`.
- Next: audit exempted platform/SIMD crates (28 remaining) for Phase 2 enforcement.

Owner: Security
Target: 2026-03-01

## Exceptions & Allowances
- RustSec `ignore` list (2026-02-13):
  - `RUSTSEC-2025-0134` (rustls-pemfile deprecated) — thin wrapper; no upgrade path available.
  - `RUSTSEC-2023-0071` (rsa Marvin Attack) — transitive via sqlx-mysql; Aegaeon uses PostgreSQL only, vulnerable code path never compiled or executed.
- `CDLA-Permissive-2.0` allowed for `webpki-roots` transitive dependency (via `reqwest`/`hyper-rustls`). The license grants permissive use of certificate data and does not impose copyleft obligations; reviewed 2025-09-29.
- base64 0.21.7 retained alongside 0.22.x until warp/headers update; tracked via cargo-deny skip entry.
- getrandom 0.2.16 retained alongside 0.3.x due to ring/rand_core; revisit once upstream supports 0.3.
- rand 0.8.5 retained alongside 0.9.x for quickcheck/tungstenite compatibility until upstream upgrades.
- rand_chacha 0.3.1 retained alongside 0.9.x for backward-compat rand usage.
- rand_core 0.6.4 retained alongside 0.9.x because crypto crates still depend on 0.6.
- socket2 0.5.10 retained alongside 0.6.x because warp/hyper 0.14 chain still requires it.
- thiserror 1.0.69 retained alongside 2.x; all direct deps migrated to 2.0 (2026-02-13), transitive via protobuf/protobuf-support (prometheus).
- thiserror-impl 1.0.69 retained alongside 2.x; transitive via protobuf until upstream migrates.
- tower 0.4.13 retained alongside 0.5.x due to warp server stack.
- untrusted 0.7.1 retained alongside 0.9.x because aws-lc-rs still requires it.
- wasi 0.11.1+wasi-snapshot-preview1 retained alongside 0.14.x because getrandom 0.2 still depends on preview1 shim.
- windows-link 0.1.3 retained alongside 0.2.x via windows-targets 0.53.x.
- windows-sys 0.52.0/0.59.0/0.60.2 retained until upstreams converge on 0.61.x.
- windows-targets 0.52.6 retained alongside 0.53.x for backtrace/tokio.
- windows_* architecture crates at 0.52.6 retained with windows-targets 0.52.x until upstream convergence.
