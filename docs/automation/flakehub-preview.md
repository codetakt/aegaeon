# Private FlakeHub server preview

Last updated: 2026-12-04

Status: current implementation baseline

Owner: CI / Automation

Audience: maintainer using Aegaeon in internal development projects

## Distribution scope

The `FlakeHub Preview` workflow publishes the small `.flakehub/` flake for
authenticated development use. It exposes only `packages.x86_64-linux.server`,
reusing the server derivation from a locked Aegaeon source revision. Its main
executable is `bin/aegaeon-server`. The distribution flake excludes proof/tool
outputs and other platforms from publication inventory evaluation.

A successful consumer job establishes cache retrieval, artifact identity, and
`--help` execution on Linux x86_64. It does not run a login integration test or
activate a server/SDK assurance claim. Release-path qualification and distribution
obligations remain part of the assurance release plan.

`aegaeon-client` is a Rust TLS/HTTP helper library, not an executable SDK. The
TypeScript/WASM SDK belongs to its separate repository and needs its own packaging
change. The [Verified Core handoff](../operations/sdk-release.md) supplies the
WASM input for that work.

## Initial account setup

Publish `codetakt-inc/aegaeon` in the FlakeHub organization `codetakt-inc`, with
the GitHub source repository `codetakt/aegaeon` connected as its trusted publisher.
The workflow sets these separately with `name` and `repository`. The account must
support private flakes and FlakeHub Cache. Initially grant the maintainer read
access. Private visibility applies to FlakeHub; the existing GitHub repository
remains public.

GitHub Actions uses OIDC through `id-token: write`. The workflow installs
Determinate Nix and enables the FlakeHub cache with GitHub artifact-cache fallback
disabled. No personal access token is embedded in the workflow. A separate consumer
job runs after publication and the cache action's upload finalization.

An authenticated workstation or a successful cache job alone does not establish
publication access.

[Publication run 34240961397](https://github.com/codetakt/aegaeon/actions/runs/34240961397)
confirmed hosted OIDC publication under `codetakt-inc/aegaeon` from the GitHub
repository `codetakt/aegaeon`. Its separate consumer retrieved the server on a
fresh runner with compilation disabled, matched the executable and the recorded
runtime closure, and successfully ran `--help`.

The validated exact reference is
`codetakt-inc/aegaeon/=0.1.142+rev-74ceda99d4a185eab946995a17effa2954bfcb3a`.
Its locked server source is `4f22252f8f0f1320d20c8ce90d6476cc670a3e45`.

On the consuming workstation, install Determinate Nix and the FlakeHub CLI, then
authenticate with:

```sh
determinate-nixd login
```

For an existing upstream Nix installation, the CLI also supports `fh login` with
a FlakeHub token and the cache configuration it describes. Choose the login
method for the installed Nix distribution; this repository does not replace the
workstation's Nix installation.

Authentication and private-flake access must work for the consuming account. See
[FlakeHub Cache](https://docs.determinate.systems/flakehub/cache/) and
[resolved output paths](https://docs.determinate.systems/flakehub/store-paths/).

## One-time qualification on protected main

The first dispatch of the private preview qualification workflow published one
private version from the protected main branch of `codetakt/aegaeon`. Its
publication artifact records the exact FlakeHub version, executable digest and
runtime closure. The trial used the publisher's OIDC identity, checked the
protected ref, and required the administrator to confirm the approved
destination and private visibility. The first dispatch and attempt have been
consumed. Creating another version or deleting the retained version requires
a separate operator decision. [FlakeHub private publishing and access](https://docs.determinate.systems/flakehub/private-flakes/)

### Read the existing private version

The first publication and the two previous consumers are recorded in [run one](https://github.com/codetakt/aegaeon/actions/runs/46373640479) and [run two](https://github.com/codetakt/aegaeon/actions/runs/46406284442). Both consumers resolved the version and received HTTP 401 while retrieving the closure. A subsequent local reader copied all seven recorded paths from the cache into an empty store, verified their signatures and NAR hashes, and ran the matching server executable.

The third manual dispatch on protected main, attempt one, permits a fresh consumer to read that existing version. The original manifest and independent build reference are pinned by SHA-256. The consumer reads the exact flake reference from that manifest. The publisher and the cache upload action are limited to the first run. The consumer verifies the CLI before use, checks that its store lacks the server, fetches with the version-scoped credential, verifies recursive signatures and compares the paths, hashes and executable with the original record.

When the cold consumer step fails, the same runner separately queries cache metadata for the seven attested paths using its configured Nix reader. The consumption artifact records a match, a mismatch or unavailable metadata for each path. The scoped fetch determines the job result. Record the workflow run and attempt when the operator authorizes this read.

[Trial three](https://github.com/codetakt/aegaeon/actions/runs/47733278399) resolved the private version and retained matching NAR metadata hashes for all seven paths. The scoped fetch exited before recursive verification and execution. Its diagnostic reported only version resolution.

The fourth manual dispatch repeats the scoped read on a fresh runner using the same pinned inputs. Its consumption artifact records whether the verified CLI started its Nix copy and the copy subprocess's exit status. The diagnostic keeps the arguments and credential files out of the artifact. A successful read still requires all closure, signature and executable checks.

## Publish a preview

After the workflow has merged to main and that commit's push workflows have
completed, run:

```sh
gh workflow run flakehub-preview.yml --repo codetakt/aegaeon --ref main
```

The workflow accepts only main in `codetakt/aegaeon`. Before building and again
before publishing, it checks that its publication-recipe revision is still current
main. For both that revision and the server revision locked by `.flakehub/flake.lock`,
the matching **push** run with the greatest run ID must have succeeded for each workflow:
Core, Lint, Security Suite, Formal Verification, Standards Compliance, OIDC KMS
parity, OCI image, and Performance Testing. Scheduled load-test runs and the legacy
F* passthrough are not used as substitutes. Missing, pending, cancelled, or failed
runs stop publication; an earlier successful run does not override a later failure.

The exact reference has the form
`codetakt-inc/aegaeon/=0.1.<commit-count>+rev-<full-commit-sha>` and identifies the
publication recipe's commit. The manifest's `repository` and `server_source`
identify the GitHub repository and locked server commit separately from that
publication reference. Publishing a new recipe does not silently update the
server source. To select a newer main server revision, update the distribution
lock, review its input changes, and merge the update before dispatching:

```sh
nix flake update aegaeon --flake ./.flakehub
```

The publisher registers the server output path with `include-output-paths: true`.
Its tool binary is pinned with `source-revision`; `source-branch: ""` explicitly
disables the action's default `main` branch, which would otherwise take precedence.
The download log must select `/rev/<pinned-revision>/`, not `/branch/main/`.
Before enabling the publication cache, the producer builds the locked server and
`fh` in an empty Nix store using the public NixOS cache and its pinned signing key.
The producer compares both output paths and every runtime closure NAR hash with
this reference before publishing. The consumer copies the recorded `fh` store
path from `https://cache.nixos.org` and compares every NAR hash in its closure
with the producer's reference. It then runs the verified CLI with
`FH_CACHE_ADDR=https://edge.cache.flakehub.com` to fetch the private server.

Wait for both **Publish private server preview** and **Fetch the preview on a
fresh runner** to succeed. Publishing alone does not establish a usable preview.
The job summary supplies the exact reference and copyable fetch command.

## Use the built server in another project

Copy the exact reference, including `=`, from the successful run into
`aegaeon-preview.ref` in the consuming project. Commit this version selection if
the project is tracked. Then run from that project:

```sh
AEGAEON_PREVIEW_REF=$(cat aegaeon-preview.ref)
FH_CACHE_ADDR=https://edge.cache.flakehub.com fh fetch "${AEGAEON_PREVIEW_REF}#packages.x86_64-linux.server" ./aegaeon
./aegaeon/bin/aegaeon-server --help
```

`fh fetch` copies the executable and its runtime closure to the Nix store and
creates a GC-root link. It does not compile Aegaeon or install its Rust/F* proof
toolchain. The result is a Nix closure, not a standalone binary that can be copied
to an arbitrary machine. See the [CLI reference](https://docs.determinate.systems/flakehub/cli/).

For a consuming flake, pin the exact published version as an input and commit
`flake.lock`. Use `inputs.aegaeon.packages.${system}.server` directly in the
consumer's shell or service configuration. Preserve the producer's inputs and
features to retain the tested derivation and cache reuse.

Starting a configured server uses the same executable without `--help`.
PostgreSQL, schema migrations, an active management environment/configuration,
issuer selection, and the required Redis endpoints must already be configured.
Follow [runtime configuration operations](../operations/runtime-configuration.md)
and the [environment reference](../configurations/environment/README.md).
The repository's `dev-server` app invokes Cargo and is not the binary-consumption
entrypoint. The [local review kit](../../examples/preview-review/README.md) supplies
an isolated PostgreSQL/Redis fixture, HTTPS and an Authorization Code + PKCE flow
using the fetched binary. Its RP verifies signatures and claims before displaying
them. SDK packaging and integration remain separate distribution work.

## Evidence and recovery

The publication artifact contains CI run identities for both commits, the Nix
build results, and a manifest with the publication revision, locked server source,
distribution/tooling lockfile digests, exact published reference, executable digest,
and each runtime path's NAR hash. The consumer starts
without the server output, disables local and remote builds, fetches that exact
reference, compares the full closure and executable, and runs `--help`. Its
artifact also contains retrieval and verification logs. These are distribution
records, not an SBOM, independent review, or release-assurance decision.

If main advanced or its CI is incomplete, wait for the new main run and dispatch
again. If private access or cache retrieval fails after publication, correct that
configuration and rerun at the same main revision. The publisher can reuse the
existing rolling release, and the consumer still requires an exact match to the
recorded build. Do not replace the failed retrieval with a local build or change
visibility to make an authentication failure pass.

The workflow is manual and does not publish on PR events. PR validation runs its
gate and manifest regression tests through the Documentation job. Each preview
requires both publication and fresh-runner retrieval to succeed. Retain the
successful run's exact reference and evidence with the consuming project's
experiment record.
