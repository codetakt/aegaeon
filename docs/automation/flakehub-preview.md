# Private FlakeHub server preview

Last updated: 2026-12-03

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

The `Private preview publication qualification` workflow exercises the publisher
and consumer with the private flake `codetakt-inc/aegaeon-ci-preview-validation`.
Before dispatch, check the reviewed workflow's publisher identity
(`codetakt/aegaeon` on protected main), destination, and `visibility: private`
against the approved trial. Check that the FlakeHub GitHub App includes
`codetakt/aegaeon` in its repository access, and record the run initiator and
date. The publisher also checks that GitHub reports the main ref as protected.
A new destination
can be absent from the FlakeHub inventory until its first publication. A prior
successful publication to the production name covers that name only.
The first publication tests whether FlakeHub grants the publisher's OIDC
identity access to create the dedicated private flake. Only a successful fetch
of that exact version by the second runner qualifies it for use by a consumer.
[FlakeHub private publishing and access](https://docs.determinate.systems/flakehub/private-flakes/)

After the workflow lands and current main CI passes, dispatch it once on main.
Keep main at that revision through publication. The consumer runs on a separate
runner after the publisher finalizes its cache upload. Retain the run URL, main
SHA and both job IDs with the `server-preview-publication` and
`server-preview-consumption` artifacts. Confirm the exact private reference,
the authenticated version lookup, the anonymous HTTP 404 for the same lookup,
the consumer's initially absent output, and the matching executable and recursive
closure from the fetch. Use both jobs' results to decide whether to adopt the
preview change.

The first run and attempt consume this trial. On failure, preserve the successful
and failed steps and any available artifacts. If the publisher may have written
the version, have the administrator check the private destination and record its
exact reference before deciding on recovery. Leave the version private. A
second publication, retrieval attempt or deletion requires a separate decision.

The first publisher created the dedicated private version. Two fresh runners
resolved that version, but the cache returned HTTP 401 during retrieval.
The first publisher selected the repository's default cache project. The
repair targets the existing version and the seven paths recorded in its
publication manifest. [First run](https://github.com/codetakt/aegaeon/actions/runs/46373640479)
and [second run](https://github.com/codetakt/aegaeon/actions/runs/46406284442).

For an approved repair, use the third dispatch, attempt one, on protected
main. The repair verifies the original manifest and reference digests,
reconstructs the server closure, checks the dedicated project's identity,
and submits those seven paths to its cache. The consumer runs on a fresh
runner after the repair job finishes. Check the exact version, the cache
response diagnostics, the recursive signatures and hashes, and the
executable check. Retain the repair and consumption artifacts with both
job results. Acknowledgement from the cache daemon records submission.
Successful retrieval establishes availability for the scoped credential.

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
The producer also caches `fh` from the root lockfile's nixpkgs for the consumer.
Both jobs use that Nix package and its runtime closure, rather than assuming a
downloaded CLI executable is portable across Linux installations.

Wait for both **Publish private server preview** and **Fetch the preview on a
fresh runner** to succeed. Publishing alone does not establish a usable preview.
The job summary supplies the exact reference and copyable fetch command.

## Use the built server in another project

Copy the exact reference, including `=`, from the successful run into
`aegaeon-preview.ref` in the consuming project. Commit this version selection if
the project is tracked. Then run from that project:

```sh
AEGAEON_PREVIEW_REF=$(cat aegaeon-preview.ref)
fh fetch "${AEGAEON_PREVIEW_REF}#packages.x86_64-linux.server" ./aegaeon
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
