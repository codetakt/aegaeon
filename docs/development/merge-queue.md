# Merge queue operations

Last updated: 2026-12-03

Status: active plan

Owner: Engineering

Audience: maintainers

Queue activation and pilot acceptance remain separate from CI preparation.

## Automatic base changes after a stacked PR merges

When GitHub changes a child PR's base to main, the delivered merge commit can
still have the former base branch as its first parent. The product and
infrastructure jobs record their original PR events and check the ordered
parents before starting full validation. A rerun uses the original event SHA.

A recovery operator can wait for the published merge ref using a trusted
checkout with the repository as its `origin`. Supply the original product
and infrastructure run IDs for the same automatic base change.

```bash
python3 scripts/ci/check_retarget_recovery.py \
  --pr NUMBER --head FULL_HEAD_SHA \
  --product-run PRODUCT_RUN_ID --infrastructure-run INFRASTRUCTURE_RUN_ID \
  --wait-seconds 1200
```

Exit zero identifies both original deliveries, the transition and the merged
parent. A workflow predating the early parent check can succeed on the stale
merge. Its completed full job and native event establish what ran. The output
includes the current main commit as `refreshed_base` and
the published PR merge commit as `refreshed_merge`. The helper checks the
ordered parents and independently computes their merge tree. Exit one leaves
the reference pending. Exit two requires investigation. The helper reads
GitHub and does not change the PR. A fresh native event and complete product
and infrastructure results are still required for queue admission.

A reopen can refresh GitHub's published ref while its own workflows still
receive the old merge. If this happened exactly once after the automatic base
change, add `--previous-reopen PRODUCT_RUN_ID INFRASTRUCTURE_RUN_ID` with that
reopen’s two completed run IDs. The check verifies both deliveries against
the same timeline event and the original stale commit before testing the
newly published merge. Another base change or reopen ends this observation.

The trusted operator can issue and verify both native validations automatically
after the two original attempts finish. On a trusted host, invoke the supervisor
when either original workflow completes for the expected PR and full source
SHA. Keep its journal in a private directory. Use a GitHub identity allowed to
change the PR state and trigger native workflows.

```bash
python3 scripts/ci/request_retarget_validation.py \
  --pr NUMBER --head FULL_HEAD_SHA \
  --discover-original-runs \
  --state-directory /path/to/private/journals --renew-stalled-ref
```

Discovery requires the last recorded transition to be an automatic base change
to main. It looks for one completed run of each workflow on that head since
the transition. Exit one means the
other delivery is still needed. The supervisor prints both original run IDs
before starting recovery. It verifies the native event receipts and the stale
parents before any state change. Ambiguous deliveries require investigation.

The operator checks the current source, base, merge ref, queue position and
open child PRs. It waits up to 20 minutes for the merge ref. If the original
ref persists, it may close and reopen that leaf once to request recomputation.
Before recording the journal marker for either request, it checks that the
verified base change or reopen is still current and that the issue events
and PR timeline identify the same last reopen event.
If the native event still carried the stale merge, a second request is allowed
only after the resulting workflows have completed, their receipts identify
the original stale commit, and the refreshed ref has the expected parents
and tree. Each pair's two-hour observation window starts at GitHub's confirmed
reopen time and continues across operator restarts. The operator tolerates
a local clock up to five seconds behind that event and caps the remaining
wait at two hours. A fresh result requires the full protected product plan,
the executed infrastructure job and matching native events. Other workflow
failures require investigation.

After an interruption, replace `--discover-original-runs` with
`--product-run PRODUCT_RUN_ID --infrastructure-run INFRASTRUCTURE_RUN_ID`
using the printed IDs and the same journal directory. The journal records the
operator and confirmed native reopen. Before reporting a previously completed
pair, the command rechecks the live head, base, reopen event and native results.
It permits restoring a PR the operator closed and prevents issuing the same
close twice. The command ends after validating the candidate. Queue admission
continues through the existing review, signature and required-check procedure.

## Normal admission and main incidents

Before each normal enqueue, after source, signature, review and dependency checks,
run the read-only check with the exact current PR head and a new evidence file:

```bash
python3 scripts/ci/check_merge_readiness.py \
  --pr NUMBER --head FULL_HEAD_SHA --output NEW_OBSERVATION.json
```

Require exit zero and `normal-ci-clear`. This checks the current main commit's
complete push inventory (including observability), candidate workflows, and both
revisions' check runs and external commit statuses. Main does not have the PR-only
`Required checks` aggregator; its check inventory must still be nonempty and clear. It also keeps the current main's scheduled, manual and
dynamic workflows separate; a green push does not cancel a failure in those lanes.
Pending, failed, cancelled, missing, malformed or
unavailable observations stop normal admission. A previous green main revision
cannot rescue the current one. Two observations must agree; changed source,
run/attempt or result identities require a fresh decision. The comparison binds
complete collected workflow, check-run and commit-status inventories, including
unselected completed entries, separately from the entries selected to justify success. Unrelated fork
PR workflows are filtered before candidate identity validation; shared-SHA checks
and statuses are still assessed. Retain old failures.
Workflow selection first rejects every unfinished attempt, including retries of
older run IDs. A completed success supersedes unsuccessful observations only
when its timezone-qualified start is strictly later than every unsuccessful
update. Overlapping runs, tied boundaries and ambiguous retry start times cannot
establish recovery. Completion order alone is insufficient. Check runs use the
same rule within each app/name, with start/completion timestamps; an updated older
external check cannot hide behind a larger successful check ID. A skipped or
neutral result cannot supersede a failure. Once a real success has unambiguously
recovered all failures, a later conditional result on a non-required check does
not invalidate that recovery. Required checks must always succeed. Immutable commit
status records are selected by context and ID. Candidate collection includes every event at the exact SHA:
PR-associated workflows provide the required PR inventory, while push, manual,
scheduled and dynamic runs are checked separately. Another PR's workflows cannot
substitute for the requested PR; shared-SHA check runs and statuses remain checked.
An old successful run does not erase a newer failed or incomplete run. Review
the cause and disposition of earlier failures before relying on successor success;
repeating an unchanged failing test until green is not a repair.
A narrower successful workflow cannot clear an omitted or skipped failed job:
all check names remain assessed separately, including on main. Job names and
conclusions do not prove equal workflow inputs or test coverage inside a job.
Reviewers must compare inputs and execution scope when accepting a successor;
`normal-ci-clear` is only the API-status condition, not that review's approval.

An edit to a PR title or description creates a PR Validation check suite. GitHub
can still list a successful `Required checks` job from an earlier suite on the
same head. If GitHub reports that the PR is blocked or its status is unknown,
the guard identifies when the edit created the suite GitHub evaluates. Reopening the
same PR starts a new full validation. Wait for that run, then recheck the
candidate and current main before enqueueing. [GitHub's required check troubleshooting guide](https://docs.github.com/en/pull-requests/how-tos/merge-and-close-pull-requests/troubleshooting-required-status-checks)

GitHub can omit PR associations for fork workflows. An empty association cannot
prove which PR was tested: any such row blocks normal admission, including when
other associated runs are green. Normal admission remains blocked until associated
workflow evidence is available. A matching head SHA, branch or fork alone is not a
fallback authorization. This is an explicit availability limit of this operator
check, not evidence that the fork's tests failed.
Open incidents from older revisions also need an explicit resolution record;
the current-source API observation does not certify their closure.

The check is an additional operator gate. It does not authorize a merge, replace
signature/review/queue checks, or make API observation and enqueue atomic. Do not
cache its exit status or invoke old enqueue helpers without this check immediately
before their mutation. Retain expected-head protection when enqueueing. Observe
the checked merge-group identity and final main results separately. Admit one
ordinary change at a time and wait for its main workflows to complete before the
next admission. If a failure becomes known after enqueueing, stop further normal
admissions and remove pending ordinary entries where possible. Preserve failures,
fix the incident and verify main recovery before resuming.

A repair PR may need to enter while main is red. It requires a separate, explicit
incident decision identifying the failed main SHA, run/attempt/job, failure cause,
exact repair head/diff, affected workflows, positive and regression evidence,
reviewer/approver, scope, expiry and post-merge recovery condition. Keep all
candidate checks and signatures required. Only the named main-health condition
may be excepted; a label, unrelated dependency update, missing API data, an
author's claim or a general instruction to merge is not an exception. The normal
command deliberately provides no force/skip/repair switch. Do not alter branch
protection, fabricate a successful check or weaken tests to admit the repair.
Use a separately reviewed incident procedure and explicit authorization; if none
exists, keep the repair prepared and the queue stopped.

Distinguish a failed old PR run superseded by a successful reviewed integration
candidate, a failure first observed after merge, and an unresolved failure known
before the next merge. Post-merge metadata edits can start new PR workflows; their
results do not describe the original merge decision. Likewise, post-merge success
does not retroactively justify admitting an unrelated PR during a known incident.

This operator check does not install a GitHub branch-protection rule. Direct UI/API
merges outside the documented procedure are not mechanically blocked by this
script. Preserve the existing required checks and administrator protections.

## Install validation before enabling the queue

Merge the CI preparation PR and confirm its checks and signatures first. Keep
`Required checks` from GitHub Actions as the required status check on `main`.
PR validation also runs on title or target edits and on `merge_group` requests.
It records the event, source range, tested commit and tree, protected-base policy
and signature verification in the `pr-ci-plan` artifact.

A group event parent can itself be speculative. At planning time, CI resolves
`refs/heads/main` once through the GitHub API, fetches that exact commit, and uses
it for policy, signature range, classification and the final aggregate. Evidence
records both the event parent and this protected-main snapshot. The full delta
includes earlier queued PRs. Both bases must be ancestors of the tested group.
If main has advanced outside that ancestry, validation fails conservatively;
requeue against current main. PR validation retains the event base/head range.

After the preparation PR is merged, open **Settings → Branches → main → Edit**
and enable **Require merge queue**. Retain the existing `Required checks` entry
with GitHub Actions as its source, required reviews, and `enforce_admins` (do not
allow administrator bypass). Keep the existing protection until the queue
requirement is saved and confirmed.

Use these initial merge queue settings:

| Setting | Initial value |
| --- | --- |
| Merge method | Merge commit |
| Build concurrency | 1 |
| Minimum PRs to merge | 1 |
| Maximum PRs to merge | 1 |
| Only merge non-failing PRs | Enabled |
| Status check timeout | 60 minutes |

The previously observed 49-job path took roughly 24–35 minutes. Measure actual
runner wait and execution time before changing the timeout. Retain strict branch
freshness until the queue requirement protects `main`; do not leave a gap in
required validation while replacing manual freshness with queue validation.
This document does not itself change repository settings or enqueue a PR.

## Signature gate and review

The required planning lane checks GitHub's commit verification for every commit
introduced by a PR or group. Both `verified: true` and `reason: valid` are required.
Missing objects, API failures, unavailable verification, unsigned commits and
invalid signatures fail. Commits already in the protected base are excluded.
Generated group commits receive the same check. There is no unsigned synthetic
commit exemption.

After installation, the verifier, classifier and lane policy come from the
protected base. The preparation PR alone may bootstrap from the original
installation base on the same-repository `ci/merge-queue-validation` branch;
its artifact explicitly records that the mandatory manual local and GitHub
signature gate is still required. The bootstrap verifier also checks GitHub
signatures, but this does not replace maintainer review of the installation.

Cryptographic signature validity does not establish maintainer authorization of
the signer. Before enqueueing, verify every introduced development commit uses
the configured authorized identity, verify GitHub reports its signature as valid,
and bind review approval to the exact PR head. Review changes after approval
before enqueueing the new head. Review comments and mandatory checks must be
resolved under the repository's normal merge rules.

## Run an explicitly authorized pilot

1. Obtain authorization for the concrete pilot PRs. Enqueue a parent before any
   dependent PR. Do not infer product merge authorization from CI installation.
2. Read the group evidence and compare the recorded test commit/tree with GitHub's
   group. Confirm the entire group delta selects the required validation lanes.
3. Require all selected checks, including signature verification, to succeed.
   If GitHub generates an unsigned group commit, the pilot fails and queue
   acceptance remains pending a separately reviewed policy decision.
4. Confirm group runs only build/load the container; they must not log in, push
   images or publish attestations. PR and group compliance lanes must match.
   Existing CI cache writes remain permitted and are not release publication.
5. After merge, read back the final main commit/tree and signatures; compare them
   with the checked group and record any discrepancy before accepting the pilot.
6. Consider concurrency 2 only after the pilot and runner-capacity evidence show
   that groups finish within the configured timeout without cancelling each other.

Docker publication is limited to main or `v*` tag pushes and manual runs on those
refs. SBOM attestation is limited to public-repository main push, manual or
scheduled runs. SLSA provenance and container-security uploads retain their
main-push requirement. Unknown reusable-workflow origins cannot publish images
or attestations.

Terminal nonaggregate `skipped` and `neutral` results are conditional outcomes,
not execution or recovery evidence. GitHub may copy a skipped job's completion
time from an earlier attempt, even before its reported start. The admission
checker preserves those values and excludes them from execution chronology.
Every unfinished check still blocks. Any failed real execution requires a real
successful successor that started after the failure; conditional results cannot
supply that successor. `Required checks` still requires actual success.
