"""Identify an automatic PR base change that needs a fresh native validation run."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
from contextlib import suppress
from pathlib import Path
from typing import Any

from check_merge_readiness import (
    Reader,
    candidate,
    candidate_run_identity,
    main_revision,
    require_sha,
)
from pr_run_event import (
    BASE_HISTORY,
    INFRASTRUCTURE,
    PRODUCT,
    StaleTestBaseError,
    attempt_jobs,
    automatic_return_source,
    corroborated_reopen,
    delayed_automatic_return,
    full_validation_job,
    match_return,
    original_event,
)

ROOT = Path(__file__).resolve().parents[2]


def failed_steps(reader: Reader, run: dict[str, Any]) -> dict[str, list[str]]:
    jobs = attempt_jobs(reader, run)
    if any(
        job["status"] != "completed" or job["conclusion"] not in {"success", "skipped", "failure"}
        for job in jobs
    ):
        raise ValueError("An original job did not complete normally")
    failures = {}
    for job in jobs:
        if job["conclusion"] == "failure":
            if job["name"] in failures:
                raise ValueError("Duplicate failed job name")
            failures[job["name"]] = [
                step["name"] for step in job["steps"] if step["conclusion"] == "failure"
            ]
    return failures


def check_failure_steps(path: str, failures: dict[str, list[str]]) -> None:
    if path == PRODUCT:
        # A rejected plan has no plan artifact for the always-running uploader.
        plan = "Validate event, signatures and protected base policy"
        if (
            failures.keys() != {"Select checks", "Required checks"}
            or failures["Select checks"] not in ([plan], [plan, "Preserve validation evidence"])
            or failures["Required checks"] != ["Require a validated protected base"]
        ):
            raise ValueError("The product run failed outside plan selection")
    else:
        check = "Check the PR merge parents before infrastructure validation"
        if failures.keys() != {"OpenTofu modules and template contracts"} or failures[
            "OpenTofu modules and template contracts"
        ] not in ([check], [check, "Preserve infrastructure diagnostics"]):
            raise ValueError("The infrastructure run failed outside the merge-parent check")


def original_delivery(
    reader: Reader, pr: dict[str, Any], number: int, path: str, role: str
) -> dict[str, Any]:
    run = reader.get(f"actions/runs/{number}")
    candidate_run_identity(run, pr)
    # GitHub can omit the live PR association. The native receipt binds its exact number.
    associations = [p["number"] for p in run["pull_requests"]]
    if (
        run["id"],
        run["path"],
        run["event"],
        run["status"],
        run["run_attempt"],
    ) != (number, path, "pull_request", "completed", 1) or associations not in ([], [pr["number"]]):
        raise ValueError("Unexpected original workflow or attempt")
    failures = failed_steps(reader, run)
    if run["conclusion"] == "failure":
        check_failure_steps(path, failures)
    elif run["conclusion"] == "success" and not failures:
        # A checked full product plan can establish that the original merge was stale.
        with suppress(StaleTestBaseError):
            full_validation_job(reader, run, pr)
    else:
        raise ValueError("The original workflow did not complete normally")
    return original_event(reader, run, pr, role)


def stale_reopen(
    reader: Reader,
    pr: dict[str, Any],
    history: list[dict[str, Any]],
    runs: tuple[int, int],
    original: dict[str, Any],
) -> dict[str, Any]:
    """Bind a single subsequent reopen to both native deliveries on the original stale merge."""
    event_digest = None
    for run, path, role in (
        (runs[0], PRODUCT, "required"),
        (runs[1], INFRASTRUCTURE, "infrastructure"),
    ):
        event = original_delivery(reader, pr, run, path, role)
        if (
            event["action"] != "reopened"
            or event["base"] != "main"
            or event["change_keys"]
            or event["previous_base"] is not None
            or event["head"] != original["head"]
            or event["base_sha"] != original["base_sha"]
            or event["test_sha"] != original["test_sha"]
            or (event_digest is not None and event["event_sha256"] != event_digest)
        ):
            raise ValueError(
                "The reopen did not deliver the original stale merge in both workflows"
            )
        event_digest = event["event_sha256"]
        if match_return(event, history) != history[-1]["id"]:
            activity = corroborated_reopen(
                reader, reader.get(f"actions/runs/{run}"), pr, event, history
            )
            if activity is None or activity[0] != history[-1]["id"]:
                raise ValueError("The reopen does not match the latest native timeline event")
    return {
        "reopen": history[-1]["id"],
        "reopen_event": event_digest,
        "reopen_runs": list(runs),
    }


def automatic_base_history(history: dict[str, Any], *, after_reopen: bool) -> list[dict[str, Any]]:
    if history["pageInfo"]["hasPreviousPage"]:
        raise ValueError("Incomplete PR history")
    nodes: list[dict[str, Any]] = history["nodes"]
    if after_reopen:
        if len(nodes) < 2 or nodes[-1]["__typename"] != "ReopenedEvent":
            raise ValueError("Expected exactly one reopen after the automatic base change")
        nodes = nodes[:-1]
    if not nodes or nodes[-1]["__typename"] != "AutomaticBaseChangeSucceededEvent":
        raise ValueError("No current automatic base change")
    last = nodes[-1]
    if last["currentRefName"] != "main":
        raise ValueError("The PR did not return to main")
    return nodes


def original_retarget(
    reader: Reader,
    pr: dict[str, Any],
    product: int,
    infra: int,
    reopen: tuple[int, int] | None = None,
) -> dict[str, Any]:
    history = reader.timeline(BASE_HISTORY, pr["number"])
    nodes = automatic_base_history(history, after_reopen=reopen is not None)
    last = nodes[-1]
    receipts = [
        (PRODUCT, original_delivery(reader, pr, product, PRODUCT, "required")),
        (INFRASTRUCTURE, original_delivery(reader, pr, infra, INFRASTRUCTURE, "infrastructure")),
    ]
    for _, event in receipts:
        if (event["action"], event["change_keys"]) != ("edited", ["base"]) or (
            match_return(event, nodes) != last["id"]
            and not delayed_automatic_return(event, last, nodes)
        ):
            raise ValueError("Original delivery does not match the current return to main")
    origin = automatic_return_source(reader, pr, last, receipts)
    event = receipts[0][1]
    parent = reader.get(f"pulls/{origin['merged_parent']}")
    preview = reader.get(f"git/commits/{event['test_sha']}")
    tips = [p["sha"] for p in preview["parents"]]
    if tips != [parent["head"]["sha"], event["head"]] or tips[0] == event["base_sha"]:
        raise ValueError("Original merge did not use the previous parent branch")
    if reopen:
        origin.update(stale_reopen(reader, pr, history["nodes"], reopen, event))
    return {**origin, "original_merge": event["test_sha"], "base": event["base_sha"]}


def expected_tree(original_base: str, base: str, head: str) -> str:
    """Compute a clean merge of the two source commits under the protected base."""
    for oid in (original_base, base, head):
        require_sha(oid)

    def git(*args: str) -> str:
        return subprocess.check_output(
            ["git", "--no-replace-objects", *args], cwd=ROOT, text=True, timeout=45
        ).strip()

    git(
        "fetch",
        "--quiet",
        "--no-tags",
        "--no-write-fetch-head",
        "origin",
        original_base,
        base,
        head,
    )
    git("merge-base", "--is-ancestor", original_base, base)
    return git("merge-tree", "--write-tree", base, head)


def refreshed_merge(reader: Reader, pr: dict[str, Any], original_base: str) -> str | None:
    """A stale reference may be polled. A different source or tree is an error."""
    main = main_revision(reader)
    if pr["base"]["sha"] != main or not pr["merge_commit_sha"]:
        return None
    try:
        ref = reader.get(f"git/ref/pull/{pr['number']}/merge")
    except subprocess.CalledProcessError as error:
        # GitHub can withdraw the synthetic ref while computing a new merge.
        if error.stderr and "(HTTP 404)" in error.stderr:
            return None
        raise
    if ref["ref"] != f"refs/pull/{pr['number']}/merge" or ref["object"]["type"] != "commit":
        raise ValueError("Unexpected PR merge reference")
    oid: str = ref["object"]["sha"]
    require_sha(oid)
    if pr["merge_commit_sha"] != oid:
        return None
    commit = reader.get(f"git/commits/{oid}")
    parents = [row["sha"] for row in commit["parents"]]
    if commit["sha"] != oid or len(parents) != 2 or parents[1] != pr["head"]["sha"]:
        raise ValueError("Refreshed merge does not identify the source head")
    if parents[0] != main:
        return None

    if expected_tree(original_base, *parents) != commit["tree"]["sha"]:
        raise ValueError("Published merge tree differs from its expected base and source")
    return oid


def wait_for_merge(
    number: int,
    head: str,
    original_runs: tuple[int, int],
    wait_seconds: int,
    *,
    reopen: tuple[int, int] | None = None,
) -> dict[str, Any]:
    deadline = time.monotonic() + wait_seconds
    interval = 10
    reader = Reader({"observations": []})
    pr = candidate(reader, number, head)
    source = original_retarget(reader, pr, *original_runs, reopen)
    while True:
        reader = Reader({"observations": []})
        pr = candidate(reader, number, head)
        history = reader.timeline(BASE_HISTORY, number)
        nodes = history["nodes"]
        if (
            history["pageInfo"]["hasPreviousPage"]
            or not nodes
            or nodes[-1]["id"] != source.get("reopen", source["transition"])
        ):
            raise ValueError("The base transition was superseded")
        merge = refreshed_merge(reader, pr, source["base"])
        remaining = deadline - time.monotonic()
        if merge:
            verified_base = pr["base"]["sha"]
            final = Reader({"observations": []})
            pr = candidate(final, number, head)
            if source != original_retarget(final, pr, *original_runs, reopen):
                raise ValueError("The original runs changed while waiting")
            if pr["merge_commit_sha"] == merge and pr["base"][
                "sha"
            ] == verified_base == main_revision(final):
                return {
                    **source,
                    "number": number,
                    "refreshed_base": verified_base,
                    "refreshed_merge": merge,
                }
        if remaining <= 0:
            return {**source, "number": number, "refreshed_base": None, "refreshed_merge": None}
        time.sleep(min(interval, remaining))
        interval = min(2 * interval, 60)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pr", type=int, required=True)
    parser.add_argument("--head", required=True)
    parser.add_argument("--product-run", type=int, required=True)
    parser.add_argument("--infrastructure-run", type=int, required=True)
    parser.add_argument(
        "--wait-seconds",
        type=int,
        default=0,
        help="Poll for refreshed parents for up to 1,200 seconds. The default is one observation.",
    )
    parser.add_argument(
        "--previous-reopen",
        nargs=2,
        type=int,
        metavar=("PRODUCT_RUN", "INFRASTRUCTURE_RUN"),
        help="Identify both runs from one subsequent reopen that retained the same stale merge.",
    )
    args = parser.parse_args()
    if not 0 <= args.wait_seconds <= 1200:
        parser.error("--wait-seconds must be between 0 and 1200")
    require_sha(args.head)
    result = wait_for_merge(
        args.pr,
        args.head,
        (args.product_run, args.infrastructure_run),
        args.wait_seconds,
        reopen=(args.previous_reopen[0], args.previous_reopen[1]) if args.previous_reopen else None,
    )
    print(json.dumps(result, sort_keys=True))
    return 0 if result["refreshed_merge"] else 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (KeyError, TypeError, ValueError, subprocess.SubprocessError) as error:
        print(error, file=sys.stderr)
        sys.exit(2)
