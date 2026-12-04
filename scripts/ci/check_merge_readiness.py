"""Read-only normal-merge admission: exact candidate checks and current main health."""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from check_preview_ci import (
    REPOSITORY,
    WORKFLOWS,
    attempt_interval,
    latest_attempt,
    latest_run,
    require_success,
)
from pr_run_event import (
    PRODUCT,
    attempt_jobs,
    check_return,
    classify_workflows,
    executed_job,
    recovered_classifier_checks,
)

MAIN_WORKFLOWS = (*WORKFLOWS, "verify-fstar-ci.yml")
TITLE_WORKFLOW = ".github/workflows/pr-title-policy.yml"
MAX_PAGES = 10
DEADLINE_SECONDS = 120
SHA = re.compile(r"[0-9a-f]{40}")


class Reader:
    """Finite authenticated reads; retain responses, including partial failed admission."""

    def __init__(self, record: dict[str, Any]) -> None:
        self.record = record
        self.deadline = time.monotonic() + DEADLINE_SECONDS

    def get(self, endpoint: str) -> Any:  # noqa: ANN401 - API shapes checked by consumers
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            raise ValueError("GitHub observation deadline exceeded")
        result = subprocess.run(
            ["gh", "api", f"repos/{REPOSITORY}/{endpoint}"],
            capture_output=True,
            text=True,
            check=True,
            timeout=min(30, remaining),
        )
        value = json.loads(result.stdout)
        self.record["observations"].append({"endpoint": endpoint, "response": value})
        return value

    def timeline(self, query: str, number: int) -> dict[str, Any]:
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            raise ValueError("GitHub observation deadline exceeded")
        raw = subprocess.check_output(
            ["gh", "api", "graphql", "-f", f"query={query}", "-F", f"number={number}"],
            timeout=min(30, remaining),
        )
        page = json.loads(raw)["data"]["repository"]["pullRequest"]["timelineItems"]
        self.record["observations"].append({"base_history": number, "response": page})
        if not isinstance(page, dict):
            raise TypeError("Malformed PR base history")
        return page

    def archive(self, artifact_id: int) -> bytes:
        if type(artifact_id) is not int or artifact_id <= 0:
            raise ValueError("Invalid artifact ID")
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            raise ValueError("GitHub observation deadline exceeded")
        return subprocess.check_output(
            ["gh", "api", f"repos/{REPOSITORY}/actions/artifacts/{artifact_id}/zip"],
            timeout=min(30, remaining),
        )

    def pages(self, endpoint: str, key: str | None) -> list[dict[str, Any]]:
        rows: list[dict[str, Any]] = []
        separator = "&" if "?" in endpoint else "?"
        for page in range(1, MAX_PAGES + 1):
            value = self.get(f"{endpoint}{separator}per_page=100&page={page}")
            batch = value[key] if key else value
            if not isinstance(batch, list):
                raise TypeError("Malformed paginated GitHub response")
            rows.extend(batch)
            # GitHub's repository activity timeline exposes at most 300 events.
            # Three full pages are the complete retained inventory for this endpoint.
            if len(batch) < 100 or (endpoint == "events" and len(rows) == 300):
                if key and len(rows) != value["total_count"]:
                    raise ValueError("Incomplete or changing GitHub inventory")
                if len({row["id"] for row in rows}) != len(rows):
                    raise ValueError("Duplicate GitHub rows; completeness not established")
                return rows
        raise ValueError("GitHub page budget exceeded; completeness not established")


def require_sha(value: str) -> None:
    if SHA.fullmatch(value) is None:
        raise ValueError("Expected a full lowercase commit SHA")


def main_revision(reader: Reader) -> str:
    ref = reader.get("git/ref/heads/main")
    if ref["ref"] != "refs/heads/main" or ref["object"]["type"] != "commit":
        raise ValueError("Unexpected main reference")
    revision: str = ref["object"]["sha"]
    require_sha(revision)
    return revision


def candidate(reader: Reader, number: int, head: str) -> dict[str, Any]:
    pr: dict[str, Any] = reader.get(f"pulls/{number}")
    identity = (pr["number"], pr["state"], pr["draft"], pr["merged"], pr["head"]["sha"])
    if identity != (number, "open", False, False, head):
        raise ValueError("Candidate is closed, draft, merged or has changed head")
    if pr["base"]["ref"] != "main" or pr["base"]["repo"]["full_name"] != REPOSITORY:
        raise ValueError("Candidate does not target the protected repository main")
    return pr


def newest(rows: list[dict[str, Any]], key: str) -> list[dict[str, Any]]:
    selected: dict[Any, dict[str, Any]] = {}
    for row in rows:
        identity = row[key]
        if key == "name":
            identity = (row["app"]["id"], identity)
        if identity not in selected or row["id"] > selected[identity]["id"]:
            selected[identity] = row
    return sorted(selected.values(), key=lambda row: row["id"])


def successful_check_attempt(
    attempts: list[dict[str, Any]], checks: list[dict[str, Any]], *, required: bool
) -> dict[str, Any]:
    # GitHub can copy a skipped job's old completion time onto a rerun.
    # Such a non-execution interval cannot prove recovery. First reject
    # any unfinished result, then evaluate real executions separately.
    for attempt in attempts:
        if attempt["status"] != "completed":
            require_success(attempt)
    executions = [
        attempt
        for attempt, row in zip(attempts, checks, strict=True)
        if row["conclusion"] not in {"skipped", "neutral"} or required
    ]
    if executions:
        chosen = latest_attempt(executions)
        require_success(chosen)
    else:
        # All rows are terminal conditional outcomes already allowed for
        # this nonaggregate check. Select an ID only for the receipt;
        # their timestamps and ID order confer no execution evidence.
        chosen = max(attempts, key=lambda row: int(row["id"]))
    return chosen


def unstarted_cancellations(
    reader: Reader,
    checks: list[dict[str, Any]],
    runs: list[dict[str, Any]],
    selected: list[dict[str, Any]],
    pr: dict[str, Any],
) -> dict[int, dict[str, Any]]:
    """Bound a cancelled, unassigned Actions job by its completed PR workflow."""
    windows = {}
    for check in checks:
        if (check["app"]["id"], check["status"], check["conclusion"]) != (
            15368,
            "completed",
            "cancelled",
        ):
            continue
        started = datetime.fromisoformat(check["started_at"])
        completed = datetime.fromisoformat(check["completed_at"])
        if started <= completed:
            continue
        owners = [
            run
            for run in runs
            if run["check_suite_id"] == check["check_suite"]["id"]
            and run["event"] == "pull_request"
            and run["path"] == PRODUCT
            and run["head_sha"] == check["head_sha"]
            and [item["number"] for item in run["pull_requests"]] == [pr["number"]]
            and (run["status"], run["conclusion"]) == ("completed", "cancelled")
        ]
        if len(owners) != 1:
            raise ValueError("Cancelled check has no matching cancelled PR workflow")
        run = owners[0]
        candidate_run_identity(run, pr)
        job = reader.get(f"actions/jobs/{check['id']}")
        if (
            any(
                job[key] != check[key]
                for key in (
                    "id",
                    "head_sha",
                    "name",
                    "started_at",
                    "completed_at",
                    "status",
                    "conclusion",
                )
            )
            or (job["run_id"], job["run_attempt"]) != (run["id"], run["run_attempt"])
            or job["runner_id"] is not None
            or job["steps"] != []
        ):
            raise ValueError("Cancelled check does not match an unassigned job on this attempt")
        beginning, end = attempt_interval(run)
        if not beginning <= completed < started <= end:
            raise ValueError("Cancelled job timestamps are outside the workflow interval")
        (later,) = [r for r in selected if r["path"] == PRODUCT and r["event"] == "pull_request"]
        candidate_run_identity(later, pr)
        later_start, later_end = attempt_interval(later)
        if (
            later["workflow_id"] != run["workflow_id"]
            or [item["number"] for item in later["pull_requests"]] != [pr["number"]]
            or (later["status"], later["conclusion"]) != ("completed", "success")
            or later_start <= end
        ):
            raise ValueError("Cancelled job has no independent later PR validation")
        replacement = executed_job(reader, later, attempt_jobs(reader, later), check["name"])
        (match,) = [row for row in checks if row["id"] == replacement]
        if (
            (match["app"]["id"], match["check_suite"]["id"]) != (15368, later["check_suite_id"])
            or (match["head_sha"], match["name"], match["status"], match["conclusion"])
            != (check["head_sha"], check["name"], "completed", "success")
            or not later_start
            <= datetime.fromisoformat(match["started_at"])
            <= datetime.fromisoformat(match["completed_at"])
            <= later_end
        ):
            raise ValueError("Replacement check did not execute within the later workflow")
        # This is still a cancellation. Only a real success starting after the
        # enclosing workflow ended can supersede it during normal check selection.
        windows[check["id"]] = {
            "run_id": run["id"],
            "run_attempt": run["run_attempt"],
            "started_at": run["run_started_at"],
            "completed_at": run["updated_at"],
            "replacement_job": replacement,
        }
    return windows


def check_candidate_checks(
    rows: list[dict[str, Any]], head: str, *, require_aggregate: bool = True
) -> list[dict[str, Any]]:
    if any(row["head_sha"] != head for row in rows):
        raise ValueError("Check run belongs to a different source")
    groups: dict[tuple[int, str], list[dict[str, Any]]] = {}
    for row in rows:
        groups.setdefault((row["app"]["id"], row["name"]), []).append(row)
    required = (15368, "Required checks")
    if require_aggregate and required not in groups:
        raise ValueError("Required checks from GitHub Actions is missing")
    selected = []
    for identity, checks in groups.items():
        accepted = {"success"} if identity == required else {"success", "skipped", "neutral"}
        # Check runs can be updated in place by their app. A larger ID neither
        # terminates an older check nor proves recovery from its later failure.
        attempts = [
            dict(
                row,
                run_started_at=row["started_at"],
                updated_at=row["completed_at"],
                html_url=row["details_url"],
                conclusion="success" if row["conclusion"] in accepted else row["conclusion"],
            )
            for row in checks
        ]
        try:
            chosen = successful_check_attempt(attempts, checks, required=identity == required)
        except (ValueError, TypeError) as error:
            label = (
                "Required checks is not successful"
                if identity == required
                else "Candidate check is not clear"
            )
            raise ValueError(f"{label}: {identity}") from error
        selected.append(next(row for row in checks if row["id"] == chosen["id"]))
    return sorted(selected, key=lambda row: int(row["id"]))


def check_statuses(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    selected = newest(rows, "context")
    for row in selected:
        if row["state"] != "success":
            raise ValueError(f"Candidate commit status is not clear: {row['context']}")
    return selected


def workflow_attempts(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [
        latest_attempt([row for row in rows if (row["event"], row["path"]) == key])
        for key in sorted({(row["event"], row["path"]) for row in rows})
    ]


def check_main_runs(rows: list[dict[str, Any]], revision: str) -> list[dict[str, Any]]:
    push = [row for row in rows if row["event"] == "push"]
    paths = {f".github/workflows/{name}" for name in MAIN_WORKFLOWS}
    paths.update(row["path"] for row in push)
    selected = []
    for path in sorted(paths):
        if not path.startswith(".github/workflows/"):
            raise ValueError("Unexpected main workflow path")
        run = latest_run(
            [row for row in push if row["path"] == path], path.rsplit("/", 1)[1], revision
        )
        require_success(run)
        selected.append(run)
    return selected + check_other_main_runs(rows, revision)


def check_other_main_runs(rows: list[dict[str, Any]], revision: str) -> list[dict[str, Any]]:
    other = [row for row in rows if row["event"] != "push"]
    for row in other:
        identity = (row["repository"]["full_name"], row["head_branch"], row["head_sha"])
        if identity != (REPOSITORY, "main", revision):
            raise ValueError("Unexpected additional main run identity")
        if row["head_repository"]["full_name"] != REPOSITORY:
            raise ValueError("Unexpected additional main head repository")
        if row["event"] not in {"schedule", "workflow_dispatch", "dynamic"}:
            raise ValueError("Unexpected additional main event")
    selected = workflow_attempts(other)
    for row in selected:
        require_success(row)
    return selected


def candidate_run_identity(row: dict[str, Any], pr: dict[str, Any]) -> None:
    identity = (row["repository"]["full_name"], row["head_sha"])
    if identity != (REPOSITORY, pr["head"]["sha"]):
        raise ValueError("Unexpected candidate workflow identity")
    if row["head_repository"]["full_name"] != pr["head"]["repo"]["full_name"]:
        raise ValueError("Candidate workflow belongs to another head repository")


def check_candidate_runs(rows: list[dict[str, Any]], pr: dict[str, Any]) -> list[dict[str, Any]]:
    associated = []
    additional = []
    for row in rows:
        if row["event"] == "pull_request" and not row["pull_requests"]:
            raise ValueError("Candidate workflow has no PR association")
        if row["event"] == "pull_request" and pr["number"] not in {
            item["number"] for item in row["pull_requests"]
        }:
            continue
        candidate_run_identity(row, pr)
        if row["event"] == "pull_request":
            associated.append(row)
        elif row["event"] in {"push", "workflow_dispatch", "schedule", "dynamic"}:
            additional.append(row)
        else:
            raise ValueError("Unexpected candidate workflow event")
    selected = workflow_attempts(associated)
    expected = {
        ".github/workflows/pr.yml",
        ".github/workflows/infrastructure-validation.yml",
        TITLE_WORKFLOW,
    }
    if not expected <= {row["path"] for row in selected}:
        raise ValueError("Candidate workflow inventory is incomplete")
    selected += workflow_attempts(additional)
    for row in selected:
        require_success(row)
    return selected


def title_check_id(
    reader: Reader, runs: list[dict[str, Any]], checks: list[dict[str, Any]], number: int
) -> int:
    # A green workflow can contain a skipped job. A different PR can also share
    # this head SHA. Bind the actual execution to the selected PR workflow attempt.
    (run,) = [r for r in runs if r["event"] == "pull_request" and r["path"] == TITLE_WORKFLOW]
    if [pr["number"] for pr in run["pull_requests"]] != [number]:
        raise ValueError("PR title workflow has ambiguous PR association")
    jobs = reader.get(f"actions/runs/{run['id']}/attempts/{run['run_attempt']}/jobs?per_page=2")
    if jobs["total_count"] != 1 or len(jobs["jobs"]) != 1:
        raise ValueError("Expected one PR title policy job")
    job = jobs["jobs"][0]
    if (job["run_id"], job["run_attempt"], job["head_sha"]) != (
        run["id"],
        run["run_attempt"],
        run["head_sha"],
    ):
        raise ValueError("PR title policy job belongs to another workflow attempt")
    (check,) = [row for row in checks if row["id"] == job["id"]]
    if check["app"]["id"] != 15368 or check["check_suite"]["id"] != run["check_suite_id"]:
        raise ValueError("PR title policy check belongs to another app or suite")
    for item in (job, check):
        if (item["name"], item["status"], item["conclusion"]) != (
            "PR title policy",
            "completed",
            "success",
        ):
            raise ValueError("PR title policy must complete successfully")
    return int(job["id"])


def inspect(reader: Reader, number: int, head: str, revision: str) -> dict[str, Any]:
    pr = candidate(reader, number, head)
    rows = reader.pages(f"actions/runs?branch=main&head_sha={revision}", "workflow_runs")
    checks = reader.pages(f"commits/{head}/check-runs?filter=all", "check_runs")
    statuses = reader.pages(f"commits/{head}/statuses", None)
    workflows = reader.pages(f"actions/runs?head_sha={head}", "workflow_runs")
    main_checks = reader.pages(f"commits/{revision}/check-runs?filter=all", "check_runs")
    main_statuses = reader.pages(f"commits/{revision}/statuses", None)
    if not main_checks:
        raise ValueError("Main check inventory is empty")
    retained, metadata = classify_workflows(reader, workflows, checks, pr)
    runs = check_candidate_runs(retained, pr)
    recovered = recovered_classifier_checks(reader, retained, runs, checks, pr)
    remaining = [c for c in checks if c["id"] not in recovered]
    windows = unstarted_cancellations(reader, remaining, retained, runs, pr)
    return {
        "pr": pr["number"],
        "head": head,
        "base": revision,
        "main_runs": check_main_runs(rows, revision),
        "main_inventory": rows,
        "main_check_inventory": main_checks,
        "main_status_inventory": main_statuses,
        "main_checks": check_candidate_checks(main_checks, revision, require_aggregate=False),
        "main_statuses": check_statuses(main_statuses),
        "candidate_inventory": workflows,
        "check_inventory": checks,
        "status_inventory": statuses,
        "candidate_checks": check_candidate_checks(
            [c | windows.get(c["id"], {}) for c in remaining], head
        ),
        "unstarted_cancellations": windows,
        "recovered_classifier_checks": recovered,
        "candidate_statuses": check_statuses(statuses),
        "candidate_runs": runs,
        "title_check_id": title_check_id(reader, runs, checks, number),
        "metadata_edits": metadata,
        "base_transition": check_return(reader, retained, pr),
    }


def fingerprint(observation: dict[str, Any]) -> dict[str, Any]:
    """Bind decisions to run/attempt and check IDs; ignore unrelated API decoration."""
    result = {
        key: observation[key]
        for key in (
            "pr",
            "head",
            "base",
            "title_check_id",
            "metadata_edits",
            "base_transition",
            "recovered_classifier_checks",
        )
    }
    fields = {
        "main_runs": ("id", "run_attempt", "status", "conclusion"),
        "candidate_runs": ("id", "run_attempt", "status", "conclusion"),
        "candidate_checks": ("id", "status", "conclusion"),
        "candidate_statuses": ("id", "state"),
        "main_checks": ("id", "status", "conclusion"),
        "main_statuses": ("id", "state"),
    }
    result["unstarted_cancellations"] = observation.get("unstarted_cancellations", {})
    for key, names in fields.items():
        result[key] = [{name: row[name] for name in names} for row in observation[key]]
    for key in ("main_inventory", "candidate_inventory"):
        names = (
            "id",
            "run_attempt",
            "status",
            "conclusion",
            "event",
            "path",
            "head_sha",
            "run_started_at",
            "updated_at",
        )
        result[key] = [
            {
                **{name: row[name] for name in names},
                "pull_requests": sorted(item["number"] for item in row["pull_requests"]),
            }
            for row in sorted(observation[key], key=lambda row: int(row["id"]))
        ]
    inventory_fields = {
        "check_inventory": (
            "id",
            "name",
            "head_sha",
            "status",
            "conclusion",
            "started_at",
            "completed_at",
        ),
        "status_inventory": ("id", "context", "state"),
    }
    inventory_fields.update(
        main_check_inventory=inventory_fields["check_inventory"],
        main_status_inventory=inventory_fields["status_inventory"],
    )
    for key, names in inventory_fields.items():
        result[key] = [
            {
                **{name: row[name] for name in names},
                **({"app": row["app"]["id"]} if "check_inventory" in key else {}),
            }
            for row in sorted(observation[key], key=lambda row: int(row["id"]))
        ]
    return result


def check_product_suite(pr: dict[str, Any], observation: dict[str, Any]) -> None:
    metadata = observation["metadata_edits"]
    state = pr.get("mergeable_state")
    if not metadata or state not in {None, "unknown", "blocked"}:
        return
    (selected,) = [
        run
        for run in observation["candidate_runs"]
        if run["path"] == PRODUCT and run["event"] == "pull_request"
    ]
    product = [
        run
        for run in observation["candidate_inventory"]
        if run["workflow_id"] == selected["workflow_id"]
        and run["event"] == "pull_request"
        and any(item["number"] == pr["number"] for item in run["pull_requests"])
    ]
    # A retry updates the original suite. A later edit creates a new suite
    # even when the original product run finishes after the edit.
    latest = max(product, key=lambda run: run["run_number"])
    if latest["id"] in metadata:
        raise ValueError(
            f"PR Validation run {latest['id']} is a metadata edit without Required checks; "
            f"GitHub reports mergeable_state={state}. "
            "A reopened PR runs full validation on the same head."
        )


def check(reader: Reader, number: int, head: str, record: dict[str, Any]) -> None:
    require_sha(head)
    revision = main_revision(reader)
    record["main"] = revision
    first = inspect(reader, number, head, revision)
    second = inspect(reader, number, head, revision)
    if fingerprint(first) != fingerprint(second):
        raise ValueError("Check inventory changed during admission; collect fresh evidence")
    if main_revision(reader) != revision:
        raise ValueError("Main advanced during admission; collect fresh evidence")
    check_product_suite(candidate(reader, number, head), second)
    record["selected"] = second
    record["status"] = "normal-ci-clear"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pr", type=int, required=True)
    parser.add_argument("--head", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    record: dict[str, Any] = {
        "schema": 1,
        "observed_at": datetime.now(UTC).isoformat(),
        "repository": REPOSITORY,
        "pr": args.pr,
        "head": args.head,
        "status": "rejected",
        "observations": [],
        "limits": "Read-only observation, not merge authorization or an atomic GitHub lock. "
        "Signatures, exact-head review, dependency and queue gates remain required. "
        "No repair or incident exception is admitted by this command.",
    }
    try:
        check(Reader(record), args.pr, args.head, record)
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        record["reason"] = str(error)
        print(f"Normal merge admission rejected: {error}", file=sys.stderr)
    # Never replace a retained observation or consume an old pass as fresh admission.
    with args.output.open("x") as stream:
        stream.write(json.dumps(record, indent=2) + "\n")
    return 0 if record["status"] == "normal-ci-clear" else 1


if __name__ == "__main__":
    raise SystemExit(main())
