"""Request fresh native checks for one verified automatic PR base change from a trusted checkout."""

from __future__ import annotations

import argparse
import fcntl
import json
import os
import subprocess
import sys
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlencode

from check_merge_readiness import Reader, candidate, main_revision, require_sha
from check_preview_ci import REPOSITORY
from check_retarget_recovery import (
    automatic_base_history,
    expected_tree,
    original_delivery,
    original_retarget,
    refreshed_merge,
    wait_for_merge,
)
from pr_run_event import (
    BASE_HISTORY,
    INFRASTRUCTURE,
    PRODUCT,
    corroborated_reopen,
    full_validation_job,
    match_return,
)

MAX_CLOCK_SKEW_SECONDS = 5


def api(*arguments: str) -> Any:  # noqa: ANN401 - callers verify the GitHub API response
    raw = subprocess.check_output(["gh", "api", *arguments], text=True, timeout=30)
    return json.loads(raw)


def persist(path: Path, record: dict[str, Any]) -> None:
    with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, delete=False) as tmp:
        json.dump(record, tmp, sort_keys=True)
        tmp.write("\n")
        tmp.flush()
        os.fsync(tmp.fileno())
    Path(tmp.name).replace(path)
    directory = os.open(path.parent, os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def eligible_leaf(reader: Reader, pr: dict[str, Any]) -> None:
    if pr["head"]["repo"]["full_name"] != REPOSITORY:
        raise ValueError("Only a branch of the protected repository can be refreshed")
    children = reader.pages(
        "pulls?" + urlencode({"state": "open", "base": pr["head"]["ref"]}), None
    )
    if children:
        raise ValueError("Closing this PR could change an open child's base")
    query = """
    query($number:Int!) { repository(owner:"codetakt",name:"aegaeon") {
      pullRequest(number:$number) { headRefOid isInMergeQueue } } }
    """
    value = api("graphql", "-f", "query=" + query, "-F", f"number={pr['number']}")
    live = value["data"]["repository"]["pullRequest"]
    if live != {"headRefOid": pr["head"]["sha"], "isInMergeQueue": False}:
        raise ValueError("The candidate changed head or entered the merge queue")


def native_deliveries_since(reader: Reader, head: str, start: str) -> list[dict[str, Any]]:
    query = urlencode({"event": "pull_request", "head_sha": head, "created": ">=" + start})
    return [
        run
        for run in reader.pages("actions/runs?" + query, "workflow_runs")
        if run["path"] in (PRODUCT, INFRASTRUCTURE) and run["created_at"] >= start
    ]


def retarget_deliveries(reader: Reader, source: dict[str, Any]) -> list[dict[str, Any]]:
    start = min(
        reader.get(f"actions/runs/{source[k]}")["created_at"]
        for k in ("run_id", "infrastructure_run_id")
    )
    return native_deliveries_since(reader, source["head"], start)


def completed_deliveries(reader: Reader, source: dict[str, Any]) -> None:
    runs = retarget_deliveries(reader, source)
    expected = {source["run_id"], source["infrastructure_run_id"], *source.get("reopen_runs", [])}
    if {run["id"] for run in runs} != expected or any(run["status"] != "completed" for run in runs):
        raise ValueError("Another native validation exists or is still running")


def published_ref(reader: Reader, pr: dict[str, Any]) -> str:
    ref = reader.get(f"git/ref/pull/{pr['number']}/merge")
    if (ref["ref"], ref["object"]["type"]) != (f"refs/pull/{pr['number']}/merge", "commit"):
        raise ValueError("Unexpected native merge reference")
    oid: str = ref["object"]["sha"]
    require_sha(oid)
    if oid != pr["merge_commit_sha"]:
        raise ValueError("The published merge reference changed")
    return oid


def confirm_request(source: dict[str, Any], *, renew: bool) -> dict[str, Any]:
    reader = Reader({"observations": []})
    pr = candidate(reader, source["number"], source["head"])
    eligible_leaf(reader, pr)
    completed_deliveries(reader, source)
    runs = source.get("reopen_runs")
    evidence = original_retarget(
        reader,
        pr,
        source["run_id"],
        source["infrastructure_run_id"],
        (runs[0], runs[1]) if runs else None,
    )
    if any(source[k] != v for k, v in evidence.items()):
        raise ValueError("The verified retarget or reopen changed")
    oid = published_ref(reader, pr)
    fresh = refreshed_merge(reader, pr, source["base"])
    main = main_revision(reader)
    if renew:
        if runs or fresh or oid != source["original_merge"] or main != source["base"]:
            raise ValueError("Renewal requires the exact original stale ref on its original main")
    elif not fresh or (oid, main) != (source["refreshed_merge"], source["refreshed_base"]):
        raise ValueError("Fresh native validation requires the checked current main and merge ref")
    if pr["base"]["sha"] != main:
        raise ValueError("The PR no longer identifies the current main")
    return {
        "base": main,
        "published_merge": oid,
        "source": source,
        "tree": expected_tree(source["base"], main, source["head"]),
    }


def checked_state(pr: dict[str, Any], record: dict[str, Any]) -> str:
    source = record["source"]
    identity = (
        pr["number"],
        pr["head"]["sha"],
        pr["head"]["repo"]["full_name"],
        pr["base"]["ref"],
        pr["base"]["repo"]["full_name"],
        pr["draft"],
        pr["merged"],
    )
    if identity != (source["number"], source["head"], REPOSITORY, "main", REPOSITORY, False, False):
        raise ValueError("PR identity, target, source or lifecycle changed")
    state: str = pr["state"]
    if state not in {"open", "closed"}:
        raise ValueError("Unexpected PR state")
    return state


def lifecycle(reader: Reader, number: int) -> list[dict[str, Any]]:
    return sorted(
        (
            e
            for e in reader.pages(f"issues/{number}/events", None)
            if e["event"] in {"closed", "reopened"}
        ),
        key=lambda e: e["id"],
    )


def reconcile(record: dict[str, Any], route: str) -> bool:
    """Restore only a close attributable to this journal; confirm the native pair."""
    source = record["source"]
    pr = api(route)
    state = checked_state(pr, record)
    actions = [
        e
        for e in lifecycle(Reader({"observations": []}), source["number"])
        if e["id"] > record["after_event"]
    ]
    if any(e["actor"]["login"] != record["actor"] for e in actions):
        raise ValueError("Another operator changed the PR state")
    events = [e["event"] for e in actions]
    if events == ["closed", "reopened"]:
        if state != "open":
            return False
        record["reopen_node"] = actions[-1]["node_id"]
        record["finished"] = actions[-1]["created_at"]
        return True
    if events == ["closed"] and state == "closed":
        checked_state(api("--method", "PATCH", route, "-f", "state=open"), record)
    elif events not in ([], ["closed"]):
        raise ValueError("Unexpected close or reopen sequence")
    return False


def finish(path: Path, record: dict[str, Any], route: str) -> None:
    for delay in (0, 1, 2, 4, 8):
        time.sleep(delay)
        try:
            done = reconcile(record, route)
        except subprocess.SubprocessError:
            if delay == 8:
                raise
            continue
        if done:
            persist(path, record)
            return
    raise ValueError("The native close/reopen has not been confirmed; resume from the journal")


def check_before_close(record: dict[str, Any]) -> int:
    source = record["source"]
    reader = Reader({"observations": []})
    actions = lifecycle(reader, source["number"])
    pr = candidate(reader, source["number"], source["head"])
    eligible_leaf(reader, pr)
    completed_deliveries(reader, source)
    if (main_revision(reader), pr["base"]["sha"], published_ref(reader, pr)) != (
        record["base"],
        record["base"],
        record["published_merge"],
    ):
        raise ValueError("The base or native merge changed immediately before the request")
    if [e["id"] for e in lifecycle(reader, source["number"])] != [e["id"] for e in actions]:
        raise ValueError("The PR changed lifecycle during the final check")
    history = reader.timeline(BASE_HISTORY, source["number"])
    nodes = history["nodes"]
    base = automatic_base_history(history, after_reopen="reopen" in source)[-1]
    if base["id"] != source["transition"] or (
        "reopen" in source and nodes[-1]["id"] != source["reopen"]
    ):
        raise ValueError("The verified base change or reopen was superseded")
    # REST supplies the numeric journal marker; both views must identify the same reopen.
    reopens = [node["id"] for node in nodes if node["__typename"] == "ReopenedEvent"]
    last_action = (actions[-1]["event"], actions[-1]["node_id"]) if actions else None
    if last_action != (("reopened", reopens[-1]) if reopens else None):
        raise ValueError("The PR lifecycle and base timeline disagree")
    return actions[-1]["id"] if actions else 0


def request_once(path: Path, record: dict[str, Any]) -> dict[str, Any]:
    source = record["source"]
    route = f"repos/{REPOSITORY}/pulls/{source['number']}"
    if path.exists():
        prior: dict[str, Any] = json.loads(path.read_bytes())
        if (
            any(
                prior["source"][k] != source[k]
                for k in ("number", "head", "run_id", "infrastructure_run_id")
            )
            or prior["actor"] != record["actor"]
            or prior["source"].get("reopen_runs") != source.get("reopen_runs")
        ):
            raise ValueError("Existing recovery record belongs to another candidate or operator")
        if "finished" not in prior:
            finish(path, prior, route)
        elif "result" not in prior:
            # Older journals timestamped local confirmation, which could follow a restart.
            events = lifecycle(Reader({"observations": []}), source["number"])
            if not events or (events[-1]["event"], events[-1]["node_id"]) != (
                "reopened",
                prior["reopen_node"],
            ):
                raise ValueError("The recovery reopen was superseded")
            prior["finished"] = events[-1]["created_at"]
        return prior
    record["after_event"] = check_before_close(record)
    record["started"] = datetime.now(UTC).isoformat()
    persist(path, record)
    try:
        closed = api("--method", "PATCH", route, "-f", "state=closed")
        if checked_state(closed, record) != "closed":
            raise ValueError("GitHub did not close the verified candidate")
    finally:
        finish(path, record, route)
    return record


def state_directory(path: Path) -> None:
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    st = path.stat()
    if path.is_symlink() or not path.is_dir() or st.st_uid != os.geteuid() or st.st_mode & 0o077:
        raise ValueError("The journal directory must be private to the operator")


def completed_pair(rows: list[dict[str, Any]]) -> tuple[int, int] | None:
    by_path = {r["path"]: r for r in rows}
    if len(by_path) != len(rows):
        raise ValueError("Multiple deliveries of a native workflow require investigation")
    if len(rows) != 2 or any(r["status"] != "completed" for r in rows):
        return None
    return by_path[PRODUCT]["id"], by_path[INFRASTRUCTURE]["id"]


def discover_original_pair(reader: Reader, number: int, head: str) -> tuple[int, int] | None:
    candidate(reader, number, head)
    history = automatic_base_history(reader.timeline(BASE_HISTORY, number), after_reopen=False)
    return completed_pair(native_deliveries_since(reader, head, history[-1]["createdAt"]))


def new_deliveries(record: dict[str, Any]) -> tuple[int, int] | None:
    source = record["source"]
    reader = Reader({"observations": []})
    known = {source["run_id"], source["infrastructure_run_id"], *source.get("reopen_runs", [])}
    return completed_pair([r for r in retarget_deliveries(reader, source) if r["id"] not in known])


def verify_reopen_delivery(
    reader: Reader,
    pr: dict[str, Any],
    record: dict[str, Any],
    runs: tuple[int, int],
    event: dict[str, Any],
) -> None:
    history = reader.timeline(BASE_HISTORY, pr["number"])
    nodes = history["nodes"]
    if (
        history["pageInfo"]["hasPreviousPage"]
        or not nodes
        or (nodes[-1]["__typename"], nodes[-1]["id"]) != ("ReopenedEvent", record["reopen_node"])
    ):
        raise ValueError("The recovery reopen was superseded")
    if match_return(event, nodes) == record["reopen_node"]:
        return
    for r in runs:
        activity = corroborated_reopen(reader, reader.get(f"actions/runs/{r}"), pr, event, nodes)
        if not activity or activity[0] != record["reopen_node"]:
            raise ValueError("The new native workflows point to a different reopen")


def validation_result(record: dict[str, Any], runs: tuple[int, int]) -> dict[str, Any]:
    source = record["source"]
    reader = Reader({"observations": []})
    pr = candidate(reader, source["number"], source["head"])
    if pr["base"]["sha"] != record["base"]:
        raise ValueError("The live PR base changed since the confirmed reopen")
    events = [
        original_delivery(reader, pr, runs[0], PRODUCT, "required"),
        original_delivery(reader, pr, runs[1], INFRASTRUCTURE, "infrastructure"),
    ]
    first, second = events
    fields = (
        "event_sha256",
        "test_sha",
        "base_sha",
        "sender",
        "action",
        "change_keys",
        "previous_base",
        "base",
    )
    if any(first[k] != second[k] for k in fields) or (
        first["sender"],
        first["action"],
        first["change_keys"],
        first["previous_base"],
        first["base"],
    ) != (record["actor"], "reopened", [], None, "main"):
        raise ValueError("The new workflows did not receive the same reopened event")
    verify_reopen_delivery(reader, pr, record, runs, first)
    tested = first["test_sha"]
    commit = reader.get(f"git/commits/{tested}")
    parents = [p["sha"] for p in commit["parents"]]
    if len(parents) != 2 or parents[1] != source["head"] or commit["sha"] != tested:
        raise ValueError("The new workflow source changed")
    if parents[0] != first["base_sha"]:
        if tested != source["original_merge"] or first["base_sha"] != source["base"]:
            raise ValueError("The new workflow used an unexpected stale merge")
        return {"stale": True, "runs": runs}
    if first["base_sha"] != record["base"] or commit["tree"]["sha"] != record["tree"]:
        raise ValueError("The new workflow used another base or tree")
    jobs = [full_validation_job(reader, reader.get(f"actions/runs/{r}"), pr) for r in runs]
    return {"stale": False, "runs": runs, "jobs": jobs, "merge": tested, "tree": record["tree"]}


def await_results(record: dict[str, Any]) -> dict[str, Any]:
    reopened = datetime.fromisoformat(record["finished"])
    if reopened.tzinfo is None:
        raise ValueError("Invalid confirmed reopen time in the journal")
    age = (datetime.now(UTC) - reopened).total_seconds()
    if age < -MAX_CLOCK_SKEW_SECONDS:
        raise ValueError("Invalid confirmed reopen time in the journal")
    deadline = time.monotonic() + 2 * 60 * 60 - max(0, age)
    while time.monotonic() < deadline:
        runs = new_deliveries(record)
        if runs:
            result = validation_result(record, runs)
            if time.monotonic() < deadline:
                return result
            break
        remaining = deadline - time.monotonic()
        if remaining > 0:
            time.sleep(min(30, remaining))
    raise ValueError("Both native workflows must complete before recovery can continue")


def request_stage(
    args: argparse.Namespace, path: Path, actor: str, first: dict[str, Any] | None
) -> dict[str, Any]:
    original = (args.product_run, args.infrastructure_run)
    identity: dict[str, Any] = {
        "number": args.pr,
        "head": args.head,
        "run_id": original[0],
        "infrastructure_run_id": original[1],
    }
    prior = None
    if first:
        runs = first["result"]["runs"]
        prior = (runs[0], runs[1])
        identity["reopen_runs"] = list(prior)
    if path.exists():
        return request_once(path, {"source": identity, "actor": actor})
    source = wait_for_merge(
        args.pr, args.head, original, 1200 if args.renew_stalled_ref else 0, reopen=prior
    )
    if first and source["reopen"] != first["reopen_node"]:
        raise ValueError("The stale native validation came from another operator request")
    renew = source["refreshed_merge"] is None
    if renew and (not args.renew_stalled_ref or prior):
        raise ValueError("The published ref is not ready for a fresh native run")
    record = confirm_request(source, renew=renew)
    record.update(actor=actor, purpose="renew" if renew else "validate")
    return request_once(path, record)


def recovery_arguments() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pr", type=int, required=True)
    parser.add_argument("--head", required=True)
    parser.add_argument("--product-run", type=int)
    parser.add_argument("--infrastructure-run", type=int)
    parser.add_argument("--discover-original-runs", action="store_true")
    parser.add_argument("--state-directory", type=Path, required=True)
    parser.add_argument("--renew-stalled-ref", action="store_true")
    args = parser.parse_args()
    require_sha(args.head)
    if args.discover_original_runs and (
        args.product_run is not None or args.infrastructure_run is not None
    ):
        parser.error("supply either --discover-original-runs or both explicit run IDs")
    if not args.discover_original_runs and (
        args.product_run is None or args.infrastructure_run is None
    ):
        parser.error("supply both original run IDs or --discover-original-runs")
    return args


def main() -> int:
    args = recovery_arguments()
    if args.discover_original_runs:
        pair = discover_original_pair(Reader({"observations": []}), args.pr, args.head)
        if pair is None:
            print("The two original native attempts have not both completed", file=sys.stderr)
            return 1
        args.product_run, args.infrastructure_run = pair
        print(
            f"--product-run {pair[0]} --infrastructure-run {pair[1]}", file=sys.stderr, flush=True
        )
    state_directory(args.state_directory)
    prefix = f"{args.pr}-{args.head}-{args.product_run}-{args.infrastructure_run}"
    actor = api("user")["login"]
    first = None
    with (args.state_directory / (prefix + ".lock")).open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        for stage in ("initial", "followup"):
            path = args.state_directory / f"{prefix}-{stage}.json"
            record = request_stage(args, path, actor, first)
            if "result" not in record:
                record["result"] = await_results(record)
                persist(path, record)
            elif not record["result"]["stale"]:
                product, infrastructure = record["result"]["runs"]
                record["result"] = validation_result(record, (product, infrastructure))
                if record["result"]["stale"]:
                    raise ValueError("The recorded successful pair now identifies a stale merge")
            if not record["result"]["stale"]:
                print(json.dumps(record, sort_keys=True))
                return 0
            first = record
    raise ValueError("Two native reopen deliveries retained the stale merge; review their journals")


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (KeyError, TypeError, ValueError, OSError, subprocess.SubprocessError) as error:
        print(error, file=sys.stderr)
        sys.exit(2)
