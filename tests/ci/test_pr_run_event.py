"""Check PR event receipts through repeated base changes, retries and metadata edits."""

from __future__ import annotations

import hashlib
import io
import json
import shutil
import subprocess
import zipfile
from datetime import UTC, datetime, timedelta

import check_group_base_changes as group
import check_retarget_recovery as recovery
import pytest
import request_retarget_validation as actuator
from check_merge_readiness import check_candidate_checks
from check_preview_ci import REPOSITORY, latest_attempt
from check_retarget_recovery import original_retarget
from pr_run_event import (
    INFRASTRUCTURE,
    PRODUCT,
    check_return,
    classify_workflows,
    match_return,
    original_event,
    original_return_source,
    product_plan,
    read_member,
    recovered_classifier_checks,
)

BASE, HEAD, MERGE, TREE = (c * 40 for c in "abcd")
EVENT_DIGEST = "f" * 64
BASE_EVENTS = ["BaseRefChangedEvent", "AutomaticBaseChangeSucceededEvent"]
PR = {
    "number": 21,
    "head": {"sha": HEAD, "ref": "topic", "repo": {"full_name": REPOSITORY}},
    "base": {"ref": "main"},
}
SOURCE = "2026-11-27T03:47:24Z"
RETURN_RUNS = "actions/runs?event=pull_request&branch=topic&created=%3E%3D2026-11-27T03%3A47%3A24Z"
RETURN = {
    "__typename": "BaseRefChangedEvent",
    "createdAt": SOURCE,
    "id": "return",
    "previousRefName": "parent",
    "currentRefName": "main",
    "actor": {"login": "owner"},
}


def run(path, number, attempt=1):
    return {
        "id": number,
        "run_attempt": attempt,
        "pull_requests": [{"number": 21}],
        "repository": {"id": 1, "full_name": REPOSITORY},
        "head_repository": {"id": 1, "full_name": REPOSITORY},
        "head_sha": HEAD,
        "path": path,
        "event": "pull_request",
        "check_suite_id": number + 100,
        "conclusion": "success",
        "status": "completed",
    }


def receipt(r, job):
    return {
        "version": 1,
        "repository": REPOSITORY,
        "workflow_ref": f"{REPOSITORY}/{r['path']}@refs/pull/21/merge",
        "run_id": r["id"],
        "run_attempt": r["run_attempt"],
        "job": job,
        "number": 21,
        "head": r["head_sha"],
        "base": "main",
        "merged": False,
        "base_sha": BASE,
        "test_sha": MERGE,
        "event_sha256": EVENT_DIGEST,
        "updated_at": SOURCE,
        "sender": "owner",
        "previous_base": "parent",
        "change_keys": ["base"],
        "action": "edited",
    }


def plan(r):
    return {
        "version": 1,
        "admission": "protected-v2-conservative-full",
        "component_plan_sha256": hashlib.sha256(b"plan").hexdigest(),
        "input_union_sha256": hashlib.sha256(b"union").hexdigest(),
        "base": BASE,
        "event": "pull_request",
        "source_head": HEAD,
        "event_base": BASE,
        "test_sha": MERGE,
        "test_tree": TREE,
        "producer": {
            "repository": REPOSITORY,
            "job": "plan",
            "run_id": str(r["id"]),
            "run_attempt": 1,
            "event_payload_sha256": EVENT_DIGEST,
        },
    }


class Reader:
    def __init__(self):
        self.listings = {}
        self.archives = {}
        self.checks = {}
        self.history = [RETURN]
        self.commit = {
            "sha": MERGE,
            "tree": {"sha": TREE},
            "parents": [{"sha": BASE}, {"sha": HEAD}],
        }

    def store(self, r, name, member, value):
        out = io.BytesIO()
        with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_DEFLATED) as z:
            z.writestr(member, json.dumps(value))
            if name == "pr-ci-plan":
                z.writestr("ci-plan.json", b"plan")
                z.writestr("ci-input-union.json", b"union")
        blob = out.getvalue()
        aid = len(self.archives) + 1
        self.archives[aid] = blob
        record = {
            "id": aid,
            "name": name,
            "expired": False,
            "size_in_bytes": len(blob),
            "digest": "sha256:" + hashlib.sha256(blob).hexdigest(),
            "workflow_run": {
                "id": r["id"],
                "head_sha": r["head_sha"],
                "repository_id": 1,
                "head_repository_id": 1,
            },
        }
        self.listings[f"actions/runs/{r['id']}/artifacts?name={name}"] = [record]
        return record

    def successful_job(self, r, name):
        job_id = 10 * r["id"]
        job = {
            "id": job_id,
            "name": name,
            "head_sha": r["head_sha"],
            "run_id": r["id"],
            "run_attempt": r["run_attempt"],
            "conclusion": "success",
            "status": "completed",
        }
        self.listings[f"actions/runs/{r['id']}/attempts/{r['run_attempt']}/jobs"] = [job]
        self.checks[f"check-runs/{job_id}"] = {
            **job,
            "app": {"id": 15368},
            "check_suite": {"id": r["check_suite_id"]},
        }
        return job

    def native(self, r, job, **changes):
        if job in {"required", "infrastructure"}:
            self.successful_job(
                r,
                "Required checks"
                if job == "required"
                else "OpenTofu modules and template contracts",
            )
        return self.store(
            r,
            f"native-pr-event-{job}-{r['run_attempt']}",
            "native-pr-event.json",
            receipt(r, job) | changes,
        )

    def pages(self, endpoint, key):
        return self.listings.get(endpoint, [])

    def get(self, endpoint):
        if endpoint.startswith("check-runs/"):
            return self.checks[endpoint]
        assert endpoint == f"git/commits/{MERGE}"
        return self.commit

    def archive(self, aid):
        return self.archives[aid]

    def timeline(self, query, number):
        assert number == PR["number"]
        if any(r["__typename"] == "AutomaticBaseChangeSucceededEvent" for r in self.history):
            assert "AUTOMATIC_BASE_CHANGE_SUCCEEDED_EVENT" in query
            assert "previousRefName:oldBase currentRefName:newBase" in query
        return {"nodes": self.history, "pageInfo": {"hasPreviousPage": False}}


@pytest.mark.parametrize("change_type", BASE_EVENTS)
def test_repeated_return_and_reopen_use_native_identity(change_type):
    older = RETURN | {"id": "previous", "createdAt": "2026-11-27T03:46:04Z"}
    away = RETURN | {"id": "away", "currentRefName": "parent", "previousRefName": "main"}
    reopen = RETURN | {
        "__typename": "ReopenedEvent",
        "id": "reopened",
        "createdAt": "2026-11-27T03:49:00Z",
    }
    history = [older | {"actor": None}, away, RETURN | {"__typename": change_type}, reopen]
    e = receipt(run(PRODUCT, 1), "required")
    assert match_return(e, history) == "return"
    assert match_return(e | {"updated_at": older["createdAt"]}, history) is None
    assert (
        match_return(
            e | {"updated_at": reopen["createdAt"], "action": "reopened", "previous_base": None},
            history,
        )
        == "reopened"
    )
    assert match_return(e | {"sender": "other"}, history) is None
    assert match_return(e, [RETURN | {"actor": None}]) is None
    assert match_return(e, [*history, RETURN]) is None
    with pytest.raises(ValueError, match="away from main"):
        match_return(e, [older, away])


def test_return_requires_both_workflows_and_the_same_delivery():
    a, b = run(PRODUCT, 1, 2), run(INFRASTRUCTURE, 2)
    reader = Reader()
    reader.native(a, "required")
    reader.store(a, "pr-ci-plan", "ci-transport-admission.json", plan(a))
    with pytest.raises(ValueError, match="Missing successful"):
        check_return(reader, [a, b], PR)
    reader.native(b, "infrastructure", event_sha256="e" * 64)
    with pytest.raises(ValueError, match="Missing successful"):
        check_return(reader, [a, b], PR)
    reader.native(b, "infrastructure")
    proof = check_return(reader, [a, b], PR)
    assert proof["tree"] == TREE
    assert proof["transition"] == "return"
    assert proof["required"] == {"run_id": 1, "attempt": 2, "job": 10}
    reader.commit["parents"].reverse()
    with pytest.raises(ValueError, match="merge parents"):
        check_return(reader, [a, b], PR)


def test_older_rerun_with_same_head_and_tree_cannot_supply_a_return():
    r = run(PRODUCT, 1, 3)
    reader = Reader()
    reader.history.append(RETURN | {"createdAt": "2026-11-27T03:49:00Z", "id": "later"})
    reader.native(r, "required")
    with pytest.raises(ValueError, match="Missing successful"):
        check_return(reader, [r], PR)


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("run_id", 9),
        ("run_attempt", 2),
        ("number", 20),
        ("workflow_ref", "other@refs/heads/main"),
        ("version", True),
        ("merged", 0),
        ("job", "plan"),
    ],
)
def test_receipt_rejects_wrong_identity(key, value):
    r = run(PRODUCT, 1)
    reader = Reader()
    e = receipt(r, "required") | {key: value}
    reader.store(r, "native-pr-event-required-1", "native-pr-event.json", e)
    with pytest.raises(ValueError, match="identify"):
        original_event(reader, r, PR, "required")


def test_artifact_is_immutable_bounded_and_bound_to_its_origin():
    r = run(PRODUCT, 1)
    reader = Reader()
    meta = reader.native(r, "required")
    meta["workflow_run"]["head_sha"] = BASE
    with pytest.raises(ValueError, match="another workflow"):
        original_event(reader, r, PR, "required")
    meta["workflow_run"]["head_sha"] = HEAD
    reader.archives[meta["id"]] += b"x"
    with pytest.raises(ValueError, match="immutable"):
        original_event(reader, r, PR, "required")
    reader.store(r, "test", "file.json", {"data": "x" * 20000})
    with pytest.raises(ValueError, match="bounded"):
        read_member(reader, r, "test", "file.json", 16384)


@pytest.mark.parametrize(
    "change", [{"run_attempt": 3}, {"run_id": "2"}, {"event_payload_sha256": "e" * 64}]
)
def test_copied_plan_requires_the_original_run_delivery(change):
    r = run(PRODUCT, 1, 2)
    reader = Reader()
    p = plan(r)
    p["producer"].update(change)
    reader.store(r, "pr-ci-plan", "ci-transport-admission.json", p)
    with pytest.raises(ValueError, match="another GitHub delivery"):
        product_plan(reader, r, receipt(r, "required"))


@pytest.mark.parametrize(
    ("path", "job", "name"),
    [
        (PRODUCT, "required", "PR metadata edit"),
        (INFRASTRUCTURE, "edit", "Classify infrastructure edit"),
    ],
)
def test_lightweight_runs_require_positive_native_and_job_evidence(path, job, name):
    r = run(path, 2)
    reader = Reader()
    rows = [{"name": name, "app": {"id": 15368}, "check_suite": {"id": 102}}]
    reader.native(r, job, change_keys=["body"], previous_base=None)
    marker = reader.successful_job(r, name)
    skipped = {"id": 6, "name": "Select checks", "conclusion": "skipped"}
    reader.listings["actions/runs/2/attempts/1/jobs"].append(skipped)
    assert classify_workflows(reader, [r], [], PR) == ([r], [])
    assert classify_workflows(reader, [r], rows, PR) == ([], [2])
    if path == PRODUCT:
        classifier = {**marker, "id": 7, "name": "Classify PR edit"}
        reader.listings["actions/runs/2/attempts/1/jobs"].append(classifier)
        check = {**reader.checks[f"check-runs/{marker['id']}"], **classifier}
        reader.checks["check-runs/7"] = check
        assert classify_workflows(reader, [r], rows, PR) == ([], [2])
        check["check_suite"] = {"id": 999}
        with pytest.raises(ValueError, match="matching successful"):
            classify_workflows(reader, [r], rows, PR)
        check["check_suite"] = {"id": r["check_suite_id"]}
    skipped["conclusion"] = "failure"
    with pytest.raises(ValueError, match="also reported"):
        classify_workflows(reader, [r], rows, PR)
    marker["conclusion"] = "skipped"
    with pytest.raises(ValueError, match="did not execute"):
        classify_workflows(reader, [r], rows, PR)


@pytest.fixture(
    params=[
        (PRODUCT, "required", "PR metadata edit", "required"),
        (INFRASTRUCTURE, "edit", "Classify infrastructure edit", "infrastructure"),
    ]
)
def expired_classifier(request):
    path, role, marker, full_role = request.param
    reader = Reader()
    earlier = run(path, 2) | {
        "run_started_at": "2026-11-27T04:00:00Z",
        "updated_at": "2026-11-27T04:02:00Z",
        "html_url": "previous-edit",
    }
    later = run(path, 3) | {
        "run_started_at": "2026-11-27T04:03:00Z",
        "updated_at": "2026-11-27T04:04:00Z",
        "html_url": "new-full-validation",
    }
    old = reader.native(earlier, role, change_keys=["body"], previous_base=None)
    old["expired"] = True
    reader.successful_job(earlier, marker)
    checks = [{"name": marker, "app": {"id": 15368}, "check_suite": {"id": 102}}]
    new = reader.native(later, full_role)
    reader.store(later, "pr-ci-plan", "ci-transport-admission.json", plan(later))
    return reader, earlier, later, checks, old, new


def test_expired_classifier_needs_a_later_full_validation(expired_classifier):
    reader, earlier, later, checks, _, _ = expired_classifier
    for order in ([earlier, later], [later, earlier]):
        assert classify_workflows(reader, order, checks, PR) == (order, [])
    with pytest.raises(ValueError, match="without a later full validation"):
        classify_workflows(reader, [earlier], checks, PR)
    for unrelated in (
        {"pull_requests": [{"number": 22}]},
        {"head_sha": "0" * 40},
        {"repository": {"full_name": "elsewhere/repo"}},
        {"head_repository": {"full_name": "elsewhere/repo"}},
        {"run_started_at": earlier["updated_at"]},
        {"event": "workflow_dispatch"},
        {"conclusion": "failure"},
    ):
        with pytest.raises(
            ValueError, match=r"without a later full validation|new-full-validation"
        ):
            classify_workflows(reader, [earlier, later | unrelated], checks, PR)


def test_recovery_needs_current_artifacts_and_an_executed_job(expired_classifier):
    reader, earlier, later, checks, old, new = expired_classifier
    new["expired"] = True
    with pytest.raises(ValueError, match="Expired native-pr-event"):
        classify_workflows(reader, [earlier, later], checks, PR)
    new["expired"] = False
    job = reader.listings["actions/runs/3/attempts/1/jobs"][0]
    job["conclusion"] = "skipped"
    with pytest.raises(ValueError, match="did not execute"):
        classify_workflows(reader, [earlier, later], checks, PR)
    job["conclusion"] = "success"
    if later["path"] == PRODUCT:
        archive = reader.listings["actions/runs/3/artifacts?name=pr-ci-plan"][0]
        archive["expired"] = True
        with pytest.raises(ValueError, match="Expired pr-ci-plan"):
            classify_workflows(reader, [earlier, later], checks, PR)
        archive["expired"] = False
    old["workflow_run"]["id"] = later["id"]
    with pytest.raises(ValueError, match="another workflow run"):
        classify_workflows(reader, [earlier, later], checks, PR)


@pytest.mark.parametrize(
    ("path", "marker"),
    [
        (PRODUCT, "PR metadata edit"),
        (PRODUCT, "Classify PR edit"),
        (PRODUCT, "Check scoped security exception"),
        (INFRASTRUCTURE, "Classify infrastructure edit"),
    ],
)
@pytest.mark.parametrize("conclusion", ["failure", "cancelled"])
def test_failed_classifier_requires_later_nonoverlapping_validation(path, marker, conclusion):
    failed = run(path, 2) | {
        "conclusion": conclusion,
        "run_started_at": "2026-11-27T04:00:00Z",
        "updated_at": "2026-11-27T04:02:00Z",
        "html_url": "historical-classifier",
    }
    checks = [{"name": marker, "app": {"id": 15368}, "check_suite": {"id": 102}}]
    later = run(path, 3) | {
        "run_started_at": "2026-11-27T04:03:00Z",
        "updated_at": "2026-11-27T04:04:00Z",
    }
    retained, metadata = classify_workflows(Reader(), [failed, later], checks, PR)
    assert retained == [failed, later]
    assert not metadata
    assert latest_attempt(retained) == later
    later["run_started_at"] = failed["updated_at"]
    with pytest.raises(ValueError, match="historical-classifier"):
        latest_attempt(retained)


def test_plan_digest_binds_the_two_retained_documents():
    r = run(PRODUCT, 1)
    reader = Reader()
    p = plan(r) | {"input_union_sha256": "0" * 64}
    reader.store(r, "pr-ci-plan", "ci-transport-admission.json", p)
    with pytest.raises(ValueError, match="differs from the protected plan"):
        product_plan(reader, r, receipt(r, "required"))


def test_partial_infrastructure_retry_retains_real_execution_without_reclassifying():
    r = run(INFRASTRUCTURE, 3, 2)
    checks = [
        {"app": {"id": 15368}, "name": name, "check_suite": {"id": 103}, "conclusion": "success"}
        for name in ("Classify infrastructure edit", "OpenTofu modules and template contracts")
    ]
    assert classify_workflows(Reader(), [r], checks, PR) == ([r], [])


@pytest.mark.parametrize("change_type", BASE_EVENTS)
def test_group_requires_the_same_evidence_for_a_queue_member(monkeypatch, change_type):
    reader = Reader()
    reader.history = [RETURN | {"__typename": change_type}]
    monkeypatch.setattr(group, "group_members", lambda *_: [(21, HEAD)])
    monkeypatch.setattr(group, "candidate", lambda *_: PR)
    # Current state has a return to main but no matching product run.
    with pytest.raises(ValueError, match="inventory is incomplete"):
        group.group_returns(reader, {}, MERGE)
    reader.history.clear()
    assert group.group_returns(reader, {}, MERGE) == {21: None}
    members = iter([[(21, HEAD)], [(23, BASE)]])
    monkeypatch.setattr(group, "group_members", lambda *_: next(members))
    with pytest.raises(ValueError, match="group changed"):
        group.group_returns(reader, {}, MERGE)


def test_group_reads_all_histories_again_after_observing_every_member(monkeypatch):
    reader = Reader()
    observed = []
    members = [(21, HEAD), (23, BASE)]
    page = {"pageInfo": {"hasPreviousPage": False}, "nodes": []}

    def timeline(query, number):
        observed.append(number)
        return page

    monkeypatch.setattr(group, "group_members", lambda *_: members)
    monkeypatch.setattr(group, "candidate", lambda *_: PR)
    monkeypatch.setattr(reader, "timeline", timeline)
    assert group.group_returns(reader, {}, MERGE) == {21: None, 23: None}
    assert observed == [21, 23, 21, 23]


@pytest.mark.parametrize("action", ["reopened", "synchronize"])
@pytest.mark.parametrize("restored_head", [False, True])
@pytest.mark.parametrize("receipt_role", ["edit", "infrastructure", "required"])
def test_recovery_requires_the_original_return_receipt(action, restored_head, receipt_role):
    reader = Reader()
    a, b = run(PRODUCT, 1), run(INFRASTRUCTURE, 2)
    push = {
        "action": action,
        "change_keys": [],
        "previous_base": None,
        "updated_at": "2026-11-27T03:48:01Z",
    }
    if action == "reopened":
        reader.history.append(
            {
                "__typename": "ReopenedEvent",
                "createdAt": push["updated_at"],
                "id": "reopen",
                "actor": {"login": "owner"},
            }
        )
    reader.native(a, "required", **push)
    reader.native(b, "infrastructure", **push)
    reader.store(a, "pr-ci-plan", "ci-transport-admission.json", plan(a))
    with pytest.raises(ValueError, match="source commit at the original base change"):
        check_return(reader, [a, b], PR)
    # The original run can fail after recording the return. A fresh successful
    # validation may use the same SHA again after an intervening force push.
    prior = run(PRODUCT if receipt_role == "required" else INFRASTRUCTURE, 9) | {
        "head_sha": HEAD if restored_head else "e" * 40,
        "conclusion": "failure",
    }
    reader.native(prior, receipt_role, event_sha256="1" * 64)
    retry = {**prior, "run_attempt": 2, "conclusion": "cancelled"}
    reader.listings[RETURN_RUNS] = [retry]
    proof = check_return(reader, [a, b], PR)
    assert proof["return_source"] == {
        "run_id": prior["id"],
        "attempt": 1,
        "head": prior["head_sha"],
        "event": "1" * 64,
        "transition": RETURN["id"],
    }
    assert proof["transition"] == RETURN["id"]
    assert proof["recovery"] == ("reopen" if action == "reopened" else "synchronize")
    reader.native(retry, receipt_role, event_sha256="1" * 64)
    assert check_return(reader, [a, b], PR)["return_source"]["attempt"] == 2
    reader.native(retry, receipt_role, run_attempt=1)
    with pytest.raises(ValueError, match="selected candidate and attempt"):
        check_return(reader, [a, b], PR)
    reader.native(retry, receipt_role, previous_base="wrong")
    with pytest.raises(ValueError, match="source commit at the original base change"):
        check_return(reader, [a, b], PR)


def test_original_return_can_use_a_surviving_workflow_receipt():
    reader = Reader()
    product = run(PRODUCT, 10)
    retry = run(INFRASTRUCTURE, 9, 2) | {"conclusion": "cancelled"}
    reader.listings[RETURN_RUNS] = [product, retry]
    # A full rerun can remove every prior artifact of that workflow.
    with pytest.raises(ValueError, match="source commit at the original base change"):
        original_return_source(reader, PR, reader.history)
    reader.native(product, "required")
    assert original_return_source(reader, PR, reader.history)["run_id"] == product["id"]
    reader.native(retry, "edit")
    assert original_return_source(reader, PR, reader.history)["run_id"] == retry["id"]
    reader.native(retry, "edit", event_sha256="2" * 64)
    with pytest.raises(ValueError, match="source commit at the original base change"):
        original_return_source(reader, PR, reader.history)


@pytest.mark.parametrize("path", [PRODUCT, INFRASTRUCTURE])
@pytest.mark.parametrize(
    "mismatch", ["skipped", "other_attempt", "other_suite", "other_app", "other_check", "head"]
)
def test_return_requires_the_actual_product_and_infrastructure_jobs(path, mismatch):
    reader = Reader()
    a, b = run(PRODUCT, 1), run(INFRASTRUCTURE, 2)
    reader.native(a, "required")
    reader.native(b, "infrastructure")
    reader.store(a, "pr-ci-plan", "ci-transport-admission.json", plan(a))
    r = a if path == PRODUCT else b
    job = reader.listings[f"actions/runs/{r['id']}/attempts/1/jobs"][0]
    check = reader.checks[f"check-runs/{job['id']}"]
    if mismatch == "other_suite":
        check["check_suite"]["id"] += 1
    elif mismatch == "other_app":
        check["app"]["id"] += 1
    elif mismatch == "other_check":
        check["id"] += 1
    elif mismatch == "head":
        check["head_sha"] = BASE
    elif mismatch == "skipped":
        job["conclusion"] = "skipped"
    else:
        job["run_attempt"] += 1
    with pytest.raises(ValueError, match=r"did not execute|no matching"):
        check_return(reader, [a, b], PR)


def test_edit_away_from_main_leaves_room_for_a_later_valid_return_on_the_same_head():
    reader = Reader()
    away, a, b = run(INFRASTRUCTURE, 3), run(PRODUCT, 1), run(INFRASTRUCTURE, 2)
    reader.native(away, "edit", base="parent", previous_base="main")
    marker = reader.successful_job(away, "Classify infrastructure edit")
    checks = [reader.checks[f"check-runs/{marker['id']}"]]
    reader.listings["actions/runs/3/attempts/1/jobs"].append(
        {"id": 8, "name": "OpenTofu modules and template contracts", "conclusion": "skipped"}
    )
    reader.native(a, "required")
    reader.store(a, "pr-ci-plan", "ci-transport-admission.json", plan(a))
    retained, lightweight = classify_workflows(reader, [away, a, b], checks, PR)
    assert retained == [a, b]
    assert lightweight == [away["id"]]
    reader.native(b, "infrastructure", base="parent")
    with pytest.raises(ValueError, match="Missing successful"):
        check_return(reader, retained, PR)
    reader.native(b, "infrastructure")
    assert check_return(reader, retained, PR)["transition"] == "return"


@pytest.mark.parametrize("expired_member", ["event", "plan"])
@pytest.mark.parametrize("older_first", [False, True])
def test_expired_return_evidence_needs_an_independent_complete_pair(expired_member, older_first):
    reader = Reader()
    stale, fresh, infra = run(PRODUCT, 1), run(PRODUCT, 2), run(INFRASTRUCTURE, 3)
    event = reader.native(stale, "required")
    archived = reader.store(stale, "pr-ci-plan", "ci-transport-admission.json", plan(stale))
    old = event if expired_member == "event" else archived
    old["expired"] = True
    reader.native(infra, "infrastructure")
    with pytest.raises(ValueError, match="Missing successful"):
        check_return(reader, [stale, infra], PR)
    reader.native(fresh, "required")
    reader.store(fresh, "pr-ci-plan", "ci-transport-admission.json", plan(fresh))
    rows = [stale, fresh, infra] if older_first else [infra, fresh, stale]
    assert check_return(reader, rows, PR)["required"]["run_id"] == fresh["id"]
    old["workflow_run"]["id"] = fresh["id"]
    with pytest.raises(ValueError, match="another workflow"):
        check_return(reader, rows, PR)


@pytest.mark.parametrize(
    ("path", "marker", "role"),
    [
        (PRODUCT, "PR metadata edit", "required"),
        (PRODUCT, "Classify PR edit", "required"),
        (PRODUCT, "Check scoped security exception", "required"),
        (INFRASTRUCTURE, "Classify infrastructure edit", "infrastructure"),
    ],
)
def test_check_recovery_is_bound_to_a_later_full_job(path, marker, role):
    reader = Reader()
    failed, later = run(path, 2), run(path, 3)
    failed.update(
        conclusion="failure",
        run_started_at="2026-11-27T04:00:00Z",
        updated_at="2026-11-27T04:02:00Z",
    )
    later.update(run_started_at="2026-11-27T04:03:00Z", updated_at="2026-11-27T04:04:00Z")
    check = {
        "id": 20,
        "name": marker,
        "app": {"id": 15368},
        "head_sha": HEAD,
        "check_suite": {"id": 102},
        "started_at": failed["run_started_at"],
        "completed_at": failed["updated_at"],
        "details_url": "classifier",
        "status": "completed",
        "conclusion": "failure",
    }
    reader.native(later, role)
    reader.store(later, "pr-ci-plan", "ci-transport-admission.json", plan(later))
    checks = [check]
    with pytest.raises(ValueError, match="not clear"):
        check_candidate_checks(checks, HEAD, require_aggregate=False)

    def recover(row):
        return recovered_classifier_checks(reader, [failed, later], [later], [row], PR)

    assert recover(check) == {20: 30}
    for change in (
        {"app": {"id": 44}},
        {"check_suite": {"id": 555}},
        {"status": "in_progress"},
        {"name": "another job"},
        {"head_sha": BASE},
        {"completed_at": later["run_started_at"]},
    ):
        assert recover(check | change) == {}
    reader.native(later, role, action="edited", previous_base=None, change_keys=["body"])
    with pytest.raises(ValueError, match="full validation"):
        recover(check)
    reader.native(later, role)
    reader.checks["check-runs/30"]["conclusion"] = "skipped"
    with pytest.raises(ValueError, match="successful GitHub Actions check"):
        recover(check)


@pytest.mark.parametrize("change_type", BASE_EVENTS)
def test_reopen_recovers_after_github_runs_the_return_against_the_old_base(change_type):
    reader = Reader()
    reader.history = [RETURN | {"__typename": change_type}]
    original, infra, reopened, new_infra = (
        run(PRODUCT, 1),
        run(INFRASTRUCTURE, 2),
        run(PRODUCT, 3),
        run(INFRASTRUCTURE, 4),
    )
    reader.native(original, "required")
    reader.native(infra, "infrastructure")
    reader.store(original, "pr-ci-plan", "ci-transport-admission.json", plan(original))
    wrong = {**reader.commit, "parents": [{"sha": "0" * 40}, {"sha": HEAD}]}
    right_sha = "e" * 40
    right = {**reader.commit, "sha": right_sha}
    get = reader.get

    def get_commit(path):
        if path == f"git/commits/{MERGE}":
            return wrong
        if path == f"git/commits/{right_sha}":
            return right
        return get(path)

    reader.get = get_commit
    with pytest.raises(ValueError, match="Missing successful"):
        check_return(reader, [original, infra], PR)
    push = {
        "action": "reopened",
        "previous_base": None,
        "change_keys": [],
        "updated_at": "2026-11-27T04:10:00Z",
        "event_sha256": "5" * 64,
        "test_sha": right_sha,
    }
    reader.history.append(
        {
            "__typename": "ReopenedEvent",
            "id": "reopen",
            "createdAt": push["updated_at"],
            "actor": {"login": "owner"},
        }
    )
    reader.native(reopened, "required", **push)
    reader.native(new_infra, "infrastructure", **push)
    fresh = plan(reopened)
    fresh["test_sha"] = right_sha
    fresh["producer"]["event_payload_sha256"] = push["event_sha256"]
    reader.store(reopened, "pr-ci-plan", "ci-transport-admission.json", fresh)
    reader.listings[RETURN_RUNS] = [infra]
    for runs in ([original, infra, reopened, new_infra], [reopened, new_infra, original, infra]):
        proof = check_return(reader, runs, PR)
        assert (proof["transition"], proof["recovery"], proof["test_sha"], proof["tree"]) == (
            "return",
            "reopen",
            right_sha,
            TREE,
        )
    wrong["parents"][1] = {"sha": BASE}
    with pytest.raises(ValueError, match="merge parents"):
        check_return(reader, [reopened, new_infra, original, infra], PR)


def test_delayed_reopen_needs_one_corroborating_delivery_and_both_workflows(subtests):
    reader = Reader()
    pr = PR | {"id": 78}
    a, b = run(PRODUCT, 1), run(INFRASTRUCTURE, 2)
    updated = "2026-11-27T03:49:01Z"
    timeline = {
        "__typename": "ReopenedEvent",
        "id": "reopen",
        "createdAt": "2026-11-27T03:49:00Z",
        "actor": {"login": "owner"},
    }
    reader.history.append(timeline)
    native = {"action": "reopened", "previous_base": None, "change_keys": [], "updated_at": updated}
    reader.native(a, "required", **native)
    reader.native(b, "infrastructure", **native)
    reader.store(a, "pr-ci-plan", "ci-transport-admission.json", plan(a))
    original = run(INFRASTRUCTURE, 3) | {"conclusion": "failure"}
    reader.native(original, "infrastructure", event_sha256="1" * 64)
    reader.listings[RETURN_RUNS] = [original]
    candidate = {
        "id": pr["id"],
        "number": pr["number"],
        "head": {"ref": "topic", "sha": HEAD, "repo": {"id": 1}},
        "base": {"ref": "main", "repo": {"id": 1}},
    }
    payload = {"action": "reopened", "number": pr["number"], "pull_request": candidate}
    activity = {
        "id": "789",
        "type": "PullRequestEvent",
        "created_at": updated,
        "repo": {"id": 1, "name": REPOSITORY},
        "actor": {"login": "owner"},
        "payload": payload,
    }
    unrelated = [{"id": str(i), "type": "PushEvent"} for i in range(100)]
    reader.listings["events"] = [*unrelated, activity]
    result = check_return(reader, [a, b], pr)
    assert (result["transition"], result["recovery"], result["reopen_activity"]) == (
        "return",
        "reopen",
        "789",
    )
    for rows in (
        [],
        [activity, activity],
        [activity | {"created_at": timeline["createdAt"]}],
        [activity | {"actor": {"login": "other"}}],
        [activity | {"repo": {"id": 2, "name": REPOSITORY}}],
        [activity | {"payload": payload | {"action": "closed"}}],
        [activity | {"payload": payload | {"pull_request": candidate | {"id": 42}}}],
        [
            activity
            | {
                "payload": payload
                | {"pull_request": candidate | {"head": candidate["head"] | {"sha": BASE}}}
            }
        ],
    ):
        with subtests.test(rows=rows):
            reader.listings["events"] = rows
            with pytest.raises(ValueError, match="Missing successful"):
                check_return(reader, [a, b], pr)
    reader.listings["events"] = [activity]
    for runs in ([a], [b]):
        with subtests.test(runs=runs), pytest.raises(ValueError, match="Missing successful"):
            check_return(reader, runs, pr)
    reader.history.append(timeline | {"id": "another"})
    with pytest.raises(ValueError, match="Missing successful"):
        check_return(reader, [a, b], pr)


@pytest.fixture
def delayed_return(monkeypatch):
    reader = Reader()
    transition = RETURN | {"__typename": "AutomaticBaseChangeSucceededEvent"}
    reader.history = [transition]
    a, b = run(PRODUCT, 1), run(INFRASTRUCTURE, 2)
    updated = {"updated_at": "2026-11-27T03:47:25Z"}
    reader.native(a, "required", **updated)
    reader.native(b, "edit", **updated)
    reader.listings[RETURN_RUNS] = [b, a]
    parent_head = "e" * 40
    associated = {"id": 120, "number": 20, "merged_at": SOURCE, "merge_commit_sha": BASE}
    parent = associated | {
        "head": {"sha": parent_head, "ref": "parent", "repo": {"full_name": REPOSITORY}},
        "base": {"ref": "main", "repo": {"full_name": REPOSITORY}},
        "merged": True,
        "merged_by": {"login": "owner"},
    }
    lookup = f"commits/{BASE}/pulls"
    reader.listings[lookup] = [associated]
    get = reader.get
    monkeypatch.setattr(reader, "get", lambda path: parent if path == "pulls/20" else get(path))
    reader.commit["parents"] = [{"sha": parent_head}, {"sha": HEAD}]
    return reader, a, b, associated, parent


def test_recovery_requires_the_latest_automatic_return_and_only_stale_parent_failures(
    delayed_return, monkeypatch, subtests
):
    reader, product, infra, _, parent = delayed_return
    failed_runs = {
        f"actions/runs/{r['id']}": r | {"conclusion": "failure"} for r in (product, infra)
    }
    get = reader.get
    monkeypatch.setattr(
        reader, "get", lambda path: failed_runs[path] if path in failed_runs else get(path)
    )
    reader.native(infra, "infrastructure", updated_at="2026-11-27T03:47:25Z")

    def job(name, *steps):
        return {
            "name": name,
            "status": "completed",
            "conclusion": "failure",
            "steps": [{"name": step, "conclusion": "failure"} for step in steps],
        }

    prod_endpoint = "actions/runs/1/attempts/1/jobs"
    infra_endpoint = "actions/runs/2/attempts/1/jobs"
    aggregate = job("Required checks", "Require a validated protected base")
    select = "Validate event, signatures and protected base policy"
    check = "Check the PR merge parents before infrastructure validation"
    infra_name = "OpenTofu modules and template contracts"
    for plan_steps, infra_steps in (
        ([select], [check]),
        ([select, "Preserve validation evidence"], [check, "Preserve infrastructure diagnostics"]),
    ):
        reader.listings[prod_endpoint] = [job("Select checks", *plan_steps), aggregate]
        reader.listings[infra_endpoint] = [job(infra_name, *infra_steps)]
        proof = original_retarget(reader, PR, 1, 2)
        assert (proof["base"], proof["original_merge"], proof["merged_parent"]) == (
            BASE,
            MERGE,
            parent["number"],
        )
    for endpoint, extra, message in (
        (
            prod_endpoint,
            job("core / DB Integration Tests", "Run database integration tests"),
            "outside plan selection",
        ),
        (
            prod_endpoint,
            job("Required checks", "Require a validated protected base"),
            "Duplicate failed job",
        ),
        (infra_endpoint, job("another job", "Run checks"), "outside the merge-parent check"),
        (
            infra_endpoint,
            job("elsewhere") | {"conclusion": "cancelled"},
            "did not complete normally",
        ),
    ):
        with subtests.test(endpoint=endpoint, job=extra):
            reader.listings[endpoint].append(extra)
            with pytest.raises(ValueError, match=message):
                original_retarget(reader, PR, 1, 2)
            reader.listings[endpoint].pop()
    reader.commit["parents"][0] = {"sha": BASE}
    with pytest.raises(ValueError, match="previous parent"):
        original_retarget(reader, PR, 1, 2)
    reader.history.append(RETURN | {"__typename": "ReopenedEvent", "id": "later"})
    with pytest.raises(ValueError, match="No current automatic"):
        original_retarget(reader, PR, 1, 2)


def test_recovery_requires_both_full_jobs_and_the_matching_plan_on_legacy_success(
    delayed_return, monkeypatch
):
    reader, product, infra, _, _ = delayed_return
    runs = {f"actions/runs/{r['id']}": r for r in (product, infra)}
    get = reader.get
    monkeypatch.setattr(reader, "get", lambda path: runs[path] if path in runs else get(path))
    reader.native(infra, "infrastructure", updated_at="2026-11-27T03:47:25Z")
    reader.store(product, "pr-ci-plan", "ci-transport-admission.json", plan(product))
    assert original_retarget(reader, PR, 1, 2)["original_merge"] == MERGE

    reader.listings["actions/runs/2/attempts/1/jobs"] = []
    with pytest.raises(ValueError, match="unpack"):
        original_retarget(reader, PR, 1, 2)
    reader.successful_job(infra, "OpenTofu modules and template contracts")
    product["pull_requests"] = []
    assert original_retarget(reader, PR, 1, 2)["head"] == HEAD
    product["pull_requests"] = [{"number": 99}]
    with pytest.raises(ValueError, match="Unexpected original workflow"):
        original_retarget(reader, PR, 1, 2)
    product["pull_requests"] = []

    mismatched = plan(product)
    mismatched["producer"]["event_payload_sha256"] = "1" * 64
    reader.store(product, "pr-ci-plan", "ci-transport-admission.json", mismatched)
    with pytest.raises(ValueError, match="another GitHub delivery"):
        original_retarget(reader, PR, 1, 2)


def test_recovery_after_one_stale_reopen_matches_both_attempts_and_timeline(
    delayed_return, monkeypatch, subtests
):
    reader, first_product, first_infra, _, _ = delayed_return
    second_product, second_infra = run(PRODUCT, 3), run(INFRASTRUCTURE, 4)
    runs = {
        f"actions/runs/{r['id']}": r
        for r in (first_product, first_infra, second_product, second_infra)
    }
    get = reader.get
    monkeypatch.setattr(reader, "get", lambda path: runs[path] if path in runs else get(path))
    reader.native(first_infra, "infrastructure", updated_at="2026-11-27T03:47:25Z")
    reader.store(first_product, "pr-ci-plan", "ci-transport-admission.json", plan(first_product))
    changes = {
        "action": "reopened",
        "previous_base": None,
        "change_keys": [],
        "updated_at": "2026-11-27T03:50:00Z",
        "event_sha256": "8" * 64,
    }
    recorded = plan(second_product)
    recorded["producer"]["event_payload_sha256"] = changes["event_sha256"]
    reader.native(second_product, "required", **changes)
    reader.store(second_product, "pr-ci-plan", "ci-transport-admission.json", recorded)
    reader.native(second_infra, "infrastructure", **changes)
    reopen = {
        "__typename": "ReopenedEvent",
        "createdAt": changes["updated_at"],
        "id": "renewal",
        "actor": {"login": "owner"},
    }
    reader.history.append(reopen)
    proof = original_retarget(reader, PR, 1, 2, (3, 4))
    assert (proof["reopen"], proof["reopen_runs"], proof["reopen_event"]) == (
        "renewal",
        [3, 4],
        "8" * 64,
    )
    assert (proof["transition"], proof["original_merge"]) == (RETURN["id"], MERGE)
    for override in (
        {"event_sha256": "7" * 64},
        {"test_sha": TREE},
        {"base_sha": TREE},
        {"base": "other"},
        {"action": "edited"},
        {"sender": "different"},
    ):
        with subtests.test(override=override):
            reader.native(second_infra, "infrastructure", **(changes | override))
            reason = "full validation on main" if "base" in override else "reopen"
            with pytest.raises(ValueError, match=reason):
                original_retarget(reader, PR, 1, 2, (3, 4))
    reader.native(second_infra, "infrastructure", **changes)
    reader.history.append(reopen | {"id": "another"})
    with pytest.raises(ValueError, match="No current automatic"):
        original_retarget(reader, PR, 1, 2, (3, 4))


def test_delayed_automatic_return_recovers_only_the_original_source(delayed_return, monkeypatch):
    reader, a, b, _, parent = delayed_return
    parent_head = parent["head"]["sha"]
    for first in (parent_head, BASE):
        reader.commit["parents"] = [{"sha": first}, {"sha": HEAD}]
        proof = original_return_source(reader, PR, reader.history)
        assert (proof["head"], proof["event"], proof["transition"]) == (
            HEAD,
            EVENT_DIGEST,
            "return",
        )
        assert (proof["run_id"], proof["infrastructure_run_id"], proof["merged_parent"]) == (
            1,
            2,
            20,
        )
    reader.commit["parents"] = [{"sha": parent_head}, {"sha": HEAD}]
    reader.native(b, "infrastructure", updated_at="2026-11-27T03:47:25Z")
    reader.store(a, "pr-ci-plan", "ci-transport-admission.json", plan(a))
    with pytest.raises(ValueError, match="Missing successful"):
        check_return(reader, [a, b], PR)

    new_product, new_infra = run(PRODUCT, 3), run(INFRASTRUCTURE, 4)
    fresh_sha = "9" * 40
    fresh = {
        "test_sha": fresh_sha,
        "action": "synchronize",
        "previous_base": None,
        "updated_at": "2026-11-27T03:50:00Z",
        "change_keys": [],
        "event_sha256": "8" * 64,
    }
    reader.native(new_product, "required", **fresh)
    reader.native(new_infra, "infrastructure", **fresh)
    protected = plan(new_product) | {"test_sha": fresh_sha}
    protected["producer"]["event_payload_sha256"] = fresh["event_sha256"]
    reader.store(new_product, "pr-ci-plan", "ci-transport-admission.json", protected)
    original_get = reader.get
    correct = reader.commit | {"sha": fresh_sha, "parents": [{"sha": BASE}, {"sha": HEAD}]}
    monkeypatch.setattr(
        reader,
        "get",
        lambda path: correct if path == f"git/commits/{fresh_sha}" else original_get(path),
    )
    proof = check_return(reader, [a, b, new_product, new_infra], PR)
    assert (proof["recovery"], proof["test_sha"], proof["return_source"]["merged_parent"]) == (
        "synchronize",
        fresh_sha,
        20,
    )


def test_delayed_return_needs_both_workflows_and_the_matching_parent(
    delayed_return, monkeypatch, subtests
):
    reader, a, b, associated, parent = delayed_return
    lookup = f"commits/{BASE}/pulls"
    for rows in ([a], [b], [a, a, b]):
        with subtests.test(runs=rows), monkeypatch.context() as m:
            m.setitem(reader.listings, RETURN_RUNS, rows)
            with pytest.raises(ValueError, match=r"identify the source|Multiple original"):
                original_return_source(reader, PR, reader.history)
    for rows in ([], [associated, associated], [associated | {"number": PR["number"]}]):
        with subtests.test(associated=rows), monkeypatch.context() as m:
            m.setitem(reader.listings, lookup, rows)
            with pytest.raises(ValueError, match="merged parent"):
                original_return_source(reader, PR, reader.history)
    for field, value in (
        ("head", parent["head"] | {"ref": "another-parent"}),
        ("base", parent["base"] | {"repo": {"full_name": "elsewhere/repo"}}),
        ("merged_at", "2026-11-27T03:47:25Z"),
        ("merged_by", {"login": "other"}),
        ("merge_commit_sha", HEAD),
    ):
        with subtests.test(field=field), monkeypatch.context() as m:
            m.setitem(parent, field, value)
            with pytest.raises(ValueError, match="Merged parent"):
                original_return_source(reader, PR, reader.history)
    for parents in (
        [{"sha": HEAD}],
        [{"sha": HEAD}, {"sha": HEAD}],
        [{"sha": BASE}, {"sha": BASE}],
    ):
        with subtests.test(parents=parents), monkeypatch.context() as m:
            m.setitem(reader.commit, "parents", parents)
            with pytest.raises(ValueError, match="Original preview"):
                original_return_source(reader, PR, reader.history)


def test_delayed_return_rejects_ambiguous_history_and_receipts(delayed_return, subtests):
    reader, a, _, _, _ = delayed_return
    (transition,) = reader.history
    updated = {"updated_at": "2026-11-27T03:47:25Z"}
    for history in (
        [RETURN],
        [transition | {"actor": {"login": "other"}}],
        [
            transition,
            {
                "__typename": "ReopenedEvent",
                "createdAt": updated["updated_at"],
                "actor": {"login": "owner"},
                "id": "reopen",
            },
        ],
    ):
        with subtests.test(history=history), pytest.raises(ValueError, match="identify the source"):
            original_return_source(reader, PR, history)
    for mismatch in (
        {"base_sha": HEAD},
        {"test_sha": HEAD},
        {"event_sha256": "0" * 64},
        {"updated_at": "2026-11-27T03:47:26Z"},
        {"change_keys": ["base", "title"]},
    ):
        with subtests.test(mismatch=mismatch):
            reader.native(a, "required", **(updated | mismatch))
            with pytest.raises(ValueError, match=r"identify the source|Conflicting receipts"):
                original_return_source(reader, PR, reader.history)


@pytest.fixture
def local_merge_graph(tmp_path):
    # Distinct files ensure that either single parent's tree is the wrong result.
    git_exe = shutil.which("git")
    assert git_exe is not None

    def git(*args):
        # The fixture supplies every argument and operates only on its temporary repository.
        return subprocess.check_output([git_exe, "-C", str(tmp_path), *args], text=True).strip()  # noqa: S603

    git("init", "-q", "-b", "main")
    git("config", "user.name", "CI fixture")
    git("config", "user.email", "ci@example.invalid")
    git("config", "commit.gpgSign", "false")
    git("commit", "--no-verify", "--allow-empty", "-qm", "base")
    common = git("rev-parse", "HEAD")
    git("checkout", "-qb", "source")
    (tmp_path / "source").touch()
    git("add", "source")
    git("commit", "--no-verify", "-qm", "source")
    head = git("rev-parse", "HEAD")
    git("checkout", "-q", "main")
    (tmp_path / "unrelated").touch()
    git("add", "unrelated")
    git("commit", "--no-verify", "-qm", "advance")
    main = git("rev-parse", "HEAD")
    tree = git("merge-tree", "--write-tree", main, head)
    merge = git("commit-tree", tree, "-p", main, "-p", head, "-m", "preview")
    git("remote", "add", "origin", str(tmp_path))
    return common, head, main, merge, tree, git("rev-parse", "main^{tree}")


def test_recovery_waits_for_published_parents_and_the_exact_git_merge(
    tmp_path, monkeypatch, local_merge_graph
):
    common, head, main, merge, tree, single_parent_tree = local_merge_graph
    monkeypatch.setattr(recovery, "ROOT", tmp_path)
    pr = {"number": 21, "head": {"sha": head}, "base": {"sha": main}, "merge_commit_sha": merge}
    ref = {"ref": "refs/pull/21/merge", "object": {"type": "commit", "sha": merge}}
    commit = {"sha": merge, "tree": {"sha": tree}, "parents": [{"sha": main}, {"sha": head}]}
    reader = {
        "git/ref/heads/main": {"ref": "refs/heads/main", "object": {"type": "commit", "sha": main}},
        "git/ref/pull/21/merge": ref,
        f"git/commits/{merge}": commit,
    }
    assert recovery.refreshed_merge(reader, pr, common) == merge
    assert recovery.refreshed_merge(reader, pr | {"merge_commit_sha": None}, common) is None
    commit["parents"][0]["sha"] = common
    assert recovery.refreshed_merge(reader, pr, common) is None
    commit["parents"] = [{"sha": head}, {"sha": main}]
    with pytest.raises(ValueError, match="source head"):
        recovery.refreshed_merge(reader, pr, common)
    commit["parents"] = [{"sha": main}, {"sha": head}]
    commit["tree"]["sha"] = single_parent_tree
    with pytest.raises(ValueError, match="merge tree differs"):
        recovery.refreshed_merge(reader, pr, common)


def test_recovery_rechecks_the_validated_base_after_it_moves(monkeypatch):
    first, second = "2" * 40, "3" * 40
    pr = PR | {"base": {"sha": first}, "merge_commit_sha": MERGE}
    second_pr = pr | {"base": {"sha": second}}
    observations = iter([pr, pr, second_pr, second_pr, second_pr])
    reader = Reader()
    reader.history = [RETURN | {"__typename": "AutomaticBaseChangeSucceededEvent"}]
    monkeypatch.setattr(recovery, "Reader", lambda record: reader)
    monkeypatch.setattr(recovery, "candidate", lambda *_: next(observations))
    monkeypatch.setattr(
        recovery, "original_retarget", lambda *_: {"base": BASE, "transition": RETURN["id"]}
    )
    checked = []

    def published_merge(reader, candidate, original):
        checked.append(candidate["base"]["sha"])
        return MERGE

    monkeypatch.setattr(recovery, "refreshed_merge", published_merge)
    monkeypatch.setattr(recovery, "main_revision", lambda _: second)
    monkeypatch.setattr(recovery.time, "sleep", lambda _: None)
    result = recovery.wait_for_merge(21, HEAD, (1, 2), 30)
    assert checked == [first, second]
    assert (result["refreshed_base"], result["refreshed_merge"]) == (second, MERGE)


def test_recovery_with_a_stale_reference_stops_at_the_deadline(monkeypatch):
    reader = Reader()
    reader.history = [RETURN | {"__typename": "AutomaticBaseChangeSucceededEvent"}]
    monkeypatch.setattr(recovery, "Reader", lambda record: reader)
    monkeypatch.setattr(recovery, "candidate", lambda *_: PR)
    monkeypatch.setattr(
        recovery, "original_retarget", lambda *_: {"base": BASE, "transition": RETURN["id"]}
    )
    monkeypatch.setattr(recovery, "refreshed_merge", lambda *_: None)
    result = recovery.wait_for_merge(21, HEAD, (1, 2), 0)
    assert result["refreshed_merge"] is None
    reader.history[0]["id"] = "another-return"
    with pytest.raises(ValueError, match="superseded"):
        recovery.wait_for_merge(21, HEAD, (1, 2), 0)


@pytest.mark.parametrize("status", [403, 404])
def test_absent_merge_ref_can_be_polled_while_permission_errors_surface(status):
    class RefReader:
        def get(self, path):
            if path == "git/ref/heads/main":
                return {"ref": "refs/heads/main", "object": {"type": "commit", "sha": BASE}}
            assert path == "git/ref/pull/21/merge"
            raise subprocess.CalledProcessError(
                1, ["gh", "api"], stderr=f"gh: request failed (HTTP {status})"
            )

    pr = PR | {"base": {"sha": BASE}, "merge_commit_sha": MERGE}
    if status == 404:
        assert recovery.refreshed_merge(RefReader(), pr, BASE) is None
    else:
        with pytest.raises(subprocess.CalledProcessError):
            recovery.refreshed_merge(RefReader(), pr, BASE)


@pytest.fixture
def recovery_journal(monkeypatch):
    pr = PR | {
        "base": {"ref": "main", "repo": {"full_name": REPOSITORY}, "sha": BASE},
        "draft": False,
        "merged": False,
        "state": "open",
    }
    events = []
    writes = []

    def api(*arguments):
        if arguments[0] == "--method":
            assert arguments[1:4] == ("PATCH", f"repos/{REPOSITORY}/pulls/21", "-f")
            new = arguments[4].split("=")[1]
            writes.append(new)
            pr["state"] = new
            events.append(
                {
                    "id": 10 + len(events),
                    "node_id": f"node-{len(events)}",
                    "created_at": SOURCE,
                    "event": "closed" if new == "closed" else "reopened",
                    "actor": {"login": "operator"},
                }
            )
        return dict(pr)

    monkeypatch.setattr(actuator, "api", api)
    monkeypatch.setattr(actuator, "lifecycle", lambda *_: list(events))
    monkeypatch.setattr(actuator, "check_before_close", lambda _: 0)
    monkeypatch.setattr(actuator.time, "sleep", lambda _: None)
    record = {
        "actor": "operator",
        "source": {"head": HEAD, "number": 21, "run_id": 1, "infrastructure_run_id": 2},
    }
    return pr, record, events, writes


def test_native_request_is_once_per_journal(tmp_path, recovery_journal):
    _, record, _, writes = recovery_journal
    path = tmp_path / "recovery.json"
    done = actuator.request_once(path, record)
    assert done["finished"] == SOURCE
    assert actuator.request_once(path, record) == done == json.loads(path.read_bytes())
    assert writes == ["closed", "open"]
    with pytest.raises(ValueError, match="another candidate"):
        actuator.request_once(path, record | {"source": record["source"] | {"number": 22}})


@pytest.mark.parametrize("superseded", [False, True])
def test_pending_journal_uses_native_time_after_late_confirmation(
    tmp_path, recovery_journal, superseded
):
    _, record, events, writes = recovery_journal
    path = tmp_path / "recovery.json"
    saved = actuator.request_once(path, record)
    # The original journal stored when the operator noticed the reopen.
    saved["finished"] = (datetime.fromisoformat(SOURCE) + timedelta(hours=3)).isoformat()
    actuator.persist(path, saved)
    if superseded:
        events.append(events[-1] | {"id": 15, "node_id": "later-reopen"})
        with pytest.raises(ValueError, match="superseded"):
            actuator.request_once(path, record)
    else:
        resumed = actuator.request_once(path, record)
        assert resumed["finished"] == SOURCE
    assert writes == ["closed", "open"]


@pytest.mark.parametrize("actor", ["operator", "another-operator"])
def test_recovery_resumes_only_its_close(tmp_path, recovery_journal, actor):
    pr, record, events, writes = recovery_journal
    path = tmp_path / "recovery.json"
    record["after_event"] = 9
    actuator.persist(path, record)
    pr["state"] = "closed"
    events.append({"id": 10, "event": "closed", "actor": {"login": actor}})
    if actor == "operator":
        assert actuator.request_once(path, record)["finished"]
        assert writes == ["open"]
    else:
        with pytest.raises(ValueError, match="Another operator"):
            actuator.request_once(path, record)
        assert writes == []


def test_uncompleted_journal_does_not_close_again_or_reopen_new_source(tmp_path, recovery_journal):
    pr, record, events, writes = recovery_journal
    path = tmp_path / "recovery.json"
    record["after_event"] = 11
    actuator.persist(path, record)
    with pytest.raises(ValueError, match="not been confirmed"):
        actuator.request_once(path, record)
    events.append({"id": 12, "event": "closed", "actor": {"login": "operator"}})
    pr.update(state="closed", head=pr["head"] | {"sha": BASE})
    with pytest.raises(ValueError, match="identity"):
        actuator.request_once(path, record)
    assert writes == []


def test_new_native_work_prevents_another_request():
    class Runs:
        def __init__(self):
            self.jobs = [
                dict(run(PRODUCT, 1), created_at="2026-12-10T01:00:03Z"),
                dict(run(INFRASTRUCTURE, 2), created_at="2026-12-10T01:00:00Z"),
            ]

        def get(self, endpoint):
            return self.jobs[int(endpoint.rsplit("/", 1)[-1]) - 1]

        def pages(self, *_):
            return self.jobs

    reader = Runs()
    source = {"head": HEAD, "run_id": 1, "infrastructure_run_id": 2}
    actuator.completed_deliveries(reader, source)
    reader.jobs[-1]["status"] = "in_progress"
    with pytest.raises(ValueError, match="still running"):
        actuator.completed_deliveries(reader, source)
    reader.jobs[-1]["status"] = "completed"
    reader.jobs.append(reader.jobs[0] | {"id": 3})
    with pytest.raises(ValueError, match="Another native validation"):
        actuator.completed_deliveries(reader, source)


@pytest.fixture
def final_lifecycle(monkeypatch):
    reader = Reader()
    actions = []
    monkeypatch.setattr(actuator, "Reader", lambda _: reader)
    monkeypatch.setattr(actuator, "lifecycle", lambda *_: list(actions))
    monkeypatch.setattr(actuator, "candidate", lambda *_: PR | {"base": {"sha": BASE}})
    monkeypatch.setattr(actuator, "eligible_leaf", lambda *_: None)
    monkeypatch.setattr(actuator, "completed_deliveries", lambda *_: None)
    monkeypatch.setattr(actuator, "main_revision", lambda _: BASE)
    monkeypatch.setattr(actuator, "published_ref", lambda *_: MERGE)
    monkeypatch.setattr(actuator, "api", lambda *_: pytest.fail("Unexpected GitHub request"))
    return reader, actions


def test_first_retarget_without_previous_reopens_has_zero_marker(final_lifecycle):
    reader, _ = final_lifecycle
    reader.history = [RETURN | {"__typename": "AutomaticBaseChangeSucceededEvent"}]
    source = {"number": 21, "head": HEAD, "transition": RETURN["id"]}
    assert (
        actuator.check_before_close({"source": source, "base": BASE, "published_merge": MERGE}) == 0
    )


@pytest.mark.parametrize("followup", [False, True])
@pytest.mark.parametrize(
    "change", ["unchanged", "both", "rest_only", "timeline_only", "closed", "new_base"]
)
def test_final_lifecycle_marker_matches_verified_transition(
    tmp_path, final_lifecycle, followup, change
):
    reader, actions = final_lifecycle
    old_reopen = RETURN | {"__typename": "ReopenedEvent", "id": "old-reopen"}
    retarget = RETURN | {"__typename": "AutomaticBaseChangeSucceededEvent"}
    reader.history = [old_reopen, retarget]
    actions.append({"event": "reopened", "node_id": "old-reopen", "id": 10})
    source = {"number": 21, "head": HEAD, "transition": retarget["id"]}
    if followup:
        source["reopen"] = "verified-reopen"
        reader.history.append(old_reopen | {"id": source["reopen"]})
        actions.append({"event": "reopened", "node_id": source["reopen"], "id": 20})
    expected_marker = actions[-1]["id"]
    if change in {"both", "timeline_only"}:
        reader.history.append(old_reopen | {"id": "concurrent-reopen"})
    if change in {"both", "rest_only", "closed"}:
        actions.append({"event": "closed", "node_id": "concurrent-close", "id": 30})
        if change != "closed":
            actions.append({"event": "reopened", "node_id": "concurrent-reopen", "id": 31})
    if change == "new_base":
        reader.history[1] = retarget | {"id": "another-base-change"}
    record = {"source": source, "base": BASE, "published_merge": MERGE}
    if change == "unchanged":
        assert actuator.check_before_close(record) == expected_marker
    else:
        path = tmp_path / "recovery.json"
        with pytest.raises(ValueError, match=r"automatic base change|superseded|disagree"):
            actuator.request_once(path, record)
        assert not path.exists()


def test_open_children_or_queue_membership_prevent_close(monkeypatch):
    class Children:
        def __init__(self):
            self.items = [{"number": 22}]

        def pages(self, *_):
            return self.items

    reader = Children()
    with pytest.raises(ValueError, match="child"):
        actuator.eligible_leaf(reader, PR)
    reader.items = []
    live = {"headRefOid": HEAD, "isInMergeQueue": False}
    monkeypatch.setattr(actuator, "api", lambda *_: {"data": {"repository": {"pullRequest": live}}})
    actuator.eligible_leaf(reader, PR)
    live["isInMergeQueue"] = True
    with pytest.raises(ValueError, match="merge queue"):
        actuator.eligible_leaf(reader, PR)


def test_recovery_directory_requires_private_access(tmp_path):
    directory = tmp_path / "state"
    actuator.state_directory(directory)
    directory.chmod(0o750)
    with pytest.raises(ValueError, match="private"):
        actuator.state_directory(directory)


@pytest.fixture
def tested_reopen(monkeypatch):
    pr = PR | {
        "base": PR["base"] | {"repo": {"full_name": REPOSITORY}, "sha": BASE},
        "state": "open",
        "draft": False,
        "merged": False,
    }
    original = "1" * 40
    record = {
        "actor": "operator",
        "reopen_node": "reopen-id",
        "base": BASE,
        "tree": TREE,
        "source": {"number": 21, "head": HEAD, "base": BASE, "original_merge": original},
    }
    events = [
        receipt(run(PRODUCT, 3), "required"),
        receipt(run(INFRASTRUCTURE, 4), "infrastructure"),
    ]
    for e in events:
        e.update(action="reopened", change_keys=[], previous_base=None, sender="operator")
    latest = {
        "id": "reopen-id",
        "__typename": "ReopenedEvent",
        "createdAt": SOURCE,
        "actor": {"login": "operator"},
    }
    timeline = {"pageInfo": {"hasPreviousPage": False}, "nodes": [RETURN, latest]}
    commit = {"sha": MERGE, "parents": [{"sha": BASE}, {"sha": HEAD}], "tree": {"sha": TREE}}

    class Registry:
        def get(self, path):
            if path == "pulls/21":
                return pr
            if path.startswith("actions/runs/"):
                return {"id": int(path.split("/")[-1])}
            assert path == "git/commits/" + events[0]["test_sha"]
            return commit

        def timeline(self, *_):
            return timeline

    monkeypatch.setattr(actuator, "Reader", lambda _: Registry())
    monkeypatch.setattr(
        actuator, "original_delivery", lambda reader, pr, number, *_: events[number - 3]
    )
    monkeypatch.setattr(actuator, "full_validation_job", lambda _reader, run, _pr: 100 + run["id"])
    return record, events, commit, timeline


def test_verified_native_pair_identifies_both_full_jobs(tested_reopen):
    record, _, _, _ = tested_reopen
    result = actuator.validation_result(record, (3, 4))
    assert result == {
        "stale": False,
        "merge": MERGE,
        "tree": TREE,
        "runs": (3, 4),
        "jobs": [103, 104],
    }


@pytest.mark.parametrize("change", ["unchanged", "head", "base", "reopen"])
def test_finished_journal_rechecks_native_pair_without_another_request(
    tested_reopen, tmp_path, monkeypatch, change, capsys
):
    record, _, _, timeline = tested_reopen
    record["source"].update(run_id=1, infrastructure_run_id=2)
    record.update(finished=SOURCE, result=actuator.validation_result(record, (3, 4)))
    journal = tmp_path / "state"
    actuator.state_directory(journal)
    path = journal / f"21-{HEAD}-1-2-initial.json"
    actuator.persist(path, record)
    saved = path.read_bytes()
    pr = actuator.Reader({}).get("pulls/21")
    if change == "head":
        pr["head"] = pr["head"] | {"sha": TREE}
    elif change == "base":
        pr["base"]["sha"] = TREE
    elif change == "reopen":
        timeline["nodes"][-1]["id"] = "later-reopen"

    def user_read(*args):
        assert args == ("user",)
        return {"login": "operator"}

    monkeypatch.setattr(actuator, "api", user_read)
    monkeypatch.setattr(
        actuator.sys,
        "argv",
        [
            "recover",
            "--pr",
            "21",
            "--head",
            HEAD,
            "--product-run",
            "1",
            "--infrastructure-run",
            "2",
            "--state-directory",
            str(journal),
        ],
    )
    if change == "unchanged":
        assert actuator.main() == 0
        assert json.loads(capsys.readouterr().out)["result"] == json.loads(saved)["result"]
    else:
        with pytest.raises(ValueError, match=r"changed head|base|superseded"):
            actuator.main()
        assert not capsys.readouterr().out
    assert path.read_bytes() == saved


@pytest.fixture
def observed_at(monkeypatch):
    now = datetime.fromisoformat(SOURCE)

    class FrozenTime(datetime):
        @classmethod
        def now(cls, tz):
            assert tz == UTC
            return now

    monkeypatch.setattr(actuator, "datetime", FrozenTime)
    return now


@pytest.mark.parametrize("age", [7175, 7200, 10800, -60])
def test_pending_journal_shares_the_original_observation_window(monkeypatch, observed_at, age):
    elapsed = [0.0]
    polls = []
    waits = []

    def sleep(seconds):
        waits.append(seconds)
        assert len(waits) == 1
        elapsed[0] += seconds

    monkeypatch.setattr(actuator.time, "monotonic", lambda: elapsed[0])
    monkeypatch.setattr(actuator.time, "sleep", sleep)
    monkeypatch.setattr(actuator, "new_deliveries", lambda _: polls.append(elapsed[0]))
    with pytest.raises(ValueError, match=r"complete|reopen time"):
        actuator.await_results({"finished": (observed_at - timedelta(seconds=age)).isoformat()})
    assert polls == ([0.0] if age == 7175 else [])
    assert waits == ([25.0] if age == 7175 else [])


@pytest.mark.parametrize("validation_seconds", [1, 3])
def test_pending_journal_accepts_only_within_remaining_time(
    monkeypatch, observed_at, validation_seconds
):
    clock = [0.0]
    record = {"finished": (observed_at - timedelta(hours=2) + timedelta(seconds=2)).isoformat()}
    monkeypatch.setattr(actuator.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(actuator, "new_deliveries", lambda _: (3, 4))

    def validate(saved, runs):
        assert saved is record
        assert runs == (3, 4)
        clock[0] += validation_seconds
        return {"runs": runs}

    monkeypatch.setattr(actuator, "validation_result", validate)
    if validation_seconds == 1:
        assert actuator.await_results(record) == {"runs": (3, 4)}
    else:
        with pytest.raises(ValueError, match="complete"):
            actuator.await_results(record)


@pytest.mark.parametrize("lead", [0.25, 1, 5])
def test_small_github_clock_lead_does_not_extend_the_observation_window(
    monkeypatch, observed_at, lead
):
    record = {"finished": (observed_at + timedelta(seconds=lead)).isoformat()}
    elapsed = [0.0]
    monkeypatch.setattr(actuator.time, "monotonic", lambda: elapsed[0])
    monkeypatch.setattr(actuator, "new_deliveries", lambda _: (3, 4))

    def validate(*_):
        elapsed[0] += 7200
        return {"runs": (3, 4)}

    monkeypatch.setattr(actuator, "validation_result", validate)
    with pytest.raises(ValueError, match="must complete"):
        actuator.await_results(record)
    assert elapsed == [7200]


def test_only_the_original_stale_commit_can_trigger_followup(tested_reopen):
    record, events, commit, _ = tested_reopen
    commit["parents"][0]["sha"] = "2" * 40
    with pytest.raises(ValueError, match="unexpected stale merge"):
        actuator.validation_result(record, (3, 4))
    commit["sha"] = record["source"]["original_merge"]
    for e in events:
        e["test_sha"] = commit["sha"]
    assert actuator.validation_result(record, (3, 4)) == {"stale": True, "runs": (3, 4)}


@pytest.mark.parametrize(
    "fault", ["event", "sender", "source", "base", "tree", "superseded", "truncated"]
)
def test_inconsistent_native_results_cannot_establish_recovery(tested_reopen, fault):
    record, events, commit, timeline = tested_reopen
    if fault == "event":
        events[1]["event_sha256"] = "1" * 64
    elif fault == "sender":
        for e in events:
            e["sender"] = "another-operator"
    elif fault == "source":
        commit["parents"][1]["sha"] = BASE
    elif fault == "base":
        record["base"] = "0" * 40
    elif fault == "tree":
        commit["tree"]["sha"] = HEAD
    elif fault == "superseded":
        timeline["nodes"][-1]["id"] = "another"
    else:
        timeline["pageInfo"]["hasPreviousPage"] = True
    with pytest.raises(
        ValueError,
        match=r"reopened event|source changed|another base or tree|base changed|superseded",
    ):
        actuator.validation_result(record, (3, 4))


@pytest.mark.parametrize("states", [("fresh",), ("stale", "fresh"), ("stale", "stale")])
@pytest.mark.parametrize("discover", [False, True])
def test_trusted_supervisor_finishes_or_stops_after_two_requests(
    tmp_path, monkeypatch, states, discover
):
    if discover:
        run_arguments = ["--discover-original-runs"]
        monkeypatch.setattr(actuator, "discover_original_pair", lambda *_: (1, 2))
    else:
        run_arguments = ["--product-run", "1", "--infrastructure-run", "2"]
    monkeypatch.setattr(
        actuator.sys,
        "argv",
        [
            "request_retarget_validation.py",
            "--pr",
            "21",
            "--head",
            HEAD,
            *run_arguments,
            "--state-directory",
            str(tmp_path / "state"),
        ],
    )
    monkeypatch.setattr(actuator, "api", lambda *_: {"login": "operator"})
    calls = []

    def stage(args, path, actor, first):
        assert actor == "operator"
        assert (args.product_run, args.infrastructure_run) == (1, 2)
        assert (first is None) == (len(calls) == 0)
        calls.append(path.name)
        return {"stage": len(calls) - 1}

    monkeypatch.setattr(actuator, "request_stage", stage)
    monkeypatch.setattr(
        actuator, "await_results", lambda rec: {"stale": states[rec["stage"]] == "stale"}
    )
    if states[-1] == "fresh":
        assert actuator.main() == 0
    else:
        with pytest.raises(ValueError, match="Two native reopen"):
            actuator.main()
    assert len(set(calls)) == len(states)


def test_delivery_discovery_waits_for_both_jobs_and_rejects_ambiguity(monkeypatch):
    rows = [run(PRODUCT, 1), run(INFRASTRUCTURE, 2)]
    source = {"run_id": 1, "infrastructure_run_id": 2, "head": HEAD}
    monkeypatch.setattr(actuator, "retarget_deliveries", lambda *_: rows)
    assert actuator.new_deliveries({"source": source}) is None
    rows.extend([run(PRODUCT, 3), run(INFRASTRUCTURE, 4)])
    rows[-1]["status"] = "in_progress"
    assert actuator.new_deliveries({"source": source}) is None
    rows[-1]["status"] = "completed"
    assert actuator.new_deliveries({"source": source}) == (3, 4)
    rows.append(run(PRODUCT, 5))
    with pytest.raises(ValueError, match="Multiple deliveries"):
        actuator.new_deliveries({"source": source})


def test_original_pair_discovery_uses_the_current_automatic_return(monkeypatch):
    reader = Reader()
    reader.history = [RETURN | {"__typename": "AutomaticBaseChangeSucceededEvent"}]
    pr = PR | {
        "base": PR["base"] | {"repo": {"full_name": REPOSITORY}},
        "state": "open",
        "merged": False,
        "draft": False,
    }
    monkeypatch.setattr(reader, "get", {"pulls/21": pr}.__getitem__)
    endpoint = (
        f"actions/runs?event=pull_request&head_sha={HEAD}&created=%3E%3D2026-11-27T03%3A47%3A24Z"
    )
    product = run(PRODUCT, 11) | {"created_at": SOURCE}
    infra = run(INFRASTRUCTURE, 12) | {"created_at": SOURCE}
    rows = [infra, product | {"id": 8, "created_at": "2026-11-27T03:47:23Z"}]
    reader.listings[endpoint] = rows
    assert actuator.discover_original_pair(reader, 21, HEAD) is None
    rows.append(product | {"status": "in_progress"})
    assert actuator.discover_original_pair(reader, 21, HEAD) is None
    rows[-1] = product
    rows.append(product | {"id": 13, "path": ".github/workflows/pr-title.yml"})
    assert actuator.discover_original_pair(reader, 21, HEAD) == (11, 12)
    rows.append(product | {"id": 14})
    with pytest.raises(ValueError, match="Multiple deliveries"):
        actuator.discover_original_pair(reader, 21, HEAD)
    reader.history.append(RETURN | {"__typename": "ReopenedEvent"})
    with pytest.raises(ValueError, match="No current automatic"):
        actuator.discover_original_pair(reader, 21, HEAD)
    with pytest.raises(ValueError, match="changed head"):
        actuator.discover_original_pair(reader, 21, TREE)


def test_pending_original_pair_does_not_create_a_journal_or_request_a_reopen(tmp_path, monkeypatch):
    journal = tmp_path / "state"
    monkeypatch.setattr(
        actuator.sys,
        "argv",
        [
            "request_retarget_validation.py",
            "--pr",
            "21",
            "--head",
            HEAD,
            "--discover-original-runs",
            "--state-directory",
            str(journal),
        ],
    )
    monkeypatch.setattr(actuator, "discover_original_pair", lambda *_: None)
    monkeypatch.setattr(actuator, "api", lambda *_: pytest.fail("unexpected GitHub request"))
    assert actuator.main() == 1
    assert not journal.exists()
