"""Check PR event receipts through repeated base changes, retries and metadata edits."""

from __future__ import annotations

import hashlib
import io
import json
import zipfile

import check_group_base_changes as group
import pytest
from check_merge_readiness import check_candidate_checks
from check_preview_ci import REPOSITORY, latest_attempt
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
