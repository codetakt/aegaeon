"""Normal admission refuses known failures, incomplete observations and source races."""

from __future__ import annotations

import json
import subprocess
import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import patch

import pytest
import yaml
from check_merge_readiness import (
    MAIN_WORKFLOWS,
    MAX_PAGES,
    REPOSITORY,
    Reader,
    candidate,
    check,
    check_candidate_checks,
    check_candidate_runs,
    check_main_runs,
    check_product_suite,
    check_statuses,
    main,
    title_check_id,
    unstarted_cancellations,
)

HEAD, BASE = "a" * 40, "b" * 40
ROOT = Path(__file__).resolve().parents[2]


def workflow(name="ci.yml", number=1):
    return {
        "id": number,
        "check_suite_id": number * 10,
        "run_attempt": 1,
        "run_started_at": "2026-11-01T00:00:00Z",
        "updated_at": f"2026-11-01T00:00:{number % 60:02d}Z",
        "repository": {"full_name": REPOSITORY},
        "head_repository": {"full_name": REPOSITORY},
        "event": "push",
        "head_branch": "main",
        "head_sha": BASE,
        "path": f".github/workflows/{name}",
        "status": "completed",
        "conclusion": "success",
        "html_url": f"https://github.com/{REPOSITORY}/actions/runs/{number}",
        "pull_requests": [{"number": 9}],
    }


def check_run(name="Required checks", number=1):
    return {
        "id": number,
        "app": {"id": 15368},
        "check_suite": {"id": 100},
        "head_sha": HEAD,
        "name": name,
        "started_at": (
            datetime(2026, 11, 1, tzinfo=UTC) + timedelta(seconds=number * 2)
        ).isoformat(),
        "completed_at": (
            datetime(2026, 11, 1, tzinfo=UTC) + timedelta(seconds=number * 2 + 1)
        ).isoformat(),
        "status": "completed",
        "conclusion": "success",
        "details_url": f"https://github.com/{REPOSITORY}/actions/runs/1/job/{number}",
    }


def pull_request():
    return {
        "number": 9,
        "state": "open",
        "draft": False,
        "merged": False,
        "head": {"sha": HEAD, "repo": {"full_name": REPOSITORY}},
        "base": {"ref": "main", "repo": {"full_name": REPOSITORY}},
    }


def main_runs():
    return [workflow(name, i + 1) for i, name in enumerate(MAIN_WORKFLOWS)]


def candidate_runs():
    rows = [
        workflow("pr.yml", 10),
        workflow("infrastructure-validation.yml", 11),
        workflow("pr-title-policy.yml", 12) | {"check_suite_id": 120},
    ]
    for row in rows:
        row.update(event="pull_request", head_branch="topic", head_sha=HEAD)
    return rows


class MainHealthTests(unittest.TestCase):
    def test_older_run_retry_is_not_hidden_by_newer_success(self):
        for event in ["push", "schedule", "workflow_dispatch"]:
            for state, conclusion in [
                ("queued", None),
                ("in_progress", None),
                ("completed", "failure"),
            ]:
                old = workflow("ci.yml", 1) | {
                    "event": event,
                    "run_attempt": 2,
                    "status": state,
                    "conclusion": conclusion,
                    "updated_at": "2026-11-02T00:00:00Z",
                }
                newer = workflow("ci.yml", 100) | {"event": event}
                with pytest.raises(ValueError, match="successful CI"):
                    check_main_runs(
                        [*(main_runs()[1:] if event == "push" else main_runs()), old, newer], BASE
                    )

    def test_completion_order_inversion_cannot_hide_an_overlapping_failure(self):
        for event in ["push", "schedule", "workflow_dispatch", "dynamic"]:
            failure = workflow("ci.yml", 20) | {
                "event": event,
                "run_started_at": "2026-11-01T01:05:00Z",
                "updated_at": "2026-11-01T01:10:00Z",
                "conclusion": "failure",
            }
            for start in ["01:00:00", "01:07:00", "01:10:00"]:
                success = workflow("ci.yml", 10) | {
                    "event": event,
                    "run_attempt": 2,
                    "run_started_at": f"2026-11-01T{start}Z",
                    "updated_at": "2026-11-01T01:20:00Z",
                }
                with self.subTest(event=event, start=start):
                    with pytest.raises(ValueError, match="successful CI"):
                        check_main_runs([*main_runs(), failure, success], BASE)
                    if event != "push":
                        with pytest.raises(ValueError, match="successful CI"):
                            check_candidate_runs(
                                [
                                    *candidate_runs(),
                                    failure | {"head_sha": HEAD},
                                    success | {"head_sha": HEAD},
                                ],
                                pull_request(),
                            )
            success["run_started_at"] = "2026-11-01T01:10:01Z"
            assert check_main_runs([*main_runs(), failure, success], BASE)

    def test_full_main_inventory_succeeds_but_every_failure_kind_blocks(self):
        assert len(check_main_runs(main_runs(), BASE)) == len(MAIN_WORKFLOWS)
        for conclusion in ["failure", "cancelled", "timed_out", "skipped", "neutral", None]:
            rows = main_runs()
            rows[-2]["conclusion"] = conclusion  # performance.yml: PR293 failure condition
            with pytest.raises(ValueError, match="preview requires successful CI"):
                check_main_runs(rows, BASE)

    def test_missing_older_green_wrong_event_and_unknown_red_do_not_rescue(self):
        failed = workflow("performance.yml", 100)
        failed["conclusion"] = "failure"
        for rows in [[], main_runs()[:-1], [*main_runs(), failed]]:
            with pytest.raises(
                ValueError, match=r"no main-push run|preview requires successful CI"
            ):
                check_main_runs(rows, BASE)
        for field, value in [
            ("head_sha", HEAD),
            ("event", "merge_group"),
            ("head_branch", "topic"),
        ]:
            rows = main_runs()
            rows[0][field] = value
            with pytest.raises(
                ValueError, match=r"unexpected workflow run identity|no main-push run"
            ):
                check_main_runs(rows, BASE)
        failed["path"] = ".github/workflows/new-check.yml"
        with pytest.raises(ValueError, match="preview requires successful CI"):
            check_main_runs([*main_runs(), failed], BASE)

    def test_later_attempt_and_pending_run_override_previous_success(self):
        for state in ["queued", "in_progress", "waiting"]:
            rows = main_runs()
            retry = {**rows[0], "run_attempt": 2, "status": state, "conclusion": None}
            with pytest.raises(ValueError, match="preview requires successful CI"):
                check_main_runs([retry, *rows[1:]], BASE)

    def test_main_push_inventory_matches_workflows(self):
        actual = set()
        for path in (ROOT / ".github/workflows").glob("*.yml"):
            trigger = yaml.safe_load(path.read_text()).get(True, {})
            push = trigger.get("push", {})
            if isinstance(push, dict) and "main" in push.get("branches", []):
                actual.add(path.name)
        assert set(MAIN_WORKFLOWS) == actual

    def test_actual_pr293_base_failure_and_current_main_success(self):
        history = json.loads((ROOT / "tests/ci/fixtures/merge_readiness_history.json").read_text())
        with pytest.raises(ValueError, match="41013155905"):
            check_main_runs(history["failed_main_runs"], history["failed_main"])
        selected = check_main_runs(history["successful_main_runs"], history["successful_main"])
        assert len(selected) == 9

    def test_push_success_does_not_hide_scheduled_or_manual_failure(self):
        for event in ["schedule", "workflow_dispatch", "dynamic"]:
            failed = {**workflow(number=100), "event": event, "conclusion": "failure"}
            with pytest.raises(ValueError, match="preview requires successful CI"):
                check_main_runs([*main_runs(), failed], BASE)


class CandidateTests(unittest.TestCase):
    def test_candidate_retry_manual_and_unrelated_pr_workflow_boundaries(self):
        for event in ["pull_request", "workflow_dispatch", "dynamic"]:
            for state, conclusion in [("queued", None), ("completed", "failure")]:
                retry = candidate_runs()[0] | {
                    "id": 1,
                    "run_attempt": 2,
                    "event": event,
                    "status": state,
                    "conclusion": conclusion,
                    "updated_at": "2026-11-02T00:00:00Z",
                }
                with pytest.raises(ValueError, match="successful CI"):
                    check_candidate_runs([retry, *candidate_runs()], pull_request())
        other = candidate_runs()[0] | {"pull_requests": [{"number": 10}], "conclusion": "failure"}
        assert len(check_candidate_runs([other, *candidate_runs()], pull_request())) == len(
            candidate_runs()
        )
        with pytest.raises(ValueError, match="inventory is incomplete"):
            check_candidate_runs([other], pull_request())

    def test_unrelated_fork_pr_does_not_supply_or_block_required_workflows(self):
        other = candidate_runs()[0] | {
            "pull_requests": [{"number": 10}],
            "head_repository": {"full_name": "another/aegaeon"},
        }
        assert len(check_candidate_runs([other, *candidate_runs()], pull_request())) == len(
            candidate_runs()
        )
        with pytest.raises(ValueError, match="another head repository"):
            check_candidate_runs([other | {"pull_requests": [{"number": 9}]}], pull_request())

    def test_candidate_collector_includes_non_pr_events_before_jobs_exist(self):
        record = {"status": "rejected", "observations": []}
        reader = Reader(record)
        manual = candidate_runs()[0] | {
            "event": "workflow_dispatch",
            "status": "queued",
            "conclusion": None,
        }

        def pages(endpoint, key):
            if "branch=main" in endpoint:
                return main_runs()
            if "actions/runs" in endpoint:
                return (
                    candidate_runs()
                    if "event=pull_request" in endpoint
                    else [*candidate_runs(), manual]
                )
            return (
                [check_run() | {"head_sha": BASE if BASE in endpoint else HEAD}]
                if key == "check_runs"
                else []
            )

        with (
            patch("check_merge_readiness.main_revision", return_value=BASE),
            patch.object(reader, "get", return_value=pull_request()),
            patch.object(reader, "pages", side_effect=pages),
            pytest.raises(ValueError, match="successful CI"),
        ):
            check(reader, 9, HEAD, record)

    def test_required_origin_success_and_other_failed_checks(self):
        assert check_candidate_checks([check_run()], HEAD)
        for update in [{"conclusion": "neutral"}, {"app": {"id": 1}}, {"head_sha": BASE}]:
            with pytest.raises(ValueError, match=r"Required checks|different source"):
                check_candidate_checks([{**check_run(), **update}], HEAD)
        red = {**check_run("OpenTofu modules and template contracts", 2), "conclusion": "failure"}
        with pytest.raises(ValueError, match="Candidate check is not clear"):
            check_candidate_checks([check_run(), red], HEAD)

    def test_new_failure_and_pending_block_without_erasing_history(self):
        old = check_run()
        for state in [("completed", "failure"), ("queued", None)]:
            new = {**old, "id": 2, "status": state[0], "conclusion": state[1]}
            with pytest.raises(ValueError, match="Required checks is not successful"):
                check_candidate_checks([old, new], HEAD)
        old["conclusion"] = "failure"
        rows = [old, check_run(number=2)]
        assert check_candidate_checks(rows, HEAD)[0]["id"] == 2
        assert rows[0]["conclusion"] == "failure"

    def test_same_name_other_application_cannot_hide_a_failure(self):
        failed = {**check_run("scan", 2), "conclusion": "failure"}
        different_app = {**check_run("scan", 3), "app": {"id": 42}}
        with pytest.raises(ValueError, match="Candidate check is not clear"):
            check_candidate_checks([check_run(), failed, different_app], HEAD)

    def test_external_check_updates_cannot_be_hidden_by_larger_ids(self):
        old = check_run("external", 2) | {"app": {"id": 42}}
        newer = check_run("external", 3) | {"app": {"id": 42}}
        for state in ["queued", "in_progress", "waiting"]:
            with pytest.raises(ValueError, match="Candidate check is not clear"):
                check_candidate_checks(
                    [check_run(), old | {"status": state, "conclusion": None}, newer], HEAD
                )
        failed = old | {"conclusion": "failure", "completed_at": newer["completed_at"]}
        with pytest.raises(ValueError, match="Candidate check is not clear"):
            check_candidate_checks([check_run(), failed, newer], HEAD)
        # A completed independent successor can supersede the failure; ID order cannot.
        successor = newer | {
            "id": 1,
            "started_at": "2026-11-02T00:00:00Z",
            "completed_at": "2026-11-02T00:00:01Z",
        }
        assert check_candidate_checks([check_run(), failed, successor], HEAD)

    def test_unassociated_same_head_run_does_not_disappear(self):
        for state, conclusion in [
            ("queued", None),
            ("completed", "failure"),
            ("completed", "success"),
        ]:
            unknown = candidate_runs()[0] | {
                "id": 77,
                "pull_requests": [],
                "status": state,
                "conclusion": conclusion,
            }
            with pytest.raises(ValueError, match="association"):
                check_candidate_runs([*candidate_runs(), unknown], pull_request())

    def test_conditional_check_skip_does_not_prove_recovery_from_failure(self):
        old = check_run("external", 2) | {"conclusion": "failure"}
        for conclusion in ["skipped", "neutral"]:
            current = check_run("external", 3) | {"conclusion": conclusion}
            with pytest.raises(ValueError, match="Candidate check is not clear"):
                check_candidate_checks([check_run(), old, current], HEAD)
            assert check_candidate_checks([check_run(), current], HEAD)

    def test_empty_pr_associations_cannot_authorize_a_fork_candidate(self):
        pr = pull_request()
        pr["head"]["repo"]["full_name"] = "fork/aegaeon"
        rows = [
            row | {"pull_requests": [], "head_repository": pr["head"]["repo"]}
            for row in candidate_runs()
        ]
        with pytest.raises(ValueError, match="association"):
            check_candidate_runs(rows, pr)
        associated = [row | {"pull_requests": [{"number": 9}]} for row in rows]
        assert len(check_candidate_runs(associated, pr)) == len(candidate_runs())

    def test_conditional_result_preserves_real_recovery_but_cannot_replace_it(self):
        for conclusion in ["skipped", "neutral"]:
            failure = check_run("optional", 1) | {"conclusion": "failure"}
            success = check_run("optional", 2)
            conditional = check_run("optional", 3) | {"conclusion": conclusion}
            assert check_candidate_checks([check_run(), failure, success, conditional], HEAD)
            with pytest.raises(ValueError, match="not clear"):
                check_candidate_checks([check_run(), failure, conditional], HEAD)
            late_failure = check_run("optional", 4) | {"conclusion": "failure"}
            with pytest.raises(ValueError, match="not clear"):
                check_candidate_checks(
                    [check_run(), failure, success, conditional, late_failure], HEAD
                )
            # Conditional Required checks can never authorize admission.
            with pytest.raises(ValueError, match="Required checks is not successful"):
                check_candidate_checks(
                    [check_run(), check_run(number=3) | {"conclusion": conclusion}], HEAD
                )

    def test_cancelled_unassigned_job_requires_success_after_its_whole_workflow(self):
        run = candidate_runs()[0] | {"workflow_id": 7, "conclusion": "cancelled"}
        cancelled = check_run("proof", 2) | {
            "status": "completed",
            "conclusion": "cancelled",
            "check_suite": {"id": run["check_suite_id"]},
            "started_at": "2026-11-01T00:00:06Z",
            "completed_at": "2026-11-01T00:00:05Z",
        }
        job = cancelled | {
            "run_id": run["id"],
            "run_attempt": run["run_attempt"],
            "runner_id": None,
            "steps": [],
        }
        later = run | {
            "id": 21,
            "check_suite_id": 210,
            "conclusion": "success",
            "run_started_at": "2026-11-01T00:00:31Z",
            "updated_at": "2026-11-01T00:00:55Z",
        }
        success = check_run("proof", 19) | {"check_suite": {"id": 210}}
        successful_job = success | {"run_id": 21, "run_attempt": 1}
        reader = Reader({"observations": []})

        def observe(
            old_job=job, owner=run, successor=later, new_check=success, new_job=successful_job
        ):
            responses = {"actions/jobs/2": old_job, "check-runs/19": new_check}
            with (
                patch.object(reader, "get", side_effect=responses.__getitem__),
                patch.object(reader, "pages", return_value=[new_job]),
            ):
                return unstarted_cancellations(
                    reader, [cancelled, new_check], [owner, successor], [successor], pull_request()
                )

        windows = observe()
        bounded = cancelled | windows[2]
        assert bounded["completed_at"] == run["updated_at"]
        assert check_candidate_checks([check_run(), bounded, success], HEAD)[-1] == success
        for unusable in [
            success | {"started_at": run["updated_at"]},
            success | {"conclusion": "skipped"},
            success | {"status": "in_progress", "conclusion": None},
            success | {"app": {"id": 42}},
        ]:
            with pytest.raises(ValueError, match="not clear"):
                check_candidate_checks([check_run(), bounded, unusable], HEAD)
        for change in [
            {"id": 20},
            {"name": "other"},
            {"head_sha": BASE},
            {"started_at": run["updated_at"]},
            {"status": "in_progress"},
            {"conclusion": "success"},
            {"steps": [{"status": "completed"}]},
            {"runner_id": 18},
            {"run_id": 9},
            {"run_attempt": 2},
        ]:
            with pytest.raises(ValueError, match="unassigned job"):
                observe(old_job=job | change)
        for change in [
            {"check_suite_id": 10},
            {"head_sha": BASE},
            {"event": "push"},
            {"path": "other"},
            {"pull_requests": [{"number": 15}]},
            {"status": "in_progress"},
            {"conclusion": "success"},
            {"updated_at": cancelled["completed_at"]},
            {"run_started_at": cancelled["started_at"]},
        ]:
            with pytest.raises(
                ValueError, match=r"matching cancelled|outside the workflow interval"
            ):
                observe(owner=run | change)
        for change in [
            {"workflow_id": 8},
            {"head_sha": BASE},
            {"run_started_at": run["updated_at"]},
            {"pull_requests": [{"number": 15}]},
            {"status": "in_progress"},
            {"conclusion": "failure"},
        ]:
            with pytest.raises(ValueError, match=r"independent later|workflow identity"):
                observe(successor=later | change)
        for change in [
            {"started_at": run["updated_at"]},
            {"completed_at": cancelled["completed_at"]},
            {"app": {"id": 42}},
            {"check_suite": {"id": 50}},
            {"head_sha": BASE},
            {"conclusion": "skipped"},
        ]:
            with pytest.raises(ValueError, match=r"matching successful|within the later workflow"):
                observe(new_check=success | change)
        with pytest.raises(ValueError, match="execute successfully on this attempt"):
            observe(new_job=successful_job | {"run_attempt": 2})
        with patch.object(reader, "get") as get:
            assert not unstarted_cancellations(
                reader, [success, cancelled | {"app": {"id": 42}}], [], [], pull_request()
            )
            get.assert_not_called()

    def test_unexecuted_conditional_timestamps_are_not_execution_intervals(self):
        # Actual GitHub skip timestamps from PR305 run 41406641846 attempts 1/2.
        for conclusion in ["skipped", "neutral"]:
            first = check_run("conditional", 10) | {
                "conclusion": conclusion,
                "started_at": "2026-11-02T07:30:24Z",
                "completed_at": "2026-11-02T07:30:23Z",
            }
            retry = first | {"id": 11, "started_at": "2026-11-02T08:32:08Z"}
            assert check_candidate_checks([check_run(), first, retry], HEAD)
            assert retry["completed_at"] == "2026-11-02T07:30:23Z"
            for status in ["queued", "in_progress", "waiting"]:
                with pytest.raises(ValueError, match="not clear"):
                    check_candidate_checks([check_run(), first | {"status": status}, retry], HEAD)
            failure = check_run("conditional", 1) | {"conclusion": "failure"}
            with pytest.raises(ValueError, match="not clear"):
                check_candidate_checks([check_run(), failure, first, retry], HEAD)
            recovered = check_run("conditional", 2)
            assert check_candidate_checks([check_run(), failure, recovered, first, retry], HEAD)
            # A later failure still defeats recovery, regardless of a skipped retry.
            with pytest.raises(ValueError, match="not clear"):
                check_candidate_checks(
                    [
                        check_run(),
                        failure,
                        recovered,
                        first,
                        retry,
                        check_run("conditional", 3) | {"conclusion": "failure"},
                    ],
                    HEAD,
                )

    def test_status_failure_and_pending_block(self):
        for state in ["failure", "error", "pending"]:
            with pytest.raises(ValueError, match="Candidate commit status is not clear"):
                check_statuses([{"id": 1, "context": "external", "state": state}])

    def test_workflow_without_created_check_jobs_still_blocks(self):
        rows = candidate_runs()
        rows[0].update(status="queued", conclusion=None)
        with pytest.raises(ValueError, match="preview requires successful CI"):
            check_candidate_runs(rows, pull_request())
        with pytest.raises(ValueError, match="workflow inventory is incomplete"):
            check_candidate_runs(candidate_runs()[:1], pull_request())

    def test_wrong_pr_repository_or_event_is_not_evidence(self):
        for field, value in [
            ("pull_requests", [{"number": 10}]),
            ("head_repository", {"full_name": "other/repo"}),
            ("event", "merge_group"),
        ]:
            rows = candidate_runs()
            rows[0][field] = value
            with pytest.raises(
                ValueError,
                match=(
                    r"workflow identity|workflow event|another head repository|"
                    r"inventory is incomplete"
                ),
            ):
                check_candidate_runs(rows, pull_request())


def title_check():
    return check_run("PR title policy", 20) | {"check_suite": {"id": 120}}


def title_job():
    return title_check() | {"run_id": 12, "run_attempt": 1}


class ProductSuiteTests(unittest.TestCase):
    def test_new_metadata_suite_can_hide_the_earlier_success_from_protection(self):
        full = candidate_runs()[0] | {"workflow_id": 1, "run_number": 21, "run_attempt": 2}
        edit = full | {"id": 30, "run_number": 22, "run_attempt": 1}
        observation = {
            "candidate_runs": [full],
            "candidate_inventory": [edit, full],
            "metadata_edits": [edit["id"]],
        }
        for state in ("blocked", "unknown", None):
            with (
                self.subTest(state=state),
                pytest.raises(ValueError, match="run 30 is a metadata edit"),
            ):
                check_product_suite(pull_request() | {"mergeable_state": state}, observation)
        check_product_suite(pull_request() | {"mergeable_state": "clean"}, observation)

    def test_reopen_supplies_a_new_suite_and_other_prs_do_not_supply_a_recovery(self):
        full = candidate_runs()[0] | {"workflow_id": 1, "run_number": 21}
        edit = full | {"id": 30, "run_number": 22}
        reopen = full | {"id": 31, "run_number": 23}
        foreign = reopen | {"id": 32, "run_number": 24, "pull_requests": [{"number": 10}]}
        other_workflow = reopen | {"id": 33, "workflow_id": 2}
        observation = {
            "candidate_runs": [full],
            "candidate_inventory": [full, edit, foreign, other_workflow],
            "metadata_edits": [edit["id"]],
        }
        pr = pull_request() | {"mergeable_state": "blocked"}
        with pytest.raises(ValueError, match="run 30 is a metadata edit"):
            check_product_suite(pr, observation)
        observation["candidate_inventory"].append(reopen)
        check_product_suite(pr, observation)


class RequiredTitleTests(unittest.TestCase):
    def test_checks_require_real_execution_for_the_selected_attempt(self):
        reader = Reader({"observations": []})
        for name, values in (
            ("conclusion", ["skipped", "neutral", "cancelled", "failure", None]),
            ("status", ["queued", "in_progress"]),
            ("name", ["Required checks"]),
        ):
            for value in values:
                with self.subTest(name=name, value=value):
                    for layer in ["job", "check"]:
                        bad = {name: value}
                        job = title_job() | (bad if layer == "job" else {})
                        row = title_check() | (bad if layer == "check" else {})
                        with (
                            patch.object(
                                reader, "get", return_value={"jobs": [job], "total_count": 1}
                            ),
                            pytest.raises(ValueError, match="complete successfully"),
                        ):
                            title_check_id(reader, candidate_runs(), [row], 9)

    def test_wrong_pr_app_suite_or_attempt_cannot_supply_the_title(self):
        reader = Reader({"observations": []})
        current = candidate_runs()
        with patch.object(reader, "get", return_value={"jobs": [title_job()], "total_count": 1}):
            assert title_check_id(reader, current, [title_check()], 9) == 20
            for change in [{"app": {"id": 41}}, {"check_suite": {"id": 121}}]:
                with pytest.raises(ValueError, match="app or suite"):
                    title_check_id(reader, current, [title_check() | change], 9)
            for change in [{"pull_requests": [{"number": 9}, {"number": 10}]}, {"run_attempt": 2}]:
                with pytest.raises(ValueError, match=r"association|another workflow attempt"):
                    title_check_id(
                        reader, [*current[:-1], current[-1] | change], [title_check()], 9
                    )


class CollectionTests(unittest.TestCase):
    def record(self):
        return {"status": "rejected", "observations": []}

    def reader(self, record):
        reader = Reader(record)
        self.enterContext(
            patch.object(
                reader,
                "timeline",
                return_value={"pageInfo": {"hasPreviousPage": False}, "nodes": []},
            )
        )

        def get(endpoint):
            if endpoint == "git/ref/heads/main":
                return {"ref": "refs/heads/main", "object": {"type": "commit", "sha": BASE}}
            if endpoint.endswith("/jobs?per_page=2"):
                return {"total_count": 1, "jobs": [title_job()]}
            return pull_request()

        def pages(endpoint, key):
            if "branch=main" in endpoint:
                return main_runs()
            if "actions/runs" in endpoint:
                return candidate_runs()
            return (
                (
                    [check_run() | {"head_sha": BASE}]
                    if BASE in endpoint
                    else [check_run(), title_check()]
                )
                if key == "check_runs"
                else []
            )

        self.enterContext(patch.object(reader, "get", side_effect=get))
        self.enterContext(patch.object(reader, "pages", side_effect=pages))
        return reader

    def test_inspection_preserves_failed_classifier_and_records_verified_replacement(self):
        record = self.record()
        reader = self.reader(record)
        original = reader.pages.side_effect
        failed = check_run("PR metadata edit", 99) | {
            "conclusion": "failure",
            "check_suite": {"id": 999},
        }

        def pages(endpoint, key):
            rows = original(endpoint, key)
            return [*rows, failed] if endpoint.startswith(f"commits/{HEAD}/check-runs") else rows

        with patch.object(reader, "pages", side_effect=pages):
            with (
                patch("check_merge_readiness.recovered_classifier_checks", return_value={}),
                pytest.raises(ValueError, match="Candidate check is not clear"),
            ):
                check(reader, 9, HEAD, record)
            with patch("check_merge_readiness.recovered_classifier_checks", return_value={99: 1}):
                fresh = self.record()
                check(reader, 9, HEAD, fresh)
                assert fresh["status"] == "normal-ci-clear"
                observation = fresh["selected"]
                assert observation["recovered_classifier_checks"] == {99: 1}
                assert failed in observation["check_inventory"]
                assert failed not in observation["candidate_checks"]

    def test_normal_case_and_old_main_only_missing_guard_negative_control(self):
        record = self.record()
        reader = self.reader(record)
        check(reader, 9, HEAD, record)
        assert record["status"] == "normal-ci-clear"
        broken = main_runs()
        broken[-2]["conclusion"] = "failure"
        with (
            patch.object(
                reader,
                "pages",
                side_effect=[
                    broken,
                    [check_run(), title_check()],
                    [],
                    candidate_runs(),
                    [check_run() | {"head_sha": BASE}],
                    [],
                ]
                * 2,
            ),
            pytest.raises(ValueError, match="preview requires successful CI"),
        ):
            check(reader, 9, HEAD, self.record())
        # The old operation's candidate-only decision passes this same manufactured input.
        assert check_candidate_checks([check_run()], HEAD)

    def test_ref_head_and_run_changes_block(self):
        record = self.record()
        reader = self.reader(record)
        for update in [{"draft": True}, {"state": "closed"}, {"head": {"sha": BASE}}]:
            with (
                patch.object(reader, "get", return_value={**pull_request(), **update}),
                pytest.raises(
                    ValueError, match="Candidate is closed, draft, merged or has changed head"
                ),
            ):
                candidate(reader, 9, HEAD)
        with (
            patch("check_merge_readiness.main_revision", side_effect=[BASE, HEAD]),
            pytest.raises(ValueError, match="Main advanced"),
        ):
            check(reader, 9, HEAD, self.record())
        changed = candidate_runs()
        changed[0]["run_attempt"] = 2
        observations = [
            main_runs(),
            [check_run(), title_check()],
            [],
            candidate_runs(),
            [check_run() | {"head_sha": BASE}],
            [],
            main_runs(),
            [check_run(), title_check()],
            [],
            changed,
            [check_run() | {"head_sha": BASE}],
            [],
        ]
        with (
            patch.object(reader, "pages", side_effect=observations),
            pytest.raises(ValueError, match="inventory changed"),
        ):
            check(reader, 9, HEAD, self.record())

    def test_unselected_completed_attempt_changes_require_fresh_evidence(self):
        reader = self.reader(self.record())
        for lane in ["main", "candidate"]:
            old = workflow("ci.yml", 1) if lane == "main" else candidate_runs()[0]
            selected = old | {"id": 50, "updated_at": "2026-11-01T01:00:00Z"}
            changed = old | {"run_attempt": 2, "updated_at": "2026-11-01T00:30:00Z"}
            first_main = [*main_runs()[1:], old, selected] if lane == "main" else main_runs()
            next_main = [*main_runs()[1:], changed, selected] if lane == "main" else main_runs()
            first_candidate = (
                [*candidate_runs(), selected] if lane == "candidate" else candidate_runs()
            )
            next_candidate = (
                [changed, *candidate_runs()[1:], selected]
                if lane == "candidate"
                else candidate_runs()
            )
            with (
                patch.object(
                    reader,
                    "pages",
                    side_effect=[
                        first_main,
                        [check_run(), title_check()],
                        [],
                        first_candidate,
                        [check_run() | {"head_sha": BASE}],
                        [],
                        next_main,
                        [check_run(), title_check()],
                        [],
                        next_candidate,
                        [check_run() | {"head_sha": BASE}],
                        [],
                    ],
                ),
                pytest.raises(ValueError, match="inventory changed"),
            ):
                check(reader, 9, HEAD, self.record())

    def test_unselected_check_and_status_changes_require_fresh_evidence(self):
        reader = self.reader(self.record())
        checks = [check_run("external", 2), check_run("external", 3), check_run(), title_check()]
        statuses = [{"id": n, "context": "external", "state": "success"} for n in [1, 2]]
        for lane in ["checks", "statuses"]:
            next_checks = [row.copy() for row in checks]
            next_statuses = [row.copy() for row in statuses]
            if lane == "checks":
                next_checks[0]["completed_at"] = "2026-11-01T00:00:05.1Z"
            else:
                next_statuses = next_statuses[1:]
            with (
                patch.object(
                    reader,
                    "pages",
                    side_effect=[
                        main_runs(),
                        checks,
                        statuses,
                        candidate_runs(),
                        [check_run() | {"head_sha": BASE}],
                        [],
                        main_runs(),
                        next_checks,
                        next_statuses,
                        candidate_runs(),
                        [check_run() | {"head_sha": BASE}],
                        [],
                    ],
                ),
                pytest.raises(ValueError, match="inventory changed"),
            ):
                check(reader, 9, HEAD, self.record())

    def test_main_external_checks_and_statuses_block_admission(self):
        reader = self.reader(self.record())
        normal = reader.pages.side_effect
        for kind in ["check", "status"]:
            for state in ["pending", "failure", "cancelled"]:

                def pages(endpoint, key, kind=kind, state=state):
                    if BASE in endpoint and kind == "check" and key == "check_runs":
                        return [
                            check_run("external")
                            | {
                                "head_sha": BASE,
                                "status": "queued" if state == "pending" else "completed",
                                "conclusion": None if state == "pending" else state,
                                "app": {"id": 7},
                            }
                        ]
                    if BASE in endpoint and kind == "status" and key is None:
                        return [{"id": 1, "context": "external", "state": state}]
                    return normal(endpoint, key)

                with (
                    patch.object(reader, "pages", side_effect=pages),
                    pytest.raises(ValueError, match=r"not clear|not successful"),
                ):
                    check(reader, 9, HEAD, self.record())

    def test_narrower_success_does_not_hide_failed_main_job(self):
        reader = self.reader(self.record())
        normal = reader.pages.side_effect
        failure = workflow("ci.yml", 20) | {"conclusion": "failure"}
        successor = workflow("ci.yml", 21) | {
            "run_started_at": "2026-11-01T01:00:00Z",
            "updated_at": "2026-11-01T01:10:00Z",
        }
        # Workflow-only selection used to permit the later narrow success.
        assert check_main_runs([*main_runs()[1:], failure, successor], BASE)
        for omitted in [True, False]:

            def pages(endpoint, key, omitted=omitted):
                if "branch=main" in endpoint:
                    return [*main_runs()[1:], failure, successor]
                if BASE in endpoint and key == "check_runs":
                    rows = [check_run("Security", 1) | {"head_sha": BASE, "conclusion": "failure"}]
                    rows.append(check_run("Build", 2) | {"head_sha": BASE})
                    if not omitted:
                        rows.append(
                            check_run("Security", 3) | {"head_sha": BASE, "conclusion": "skipped"}
                        )
                    return rows
                return normal(endpoint, key)

            with (
                patch.object(reader, "pages", side_effect=pages),
                pytest.raises(ValueError, match=r"not clear|not successful|empty|different source"),
            ):
                check(reader, 9, HEAD, self.record())

    def test_main_external_inventory_change_invalidates_observation(self):
        reader = self.reader(self.record())
        normal = reader.pages.side_effect
        for kind in ["check_runs", None]:
            count = 0

            def pages(endpoint, key, kind=kind):
                nonlocal count
                if BASE in endpoint and key == kind:
                    count += 1
                    if kind == "check_runs":
                        return [check_run("external", count) | {"head_sha": BASE}]
                    return [{"id": count, "context": "external", "state": "success"}]
                return normal(endpoint, key)

            with (
                patch.object(reader, "pages", side_effect=pages),
                pytest.raises(ValueError, match="inventory changed"),
            ):
                check(reader, 9, HEAD, self.record())

    def test_main_checks_require_exact_source_and_nonempty_inventory(self):
        reader = self.reader(self.record())
        normal = reader.pages.side_effect
        for rows in [[], [check_run()]]:

            def pages(endpoint, key, rows=rows):
                if BASE in endpoint and key == "check_runs":
                    return rows
                return normal(endpoint, key)

            with (
                patch.object(reader, "pages", side_effect=pages),
                pytest.raises(ValueError, match=r"not clear|not successful|empty|different source"),
            ):
                check(reader, 9, HEAD, self.record())

    def test_pagination_completeness_and_budget(self):
        reader = Reader(self.record())
        with (
            patch.object(reader, "get", return_value={"total_count": 1, "check_runs": []}),
            pytest.raises(ValueError, match="Incomplete"),
        ):
            reader.pages("checks", "check_runs")
        with (
            patch.object(reader, "get", return_value=[{}] * 100) as call,
            pytest.raises(ValueError, match="page budget"),
        ):
            reader.pages("statuses", None)
        assert call.call_count == MAX_PAGES

    def test_duplicate_page_rows_are_not_complete_evidence(self):
        reader = Reader(self.record())
        response = {"total_count": 2, "check_runs": [{"id": 1}, {"id": 1}]}
        with (
            patch.object(reader, "get", return_value=response),
            pytest.raises(ValueError, match="Duplicate GitHub rows"),
        ):
            reader.pages("checks", "check_runs")

    def test_reads_the_entire_retained_repository_event_window(self):
        reader = Reader(self.record())
        for size in (101, 299, 300):
            events = [{"id": str(i)} for i in range(size)]
            batches = [events[i : i + 100] for i in range(0, size, 100)]
            with patch.object(reader, "get", side_effect=batches) as get:
                assert reader.pages("events", None) == events
                assert [call.args[0] for call in get.call_args_list] == [
                    f"events?per_page=100&page={page}" for page in range(1, len(batches) + 1)
                ]
        batches[-1][-1] = batches[0][0]
        with (
            patch.object(reader, "get", side_effect=batches),
            pytest.raises(ValueError, match="Duplicate GitHub rows"),
        ):
            reader.pages("events", None)

    def test_api_timeout_rejects_and_cli_preserves_failure(self):
        for error in [subprocess.TimeoutExpired("gh", 30), ValueError("Malformed API response")]:
            with tempfile.TemporaryDirectory() as directory:
                output = Path(directory) / "result.json"
                argv = ["guard", "--pr", "9", "--head", HEAD, "--output", str(output)]
                with patch("sys.argv", argv), patch.object(Reader, "get", side_effect=error):
                    assert main() == 1
                    assert json.loads(output.read_text())["status"] == "rejected"
                    with pytest.raises(FileExistsError):
                        main()

    def test_api_deadline_and_get_only_transport(self):
        reader = Reader(self.record())
        reader.deadline = 0
        with patch("check_merge_readiness.subprocess.run") as run:
            with pytest.raises(ValueError, match="deadline"):
                reader.get("git/ref/heads/main")
            run.assert_not_called()
        reader = Reader(self.record())
        with patch("check_merge_readiness.subprocess.run") as run:
            run.return_value.stdout = "{}"
            reader.get("git/ref/heads/main")
            assert run.call_args.args[0] == ["gh", "api", f"repos/{REPOSITORY}/git/ref/heads/main"]
            assert run.call_args.kwargs["timeout"] <= 30
