"""Deliver an authenticated contact proof to the reference adapter and use the rendered code."""

from __future__ import annotations

import base64
import contextlib
import email
import hashlib
import importlib.util
import json
import os
import re
import secrets
import signal
import ssl
import sys
import threading
import time
import uuid
from email.policy import default
from functools import partial
from urllib.parse import urlsplit

from current_database import connect, local_parameters
from current_notification_cli import events, require
from current_process import check_cancellation


def adapter_tls(directory, run):
    key = directory / "adapter.key"
    request = directory / "adapter.csr"
    cert = directory / "adapter.crt"
    ext = directory / "adapter.ext"
    ext.write_text(
        "basicConstraints=critical,CA:FALSE\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:delivery.example.test\n"
    )
    commands = [
        [
            "req",
            "-new",
            "-newkey",
            "rsa:2048",
            "-noenc",
            "-subj",
            "/CN=delivery.example.test",
            "-keyout",
            key,
            "-out",
            request,
        ],
        [
            "x509",
            "-req",
            "-in",
            request,
            "-CA",
            directory / "trusted.crt",
            "-CAkey",
            directory / "trusted.key",
            "-CAcreateserial",
            "-extfile",
            ext,
            "-days",
            "1",
            "-out",
            cert,
        ],
    ]
    for command in commands:
        require(
            run(["openssl", *command], timeout=15).returncode == 0, "fixture adapter certificate"
        )
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.minimum_version = ssl.TLSVersion.TLSv1_3
    tls.load_cert_chain(cert, key)
    return tls


@contextlib.contextmanager
def serving(root, directory, selected, credential, run):
    location = root / "examples/notification-adapter/adapter.py"
    spec = importlib.util.spec_from_file_location("aegaeon_reference_adapter", location)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = (
        module  # Register dataclass type annotations before loading the adapter.
    )
    spec.loader.exec_module(module)
    spool = module.Spool(
        directory / "mail.sqlite",
        issuer=selected["issuer"],
        environment_id=selected["id"],
        sender="identity@example.test",
    )
    with module.Server(("8.8.8.8", 443), adapter_tls(directory, run), spool, credential) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield spool
        finally:
            server.shutdown()
            thread.join(timeout=10)
            require(not thread.is_alive(), "reference adapter shutdown")


def assert_ineligible_workers_ignored(config, selected, drain, queue, run):
    directory = config.parent
    before = queue()
    require(
        len(before) == 1 and before[0][:4] == ("contact_verification", "pending", 0, 0),
        "missing live proof",
    )
    # A genuine, normally configured worker with a valid key for a different scope.
    wrong = json.loads(config.read_bytes())
    wrong["keys"][0]["scope"] = {
        "kind": "domain",
        "environment_id": selected["id"],
        "domain_id": str(uuid.uuid4()),
    }
    wrong_path = directory / "wrong-scope-keys.json"
    wrong_path.write_text(json.dumps(wrong))
    drain("wrong-scope", wrong_path, [])
    require(queue() == before, "ineligible worker changed proof state")

    wrong = json.loads(config.read_bytes())
    wrong["credential"] = secrets.token_urlsafe(32)
    wrong_path = directory / "other-route-credential.json"
    wrong_path.write_text(json.dumps(wrong))
    drain("wrong-credential", wrong_path, [])
    require(queue() == before, "another route credential changed proof state")

    # The TLS fixture already generated an independent RSA key in this private directory.
    # Keep the right version, scope, route credential, and opening window.
    public = directory / "other-public.der"
    private = directory / "other-private.der"
    for args in [
        ["pkey", "-pubout", "-outform", "DER", "-out", public],
        ["pkcs8", "-topk8", "-nocrypt", "-outform", "DER", "-out", private],
    ]:
        converted = run(["openssl", *args, "-in", directory / "adapter.key"], timeout=15)
        require(converted.returncode == 0, "could not prepare independent fixture key")
    wrong = json.loads(config.read_bytes())
    other_pin = base64.urlsafe_b64encode(hashlib.sha256(public.read_bytes()).digest())
    other_pin = other_pin.rstrip(b"=").decode("ascii")
    require(other_pin != wrong["keys"][0]["spki_sha256"], "fixture reused the message key")
    wrong["keys"][0]["spki_sha256"] = other_pin
    wrong["keys"][0]["pkcs8"] = base64.urlsafe_b64encode(private.read_bytes()).rstrip(b"=").decode()
    wrong_path = directory / "other-sealing-key.json"
    wrong_path.write_text(json.dumps(wrong))
    drain("wrong-key-pin", wrong_path, [])
    require(queue() == before, "different key with the same version changed proof state")


def contact_operation(directory, test_package, run, env, name):
    result = run(
        [test_package / "libexec/aegaeon_server", name, "--ignored", "--test-threads=1"],
        environment=env,
        timeout=60,
    )
    if result.returncode or "1 passed; 0 failed" not in result.stdout:
        (directory / (name + ".log")).write_text(result.stdout + result.stderr)
        raise RuntimeError("contact operation failed: " + name)


def confirm_delivered_code(spool, directory, perform, *, replacement=False):
    address = "Next@Example.TEST" if replacement else "Donor@Example.TEST"
    with contextlib.closing(spool.connect()) as db:
        mails = [
            email.message_from_bytes(raw, policy=default)
            for (raw,) in db.execute("SELECT mail FROM accepted")
        ]
    proofs = [
        mail
        for mail in mails
        if str(mail["To"]) == address and mail["Subject"] == "Verify your contact address"
    ]
    require(len(proofs) == 1, "expected one proof for the requested address")
    mail = proofs[0]
    codes = [
        line for line in mail.get_content().splitlines() if re.fullmatch(r"[A-Za-z0-9_-]{43}", line)
    ]
    require(len(codes) == 1, "missing rendered verification code")
    code_file = directory / "notification-code"
    code_file.write_text(codes[0])
    try:
        name = (
            "notification_confirm_replacement_contact"
            if replacement
            else "notification_confirm_current_environment_contact"
        )
        perform(name)
    finally:
        code_file.unlink()


def check_notice(spool):
    with contextlib.closing(spool.connect()) as db:
        mails = [
            email.message_from_bytes(row[0], policy=default)
            for row in db.execute("SELECT mail FROM accepted")
        ]
    require(len(mails) == 2, "expected two messages")
    notice = next(m for m in mails if m["Subject"] == "Your account contact address changed")
    require(
        str(notice["To"]) == "Donor@Example.TEST"
        and not any(
            re.fullmatch(r"[A-Za-z0-9_-]{43}", line) for line in notice.get_content().splitlines()
        ),
        "invalid change notice",
    )


def check_occupancy(url, environment_id, active, retained):
    with connect(url) as db:
        observed = db.execute(
            "SELECT active_messages, retained_messages, public_active_messages, "
            "public_retained_messages FROM aegaeon.notification_queue_capacity "
            "WHERE environment_id=%s",
            (environment_id,),
        ).fetchone()
        backlog = db.execute(
            "SELECT count(*) FILTER (WHERE state='pending'),count(*),"
            "count(*) FILTER (WHERE attempts<>0 OR fence<>0 OR lease_until IS NOT NULL) "
            "FROM aegaeon.notification_messages WHERE environment_id=%s "
            "AND purpose='password_recovery'",
            (environment_id,),
        ).fetchone()
    require(backlog == (2_000, 20_000, 0), "worker changed the public backlog")
    require(
        observed == (2_000 + active, 20_000 + retained, 2_000, 20_000),
        "unexpected contact message occupancy",
    )


def worker_environment(directory, environment):
    runtime_file = directory / "notification-runtime.json"
    runtime = json.loads(runtime_file.read_bytes())
    selected = runtime["environments"][0]
    trust = directory / "trusted.crt"
    runtime["delivery_trust"] = [
        {"origin": "https://delivery.example.test", "root_cert": str(trust)}
    ]
    runtime_file.write_text(json.dumps(runtime))
    env = environment | {
        "AEGAEON_ORGANIZATION_RUNTIME_CONFIG": str(runtime_file),
        "AEGAEON_RUNTIME_ISSUER_HOST": urlsplit(selected["issuer"]).hostname,
    }
    return selected, env


def contact_queue(admin_url):
    with connect(admin_url) as db:
        return db.execute(
            "SELECT purpose,state,attempts,fence,lease_until IS NULL,"
            "encrypted_payload IS NULL, sha256(convert_to(encrypted_payload,'UTF8')), "
            "attempt_id, worker_id, lease_until FROM aegaeon.notification_messages "
            "WHERE purpose IN ('contact_verification','contact_changed') ORDER BY purpose"
        ).fetchall()


def read_drain_counts(root, run, admin_url, environment_id):
    script = root / "scripts/operations/inspect_environment_notification_queue.sql"
    db = local_parameters(admin_url)
    result = run(
        [
            "psql",
            "-XAtq",
            "-v",
            "ON_ERROR_STOP=1",
            "-v",
            f"environment_id={environment_id}",
            "-f",
            script,
        ],
        environment=os.environ
        | {
            "PGDATABASE": db["dbname"],
            "PGHOST": db["host"],
            "PGPORT": db["port"],
            "PGUSER": db["user"],
            "PGOPTIONS": "-c default_transaction_read_only=on",
        },
        timeout=5,
    )
    require(result.returncode == 0, "rollback queue inspection failed")
    env, *counts = result.stdout.strip().split("|")
    require(env == str(environment_id) and len(counts) == 5, "unexpected rollback queue result")
    return tuple(int(n) for n in counts)


def stop_during_admission(child, spool_db, admin_url, environment_id, observe_drain):
    deadline = time.monotonic() + 40
    with connect(admin_url) as db:
        while True:
            check_cancellation()
            require(child.poll() is None, "worker exited before send admission")
            attempt = db.execute(
                "SELECT a.ordinal,a.fence FROM aegaeon.notification_messages m "
                "JOIN aegaeon.notification_attempts a ON a.environment_id=m.environment_id "
                "AND a.message_id=m.id AND a.id=m.attempt_id AND a.worker_id=m.worker_id "
                "AND a.fence=m.fence WHERE m.environment_id=%s "
                "AND m.purpose='contact_verification' AND m.state='leased' "
                "AND a.admitted_at IS NOT NULL AND a.completed_at IS NULL",
                (environment_id,),
            ).fetchone()
            if attempt is not None:
                break
            require(time.monotonic() < deadline, "worker admission deadline")
            time.sleep(0.025)
    require(attempt == (1, 1), "unexpected admitted attempt")
    lease = contact_queue(admin_url)
    require(len(lease) == 1 and lease[0][1:6] == ("leased", 1, 1, False, False), "missing lease")
    descriptor = os.pidfd_open(child.pid)
    try:
        signal.pidfd_send_signal(descriptor, signal.SIGTERM)
        require(spool_db.execute("SELECT count(*) FROM accepted").fetchone() == (0,), "early mail")
        require(contact_queue(admin_url) == lease, "shutdown replaced an outstanding lease")
        check_occupancy(admin_url, environment_id, 1, 1)
        observe_drain("leased", (2_000, 1, 18_000))
        require(child.poll() is None, "worker abandoned the admitted delivery")
        spool_db.execute("ROLLBACK")
    finally:
        os.close(descriptor)


def deliver_during_shutdown(spool, admin_url, environment_id, deliver, observe_drain):
    with contextlib.closing(spool.connect()) as spool_db:
        spool_db.execute("BEGIN IMMEDIATE")
        stop = partial(
            stop_during_admission,
            spool_db=spool_db,
            admin_url=admin_url,
            environment_id=environment_id,
            observe_drain=observe_drain,
        )
        deliver("proof", expected=["accepted"], before_wait=stop)


def finish_initial_contact(spool, confirm, deliver, occupancy):
    confirm()
    occupancy(1, 2)
    deliver("notice", expected=["accepted"])
    occupancy(0, 2)
    deliver("idle", expected=[])
    check_notice(spool)


def exercise_replacement(spool, perform, confirm, drain, occupancy):
    perform("notification_begin_replacement_contact")
    occupancy(1, 3)
    drain("replacement-proof", expected=["accepted"])
    confirm(replacement=True)
    occupancy(2, 5)
    drain("replacement-notices", expected=["accepted", "accepted"])
    occupancy(0, 5)
    with contextlib.closing(spool.connect()) as db:
        mails = [
            email.message_from_bytes(raw, policy=default)
            for (raw,) in db.execute("SELECT mail FROM accepted")
        ]
    notices = [mail for mail in mails if mail["Subject"] == "Your account contact address changed"]
    require(len(mails) == 5, "expected two proofs and three change notifications")
    recipients = sorted(str(mail["To"]) for mail in notices)
    require(
        recipients == ["Donor@Example.TEST", "Donor@Example.TEST", "Next@Example.TEST"],
        "expected initial notice and replacement notifications at both addresses",
    )
    require(
        all(
            not any(
                re.fullmatch(r"[A-Za-z0-9_-]{43}", line) for line in mail.get_content().splitlines()
            )
            for mail in notices
        ),
        "a change notification contained a proof",
    )
    return recipients


def worker_cycle(directory, worker, env, run):
    def drain(label, key_file, expected, before_wait=None):
        log = directory / (label + ".log")
        arguments = [worker, "--key-file", key_file]
        if before_wait is None:
            arguments.append("--once")
        result = run(
            arguments, environment=env, private_log=log, timeout=60, before_wait=before_wait
        )
        require(result.returncode == 0, "packaged worker cycle failed")
        observed = [
            e["outcome"]
            for e in events(log)
            if e.get("event") == "notification_cycle_completed" and e.get("claimed")
        ]
        require(observed == expected, "unexpected packaged worker outcomes")

    return drain


def qualify(directory, server_package, test_package, admin_url, helpers):
    root, environment, run = helpers
    selected, env = worker_environment(directory, environment)
    config = directory / "notification-keys.json"
    keys = json.loads(config.read_bytes())
    worker = server_package / "bin/aegaeon-notification-worker"

    drain = worker_cycle(directory, worker, env, run)
    with connect(admin_url) as db:
        require(
            db.execute("SELECT count(*) FROM aegaeon.authorization_domains").fetchone() == (0,),
            "fixture must have no domains",
        )
    queue = partial(contact_queue, admin_url)
    occupancy = partial(check_occupancy, admin_url, selected["id"])
    drain_counts = {}

    def observe_drain(phase, expected):
        counts = read_drain_counts(root, run, admin_url, selected["id"])
        require(counts == (*expected, 2_000, 20_000), "rollback queue counts differed")
        drain_counts[phase] = counts

    with serving(root, directory, selected, keys["credential"], run) as spool:
        assert_ineligible_workers_ignored(config, selected, drain, queue, run)
        occupancy(1, 1)
        observe_drain("pending", (2_001, 0, 18_000))
        deliver = partial(drain, key_file=config)
        deliver_during_shutdown(spool, admin_url, selected["id"], deliver, observe_drain)
        occupancy(0, 1)
        perform = partial(contact_operation, directory, test_package, run, env)
        confirm = partial(confirm_delivered_code, spool, directory, perform)
        finish_initial_contact(spool, confirm, deliver, occupancy)
        recipients = exercise_replacement(spool, perform, confirm, deliver, occupancy)
        observe_drain("terminal", (2_000, 0, 18_005))
    final = queue()
    require(
        len(final) == 5 and all(r[1] == "terminal" and r[2] == 1 and r[5] for r in final),
        "invalid completed queue state",
    )
    return {
        "domains": 0,
        "mail_count": len(final),
        "rollback_queue_counts": drain_counts,
        "change_notice_recipients": recipients,
        "attempts": [r[2] for r in final],
        "wrong_scope_unchanged": True,
        "wrong_credential_unchanged": True,
        "same_version_wrong_key_unchanged": True,
        "rendered_code_confirmed": True,
        "graceful_shutdown_with_admitted_proof": True,
        "charged_only_to_physical_capacity": True,
        "public_active": 2_000,
        "public_retained": 20_000,
    }


def qualify_retired(directory, server_package, admin_url, helpers):
    """Rotate the selected generation while a deliverable Environment proof is still pending."""
    root, environment, run = helpers
    selected, env = worker_environment(directory, environment)
    runtime = json.loads((directory / "notification-runtime.json").read_bytes())
    config = directory / "notification-keys.json"
    keys = json.loads(config.read_bytes())
    before = contact_queue(admin_url)
    require(
        len(before) == 1 and before[0][:4] == ("contact_verification", "pending", 0, 0),
        "missing pending Environment proof",
    )
    with serving(root, directory, selected, keys["credential"], run) as spool:
        successor = uuid.uuid4()
        with connect(admin_url) as db:
            db.execute(
                "SELECT aegaeon_lifecycle.activate_v1(%s,%s,%s,%s)",
                (runtime["deployment_id"], runtime["generation"], successor, uuid.uuid4()),
            )
            current = db.execute("SELECT generation FROM aegaeon_lifecycle.current").fetchone()
            require(current == (successor,), "successor generation was not selected")
        log = directory / "retired-worker.log"
        result = run(
            [server_package / "bin/aegaeon-notification-worker", "--key-file", config, "--once"],
            environment=env,
            private_log=log,
            timeout=60,
        )
        require(result.returncode > 0, "retired worker stayed active")
        require(
            not any(e.get("event") == "notification_cycle_completed" for e in events(log)),
            "retired worker completed a poll",
        )
        require(contact_queue(admin_url) == before, "retired worker changed the live proof")
        check_occupancy(admin_url, selected["id"], 1, 1)
        with contextlib.closing(spool.connect()) as db:
            require(db.execute("SELECT count(*) FROM accepted").fetchone() == (0,), "mail accepted")
    return {"retired_worker_exit": result.returncode, "mail_count": 0, "attempts": 0}
