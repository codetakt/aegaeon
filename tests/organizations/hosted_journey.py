"""Exercise the hosted UI from a real reference adapter spool on an isolated network."""

from __future__ import annotations

import contextlib
import email.policy
import hmac
import html
import http.server
import importlib.util
import json
import re
import secrets
import signal
import ssl
import sys
import threading
import time
from collections import Counter
from email.parser import BytesParser
from functools import partial
from pathlib import Path
from urllib.parse import parse_qs

from browser_transport import frontend
from current_database import connect
from delegated_journey import selected
from delivery_journey import require
from hosted_brand_images import check_replicas
from hosted_brand_retention import HostedAssetFixture, verify_retention
from hosted_contact import (
    check_contact_changes_before_join,
    check_unclaimed_invitation,
    decision_counts,
    withdraw_contact,
)
from hosted_schema import stored_rows
from hosted_setup import (
    RETURN_URL,
    SCOPE,
    activate_reviewed_palette,
    configure_store,
    exchange_policy,
    invite_first_admin,
    keys,
    register,
    register_domain,
    routing,
    set_return_destination,
    verify_issuer_ca_startup,
)
from hosted_sso import Application
from issuer_configuration import (
    client_secret,
    policy,
    profile,
    register as register_application,
    user,
)
from issuer_oidc import provision_key
from protocol_client import Client
from protocol_setup import ADMIN, READ


def check_browser_result(result, locale, scenario):
    if result.returncode == 0:
        return
    # Node writes error values and stack frames to the same private stream.
    # Report only line numbers from stack frames belonging to this test script.
    script_url = re.escape(Path(result.args[1]).resolve().as_uri())
    frames = re.findall(
        rf"^ +at (?:[^()\r\n]{{1,160}} \(|async )?{script_url}:([0-9]{{1,5}}):[0-9]{{1,5}}\)?$",
        result.stdout[-16_384:],
        re.MULTILINE,
    )
    message = f"Chromium mailbox walkthrough ({locale}, {scenario}, exit {result.returncode})"
    if frames:
        message += " at hosted_mailbox.mjs lines " + ", ".join(frames[:4])
    raise RuntimeError(message)


class LostRevocationReply:
    def __init__(self):
        self.lock = threading.Lock()
        self.key = secrets.token_bytes(32)
        self.first = None
        self.replayed = threading.Event()

    def __call__(self, body, *, delivered):
        form = parse_qs(body, max_num_fields=2)
        require(
            form.get(b"token_type_hint") == [b"refresh_token"] and len(form.get(b"token", [])) == 1,
            "hosted client revokes one refresh family",
        )
        # Only an ephemeral keyed digest is retained to correlate the two
        # successes. Neither the token nor the digest is written to evidence.
        digest = hmac.digest(self.key, form[b"token"][0], "sha256")
        with self.lock:
            if self.first is None:
                self.first = digest
                return True
            if delivered and hmac.compare_digest(self.first, digest):
                self.replayed.set()
        return False


def certificate(f, name, *alternative_names):
    directory = f.directory
    prefix = directory / name
    extension = prefix.with_suffix(".ext")
    extension.write_text(
        "basicConstraints=critical,CA:FALSE\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:"
        + ",DNS:".join([name, *alternative_names])
        + "\n"
    )
    crt, key, csr = [directory / (name + suffix) for suffix in [".crt", ".key", ".csr"]]
    for args in [
        [
            "req",
            "-new",
            "-newkey",
            "rsa:2048",
            "-noenc",
            "-subj",
            "/CN=" + name,
            "-keyout",
            key,
            "-out",
            csr,
        ],
        [
            "x509",
            "-req",
            "-in",
            csr,
            "-CA",
            directory / "trusted.crt",
            "-CAkey",
            directory / "trusted.key",
            "-CAcreateserial",
            "-days",
            "1",
            "-extfile",
            extension,
            "-out",
            crt,
        ],
    ]:
        require(f.run(["openssl", *args], timeout=15).returncode == 0, "fixture certificate")
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.minimum_version = ssl.TLSVersion.TLSv1_3
    tls.load_cert_chain(crt, key)
    return tls


class Mailbox(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_GET(self):
        if self.headers.get("host") == "client.example.test":
            self.application_page()
            return
        recipients = {
            "/": "invitee@example.test",
            "/member": "person@example.test",
            "/ordinary": "new-member@example.test",
            "/pending": "pending@example.test",
            "/expired": "expired@example.test",
            "/registration": "registration@example.test",
        }
        if self.path not in recipients or self.headers.get("host") != "mailbox.example.org":
            self.send_error(404)
            return
        # This mailbox belongs to one synthetic test recipient. Decode the
        # actual MIME body from the v2 spool rather than reconstructing a link.
        items = []
        with contextlib.closing(self.server.spool.connect()) as db:
            for (mail,) in db.execute("SELECT mail FROM accepted ORDER BY rowid"):
                msg = BytesParser(policy=email.policy.default).parsebytes(mail)
                if str(msg["To"]) != recipients[self.path]:
                    continue
                links = [
                    line
                    for line in msg.get_content().splitlines()
                    if line.startswith(self.server.landing + "#aegaeon=")
                ]
                require(len(links) == 1, "single hosted mail link")
                items.append(
                    '<li><a href="'
                    + html.escape(links[0], quote=True)
                    + '">'
                    + html.escape(str(msg["Subject"]))
                    + "</a></li>"
                )
        page = (
            "<!doctype html><title>Test mailbox</title><ul>" + "".join(items) + "</ul>"
        ).encode()
        self.page(page)

    def application_page(self):
        if self.path.startswith(("/sso/", "/cb?")) and self.server.application is not None:
            self.server.application.serve(self)
        elif self.path in {"/sign-out/en", "/sign-out/ja"}:
            self.signout_form(self.path.rsplit("/", 1)[1])
        elif self.path == "/organizations?state=signed%20out%20%2F%20%2B%20done":
            require(not self.headers.get("Referer"), "sign-out state returned without a referrer")
            self.page(
                b"<!doctype html><title>Application</title>"
                b"<h1>Back at the application after sign-out</h1>"
            )
        elif self.path == "/organizations" and not any(
            self.headers.get(name) for name in ["Referer", "Authorization", "Cookie"]
        ):
            self.server.application_returns += 1
            self.server.after_application_return()
            self.page(b"<!doctype html><title>Application</title><h1>Organization application</h1>")
        else:
            self.send_error(400)

    def signout_form(self, locale):
        fields = {
            "client_id": self.server.logout_client_id,
            "post_logout_redirect_uri": RETURN_URL,
            "ui_locales": locale,
            "state": "signed out / + done",
        }
        inputs = "".join(
            f'<input type="hidden" name="{name}" value="{html.escape(value, quote=True)}">'
            for name, value in fields.items()
        )
        endpoint = html.escape(self.server.logout_endpoint, quote=True)
        self.page(
            (
                "<!doctype html><title>Application</title>"
                f'<form method="post" action="{endpoint}">'
                f"{inputs}<button>Sign out of the application</button></form>"
            ).encode()
        )

    def page(self, page):
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(page)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(page)


@contextlib.contextmanager
def threaded(server):
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()
        thread.join(5)
        require(not thread.is_alive(), "fixture HTTPS server stopped")


@contextlib.contextmanager
def delivery_and_mailbox(f):
    source = f.root / "examples/notification-adapter/adapter.py"
    spec = importlib.util.spec_from_file_location("hosted_reference_adapter", source)
    adapter = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = adapter
    spec.loader.exec_module(adapter)
    landing = f.receipt["issuer"] + "/organization-invitations/hosted"
    spool = adapter.Spool(
        f.directory / "mailbox.sqlite",
        issuer=f.receipt["issuer"],
        recipient_ui=landing,
        sender="postmaster@example.test",
    )
    with threaded(
        adapter.Server(
            ("8.8.8.8", 443), certificate(f, "delivery.example.test"), spool, f.adapter_credential
        )
    ):
        mailbox = http.server.ThreadingHTTPServer(("127.0.0.2", 443), Mailbox)
        mailbox.spool, mailbox.landing = spool, landing
        mailbox.logout_endpoint = f.receipt["issuer"] + "/logout"
        mailbox.logout_client_id = f.app["client"]["clientIdentifier"]
        mailbox.application_returns = 0
        mailbox.application = None
        mailbox.socket = certificate(f, "mailbox.example.org", "client.example.test").wrap_socket(
            mailbox.socket, server_side=True
        )
        with threaded(mailbox):
            yield spool, mailbox
            require(
                mailbox.application_returns == 2, "one application return per configured invitation"
            )


def observe_hosted_protocol(transport, store, client, other_replica):
    transport.frontend.hosted_trace = []
    transport.frontend.hosted_import_observer = ImportObserver(store, other_replica)
    transport.frontend.observed_oauth_client = client
    revocation = LostRevocationReply()
    transport.frontend.hosted_revocation = revocation
    verify_callback_head(transport, store)
    return revocation


class ImportObserver:
    def __init__(self, store, other_replica):
        self.store = store
        self.other_replica = other_replica
        self.receipts = {}
        self.lock = threading.Lock()

    def snapshot(self):
        # Check committed receipts against the primary clock in one read-only statement.
        with connect(self.store) as db:
            now, rows = db.execute("""
                SELECT floor(extract(epoch FROM statement_timestamp()))::bigint,
                       coalesce(jsonb_object_agg(nonce, expires_at), '{}'::jsonb)
                  FROM hosted_invitation.landing_import""").fetchone()
        for nonce, expires in self.receipts.items():
            if nonce in rows:
                require(rows[nonce] == expires, "the committed import deadline changed")
            else:
                require(expires <= now, "a committed import receipt disappeared before expiry")
        return rows

    def verify_replay(self, path, body, headers):
        # Replay the first committed import on the second serving replica.
        other = http.client.HTTPConnection("127.0.0.1", self.other_replica, timeout=10)
        try:
            other.request("POST", path, body, headers)
            response = other.getresponse()
            require(response.status == 403, "second replica refuses consumed landing nonce")
            response.read()
        finally:
            other.close()

    def __call__(self, path, body, headers):
        with self.lock:
            if not self.receipts:
                self.verify_replay(path, body, headers)
            # Only the nonce identifies the row. Keep neither the signed header nor the mail link.
            csrf = next(value for name, value in headers.items() if name.lower() == "x-csrf-token")
            parts = csrf.split(".", 2)
            require(len(parts) == 3, "successful import has a landing nonce")
            nonce = parts[1]
            rows = self.snapshot()
            require(nonce in rows, "successful import has no committed receipt")
            require(nonce not in self.receipts, "landing nonce completed more than one import")
            self.receipts[nonce] = rows[nonce]

    def counts(self):
        with self.lock:
            rows = self.snapshot()
            require(len(self.receipts) > 1, "fresh landings resume across tabs")
            require(rows.keys() <= self.receipts.keys(), "unexpected landing import receipt")
            return {
                "successful": len(self.receipts),
                "retained": len(rows),
                "expired_and_removed": len(self.receipts) - len(rows),
            }


def check_import_recovery(hosted_store, trace, run_browser, password):
    # A shared lock allows the initial HTTP GET to check the store. The import
    # then reaches its normal write timeout. Release the lock before the main
    # journey reopens the same message.
    first = len(trace)
    with connect(hosted_store) as db, db.transaction():
        db.execute("LOCK TABLE hosted_invitation.landing_import IN SHARE MODE")
        before = stored_rows(db)
        count = "SELECT count(*) FROM hosted_invitation.landing_import"
        receipts = db.execute(count).fetchone()
        run_browser(password, "busy-import")
        require(stored_rows(db) == before, "failed import left the flow store intact")
        require(db.execute(count).fetchone() == receipts, "failed import consumed no receipt")
    landing = "/organization-invitations/hosted"
    requests = [row for row in trace[first:] if row[1].startswith(landing)]
    require(
        requests == [("GET", landing, 200), ("POST", landing + "/actions", 503)],
        "healthy mail landing followed by a single unavailable import",
    )
    run_browser(password, "admin")


def verify_callback_head(transport, store):
    callback = "/organization-invitations/hosted/callback"
    with connect(store) as db:
        before = stored_rows(db)
        require(tuple(map(len, before)) == (1, 1), "retained legacy BFF rows before HEAD")
        body = transport.request("HEAD", callback, expected=405)
        _, headers = transport.last_response
        require(
            body == ""
            and headers.get("allow") == "GET"
            and headers.get("cache-control") == "no-store"
            and "location" not in headers
            and "set-cookie" not in headers,
            "bare HEAD advertises GET without redirecting or opening a session",
        )
        require(stored_rows(db) == before, "HEAD preserved all flow and cleanup rows")
        require(
            transport.frontend.hosted_trace == [("HEAD", callback, 405)], "HEAD made no issuer call"
        )


def invite_member(app, org, token, recipient, key):
    context = app.resource("GET", "/organizations/context", token)
    return app.resource(
        "POST",
        f"/organizations/{org}/invitations",
        token,
        body={
            "recipient": recipient,
            "roles": ["member"],
            "lifetimeSeconds": 600,
            "reason": "hosted member invitation",
        },
        headers={
            "if-match": context["organization"]["versionTag"],
            "idempotency-key": key,
        },
    )


def record_cookie_names(f, hosted_store, invitation):
    # Only public cookie names, derived from the fixture's flow row IDs.
    # Chromium can forget this invitation's sign-in without exporting credentials.
    with connect(hosted_store) as db:
        rows = db.execute(
            "SELECT id FROM hosted_invitation.flow WHERE environment=%s AND invitation=%s",
            (f.receipt["environment"], invitation),
        ).fetchall()
    require(rows, "at least one hosted flow for the invitation")
    (f.directory / "member-cookie-names.json").write_text(
        json.dumps([f"__Host-aegaeon-invite-{row[0]}" for row in rows])
    )


def verify_application_access(  # noqa: PLR0913
    f, transport, org, hosted_store, *, admin_password, member_password, accept_member
):
    issuer = f.receipt["issuer"]
    transport.form(
        "/auth/login",
        {"identifier": "invitee@example.test", "password": admin_password},
        json_response=False,
    )
    app = Client(f, transport, f.app_secret)
    token = selected(app, {"identifier": "hosted-first-admin", "privileges": ADMIN})
    member = invite_member(app, org, token, "person@example.test", "hosted-member")
    invite_member(app, org, token, "pending@example.test", "hosted-pending")
    transport.form(
        "/auth/login",
        {"identifier": "person@example.test", "password": member_password},
        json_response=False,
    )
    member_app = Client(f, transport, f.app_secret)
    member_root = member_app.authorize()
    selection = {"identifier": "hosted-first-admin", "privileges": [READ]}
    # A browser honoring an issuer rate-limit window can outlive the 30s
    # access token. Refresh the pre-existing app family before final Accept
    # so the identical live access token can be checked on both sides.
    preaccept = None
    before = None

    def check_before_accept():
        nonlocal preaccept, before
        require(preaccept is None, "one independent grant check before acceptance")
        record_cookie_names(f, hosted_store, member["id"])
        preaccept = member_app.token(
            {"grant_type": "refresh_token", "refresh_token": member_root["refresh_token"]}
        )
        before = member_app.exchange(
            preaccept, issuer + "/organizations", organization=selection, expected=400
        )

    sso = Application(
        member_app,
        app.verified(token, issuer + "/organizations")["sub"],
        member_app.verified(member_root["access_token"], issuer + "/userinfo")["sub"],
        check_before_accept,
    )
    accept_member(sso)
    check_promoted_session(transport)
    require(
        sso.observed == list(sso.subjects) and sso.prior_session_checked,
        "independent application SSO observed account replacement; original app session survived",
    )
    # The pre-membership credential is still live and unselected.
    # The independent client must obtain a new grant with a selection.
    require(preaccept is not None and before is not None, "pre-accept application token exists")
    member_app.verified(preaccept["access_token"], issuer + "/userinfo")
    after = member_app.exchange(
        preaccept, issuer + "/organizations", organization=selection, expected=400
    )
    require(before["error"] == after["error"], "unchanged independent grant")
    renewed = member_app.token(
        {"grant_type": "refresh_token", "refresh_token": preaccept["refresh_token"]}
    )
    require(
        member_app.verified(renewed["access_token"], issuer + "/userinfo")["sub"] == sso.subjects[1]
        and renewed.get("authorization_details") is None,
        "original independent refresh grant remains usable without new membership authority",
    )
    context = member_app.resource("GET", "/organizations/context", selected(member_app, selection))
    require(context["organization"]["id"] == org, "fresh member application context")


def verify_accepted_memberships(f, org, invitation):
    with connect(f.admin) as db:
        records = db.execute(
            "SELECT (SELECT state FROM aegaeon.application_organizations WHERE id=%s), "
            "(SELECT count(*) FROM aegaeon.organization_memberships WHERE organization_id=%s), "
            "(SELECT state FROM aegaeon.organization_invitations WHERE id=%s)",
            (org, org, invitation),
        ).fetchone()
        require(records == ("active", 3, "accepted"), "activated organization with three members")
        recovery = db.execute(
            "SELECT target_user_id IS NOT NULL FROM aegaeon.organization_identity_requests "
            "WHERE invitation_id=%s AND purpose='password_recovery'",
            (invitation,),
        ).fetchall()
        require(sorted(recovery) == [(False,), (True,)], "only registered recipient can recover")
        pending = db.execute(
            "SELECT i.state, count(c.id) FROM aegaeon.organization_invitations i "
            "LEFT JOIN aegaeon.organization_invitation_challenges c ON c.invitation_id=i.id "
            "WHERE i.organization_id=%s AND i.recipient=%s GROUP BY i.id, i.state",
            (org, "pending@example.test"),
        ).fetchall()
        require(pending == [("pending", 0)], "other tab kept its invitation and challenge budget")
        mailed_proof = db.execute(
            "SELECT p.verified_delivery_address IS NULL AND p.email_verified IS NOT TRUE, "
            "c.delivery_revision > 0 AND c.capability_hash IS NOT NULL, "
            "e.data ? 'contact_revision' "
            "FROM aegaeon.organization_invitations i "
            "JOIN aegaeon.organization_invitation_challenges c ON c.id=i.accepted_challenge_id "
            "JOIN aegaeon.organization_authority_events e ON e.organization_id=i.organization_id "
            "AND e.event_type='organization.invitation_accepted' "
            "AND e.data->>'invitation_id'=i.id::text "
            "JOIN aegaeon.end_users u ON u.id::text=e.data->>'recipient_user_id' "
            "LEFT JOIN aegaeon.end_user_profiles p ON p.end_user_id=u.id "
            "WHERE i.organization_id=%s AND i.recipient=%s AND i.state='accepted'",
            (org, "person@example.test"),
        ).fetchall()
        require(
            mailed_proof == [(True, True, False)],
            "the existing account with an unverified address joined using the mailed challenge",
        )
        accepted = db.execute(
            "SELECT data->>'invitation_id', count(*) "
            "FROM aegaeon.organization_authority_events "
            "WHERE organization_id=%s AND event_type='organization.invitation_accepted' "
            "GROUP BY data->>'invitation_id'",
            (org,),
        ).fetchall()
        require(
            len(accepted) == 3 and all(item and count == 1 for item, count in accepted),
            "one acceptance event per invitation",
        )
    return records[1], len(accepted)


def activate_existing_member(api, transport):
    member, activation = user(api)
    password = "Member-" + secrets.token_urlsafe(24) + "-2!"
    transport.form(
        "/auth/activate",
        {
            "token": activation["token"],
            "password": password,
            "password_confirmation": password,
        },
        json_response=False,
    )
    return member, password


def wait_until_invitation_expires(f, invitation):
    with connect(f.admin) as db:
        remaining = db.execute(
            "SELECT greatest(0, expires_at - floor(extract(epoch FROM clock_timestamp()))) "
            "FROM aegaeon.organization_invitations WHERE id=%s",
            (invitation,),
        ).fetchone()[0]
    require(0 <= remaining <= 60, "short invitation deadline")
    time.sleep(float(remaining))


def verify_second_organization_recovery(f, api, org, run_browser, *, controlled_clock):
    if controlled_clock:
        # This isolated database belongs to one deployment. Let previous
        # recipients' local-login buckets expire before creating a new invitation.
        # The two sign-ins at the cutoff and the next second then need no wait.
        with connect(f.admin) as db:
            remaining = db.execute(
                "SELECT COALESCE(ceil(extract(epoch FROM max(expires_at)-clock_timestamp())),0) "
                "FROM aegaeon.runtime_security_budgets WHERE namespace LIKE %s "
                "AND expires_at>clock_timestamp()",
                ("%:rate-limit:local-login",),
            ).fetchone()[0]
        require(0 <= remaining <= 60, "bounded previous local sign-in window")
        if remaining:
            time.sleep(float(remaining) + 1)
    second_org, second_invitation = invite_first_admin(
        api,
        api.base + "/organization-domains/" + f.domain,
        ("hosted-second-org", "Second school"),
        "invitee@example.test",
    )
    # Four CJK ideographs exercise the 12-byte minimum through recovery and sign-in.
    password = "".join(chr(secrets.choice(range(0x4E00, 0xA000))) for _ in range(4))
    with connect(f.admin) as db:
        identifier = db.execute(
            "SELECT subject FROM aegaeon.end_users WHERE environment_id=%s AND email=%s",
            (f.receipt["environment"], "invitee@example.test"),
        ).fetchone()[0]
        before_password = db.execute(
            "SELECT p.id, p.security_revision, p.updated_at, "
            "u.organization_reauthentication_after FROM aegaeon.end_users u "
            "JOIN aegaeon.end_user_password_credentials p ON p.end_user_id=u.id "
            "WHERE u.environment_id=%s AND u.subject=%s AND p.status='ACTIVE'",
            (f.receipt["environment"], identifier),
        ).fetchone()
    run_browser(password, "second-org", invited_org=second_org, recovery_identifier=identifier)
    with connect(f.admin) as db:
        subjects = db.execute(
            "SELECT count(*) FROM aegaeon.organization_memberships a "
            "JOIN aegaeon.organization_memberships b ON a.end_user_id=b.end_user_id "
            "WHERE a.organization_id=%s AND a.state='active' "
            "AND b.organization_id=%s AND b.state='active'",
            (org, second_org),
        ).fetchone()
        after_password = db.execute(
            "SELECT p.id, p.security_revision, p.updated_at, "
            "u.organization_reauthentication_after FROM aegaeon.end_users u "
            "JOIN aegaeon.end_user_password_credentials p ON p.end_user_id=u.id "
            "WHERE u.environment_id=%s AND u.subject=%s AND p.status='ACTIVE'",
            (f.receipt["environment"], identifier),
        ).fetchone()
        require(after_password[0] != before_password[0], "password factor id rotated")
        require(after_password[1] > before_password[1], "password factor revision increased")
        require(after_password[2] > before_password[2], "password credential timestamp advanced")
        require(after_password[3] == before_password[3], "account-wide cutoff unchanged")
        require(
            db.execute(
                "SELECT count(*) FROM aegaeon.end_user_password_credentials "
                "WHERE id=%s AND security_revision=%s AND status='ACTIVE'",
                before_password[:2],
            ).fetchone()
            == (0,),
            "old password session authority no longer has a live factor",
        )
        if controlled_clock:
            cutoff = json.loads((f.directory / "hosted-cutoff.json").read_text())
            # Authentication also updates this timestamp after the reset. The
            # retired factor ledger preserves the exact reset event independently.
            require(
                int(after_password[2].timestamp()) >= cutoff,
                "password credential timestamp covers reset and later authentication",
            )
            retired = db.execute(
                "SELECT floor(extract(epoch FROM retired_at))::bigint "
                "FROM aegaeon.end_user_retired_factor_ids "
                "WHERE factor_id=%s AND factor_kind='password'",
                (before_password[0],),
            ).fetchone()
            require(retired == (cutoff,), "exact old password factor retirement time")
        events = db.execute(
            "SELECT count(*) FROM aegaeon.organization_authority_events "
            "WHERE organization_id=%s "
            "AND event_type='organization.invitation_accepted' "
            "AND data->>'invitation_id'=%s",
            (second_org, str(second_invitation)),
        ).fetchone()
        require(
            subjects == (1,) and events == (1,),
            "one existing member joined the second organization once",
        )
    return second_org, password


def verify_email_membership(f, transport, org, recovered_admin, run_browser):
    second_org, admin_password = recovered_admin
    address = "new-member@example.test"
    password = "New-" + secrets.token_urlsafe(24) + "-2!"
    transport.form(
        "/auth/login",
        {"identifier": "invitee@example.test", "password": admin_password},
        json_response=False,
    )
    app = Client(f, transport, f.app_secret)
    for target, name, scenario in [
        (org, "hosted-first-admin", "new-member"),
        (second_org, "hosted-second-org", "verified-member"),
    ]:
        token = selected(app, {"identifier": name, "privileges": ADMIN})
        invitation = invite_member(app, target, token, address, scenario)
        contact = None
        revision = None
        if scenario == "new-member":
            check_entry = partial(check_unclaimed_invitation, f.admin, invitation["id"], address)
            transport.frontend.invitation_response_checks = [
                ("/organization-invitations/hosted/actions", 200, check_entry),
            ]
            run_browser(None, "forwarded-entry")
            require(not transport.frontend.invitation_response_checks, "observed invitation import")
            check_entry()
        else:
            contact, revision = check_contact_changes_before_join(
                f.admin,
                transport.frontend,
                partial(run_browser, password),
                invitation["id"],
                address,
            )
        transport.frontend.drop_hosted_responses.add("accept")
        run_browser(password, scenario)
        require(
            "accept" not in transport.frontend.drop_hosted_responses,
            "accepted response-loss fixture",
        )
        with connect(f.admin) as db:
            decision = db.execute(
                "SELECT i.state, c.delivery_revision, c.capability_hash IS NULL, "
                "e.data->>'proof_mode', e.data->>'contact_id', "
                "(e.data->>'contact_revision')::bigint, "
                "p.profile_version, c.id, c.request_key, "
                "count(*) OVER () "
                "FROM aegaeon.organization_invitations i "
                "JOIN aegaeon.organization_invitation_challenges c ON c.invitation_id=i.id "
                "JOIN aegaeon.organization_authority_events e "
                "ON e.organization_id=i.organization_id "
                "AND e.event_type='organization.invitation_accepted' "
                "AND e.data->>'invitation_id'=i.id::text "
                "JOIN aegaeon.organization_memberships m ON m.organization_id=i.organization_id "
                "JOIN aegaeon.end_users u ON u.id=m.end_user_id AND u.email=%s "
                "JOIN aegaeon.end_user_profiles p ON p.end_user_id=u.id "
                "WHERE i.id=%s AND c.id=i.accepted_challenge_id AND m.state='active'",
                (address, invitation["id"]),
            ).fetchall()
            require(len(decision) == 1, "one membership and retained decision")
            (
                state,
                delivery,
                unmailed,
                mode,
                contact_id,
                observed_revision,
                profile,
                decision_id,
                key,
                count,
            ) = decision[0]
            expected = f"contact/{contact}/{revision}" if contact else str(profile)
            require(
                (state, delivery, unmailed, mode, count)
                == ("accepted", 0, True, "verified_contact_v1", 1)
                and contact_id == (str(contact) if contact else None)
                and observed_revision == (revision if contact else profile)
                and key == f"verified_contact_v1/{decision_id}/{expected}",
                "replayed the original address-bound decision without mail",
            )
        if contact:
            withdraw_contact(f.admin, contact)
            with connect(f.admin) as db:
                require(
                    decision_counts(db, invitation["id"], address)
                    == ("accepted", True, 1, 1, 1, 1),
                    "Join committed first; withdrawal preserved one membership and acceptance",
                )


def verify_direct_registration(f, api, run_browser, mailbox):
    require(mailbox.application_returns == 1, "first administrator returned to the app")
    mailbox.after_application_return = lambda: None
    recipient = "registration@example.test"
    set_return_destination(f, api, RETURN_URL)
    organization, invitation = invite_first_admin(
        api,
        api.base + "/organization-domains/" + f.domain,
        ("hosted-registration", "Registration school"),
        recipient,
    )
    run_browser(
        "Test-" + secrets.token_urlsafe(24) + "-1!", "registration", invited_org=organization
    )
    with connect(f.admin) as db:
        requests = db.execute(
            "SELECT purpose, count(*) FROM aegaeon.organization_identity_requests "
            "WHERE invitation_id=%s GROUP BY purpose",
            (invitation,),
        ).fetchall()
        require(requests == [("registration", 1)], "one registration and zero recovery requests")
        members = db.execute(
            "SELECT u.email FROM aegaeon.organization_memberships m JOIN aegaeon.end_users u "
            "ON m.end_user_id=u.id WHERE m.organization_id=%s AND m.state='active'",
            (organization,),
        ).fetchall()
        events = db.execute(
            "SELECT count(*) FROM aegaeon.organization_authority_events "
            "WHERE organization_id=%s AND event_type='organization.invitation_accepted' "
            "AND data->>'invitation_id'=%s",
            (organization, str(invitation)),
        ).fetchone()
        require(members == [(recipient,)] and events == (1,), "new recipient accepted exactly once")


def check_promoted_session(transport):
    # The last two navigations had the same anonymous binding. Only the
    # unrelated pending invitation could resume after losing the sign-in cookie.
    action_statuses = [
        status
        for method, path, status in transport.frontend.hosted_trace
        if method == "POST" and path == "/organization-invitations/hosted/actions"
    ]
    require(action_statuses[-2:] == [403, 200], "promoted flow refused; pending flow resumed")


def check_drained_hosted_protocol(transport, lost_revoke, worker):
    require(worker.returncode == 0, "worker drain")
    require(lost_revoke.replayed.wait(45), "retry acknowledged for the same revoked family")
    counts = transport.frontend.hosted_import_observer.counts()
    grants = sorted(transport.frontend.observed_grant_types)
    require(grants == ["authorization_code", "token_exchange"], "hosted OAuth grant types")
    return grants, counts


def check_delivered_messages(spool):
    with contextlib.closing(spool.connect()) as db:
        delivered = [
            BytesParser(policy=email.policy.default).parsebytes(row[0])
            for row in db.execute("SELECT mail FROM accepted ORDER BY rowid")
        ]
        messages = Counter(str(msg["Subject"]) for msg in delivered)
        ordinary = [
            str(msg["Subject"]) for msg in delivered if str(msg["To"]) == "new-member@example.test"
        ]
        require(
            ordinary
            == [
                "Organization invitation",
                "Complete account registration",
                "Organization invitation",
                "Confirm your invitation",
            ],
            "registration mail and one requested challenge after contact withdrawal",
        )
    require(
        messages
        == {
            "Organization invitation": 8,
            "Complete account registration": 3,
            "Recover your account": 3,
            "Confirm your invitation": 10,
        },
        "one email per explicit request, including the five shared admin challenges",
    )
    return messages


def exercise(directory, package, connection, helpers, browser_settings):  # noqa: PLR0915 — ordered, real browser and worker lifecycle.
    chromium, locale, clock_environment = browser_settings
    issuer_clock = clock_environment.get("FAKETIME_TIMESTAMP_FILE")
    f = HostedAssetFixture(directory, package, connection, helpers, retain_operator_session=True)
    issuer = f.receipt["issuer"]
    for usage in ["OIDC_ID_TOKEN_SIGNING", "JWT_ACCESS_TOKEN_SIGNING"]:
        f.serve(usage.lower(), lambda api, u=usage: provision_key(api, f.root, u), restarts=True)
    presentation = (
        {"serviceName": "利用者ポータル", "defaultLocale": "ja"} if locale == "ja" else None
    )
    f.serve(
        "hosted-policy",
        lambda api: policy(
            api,
            extra_scopes=[SCOPE, "documents"],
            access_token_ttl=30,
            presentation=presentation,
            enable_logout=True,
        ),
        restarts=True,
    )
    f.serve("hosted-profile", profile)
    f.domain = f.serve("hosted-domain", register_domain)
    f.registered = f.serve("hosted-client", lambda api: register(f, api))
    f.credentials = f.serve("hosted-client-secret", lambda api: client_secret(api, f.registered))
    f.app = f.serve(
        "application-client",
        lambda api: register_application(
            api, extra_scopes=["documents"], logout_return_uri=RETURN_URL
        ),
    )
    f.app_secret = f.serve("application-secret", lambda api: client_secret(api, f.app))
    f.serve("hosted-exchange", lambda api: exchange_policy(f, api), restarts=True)
    images = f.serve("hosted-palette", activate_reviewed_palette, restarts=True)
    verify_retention(f)
    f.adapter_credential = secrets.token_urlsafe(32)
    f.public = keys(f)
    hosted_store = configure_store(f)
    verify_issuer_ca_startup(f)
    try:
        org, invitation = f.serve("hosted-routing", lambda api: routing(f, api))
    finally:
        (directory / "hosted-management.json").write_text(json.dumps(f.journal))

    def browser(api, replica):
        check_replicas(api, replica, images)
        admin_password = "Test-" + secrets.token_urlsafe(24) + "-1!"
        with (
            frontend(f, api.port, port=443) as transport,
            delivery_and_mailbox(f) as (spool, mailbox),
        ):
            member, member_password = activate_existing_member(api, transport)
            lost_revoke = observe_hosted_protocol(
                transport, hosted_store, f.registered["client"]["clientIdentifier"], replica.port
            )
            # After the first explicit return has reached the independent app,
            # the domain operator changes the destination on the actual issuer.
            mailbox.after_application_return = lambda: set_return_destination(
                f, api, "https://client.example.test/changed"
            )

            def run_browser(
                password, scenario, sso=None, *, invited_org=None, recovery_identifier=None
            ):
                mailbox.application = sso
                result = f.run(
                    ["node", f.root / "tests/organizations/hosted_mailbox.mjs"],
                    environment=f.env | {"AEGAEON_CHROMIUM": str(chromium)},
                    timeout=180,
                    data=json.dumps(
                        {
                            "directory": str(directory),
                            "issuer": issuer,
                            "hostedClientId": f.registered["client"]["clientIdentifier"],
                            "organization": invited_org or org,
                            "secondOrganization": scenario == "second-org",
                            "brandImages": images,
                            "directRegistration": scenario == "registration",
                            "recoveryIdentifier": recovery_identifier,
                            "issuerClock": issuer_clock if invited_org else None,
                            "importStoreBusy": scenario == "busy-import",
                            "password": password,
                            "delegated": scenario == "member",
                            "ordinaryMember": scenario
                            if scenario
                            in {
                                "forwarded-entry",
                                "new-member",
                                "verified-member",
                                "withdrawn-member",
                            }
                            else None,
                            "memberSignInId": member["subject"] if scenario == "member" else None,
                            "locale": locale,
                            "returnUrl": RETURN_URL,
                            "returnClientId": f.app["client"]["clientIdentifier"],
                            "previousPassword": member_password
                            if scenario == "second-org"
                            else admin_password + "2",
                            "parentLifetimeSeconds": 30,
                        }
                    ),
                    private_log=directory / f"browser-{scenario}.log",
                )
                (directory / "hosted-endpoints.json").write_text(
                    json.dumps(transport.frontend.hosted_trace)
                )
                check_browser_result(result, locale, scenario)

            def journey(worker):
                require(worker.poll() is None, "running worker")
                transport.frontend.drop_hosted_responses = {"challenges", "accept"}
                # Route the browser's retry to an independently started BFF
                # once the first recipient challenge has actually committed.
                transport.frontend.hosted_replay_backend = replica.port
                _, short_invitation = invite_first_admin(
                    api,
                    api.base + "/organization-domains/" + f.domain,
                    ("hosted-expiry", "Expiry school"),
                    "expired@example.test",
                    lifetime_seconds=60,
                )
                check_import_recovery(
                    hosted_store, transport.frontend.hosted_trace, run_browser, admin_password
                )
                require(
                    not transport.frontend.drop_hosted_responses
                    and transport.frontend.hosted_replay_backend is None
                    and transport.frontend.backend == replica.port,
                    "second serving replica resumed the lost send and completed acceptance replay",
                )
                # Both replicas have loaded issuer trust. The second flow and cleanup
                # must continue using those clients after the file disappears.
                (directory / "hosted-issuer-ca.pem").unlink()
                # The separate delegated flow opens with no registered destination.
                set_return_destination(f, api, None)
                verify_application_access(
                    f,
                    transport,
                    org,
                    hosted_store,
                    admin_password=admin_password + "2",
                    member_password=member_password,
                    accept_member=lambda sso: run_browser(member_password, "member", sso),
                )
                wait_until_invitation_expires(f, short_invitation)
                recovered_admin = verify_second_organization_recovery(
                    f, api, org, run_browser, controlled_clock=bool(issuer_clock)
                )
                verify_email_membership(f, transport, org, recovered_admin, run_browser)
                verify_direct_registration(f, api, run_browser, mailbox)
                worker.send_signal(signal.SIGTERM)

            worker = f.run(
                [
                    f.package / "bin/aegaeon-notification-worker",
                    "--key-file",
                    directory / "worker.json",
                ],
                environment=f.env,
                timeout=410,
                before_wait=journey,
                private_log=directory / "worker.log",
            )
            grants, receipt_counts = check_drained_hosted_protocol(transport, lost_revoke, worker)
            messages = check_delivered_messages(spool)
        memberships, events = verify_accepted_memberships(f, org, invitation)
        return {
            "hosted_token_grant_types": grants,
            "credential_layout": json.loads((directory / "hosted-form-layout.json").read_text()),
            "accepted_events": events,
            "cross_replica_continuation": True,
            "reopened_mail_after_import_503": True,
            "expired_mail_links": ["invitation", "recipient_challenge"],
            "controlled_same_second_recovery": bool(issuer_clock),
            "locale": locale,
            "hosted_schema": "fresh-and-populated-interrupted-and-retried",
            "lost_revocation_ack_replayed": True,
            "issuer_ca_reused_after_file_removal": True,
            "invalid_issuer_ca_rejected_at_startup": True,
            "single_use_landing_imports": True,
            "landing_import_receipts": receipt_counts,
            "independent_browser_promotion": True,
            "per_invitation_device_admission": True,
            "first_admin": True,
            "new_account_joined_after_registration": True,
            "delegated_member": True,
            "ordinary_member_email_counts": {
                "new": 2,
                "returning_invitation": 1,
                "withdrawal_challenge": 1,
            },
            "fresh_browser_email_sign_in": True,
            "existing_account_joined_second_organization_after_recovery": True,
            "mail_templates": len(messages),
            "adapter_messages": dict(messages),
            "memberships": memberships,
        }

    try:
        return f.serve(
            "hosted-mailbox",
            lambda api: f.serve(
                "hosted-mailbox-replica",
                lambda replica: browser(api, replica),
                extra_environment=clock_environment,
                timeout=420,
            ),
            extra_environment=clock_environment,
            timeout=430,
        ) | {"passed": True}
    finally:
        (directory / "hosted-management.json").write_text(json.dumps(f.journal))
