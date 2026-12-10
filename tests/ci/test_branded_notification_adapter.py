"""Exercise the installed adapter, its durable spool and its issuer HTTPS client."""

from __future__ import annotations

import base64
import contextlib
import hashlib
import http.client
import http.server
import json
import ssl
import struct
import sys
import tempfile
import threading
import time
import unittest
import uuid
import zlib
from email import policy
from email.parser import BytesParser
from pathlib import Path
from typing import override
from unittest.mock import patch

from test_notification_adapter import (
    CERTIFICATE,
    ROOT,
    client_tls_context,
    contact_message,
    https_server,
    message,
    post,
    post_response,
    rows,
)

sys.path.insert(0, str(ROOT / "examples/notification-adapter"))
import adapter
import branded_mail
import issuer_logo


def image():
    def chunk(kind, body):
        return (
            struct.pack(">I", len(body)) + kind + body + struct.pack(">I", zlib.crc32(kind + body))
        )

    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 6, 0, 0, 0))
        + chunk(b"sRGB", b"\0")
        + chunk(b"IDAT", zlib.compress(b"\0\x12\x34\x56\xff"))
        + chunk(b"IEND", b"")
    )


@contextlib.contextmanager
def logo_server(blob):
    observed = []
    replies = {"status": 200, "data": blob}

    class Handler(http.server.BaseHTTPRequestHandler):
        @override
        def log_message(self, *_args):
            pass

        def do_GET(self):
            observed.append((self.path, tuple(k.lower() for k in self.headers)))
            self.send_response(replies["status"])
            self.send_header("Content-Type", "image/png")
            if replies["status"] == 302:
                self.send_header("Location", "/redirect-target")
            self.send_header("Content-Length", str(len(replies["data"])))
            self.end_headers()
            if replies.get("trickle"):
                try:
                    for byte in replies["data"]:
                        self.wfile.write(bytes([byte]))
                        self.wfile.flush()
                        time.sleep(0.1)
                except (OSError, ssl.SSLError):
                    return
            else:
                self.wfile.write(replies["data"])

    with http.server.HTTPServer(("127.0.0.1", 0), Handler) as server:
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.minimum_version = ssl.TLSVersion.TLSv1_3
        tls.load_cert_chain(
            CERTIFICATE, ROOT / "crates/server/tests/fixtures/rsa2048-private.pk8.pem"
        )
        server.socket = tls.wrap_socket(server.socket, server_side=True)
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05})
        thread.start()
        try:
            yield f"https://localhost:{server.server_port}", observed, replies
        finally:
            server.shutdown()
            thread.join(timeout=5)
            assert not thread.is_alive()


class BrandedMailTests(unittest.TestCase):
    @override
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.env = str(uuid.uuid4())

    def spool(self, *, domain=False, name="spool", copies=()):
        return adapter.Spool(
            Path(self.directory.name) / (name + ".sqlite"),
            environment_id=None if domain else self.env,
            recipient_ui="https://recipient.example.test/continue" if domain else None,
            issuer="https://issuer.example.test",
            sender="identity@example.test",
            branded_environment_id=self.env,
            issuer_ca=CERTIFICATE,
            template_set_files=copies,
        )

    def envelope(self, purpose, locale="ja"):
        domain = purpose in adapter.SUBJECTS
        if domain:
            value, _ = message(template=purpose, environmentId=self.env)
            if purpose != "organization_invitation":
                value["objectId"] = str(uuid.uuid4())
        else:
            value = contact_message(purpose, 100, self.env)
        value.update(
            version=4, templateVersion=1, scope="organization" if domain else "environment"
        )
        value["presentation"] = {
            "revisionId": str(uuid.uuid4()),
            "locale": locale,
            "serviceName": "Example <&>",
            "colors": {"background": "#ffffff", "text": "#101010", "link": "#16428a"},
            "logoDigest": None,
            "templateSetDigest": branded_mail.template_digest(),
        }
        return value

    def accept(self, spool, value, **kwargs):
        raw = json.dumps(value, separators=(",", ":")).encode()
        return spool.accept(raw, value["messageId"], 100, **kwargs)

    def test_all_installed_purposes_and_languages(self):
        for locale in ("en", "ja"):
            for purpose in (*adapter.SUBJECTS, *adapter.CONTACT_SUBJECTS):
                with self.subTest(purpose=purpose, locale=locale):
                    spool = self.spool(domain=purpose in adapter.SUBJECTS, name=purpose + locale)
                    value = self.envelope(purpose, locale)
                    assert self.accept(spool, value) == 204
                    mail = BytesParser(policy=policy.default).parsebytes(rows(spool)[0][2])
                    plain = mail.get_body(("plain",)).get_content()
                    html = mail.get_body(("html",)).get_content()
                    assert mail["Content-Language"] == locale
                    assert (
                        mail["Subject"] == "Example <&> — " + branded_mail.TITLES[locale][purpose]
                    )
                    assert "Example <&>" in plain
                    assert "Example &lt;&amp;&gt;" in html
                    assert "src=" not in html
                    if purpose in adapter.SUBJECTS:
                        assert adapter.invitation_link(value, spool.recipient_ui) in plain
                        assert "#aegaeon=" in html
                    elif purpose == "contact_verification":
                        assert value["proof"] in plain
                        assert value["proof"] in html
                        assert "<a " not in html
                    else:
                        assert "1970-01-01" in plain
                        assert "<a " not in html
                        assert "Expires" not in plain

    def test_multibyte_issuer_round_trips_in_a_bounded_invitation_link(self):
        spool = self.spool(domain=True)
        spool.issuer += "/" + "é" * 1500
        value = self.envelope("organization_invitation")
        value["issuer"] = spool.issuer
        raw = json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode()
        assert len(raw) < adapter.MAX_BODY
        assert spool.accept(raw, value["messageId"], 100) == 204

        mail = BytesParser(policy=policy.default).parsebytes(rows(spool)[0][2])
        plain = mail.get_body(preferencelist=("plain",)).get_content()
        link = next(line for line in plain.splitlines() if line.startswith(spool.recipient_ui))
        fragment = link.removeprefix(spool.recipient_ui + "#aegaeon=")
        assert 0 < len(fragment) <= 10_923
        decoded = base64.urlsafe_b64decode(fragment + "=" * (-len(fragment) % 4))
        assert len(decoded) <= adapter.MAX_BODY
        assert json.loads(decoded)["issuer"] == spool.issuer
        assert link in mail.get_body(preferencelist=("html",)).get_content()

    def test_closed_schema_exact_scope_and_set(self):
        spool = self.spool()
        for key, replacement, status in [
            ("locale", "fr", 400),
            ("revisionId", "unknown", 400),
            ("templateSetDigest", "0" * 64, 503),
            ("colors", {"background": "#ffffff", "text": "#eeeeee", "link": "#000000"}, 400),
            ("serviceName", "hidden\u202ename", 400),
            ("serviceName", "hidden\u034fname", 400),
            ("logoDigest", "https://other.test/x", 400),
        ]:
            value = self.envelope("contact_changed")
            value["presentation"][key] = replacement
            self.assert_refused(spool, value, status)
        for key, replacement in [
            ("scope", "organization"),
            ("unexpected", True),
            ("proof", "unexpected"),
            ("environmentId", str(uuid.uuid4())),
        ]:
            value = self.envelope("contact_changed")
            value[key] = replacement
            self.assert_refused(spool, value, 400)
        assert rows(spool) == []

    def assert_refused(self, spool, value, status, **kwargs):
        with self.assertRaises(adapter.RefusedError) as result:  # noqa: PT027
            self.accept(spool, value, **kwargs)
        assert result.exception.status == status

    def test_real_tls_fetch_and_inline_mime(self):
        blob = image()
        digest = hashlib.sha256(blob).hexdigest()
        with logo_server(blob) as (issuer, observed, replies):
            spool = self.spool()
            value = self.envelope("contact_verification")
            value["presentation"]["logoDigest"] = digest
            # The reference issuer requires port 443 in deployment. Forward the isolated
            # test origin to a private ephemeral TLS socket at the transport boundary.
            fetch = issuer_logo.fetch
            with patch.object(
                issuer_logo, "fetch", side_effect=lambda _, d, ca: fetch(issuer, d, ca)
            ):
                for status in (404, 302):
                    replies["status"] = status
                    self.assert_refused(spool, value, 503)
                    assert rows(spool) == []
                replies.update(status=200, data=blob + b"wrong")
                self.assert_refused(spool, value, 422)
                replies["data"] = blob
                self.assert_refused(spool, value, 410, current_time=lambda: value["expiresAt"])
                assert rows(spool) == []
                assert self.accept(spool, value) == 204
                before = len(observed)
                replies["status"] = 503
                assert self.accept(spool, value) == 204
                assert len(observed) == before
            for path, fields in observed:
                assert path == "/assets/branding/" + digest + ".png"
                assert not {"cookie", "authorization", "referer"} & set(fields)
            mail = BytesParser(policy=policy.default).parsebytes(rows(spool)[0][2])
            inline = next(p for p in mail.walk() if p.get_content_type() == "image/png")
            assert inline.get_payload(decode=True) == blob
            assert inline.get_content_disposition() == "inline"
            html = mail.get_body(("html",)).get_content()
            assert 'src="cid:' + inline["Content-ID"][1:-1] + '"' in html
            assert issuer not in html

    def test_deadline_covers_the_entire_image_response(self):
        blob = image()
        with logo_server(blob) as (issuer, _observed, replies):
            replies["trickle"] = True
            with self.assertRaises(issuer_logo.LogoUnavailableError):  # noqa: PT027
                issuer_logo.fetch(issuer, hashlib.sha256(blob).hexdigest(), CERTIFICATE)

    def test_bounded_versioned_https_post_and_capability(self):
        spool = self.spool()
        now = int(time.time())
        value = self.envelope("contact_changed", "en")
        value["changedAt"] = now
        value["expiresAt"] = now + 60
        raw = json.dumps(value, separators=(",", ":")).encode().ljust(8192)
        with https_server(spool) as (port, credential):
            conn = http.client.HTTPSConnection(
                "localhost", port, timeout=3, context=client_tls_context()
            )
            try:
                conn.request(
                    "GET", "/capabilities", headers={"Authorization": "Bearer " + credential}
                )
                response = conn.getresponse()
                assert response.status == 200
                formats = json.loads(response.read(16385))["formats"]
                assert [f["wireVersion"] for f in formats] == [3, 4]
                assert formats[-1]["templateSetDigests"] == [branded_mail.template_digest()]
                assert formats[-1]["locales"] == ["en", "ja"]
            finally:
                conn.close()
            assert post(port, credential, raw + b" ", value["messageId"]) == 400
            assert rows(spool) == []
            assert post(port, credential, raw, value["messageId"]) == 204
            assert post(port, credential, raw, value["messageId"]) == 204
            assert len(rows(spool)) == 1

    def test_replacement_retains_both_installed_sets_by_digest(self):
        current = self.envelope("organization_invitation", "ja")
        template_file = Path(self.directory.name) / "release-b.json"
        copy = json.loads(json.dumps(branded_mail.builtin_copy()))
        copy["titles"]["ja"]["organization_invitation"] = "組織へのご招待"
        template_file.write_text(json.dumps(copy, ensure_ascii=False))
        next_set = branded_mail.template_digest(copy)
        new = self.envelope("organization_invitation", "ja")
        new["presentation"]["templateSetDigest"] = next_set
        original = self.spool(domain=True)
        assert self.accept(original, current) == 204
        self.assert_refused(original, new, 503)
        original_mail = rows(original)[0][2]
        replaced = self.spool(domain=True, copies=(template_file,))
        assert self.accept(replaced, current) == 204
        assert rows(replaced)[0][2] == original_mail
        assert self.accept(replaced, new) == 204
        standby = self.spool(domain=True, name="standby", copies=(template_file,))
        assert self.accept(standby, current) == 204
        assert self.accept(standby, new) == 204
        subjects = {
            str(BytesParser(policy=policy.default).parsebytes(row[2])["Subject"])
            for row in rows(standby)
        }
        assert subjects == {"Example <&> — 組織への招待", "Example <&> — 組織へのご招待"}

    def test_permanent_refusal_identifies_only_a_known_v4_envelope(self):
        for purpose in ("contact_verification", "organization_invitation"):
            value = self.envelope(purpose)
            key = value["messageId"]
            value["expiresAt"] = int(time.time()) + 60
            spool = self.spool(domain=purpose in adapter.SUBJECTS, name=purpose)
            with https_server(spool) as (port, credential):
                invalid = {**value, "unexpected": True}
                raw = json.dumps(invalid).encode()
                status, media_type, body = post_response(port, credential, raw, key)
                assert (status, media_type) == (400, "application/json")
                assert json.loads(body) == {
                    "version": 4,
                    "error": "invalid_envelope",
                    "payloadSha256": hashlib.sha256(raw).hexdigest(),
                }
                assert post(port, "wrong", raw, key) == 401
                unknown_set = {**invalid["presentation"], "templateSetDigest": "0" * 64}
                for changed in (
                    {"templateVersion": 2},
                    {"template": "unknown"},
                    {"environmentId": str(uuid.uuid4())},
                    {"messageId": str(uuid.uuid4())},
                    {"presentation": unknown_set},
                ):
                    assert (
                        post(port, credential, json.dumps(invalid | changed).encode(), key) == 400
                    )
                if purpose == "contact_verification":
                    future_notice = value | {
                        "template": "contact_changed",
                        "changedAt": value["expiresAt"],
                    }
                    del future_notice["proof"]
                    assert post(port, credential, json.dumps(future_notice).encode(), key) == 400
                assert rows(spool) == []
                assert post(port, credential, json.dumps(value).encode(), key) == 204
                assert len(rows(spool)) == 1

    def test_unavailable_set_preserves_existing_spool_rows(self):
        spool = self.spool()
        now = int(time.time())
        old = contact_message("contact_verification", 100, self.env)
        assert self.accept(spool, old) == 204
        before = rows(spool)
        value = self.envelope("contact_changed")
        value["changedAt"], value["expiresAt"] = now, now + 60
        value["presentation"]["templateSetDigest"] = "0" * 64
        raw = json.dumps(value, separators=(",", ":")).encode()
        with https_server(spool) as (port, credential):
            assert post(port, credential, raw, value["messageId"]) == 503
            assert rows(spool) == before
            value["presentation"]["templateSetDigest"] = branded_mail.template_digest()
            raw = json.dumps(value, separators=(",", ":")).encode()
            assert post(port, credential, raw, value["messageId"]) == 204
        assert [r[0] for r in rows(spool)] == [value["messageId"]]
