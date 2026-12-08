"""Version 4 templates installed with the reference adapter."""

from __future__ import annotations

import base64
import hashlib
import html
import json
import re
import unicodedata
from datetime import UTC, datetime
from email.message import EmailMessage
from email.policy import SMTP
from email.utils import formatdate
from pathlib import Path

DIGEST = re.compile(r"[0-9a-f]{64}")
COLOR = re.compile(r"#[0-9a-fA-F]{6}")
ROLES = {"background", "text", "link"}
# Unicode 17 Default_Ignorable_Code_Point, as used by the hosted service-name validator.
IGNORABLE = re.compile(
    r"[\u00ad\u034f\u061c\u115f-\u1160\u17b4-\u17b5\u180b-\u180f"
    r"\u200b-\u200f\u202a-\u202e\u2060-\u206f\u3164\ufe00-\ufe0f"
    r"\ufeff\uffa0\ufff0-\ufff8\U0001bca0-\U0001bca3\U0001d173-\U0001d17a"
    r"\U000e0000-\U000e0fff]"
)

TITLES = {
    "en": {
        "organization_invitation": "Organization invitation",
        "organization_recipient_challenge": "Confirm your invitation",
        "organization_identity_registration": "Complete account registration",
        "organization_identity_recovery": "Recover your account",
        "contact_verification": "Verify your contact address",
        "contact_changed": "Your account contact address changed",
    },
    "ja": {
        "organization_invitation": "組織への招待",
        "organization_recipient_challenge": "招待の本人確認",
        "organization_identity_registration": "アカウント登録の続き",
        "organization_identity_recovery": "パスワードの再設定",
        "contact_verification": "連絡先メールアドレスの確認",
        "contact_changed": "連絡先メールアドレスが変更されました",
    },
}
ACTIONS = {
    "en": {
        "organization_invitation": "View the invitation and choose whether to join.",
        "organization_recipient_challenge": "Continue verifying the address for your invitation.",
        "organization_identity_registration": "Continue setting up your invited account.",
        "organization_identity_recovery": "Reset the password for your invited account.",
    },
    "ja": {
        "organization_invitation": "招待の内容を確認し、参加するかどうかを選んでください。",
        "organization_recipient_challenge": "招待先のメールアドレスを確認してください。",
        "organization_identity_registration": "招待を受けたアカウントの登録を続けてください。",
        "organization_identity_recovery": "アカウントのパスワードを再設定してください。",
    },
}


def builtin_copy():
    return {"titles": TITLES, "actions": ACTIONS}


def template_digest(copy=None):
    """Bind the fixed v1 renderer and the exact canonical bilingual copy."""
    copy = builtin_copy() if copy is None else copy
    source = Path(__file__).read_bytes()
    content = json.dumps(copy, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(
        b"aegaeon-mail-template-v1\0" + len(source).to_bytes(8, "big") + source + content
    ).hexdigest()


def load_copy(path):
    with Path(path).open("rb") as file:
        raw = file.read(16_385)
    if len(raw) > 16_384:
        raise ValueError
    copy = json.loads(raw)
    expected = builtin_copy()
    if not isinstance(copy, dict) or copy.keys() != expected.keys():
        raise ValueError
    for name, locales in expected.items():
        translations = copy[name]
        if not isinstance(translations, dict) or translations.keys() != locales.keys():
            raise ValueError
        for locale, purposes in locales.items():
            texts = translations[locale]
            if not isinstance(texts, dict) or texts.keys() != purposes.keys():
                raise ValueError
            if not all(valid_template_text(text) for text in texts.values()):
                raise ValueError
    return copy


def valid_template_text(text):
    return (
        isinstance(text, str)
        and 0 < len(text) <= 240
        and text.strip() == text
        and unicodedata.is_normalized("NFC", text)
        and not IGNORABLE.search(text)
        and all(unicodedata.category(c) not in {"Cc", "Cs", "Zl", "Zp"} for c in text)
    )


def luminance(color):
    linear = [int(color[i : i + 2], 16) / 255 for i in (1, 3, 5)]
    r, g, b = [v / 12.92 if v <= 0.04045 else ((v + 0.055) / 1.055) ** 2.4 for v in linear]
    return r * 0.2126 + g * 0.7152 + b * 0.0722


def read_presentation(value):
    if not isinstance(value, dict) or set(value) != {
        "revisionId",
        "locale",
        "serviceName",
        "colors",
        "logoDigest",
        "templateSetDigest",
    }:
        raise ValueError
    name = value["serviceName"]
    if (
        not isinstance(name, str)
        or not 1 <= len(name) <= 64
        or name.strip() != name
        or not unicodedata.is_normalized("NFC", name)
        or any(unicodedata.category(c) in {"Cc", "Cs", "Zl", "Zp"} for c in name)
        or IGNORABLE.search(name)
        or not isinstance(value["locale"], str)
        or value["locale"] not in TITLES
        or not isinstance(value["templateSetDigest"], str)
        or not DIGEST.fullmatch(value["templateSetDigest"])
    ):
        raise ValueError
    logo = value["logoDigest"]
    if logo is not None and (not isinstance(logo, str) or not DIGEST.fullmatch(logo)):
        raise ValueError
    colors = value["colors"]
    if (
        not isinstance(colors, dict)
        or colors.keys() != ROLES
        or not all(isinstance(c, str) and COLOR.fullmatch(c) for c in colors.values())
    ):
        raise ValueError
    background = luminance(colors["background"])
    for role in ("text", "link"):
        low, high = sorted([background, luminance(colors[role])])
        if (high + 0.05) / (low + 0.05) < 4.5:
            raise ValueError


def utc_time(timestamp):
    return datetime.fromtimestamp(timestamp, UTC).strftime("%Y-%m-%d %H:%M UTC")


def action_link(value, recipient_ui):
    fragment = {
        k: value[k]
        for k in (
            "issuer",
            "environmentId",
            "domainId",
            "invitationId",
            "objectId",
            "template",
            "deliveryRevision",
            "capability",
            "expiresAt",
        )
    }
    raw = json.dumps(fragment, separators=(",", ":")).encode("utf-8")
    return recipient_ui + "#aegaeon=" + base64.urlsafe_b64encode(raw).decode().rstrip("=")


def message_content(value, recipient_ui, copy):
    locale = value["presentation"]["locale"]
    purpose = value["template"]
    english = locale == "en"
    paragraphs = []
    link = None
    if purpose == "contact_changed":
        changed = utc_time(value["changedAt"])
        paragraphs = [
            f"Your account contact address changed at {changed}."
            if english
            else f"連絡先メールアドレスの変更日時は {changed} です。",
            "If you did not make this change, contact your account administrator."
            if english
            else "心当たりがない場合は、管理者にご連絡ください。",
        ]
    else:
        if purpose == "contact_verification":
            paragraphs = [
                "Enter this code to confirm the contact change you requested."
                if english
                else "連絡先の変更画面に、次の確認コードを入力してください。",
                value["proof"],
                ("Operation" if english else "手続きの識別子") + ": " + value["operationId"],
            ]
        else:
            paragraphs = [copy["actions"][locale][purpose]]
            link = action_link(value, recipient_ui)
        deadline = utc_time(value["expiresAt"])
        paragraphs.append(f"Expires at {deadline}." if english else f"有効期限は {deadline} です。")
    return paragraphs, link


def html_part(presentation, title, paragraphs, link, cid):
    locale, name = presentation["locale"], presentation["serviceName"]
    colors = presentation["colors"]
    style = f"color:{colors['text']};background-color:{colors['background']}"
    body = [f'<html lang="{locale}"><body style="{style}">']
    if cid:
        body.append(f'<img src="cid:{cid}" alt="">')
    body.extend([f"<p>{html.escape(name)}</p>", f"<h1>{html.escape(title)}</h1>"])
    for i, p in enumerate(paragraphs):
        body.append(f"<p>{html.escape(p)}</p>")
        if link and i == 0:
            body.append(
                f'<p><a style="color:{colors["link"]}" href="{html.escape(link, quote=True)}">'
                f"{html.escape(title)}</a></p>"
            )
    body.append("</body></html>")
    return "".join(body)


def message_headers(value, sender, now):
    mail = EmailMessage(policy=SMTP)
    mail["From"], mail["To"] = sender, value.get("recipient") or value["address"]
    mail["Date"] = formatdate(now, usegmt=True)
    mail["Message-ID"] = "<" + value["messageId"] + "@notification.invalid>"
    return mail


def render(value, recipient_ui, mail, png, copy):
    presentation = value["presentation"]
    locale, name = presentation["locale"], presentation["serviceName"]
    title = copy["titles"][locale][value["template"]]
    paragraphs, link = message_content(value, recipient_ui, copy)
    mail["Subject"] = f"{name} — {title}"
    text = [name, title, *paragraphs]
    if link:
        text.insert(-1, link)
    mail.set_content("\n\n".join(text) + "\n")
    cid = value["messageId"] + "@branding.invalid" if png is not None else None
    mail.add_alternative(html_part(presentation, title, paragraphs, link, cid), subtype="html")
    if png is not None:
        mail.get_payload()[-1].add_related(
            png, maintype="image", subtype="png", cid="<" + cid + ">", disposition="inline"
        )
    mail["Content-Language"] = locale
    return mail.as_bytes()
