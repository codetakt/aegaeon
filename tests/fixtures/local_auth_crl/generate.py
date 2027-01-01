"""Generate synthetic offline X.509/CRL public fixtures; retain no private keys.

Run with the repository's Python cryptography supplier. Fresh keys and ECDSA
nonces mean regeneration changes DER, while preserving each named contract.
"""

from __future__ import annotations

import base64
import datetime as dt
import json
from dataclasses import dataclass
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID, ObjectIdentifier

NOW = dt.datetime(2027, 1, 1, tzinfo=dt.UTC)
ALGORITHM = bytes.fromhex("300a06082a8648ce3d040302")
UNKNOWN = bytes.fromhex("2a0304")  # 1.2.3.4
OUTPUT = (
    Path(__file__).resolve().parents[3]
    / "crates/server/src/local_auth_verifier/certificate/crl_vectors.json"
)


def tlv(tag, value):
    size = len(value)
    length = (
        bytes([size])
        if size < 128
        else bytes([0x80 | ((size.bit_length() + 7) // 8)])
        + size.to_bytes((size.bit_length() + 7) // 8, "big")
    )
    return bytes([tag]) + length + value


def seq(*values):
    return tlv(0x30, b"".join(values))


def integer(value):
    raw = value.to_bytes(max(1, (value.bit_length() + 7) // 8), "big")
    return tlv(2, b"\0" + raw if raw[0] & 0x80 else raw)


def extension(oid, value, critical=False):
    return seq(tlv(6, oid), b"\x01\x01\xff" if critical else b"", tlv(4, value))


def key():
    return ec.generate_private_key(ec.SECP256R1())


@dataclass(frozen=True)
class CertificateOptions:
    serial: int = 1
    ca: bool = True
    path_len: int = 3
    usage: bool = True
    cert_sign: bool = True
    expired: bool = False
    critical: bool = False


def certificate(name, subject_key, issuer_cert=None, issuer_key=None, **profile):
    options = CertificateOptions(**profile)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    issuer = issuer_cert.subject if issuer_cert else subject
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(subject_key.public_key())
        .serial_number(options.serial)
        .not_valid_before(NOW - dt.timedelta(days=2))
        .not_valid_after(NOW + dt.timedelta(days=-1 if options.expired else 30))
        .add_extension(
            x509.BasicConstraints(options.ca, options.path_len if options.ca else None), True
        )
    )
    if options.usage:
        builder = builder.add_extension(
            x509.KeyUsage(False, False, False, False, False, options.cert_sign, True, False, False),
            True,
        )
    if options.critical:
        builder = builder.add_extension(
            x509.UnrecognizedExtension(ObjectIdentifier("1.2.3.4"), b"\x05\0"), True
        )
    return builder.sign(issuer_key or subject_key, hashes.SHA256())


def utc(value):
    return tlv(0x17, value.strftime("%y%m%d%H%M%SZ").encode())


@dataclass(frozen=True)
class CrlOptions:
    number: int = 1
    raw_number: bytes | None = None
    omit_number: bool = False
    duplicate: bool = False
    number_critical: bool = False
    expired: bool = False
    future: bool = False
    revoked: tuple[int, ...] = ()
    unknown_critical: bool = False
    entry_critical: bool = False


def crl(cert, signing_key, **profile):
    options = CrlOptions(**profile)
    extensions = []
    if not options.omit_number:
        number_value = (
            integer(options.number) if options.raw_number is None else tlv(2, options.raw_number)
        )
        number_ext = extension(bytes.fromhex("551d14"), number_value, options.number_critical)
        extensions.append(number_ext)
        if options.duplicate:
            extensions.append(number_ext)
    if options.unknown_critical:
        extensions.append(extension(UNKNOWN, b"\x05\0", True))
    # Keep the extensions SEQUENCE present even for the missing-options.number control.
    this = NOW + dt.timedelta(hours=1 if options.future else -1)
    next_update = NOW + dt.timedelta(hours=-1 if options.expired else 24)
    entries = []
    for serial in options.revoked:
        entry_extensions = (
            seq(extension(UNKNOWN, b"\x05\0", True)) if options.entry_critical else b""
        )
        entries.append(seq(integer(serial), utc(NOW - dt.timedelta(hours=2)), entry_extensions))
    tbs = seq(
        integer(1),
        ALGORITHM,
        cert.subject.public_bytes(),
        utc(this),
        utc(next_update),
        seq(*entries) if entries else b"",
        tlv(0xA0, seq(*extensions)),
    )
    signature = signing_key.sign(tbs, ec.ECDSA(hashes.SHA256()))
    return seq(tbs, ALGORITHM, tlv(3, b"\0" + signature))


def main():
    root_key, parent_key, issuer_key, wrong_key = key(), key(), key(), key()
    root = certificate("Offline root", root_key)
    parent = certificate("Offline parent", parent_key, root, root_key, serial=2, path_len=1)
    issuer = certificate("Offline issuer", issuer_key, parent, parent_key, serial=3, path_len=0)
    fixtures = {"root": root, "parent": parent, "issuer": issuer}
    fixtures.update(
        {
            "root_expired": certificate("Offline root", root_key, expired=True),
            "root_critical": certificate("Offline root", root_key, critical=True),
            "root_no_usage": certificate("Offline root", root_key, usage=False),
            "root_no_cert_sign": certificate("Offline root", root_key, cert_sign=False),
            "root_not_ca": certificate("Offline root", root_key, ca=False),
            "root_path_len_one": certificate("Offline root", root_key, path_len=1),
            "parent_path_len_zero": certificate(
                "Offline parent", parent_key, root, root_key, serial=2, path_len=0
            ),
            "parent_critical": certificate(
                "Offline parent", parent_key, root, root_key, serial=2, critical=True
            ),
        }
    )
    fixtures = {
        name: cert.public_bytes(serialization.Encoding.DER) for name, cert in fixtures.items()
    }
    fixtures.update(
        {
            "root_crl": crl(root, root_key),
            "parent_crl": crl(parent, parent_key),
            "issuer_crl": crl(issuer, issuer_key),
            "root_revokes_parent": crl(root, root_key, revoked=(2,)),
            "parent_revokes_issuer": crl(parent, parent_key, revoked=(3,)),
            "parent_expired_crl": crl(parent, parent_key, expired=True),
            "parent_future_crl": crl(parent, parent_key, future=True),
            "parent_bad_signature_crl": crl(parent, wrong_key),
            "unknown_critical_crl": crl(root, root_key, unknown_critical=True),
            "unknown_critical_entry": crl(root, root_key, revoked=(2,), entry_critical=True),
            "number_missing": crl(root, root_key, omit_number=True),
            "number_duplicate": crl(root, root_key, duplicate=True),
            "number_critical": crl(root, root_key, number_critical=True),
            "number_zero": crl(root, root_key, number=0),
            "number_max_twenty": crl(root, root_key, raw_number=b"\x7f" + b"\xff" * 19),
            "number_sign_pad_twenty": crl(root, root_key, raw_number=b"\0\x80" + b"\0" * 18),
            "number_twenty_one": crl(root, root_key, raw_number=b"\0\x80" + b"\0" * 19),
            "number_negative": crl(root, root_key, raw_number=b"\x80"),
            "number_nonminimal": crl(root, root_key, raw_number=b"\0\x7f"),
            "number_empty": crl(root, root_key, raw_number=b""),
        }
    )
    OUTPUT.write_text(
        json.dumps(
            {name: base64.b64encode(value).decode() for name, value in sorted(fixtures.items())},
            indent=2,
        )
        + "\n"
    )


if __name__ == "__main__":
    main()
