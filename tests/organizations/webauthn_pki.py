"""Generate an isolated software authenticator and an offline MDS for the browser test."""

from __future__ import annotations

import base64
import datetime as dt
import json
import uuid

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.x509.oid import NameOID


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def certificate(
    name: str,
    now: dt.datetime,
    issuer: tuple[ec.EllipticCurvePrivateKey, x509.Certificate] | None = None,
    *,
    batch: bool = False,
) -> tuple[ec.EllipticCurvePrivateKey, x509.Certificate]:
    key = ec.generate_private_key(ec.SECP256R1())
    attrs = [x509.NameAttribute(NameOID.COMMON_NAME, name)]
    if batch:
        attrs.extend(
            [
                x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Test"),
                x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, "Authenticator Attestation"),
                x509.NameAttribute(NameOID.COUNTRY_NAME, "JP"),
            ]
        )
    subject = x509.Name(attrs)
    root = issuer is None
    cert = (
        x509.CertificateBuilder()
        .serial_number(x509.random_serial_number())
        .subject_name(subject)
        .issuer_name(subject if issuer is None else issuer[1].subject)
        .not_valid_before(now - dt.timedelta(hours=1))
        .not_valid_after(now + (dt.timedelta(seconds=35) if batch else dt.timedelta(days=7)))
        .public_key(key.public_key())
        .add_extension(x509.BasicConstraints(ca=root, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=not root,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=root,
                crl_sign=root,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .sign(key if issuer is None else issuer[0], hashes.SHA256())
    )
    return key, cert


def main() -> None:
    now = dt.datetime.now(dt.UTC).replace(microsecond=0)
    model = uuid.uuid4()
    metadata = certificate("Metadata root", now)
    attestation = certificate("Attestation root", now)
    signer, signing = certificate("Metadata signer", now, metadata)
    batch, leaf = certificate("Batch", now, attestation, batch=True)
    der = serialization.Encoding.DER

    def crl(key: ec.EllipticCurvePrivateKey, root: x509.Certificate) -> str:
        data = (
            x509.CertificateRevocationListBuilder()
            .issuer_name(root.subject)
            .last_update(now - dt.timedelta(minutes=5))
            .next_update(now + dt.timedelta(days=2))
            .add_extension(x509.CRLNumber(1), critical=False)
            .sign(key, hashes.SHA256())
        )
        return b64(data.public_bytes(der))

    header = {"alg": "ES256", "x5c": [b64(signing.public_bytes(der))]}
    deadline = (now + dt.timedelta(days=2)).replace(hour=0, minute=0, second=0)
    payload = {
        "legalHeader": "Local browser test",
        "no": 1,
        "nextUpdate": deadline.date().isoformat(),
        "entries": [
            {
                "aaguid": str(model),
                "metadataStatement": {
                    "aaguid": str(model),
                    "attestationTypes": ["basic_full"],
                    "attestationRootCertificates": [b64(attestation[1].public_bytes(der))],
                    "keyProtection": ["hardware", "secure_element"],
                    "authenticatorGetInfo": {"aaguid": model.hex, "versions": ["FIDO_2_0"]},
                },
                "statusReports": [
                    {"status": "FIDO_CERTIFIED_L2", "effectiveDate": now.date().isoformat()}
                ],
            }
        ],
    }
    signing_input = ".".join(url(json.dumps(v).encode()) for v in [header, payload])
    r, s = decode_dss_signature(signer.sign(signing_input.encode(), ec.ECDSA(hashes.SHA256())))
    # The ephemeral batch key belongs only to this software test double. It
    # is passed through anonymous pipes and is never retained in the database.
    result = {
        "model": str(model),
        "roots": [b64(v[1].public_bytes(der)) for v in (metadata, attestation)],
        "crls": [crl(*v) for v in (metadata, attestation)],
        "mds": signing_input + "." + url(r.to_bytes(32, "big") + s.to_bytes(32, "big")),
        "expires": int(deadline.timestamp()),
        "leaf": b64(leaf.public_bytes(der)),
        "key": b64(
            batch.private_bytes(
                der, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
            )
        ),
        "not_after": int(leaf.not_valid_after_utc.timestamp()),
    }
    print(json.dumps(result))


if __name__ == "__main__":
    main()
