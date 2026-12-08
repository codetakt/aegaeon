"""Read a pinned canonical PNG from the issuer configured for this route."""

from __future__ import annotations

import hashlib
import hmac
import http.client
import re
import ssl
import struct
import subprocess
import sys
import urllib.parse
import zlib
from pathlib import Path

MAX_BYTES = 256 * 1024
FETCH_SECONDS = 5


class LogoUnavailableError(Exception):
    pass


class InvalidLogoError(Exception):
    pass


def png_chunks(data):
    if not data.startswith(b"\x89PNG\r\n\x1a\n") or len(data) > MAX_BYTES:
        raise InvalidLogoError
    offset = 8
    while offset < len(data):
        size = int.from_bytes(data[offset : offset + 4], "big")
        end = offset + 12 + size
        if end > len(data):
            raise InvalidLogoError
        kind = data[offset + 4 : offset + 8]
        chunk = data[offset + 8 : end - 4]
        if zlib.crc32(kind + chunk) != int.from_bytes(data[end - 4 : end], "big"):
            raise InvalidLogoError
        yield kind, chunk
        offset = end


def verify_png(data):
    chunks = iter(png_chunks(data))
    kind, header = next(chunks, (None, b""))
    if kind != b"IHDR" or len(header) != 13:
        raise InvalidLogoError
    w, h, depth, color, compression, filtering, interlace = struct.unpack(">IIBBBBB", header)
    if not (0 < w <= 1024 and 0 < h <= 1024) or (
        depth,
        color,
        compression,
        filtering,
        interlace,
    ) != (8, 6, 0, 0, 0):
        raise InvalidLogoError
    if next(chunks, None) != (b"sRGB", b"\x00"):
        raise InvalidLogoError
    compressed = bytearray()
    for kind, chunk in chunks:
        if kind == b"IEND" and not chunk and next(chunks, None) is None:
            break
        if kind != b"IDAT":
            raise InvalidLogoError
        compressed.extend(chunk)
    else:
        raise InvalidLogoError
    verify_pixels(compressed, w, h)


def verify_pixels(compressed, w, h):
    stride = 1 + 4 * w
    inflater = zlib.decompressobj()
    try:
        pixels = inflater.decompress(compressed, stride * h + 1)
    except zlib.error as error:
        raise InvalidLogoError from error
    if (
        not inflater.eof
        or inflater.unused_data
        or len(pixels) != stride * h
        or any(mode > 4 for mode in pixels[::stride])
    ):
        raise InvalidLogoError


def read_png(issuer, digest, ca_file):
    if not re.fullmatch(r"[0-9a-f]{64}", digest):
        raise InvalidLogoError
    url = urllib.parse.urlsplit(issuer)
    if (
        url.scheme != "https"
        or not url.hostname
        or url.username is not None
        or url.password is not None
        or url.query
        or url.fragment
    ):
        raise InvalidLogoError
    context = ssl.create_default_context(cafile=ca_file or None)
    conn = http.client.HTTPSConnection(
        url.hostname, port=url.port or 443, timeout=FETCH_SECONDS, context=context
    )
    try:
        conn.request("GET", "/assets/branding/" + digest + ".png", headers={"Accept": "image/png"})
        response = conn.getresponse()
        if response.status != 200:
            raise LogoUnavailableError
        if (
            response.headers.get_all("Content-Type") != ["image/png"]
            or response.headers.get("Content-Encoding", "identity") != "identity"
        ):
            raise InvalidLogoError
        data = response.read(MAX_BYTES + 1)
    finally:
        conn.close()
    if not hmac.compare_digest(hashlib.sha256(data).hexdigest(), digest):
        raise InvalidLogoError
    verify_png(data)
    return data


def fetch(issuer, digest, ca_file):
    # A socket timeout alone cannot bound DNS or a response that trickles bytes.
    # The child has no route credential, recipient data or inherited descriptors.
    try:
        result = subprocess.run(  # noqa: S603 - fixed interpreter and local module, no shell
            [
                sys.executable,
                "-I",
                str(Path(__file__).resolve()),
                issuer,
                digest,
                str(ca_file or ""),
            ],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env={},
            timeout=FETCH_SECONDS,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise LogoUnavailableError from error
    if result.returncode == 2:
        raise InvalidLogoError
    if result.returncode != 0:
        raise LogoUnavailableError
    return result.stdout


def main():
    try:
        data = read_png(*sys.argv[1:])
    except InvalidLogoError:
        return 2
    except (OSError, ValueError, http.client.HTTPException, LogoUnavailableError):
        return 1
    sys.stdout.buffer.write(data)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
