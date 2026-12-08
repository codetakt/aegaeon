"""Exercise staged and published PNG images using the packaged HTTP endpoints."""

from __future__ import annotations

import base64
import hashlib
import http.client
import struct
import zlib

from delivery_journey import require
from issuer_bootstrap import HOST


def image(shade, width, height):
    def chunk(kind, data):
        return (
            struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))
        )

    header = struct.pack(">IIBBBBB", width, height, 8, 0, 0, 0, 0)
    row = b"\x00" + bytes([shade]) * width
    return base64.b64encode(
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", header)
        + chunk(b"IDAT", zlib.compress(row * height))
        + chunk(b"IEND", b"")
    ).decode("ascii")


def check_image(port, digest, status, *, conditional=False):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    headers = {"Host": HOST, "X-Forwarded-Proto": "https", "Cookie": "irrelevant=fixture"}
    if conditional:
        headers["If-None-Match"] = f'"{digest}"'
    try:
        conn.request("GET", f"/assets/branding/{digest}.png", headers=headers)
        response = conn.getresponse()
        content = response.read()
        require(
            response.status == status, f"asset lookup expected {status}, observed {response.status}"
        )
        require(response.getheader("Set-Cookie") is None, "asset response emitted a cookie")
        cache = response.getheader("Cache-Control", "")
        if status == 404:
            require("no-store" in cache and not content, "staged image became cacheable")
        else:
            require(
                "immutable" in cache and response.getheader("ETag") == f'"{digest}"',
                "asset validator",
            )
            require(response.getheader("X-Content-Type-Options") == "nosniff", "asset nosniff")
            if status == 200:
                require(response.getheader("Content-Type") == "image/png", "asset media type")
                require(hashlib.sha256(content).hexdigest() == digest, "asset content address")
            else:
                require(not content, "conditional image body")
    finally:
        conn.close()


def stage_images(api):
    refs = {}
    for role, shade, width, height in (("lightLogo", 19, 16, 8), ("darkLogo", 233, 8, 16)):
        image_body = {"png": image(shade, width, height)}
        stored, _ = api.call("POST", api.base + "/brandAssets", image_body, expected=201)
        duplicate, _ = api.call("POST", api.base + "/brandAssets", image_body)
        require(duplicate == stored, "canonical PNG upload must deduplicate")
        refs[role] = stored["digest"]
        check_image(api.port, stored["digest"], 404)
    refs["favicon"] = refs["lightLogo"]
    return refs


def check_replicas(api, replica, images):
    require(api.port != replica.port, "independently running serving replicas")
    for serving in (api, replica):
        for digest in set(images.values()):
            check_image(serving.port, digest, 200)
            check_image(serving.port, digest, 304, conditional=True)
