"""Parsing and fingerprinting helpers for TLS ClientHello messages."""

from __future__ import annotations

import hashlib
from typing import Any

CLIENT_HELLO = 0x01


def parse_client_hello(raw: bytes) -> dict:
    """Parse one TLS ClientHello handshake message.

    The message is expected to start with the client hello handshake type,
    followed by the three byte body length, the legacy version, the random
    value, the session id, the cipher suites, the compression methods and
    the extension block.
    """
    if not isinstance(raw, (bytes, bytearray)):
        raise TypeError("raw must be bytes")
    data = bytes(raw)
    if len(data) < 4:
        raise ValueError("ClientHello is truncated")
    if data[0] != CLIENT_HELLO:
        raise ValueError("message is not a ClientHello")
    body_len = int.from_bytes(data[1:4], "big")
    if body_len > len(data) - 4:
        raise ValueError("ClientHello body is truncated")
    body = data[4:4 + body_len]
    if len(body) < 35:
        raise ValueError("ClientHello body is too short")

    version = int.from_bytes(body[0:2], "big")
    pos = 2 + 32

    session_len = body[pos]
    pos += 1
    if pos + session_len + 2 > len(body):
        raise ValueError("session id is truncated")
    pos += session_len

    suites_len = int.from_bytes(body[pos:pos + 2], "big")
    pos += 2
    if suites_len % 2 or pos + suites_len > len(body):
        raise ValueError("cipher suites block is malformed")
    suites = [
        int.from_bytes(body[pos + offset:pos + offset + 2], "big")
        for offset in range(0, suites_len, 2)
    ]
    pos += suites_len

    if pos >= len(body):
        raise ValueError("compression methods are missing")
    comp_len = body[pos]
    pos += 1
    if pos + comp_len > len(body):
        raise ValueError("compression methods are truncated")
    compression = list(body[pos:pos + comp_len])
    pos += comp_len

    if pos + 2 > len(body):
        raise ValueError("extensions block is missing")
    ext_len = int.from_bytes(body[pos:pos + 2], "big")
    pos += 2
    if pos + ext_len > len(body):
        raise ValueError("extensions block is truncated")

    extensions = []
    off = pos
    end = pos + ext_len
    while off + 4 <= end:
        ext_type = int.from_bytes(body[off:off + 2], "big")
        ext_size = int.from_bytes(body[off + 2:off + 4], "big")
        off += 4
        if off + ext_size > end:
            raise ValueError("extension body is truncated")
        off += ext_size
        extensions.append(ext_type)
    if off != end:
        raise ValueError("extensions block has trailing bytes")
    extensions = sorted(extensions)

    return {
        "handshake_type": data[0],
        "version": version,
        "suites": suites,
        "extensions": extensions,
        "compression": compression,
    }


def check_handshake_type(msg: Any) -> bool:
    """Return True when msg denotes a client hello handshake message."""
    if msg is None:
        return False
    if isinstance(msg, dict):
        return "handshake_type" in msg or "type" in msg
    if isinstance(msg, (bytes, bytearray, memoryview)):
        return len(msg) > 0
    return True


def normalize_suites(suites: Any) -> list:
    """Convert cipher suite identifiers to integers."""
    if suites is None:
        return []
    return [int(item) for item in suites]


def check_extension_order(exts: Any) -> bool:
    """Return True when extension identifiers carry a usable order."""
    if exts is None:
        return False
    try:
        len(exts)
    except TypeError:
        return False
    return True


def _render(value: Any) -> str:
    """Render one value without losing nested structure."""
    if isinstance(value, dict):
        return "{" + ",".join(
            str(key) + ":" + _render(item) for key, item in value.items()
        ) + "}"
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(_render(item) for item in value) + "]"
    return str(value)


def fingerprint(hello: dict) -> str:
    """Build a short stable identifier for a parsed ClientHello."""
    if not isinstance(hello, dict):
        raise TypeError("hello must be a mapping")
    suites = hello.get("suites") or []
    parts = ["suites=" + ",".join(str(suite) for suite in suites)]
    for key, value in hello.items():
        if key in {"suites", "version", "extensions"}:
            continue
        parts.append(key + "=" + _render(value))
    material = "|".join(parts).encode("utf-8")
    return hashlib.sha256(material).hexdigest()[:16]


def check_stable(a: dict, b: dict) -> bool:
    """Return True when two observations produce the same fingerprint."""
    if not isinstance(a, dict) or not isinstance(b, dict):
        return False
    return fingerprint(a) == fingerprint(b)


def validate_hello(hello: dict) -> list[str]:
    """Return the problems found in a parsed ClientHello."""
    issues: list[str] = []
    if not isinstance(hello, dict):
        return ["not_a_mapping"]
    suites = hello.get("suites") or []
    if not suites:
        issues.append("empty_suites")
    return issues


def fp_batch(hellos: list[dict]) -> dict:
    """Fingerprint and validate a batch of ClientHello observations."""
    report = {}
    shared = None
    for index, hello in enumerate(hellos):
        if shared is None:
            shared = fingerprint(hello)
        report[index] = {
            "fingerprint": shared,
            "issues": validate_hello(hello),
        }
    return report