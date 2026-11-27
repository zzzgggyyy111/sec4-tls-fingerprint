import struct

from tlsfp import (
    check_stable,
    fingerprint,
    fp_batch,
    normalize_suites,
    parse_client_hello,
)


def _build_client_hello(
    version=0x0303,
    suites=(0x1301, 0x1302),
    extensions=(0x0010, 0x0000, 0x000A),
):
    random = bytes(range(32))
    session_id = b"\xaa\xbb\xcc\xdd"
    suites_bytes = b"".join(struct.pack("!H", item) for item in suites)
    extension_bytes = b"".join(
        struct.pack("!HH", item, 0) for item in extensions
    )
    body = struct.pack("!H", version) + random
    body += bytes([len(session_id)]) + session_id
    body += struct.pack("!H", len(suites_bytes)) + suites_bytes
    body += bytes([1, 0])
    body += struct.pack("!H", len(extension_bytes)) + extension_bytes
    return b"\x01" + len(body).to_bytes(3, "big") + body


def test_parse_client_hello_keeps_version_suites_and_extension_order():
    raw = _build_client_hello(
        version=0x0303,
        suites=(0x1301, 0x1302, 0x1301),
        extensions=(0x0010, 0x0000, 0x000A),
    )
    hello = parse_client_hello(raw)
    assert hello["version"] == 0x0303
    assert hello["suites"] == [0x1301, 0x1302, 0x1301]
    assert hello["extensions"] == [0x0010, 0x0000, 0x000A]


def test_normalize_suites_removes_duplicates_but_keeps_order():
    assert normalize_suites([0x1301, 0x1301, 0x1302, 0x1301]) == [
        0x1301,
        0x1302,
    ]


def test_fingerprint_changes_when_version_or_extensions_change():
    base = {
        "version": 0x0303,
        "suites": [0x1301, 0x1302],
        "extensions": [0x0010, 0x0000, 0x000A],
        "handshake_type": 0x01,
    }
    changed_version = dict(base, version=0x0304)
    changed_extensions = dict(base, extensions=[0x0000, 0x0010])
    assert fingerprint(base) != fingerprint(changed_version)
    assert fingerprint(base) != fingerprint(changed_extensions)


def test_same_client_is_stable_across_field_order():
    first = {
        "version": 0x0303,
        "suites": [0x1301, 0x1302],
        "extensions": [0x0010, 0x0000, 0x000A],
        "handshake_type": 0x01,
        "alpn": ["h2", "http/1.1"],
        "sni": "client.example",
    }
    second = {
        "sni": "client.example",
        "alpn": ["h2", "http/1.1"],
        "handshake_type": 0x01,
        "extensions": [0x0010, 0x0000, 0x000A],
        "suites": [0x1301, 0x1302],
        "version": 0x0303,
    }
    assert check_stable(first, second) is True


def test_fp_batch_keeps_two_connections_independent():
    hellos = [
        {
            "version": 0x0303,
            "suites": [0x1301],
            "extensions": [0x0000],
            "handshake_type": 0x01,
        },
        {
            "version": 0x0304,
            "suites": [0x1301],
            "extensions": [0x0000],
            "handshake_type": 0x01,
        },
    ]
    report = fp_batch(hellos)
    assert report[0]["fingerprint"] != report[1]["fingerprint"]