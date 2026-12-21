"""Tests for Pillar 2: Passive Live-Traffic Handshake Sniffer."""

from __future__ import annotations

import base64
import json
import secrets
import socket
import struct
import threading
import time
from typing import List

from cryptoshield.proxy.traffic_sniffer import (
    CLASS_CLASSICAL_ONLY_EXPOSED,
    CLASS_DUAL_METHOD_SAFE,
    CLASS_MTU_SPLIT_RISK,
    CLASS_UNKNOWN,
    REC_AUTO_PATCH_CODE,
    REC_DEPLOY_ZERO_CODE_WRAPPER,
    REC_NO_ACTION_NEEDED,
    PassiveTrafficSniffer,
    build_sample_tls_client_hello,
    parse_tls_client_hello,
)


def test_parse_classical_only_rfc8446_client_hello() -> None:
    raw = build_sample_tls_client_hello("api.payments.internal", hybrid_pqc=False)
    res = parse_tls_client_hello(raw)

    assert res["parsed"] is True
    assert res["is_tls_client_hello"] is True
    assert res["wire_format"] == "rfc8446_binary"
    assert res["sni"] == "api.payments.internal"
    assert res["tls_version"] == "TLS 1.3"
    assert "X25519" in res["supported_groups"]
    assert "secp256r1" in res["supported_groups"]
    assert "secp384r1" in res["supported_groups"]
    assert "X25519MLKEM768" not in res["supported_groups"]
    assert res["hybrid_pqc"] is False
    assert res["key_share_bytes"] == 32
    assert res["mtu_split_risk"] is False
    assert res["classification"] == CLASS_CLASSICAL_ONLY_EXPOSED
    assert res["recommendation"] == REC_AUTO_PATCH_CODE


def test_parse_legacy_tls12_recommends_zero_code_wrapper() -> None:
    raw = build_sample_tls_client_hello("core-ledger.internal", hybrid_pqc=False, legacy_tls12=True)
    res = parse_tls_client_hello(raw)

    assert res["parsed"] is True
    assert res["sni"] == "core-ledger.internal"
    assert res["tls_version"] == "TLS 1.2"
    assert res["hybrid_pqc"] is False
    assert res["classification"] == CLASS_CLASSICAL_ONLY_EXPOSED
    assert res["recommendation"] == REC_DEPLOY_ZERO_CODE_WRAPPER


def test_parse_hybrid_x25519mlkem768_rfc8446_client_hello() -> None:
    raw = build_sample_tls_client_hello("settlements.cryptoshield.internal", hybrid_pqc=True)
    res = parse_tls_client_hello(raw)

    assert res["parsed"] is True
    assert res["wire_format"] == "rfc8446_binary"
    assert res["sni"] == "settlements.cryptoshield.internal"
    assert "X25519MLKEM768" in res["supported_groups"]
    assert "0x11ec" in res["supported_group_ids"]
    assert res["hybrid_pqc"] is True
    assert res["legacy_draft_pqc"] is False
    assert res["key_share_bytes"] == 1216
    assert res["greeting_bytes"] <= 1460
    assert res["mtu_split_risk"] is False
    assert res["classification"] == CLASS_DUAL_METHOD_SAFE
    assert res["recommendation"] == REC_NO_ACTION_NEEDED


def test_parse_legacy_draft_kyber_group_0x6399() -> None:
    raw = build_sample_tls_client_hello(
        "chrome-beta.internal",
        hybrid_pqc=True,
        use_legacy_draft_group=True,
    )
    res = parse_tls_client_hello(raw)

    assert res["parsed"] is True
    assert "X25519Kyber768Draft00" in res["supported_groups"]
    assert "0x6399" in res["supported_group_ids"]
    assert res["hybrid_pqc"] is True
    assert res["legacy_draft_pqc"] is True
    assert res["key_share_bytes"] == 1216


def test_mtu_split_detection_over_1500_bytes() -> None:
    raw = build_sample_tls_client_hello(
        "bloated-handshake.internal",
        hybrid_pqc=True,
        extra_padding_bytes=220,
    )
    assert len(raw) > 1500
    res = parse_tls_client_hello(raw)

    assert res["parsed"] is True
    assert res["sni"] == "bloated-handshake.internal"
    assert res["hybrid_pqc"] is True
    assert res["key_share_bytes"] == 1216
    assert res["greeting_bytes"] == len(raw)
    assert res["exceeds_tcp_mss"] is True
    assert res["exceeds_ethernet_mtu"] is True
    assert res["mtu_split_risk"] is True
    assert res["classification"] == CLASS_MTU_SPLIT_RISK
    assert res["recommendation"] == REC_DEPLOY_ZERO_CODE_WRAPPER


def test_parse_cryptoshield_json_loopback_frames() -> None:
    def _build_cs_record(sni: str, hybrid_pqc: bool) -> bytes:
        ks = {"x25519_pk": base64.b64encode(secrets.token_bytes(32)).decode("ascii")}
        groups = ["X25519"]
        if hybrid_pqc:
            ks["mlkem768_ek"] = base64.b64encode(secrets.token_bytes(1184)).decode("ascii")
            groups = ["X25519MLKEM768"]
        inner = json.dumps(
            {
                "type": "ClientHello",
                "body": {
                    "version": "TLS 1.3",
                    "sni": sni,
                    "supported_groups": groups,
                    "cipher_suites": ["TLS_CHACHA20_POLY1305_SHA256"],
                    "random": secrets.token_hex(32),
                    "key_share": ks,
                },
            },
            separators=(",", ":"),
        ).encode("utf-8")
        ch_bytes = struct.pack("!I", len(inner)) + inner
        outer = json.dumps(
            {
                "record_type": "handshake",
                "encrypted": False,
                "seq": 0,
                "data": base64.b64encode(ch_bytes).decode("ascii"),
            },
            separators=(",", ":"),
        ).encode("utf-8")
        return struct.pack("!I", len(outer)) + outer

    classical_res = parse_tls_client_hello(_build_cs_record("loopback-classic.internal", False))
    assert classical_res["parsed"] is True
    assert classical_res["wire_format"] == "cryptoshield_tls13_json"
    assert classical_res["sni"] == "loopback-classic.internal"
    assert classical_res["hybrid_pqc"] is False
    assert classical_res["key_share_bytes"] == 32
    assert classical_res["classification"] == CLASS_CLASSICAL_ONLY_EXPOSED
    assert classical_res["recommendation"] == REC_AUTO_PATCH_CODE

    hybrid_res = parse_tls_client_hello(_build_cs_record("loopback-hybrid.internal", True))
    assert hybrid_res["parsed"] is True
    assert hybrid_res["wire_format"] == "cryptoshield_tls13_json"
    assert hybrid_res["sni"] == "loopback-hybrid.internal"
    assert hybrid_res["hybrid_pqc"] is True
    assert hybrid_res["key_share_bytes"] == 1216
    assert "X25519MLKEM768" in hybrid_res["supported_groups"]


def test_parse_non_tls_and_truncated_inputs_safely() -> None:
    assert parse_tls_client_hello(b"")["parsed"] is False
    assert parse_tls_client_hello(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")["classification"] == CLASS_UNKNOWN

    # Valid TLS record header but ServerHello (0x02) instead of ClientHello (0x01)
    server_hello_stub = struct.pack("!BHH", 0x16, 0x0303, 6) + b"\x02\x00\x00\x02\x03\x03"
    res = parse_tls_client_hello(server_hello_stub)
    assert res["parsed"] is False
    assert res["is_tls_client_hello"] is False

    # Truncated valid ClientHello
    valid = build_sample_tls_client_hello("trunc.internal", hybrid_pqc=False)
    trunc = parse_tls_client_hello(valid[:20])
    assert trunc["parsed"] is False
    assert trunc["classification"] == CLASS_UNKNOWN


def test_live_tcp_passive_traffic_sniffer_transparent_pass_through() -> None:
    """Spin up a real upstream TCP server behind PassiveTrafficSniffer and verify
    zero byte mutation alongside accurate classification and remediation recommendations."""
    received_by_upstream: List[bytes] = []
    upstream_lock = threading.Lock()
    stop_upstream = threading.Event()

    upstream_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    upstream_srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    upstream_srv.bind(("127.0.0.1", 0))
    upstream_srv.listen(16)
    upstream_srv.settimeout(0.25)
    upstream_port = upstream_srv.getsockname()[1]

    def _upstream_loop() -> None:
        while not stop_upstream.is_set():
            try:
                conn, _ = upstream_srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                chunks = bytearray()
                while True:
                    data = conn.recv(65536)
                    if not data:
                        break
                    chunks.extend(data)
                full_req = bytes(chunks)
                with upstream_lock:
                    received_by_upstream.append(full_req)
                # Echo back a deterministic server acknowledgement containing exact byte count
                reply = f"UPSTREAM_ACK:{len(full_req)}".encode("ascii")
                conn.sendall(reply)
            finally:
                conn.close()

    t_up = threading.Thread(target=_upstream_loop, daemon=True)
    t_up.start()

    try:
        with PassiveTrafficSniffer("127.0.0.1", upstream_port) as sniffer:
            listen_host, listen_port = sniffer.address

            test_cases = [
                (
                    "safe-pqc.bank.internal",
                    build_sample_tls_client_hello("safe-pqc.bank.internal", hybrid_pqc=True) + b"APP_PAYLOAD_1",
                    False,
                ),
                (
                    "modern-exposed.bank.internal",
                    build_sample_tls_client_hello("modern-exposed.bank.internal", hybrid_pqc=False) + b"APP_PAYLOAD_2",
                    False,
                ),
                (
                    "legacy-vault.bank.internal",
                    build_sample_tls_client_hello(
                        "legacy-vault.bank.internal",
                        hybrid_pqc=False,
                        legacy_tls12=True,
                    )
                    + b"APP_PAYLOAD_3",
                    False,
                ),
                (
                    "mtu-fragmented.bank.internal",
                    build_sample_tls_client_hello(
                        "mtu-fragmented.bank.internal",
                        hybrid_pqc=True,
                        extra_padding_bytes=250,
                    ),
                    True,  # send split across two TCP writes to test passive reassembly
                ),
            ]

            for _, payload, split_write in test_cases:
                with socket.create_connection((listen_host, listen_port), timeout=5.0) as sock:
                    if split_write:
                        mid = 40
                        sock.sendall(payload[:mid])
                        time.sleep(0.02)
                        sock.sendall(payload[mid:])
                    else:
                        sock.sendall(payload)
                    sock.shutdown(socket.SHUT_WR)
                    resp = bytearray()
                    while True:
                        chunk = sock.recv(4096)
                        if not chunk:
                            break
                        resp.extend(chunk)
                    assert bytes(resp) == f"UPSTREAM_ACK:{len(payload)}".encode("ascii")

            # Wait briefly for sniffer worker threads to finalize observations
            time.sleep(0.05)
            report = sniffer.summary()

        # Verify every single payload arrived at upstream completely untouched
        assert len(received_by_upstream) == len(test_cases)
        sent_set = {p for _, p, _ in test_cases}
        assert set(received_by_upstream) == sent_set

        # Verify sniffer summary counts and classifications
        assert report["total_connections"] == 4
        assert report["inspected_handshakes"] == 4
        assert report["counts"][CLASS_DUAL_METHOD_SAFE] == 1
        assert report["counts"][CLASS_CLASSICAL_ONLY_EXPOSED] == 2
        assert report["counts"][CLASS_MTU_SPLIT_RISK] == 1

        by_sni = {ep["sni"]: ep for ep in report["endpoints"]}
        assert by_sni["safe-pqc.bank.internal"]["classification"] == CLASS_DUAL_METHOD_SAFE
        assert by_sni["safe-pqc.bank.internal"]["recommendation"] == REC_NO_ACTION_NEEDED
        assert by_sni["safe-pqc.bank.internal"]["key_share_bytes"] == 1216

        assert by_sni["modern-exposed.bank.internal"]["classification"] == CLASS_CLASSICAL_ONLY_EXPOSED
        assert by_sni["modern-exposed.bank.internal"]["recommendation"] == REC_AUTO_PATCH_CODE
        assert by_sni["modern-exposed.bank.internal"]["key_share_bytes"] == 32

        assert by_sni["legacy-vault.bank.internal"]["classification"] == CLASS_CLASSICAL_ONLY_EXPOSED
        assert by_sni["legacy-vault.bank.internal"]["recommendation"] == REC_DEPLOY_ZERO_CODE_WRAPPER

        assert by_sni["mtu-fragmented.bank.internal"]["classification"] == CLASS_MTU_SPLIT_RISK
        assert by_sni["mtu-fragmented.bank.internal"]["mtu_split_risk"] is True
        assert by_sni["mtu-fragmented.bank.internal"]["recommendation"] == REC_DEPLOY_ZERO_CODE_WRAPPER
    finally:
        stop_upstream.set()
        upstream_srv.close()
        t_up.join(timeout=2.0)
