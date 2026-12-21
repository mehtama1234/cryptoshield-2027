"""Milestone 18 Tests: Multi-Language PQC Codemod (Go/Java/Node/Python) & SPIFFE-PQC Workload Identity."""

from __future__ import annotations

import json
import threading
import urllib.request

from cryptoshield.crypto import spiffe_pqc
from cryptoshield.remediate import multilang
from cryptoshield.server import create_server


def test_multilang_polyglot_pqc_codemod_go_java_node_python():
    res = multilang.run_multilang_codemod_demo()
    assert res["files_refactored"] == 4
    assert res["total_transforms"] >= 12
    by_lang = {f["language"]: f for f in res["files"]}
    assert "X25519MLKEM768" in by_lang["go"]["unified_diff"]
    assert "mlkem.GenerateKey768()" in by_lang["go"]["unified_diff"]
    assert "SHA3-256" in by_lang["java"]["unified_diff"]
    assert "AES/GCM/NoPadding" in by_lang["java"]["unified_diff"]
    assert "ML-DSA-65" in by_lang["java"]["unified_diff"]
    assert "X25519MLKEM768" in by_lang["node"]["unified_diff"]
    assert "ML-DSA-65" in by_lang["node"]["unified_diff"]
    assert "sha3_256" in by_lang["python"]["unified_diff"]


def test_spiffe_pqc_workload_identity_mutual_auth_and_defenses():
    res = spiffe_pqc.run_spiffe_pqc_demo()
    assert res["mutual_auth_ok"] is True
    assert res["session_keys_match"] is True
    assert res["svid_size_bytes"] < 1000
    assert res["replay_blocked"] is True
    assert res["unauthorized_workload_blocked"] is True
    assert res["client_spiffe_id"].startswith("spiffe://cryptoshield-2027.internal/")


def test_live_http_multilang_and_spiffe_endpoints():
    srv = create_server("127.0.0.1", 0)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        base = f"http://127.0.0.1:{port}"
        req_ml = urllib.request.Request(
            f"{base}/api/remediate/multilang",
            data=b"{}",
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with opener.open(req_ml) as resp:
            ml = json.loads(resp.read().decode("utf-8"))
            assert ml["files_refactored"] == 4

        req_sp = urllib.request.Request(
            f"{base}/api/spiffe/demo",
            data=b"{}",
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with opener.open(req_sp) as resp:
            sp = json.loads(resp.read().decode("utf-8"))
            assert sp["mutual_auth_ok"] is True
            assert sp["replay_blocked"] is True
    finally:
        srv.shutdown()
        srv.server_close()
