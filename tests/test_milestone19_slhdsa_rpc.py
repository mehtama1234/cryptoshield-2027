"""Milestone 19 Tests: Stateless SLH-DSA (FORS + WOTS+ Merkle) & Agentic PQC-MCP JSON-RPC Gateway."""

from __future__ import annotations

import json
import threading
import urllib.request

from cryptoshield.crypto import slh_dsa
from cryptoshield.proxy.pqc_rpc import run_pqc_rpc_gateway_demo
from cryptoshield.server import create_server


def test_stateless_slh_dsa_fors_hypertree_and_tamper():
    pk, sk = slh_dsa.keygen()
    msg = b"FIPS 205 Stateless SLH-DSA Serverless Release Artifact"
    s1 = slh_dsa.sign(sk, msg)
    s2 = slh_dsa.sign(sk, msg)

    # Randomized stateless signing: two signatures for the same message differ in R, both valid
    assert s1["r_b64"] != s2["r_b64"]
    assert slh_dsa.verify(pk, msg, s1) is True
    assert slh_dsa.verify(pk, msg, s2) is True
    assert slh_dsa.verify(pk, msg + b"x", s1) is False

    # Tamper with FORS entry -> rejected
    bad = json.loads(json.dumps(s1))
    bad["fors"][0]["sk"] = "A" * 44
    assert slh_dsa.verify(pk, msg, bad) is False


def test_agentic_pqc_mcp_jsonrpc_gateway_and_defenses():
    res = run_pqc_rpc_gateway_demo()
    assert res["authorized_call_ok"] is True
    assert res["mldsa44_response_verified"] is True
    assert res["replay_blocked"] is True
    assert res["prompt_injection_scope_blocked"] is True
    assert res["audit_chain_entries"] == 3
    assert res["audit_chain_valid"] is True


def test_live_http_slhdsa_and_rpc_endpoints():
    srv = create_server("127.0.0.1", 0)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        base = f"http://127.0.0.1:{port}"
        req1 = urllib.request.Request(
            f"{base}/api/slhdsa/demo",
            data=b"{}",
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with opener.open(req1) as resp:
            d1 = json.loads(resp.read().decode("utf-8"))
            assert d1["sig1_valid"] is True
            assert d1["sig2_valid"] is True
            assert d1["tamper_rejected"] is True

        req2 = urllib.request.Request(
            f"{base}/api/rpc/demo",
            data=b"{}",
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with opener.open(req2) as resp:
            d2 = json.loads(resp.read().decode("utf-8"))
            assert d2["authorized_call_ok"] is True
            assert d2["prompt_injection_scope_blocked"] is True
    finally:
        srv.shutdown()
        srv.server_close()
