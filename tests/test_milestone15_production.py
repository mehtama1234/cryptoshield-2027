"""Milestone 15 Tests: Live TCP MTC-TLS 1.3, Signed AST+Config PR Pipeline, OpenAPI 3.1 & Docker."""

from __future__ import annotations

import json
import threading
import urllib.request

from cryptoshield.crypto import tls13_mtc
from cryptoshield.openapi import get_openapi_spec
from cryptoshield.remediate.pr_orchestrator import run_automated_pr_pipeline
from cryptoshield.server import PROJECT_ROOT, SAMPLE_REPO, create_server


def test_live_tcp_mtc_tls13_vs_x509_wire_reduction_and_hndl():
    comp = tls13_mtc.compare_live_x509_vs_mtc_tls13()
    assert comp["x509_hybrid_tls13"]["handshake_ok"] is True
    assert comp["mtc_hybrid_tls13"]["handshake_ok"] is True
    assert comp["mtc_hybrid_tls13"]["fits_iw10"] is True
    assert comp["mtc_hybrid_tls13"]["hndl_status"] == "HNDL_IMMUNE"
    assert comp["wire_bytes_saved"] > 10000
    assert comp["wire_reduction_pct"] > 50.0


def test_automated_ast_config_pr_pipeline_with_mldsa44_attestation():
    res = run_automated_pr_pipeline(SAMPLE_REPO, min_gate_score=80)
    assert res["before_gate_passed"] is False
    assert res["after_gate_passed"] is True
    assert res["before_score"] < 50
    assert res["after_score"] == 100
    assert res["mldsa44_attestation_verified"] is True
    assert len(res["files_modified"]) >= 2
    assert "X25519MLKEM768" in res["combined_patch"]
    assert "ML-DSA-44 Attestation" in res["pr_body_markdown"]


def test_openapi_31_spec_and_live_http_endpoints():
    spec = get_openapi_spec()
    assert spec["openapi"] == "3.1.0"
    assert len(spec["paths"]) >= 30

    srv = create_server("127.0.0.1", 0)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        base = f"http://127.0.0.1:{port}"
        with opener.open(f"{base}/api/openapi.json") as resp:
            live_spec = json.loads(resp.read().decode("utf-8"))
            assert live_spec["openapi"] == "3.1.0"

        for ep in ("/api/tls13/mtc-compare", "/api/remediate/pr-pipeline"):
            req = urllib.request.Request(
                f"{base}{ep}",
                data=b"{}",
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with opener.open(req) as resp:
                assert resp.status == 200
                data = json.loads(resp.read().decode("utf-8"))
                assert "error" not in data
    finally:
        srv.shutdown()
        srv.server_close()


def test_production_container_hardening_manifests():
    dockerfile = (PROJECT_ROOT / "Dockerfile").read_text(encoding="utf-8")
    compose = (PROJECT_ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    assert "USER cs27" in dockerfile
    assert "HEALTHCHECK" in dockerfile
    assert "read_only: true" in compose
    assert "no-new-privileges:true" in compose
