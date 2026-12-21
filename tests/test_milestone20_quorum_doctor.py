"""Milestone 20 Tests: 2-of-3 Dual-PQC Quorum Governance, 10-Point Doctor & Packaging."""

from __future__ import annotations

import json
import threading
import urllib.request

from cryptoshield.audit.doctor import run_doctor
from cryptoshield.kms.quorum_sign import run_quorum_governance_demo
from cryptoshield.server import PROJECT_ROOT, create_server


def test_dual_pqc_quorum_governance_and_defenses():
    res = run_quorum_governance_demo()
    assert res["valid_2_of_3"]["approved"] is True
    assert res["valid_2_of_3"]["status"] == "QUORUM_APPROVED"
    assert res["valid_2_of_3"]["valid_signer_count"] == 2
    assert res["insufficient_1_of_3_blocked"] is True
    assert res["duplicate_signer_blocked"] is True
    assert res["payload_tamper_blocked"] is True


def test_ten_point_production_doctor_self_test():
    res = run_doctor(PROJECT_ROOT)
    assert res["healthy"] is True
    assert res["passed_count"] == 10
    assert res["total_checks"] == 10


def test_live_http_quorum_and_doctor_endpoints():
    srv = create_server("127.0.0.1", 0)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        base = f"http://127.0.0.1:{port}"
        req_q = urllib.request.Request(
            f"{base}/api/quorum/demo",
            data=b"{}",
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with opener.open(req_q) as resp:
            q = json.loads(resp.read().decode("utf-8"))
            assert q["valid_2_of_3"]["approved"] is True
            assert q["duplicate_signer_blocked"] is True

        with opener.open(f"{base}/api/doctor") as resp:
            doc = json.loads(resp.read().decode("utf-8"))
            assert doc["healthy"] is True
            assert doc["passed_count"] == 10
    finally:
        srv.shutdown()
        srv.server_close()


def test_pyproject_console_script_entrypoint():
    toml = (PROJECT_ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert "[project.scripts]" in toml
    assert 'cryptoshield = "cryptoshield.cli:main"' in toml
