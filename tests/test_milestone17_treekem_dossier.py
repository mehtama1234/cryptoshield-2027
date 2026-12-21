"""Milestone 17 Tests: RFC 9420 PQ-TreeKEM O(log N) Group Eviction & Executive HTML Audit Dossier."""

from __future__ import annotations

import json
import threading
import urllib.request

import pytest

from cryptoshield.audit.html_report import generate_executive_html_dossier
from cryptoshield.crypto import pq_treekem
from cryptoshield.server import SAMPLE_REPO, create_server


def test_pq_treekem_ologn_commit_and_eviction_lockout():
    res = pq_treekem.run_pq_treekem_demo(group_size=8)
    assert res["epoch0_broadcast"]["all_active_ok"] is True
    # Pure O(log2(8)) = 3 X-Wing HPKE ciphertexts for full 8-node refresh!
    assert res["epoch1_ologn_refresh"]["xwing_hpke_ciphertexts_sent"] == 3
    assert res["epoch1_broadcast"]["all_active_ok"] is True
    # Eviction of node-03 locks out node-03 while all 7 remaining nodes decrypt!
    assert res["epoch2_eviction_commit"]["evicted"] == "node-03"
    assert res["epoch2_broadcast"]["all_active_ok"] is True
    assert res["epoch2_broadcast"]["all_evicted_blocked"] is True
    assert res["epoch2_broadcast"]["active_members_decrypted"] == 7
    assert res["epoch2_broadcast"]["evicted_members_blocked"] == 1


def test_pq_treekem_evicted_member_cannot_commit():
    grp = pq_treekem.TreeKEMGroup(member_names=["a", "b", "c", "d"])
    grp.commit_update(committer_idx=0, evict_idx=2)
    with pytest.raises(ValueError, match="Evicted member"):
        grp.commit_update(committer_idx=2)


def test_executive_html_dossier_generation(tmp_path):
    out_file = tmp_path / "dossier.html"
    res = generate_executive_html_dossier(SAMPLE_REPO, output_path=out_file)
    assert res["overall_verdict"] == "CERTIFIED_2027_READY"
    assert out_file.exists()
    html_text = out_file.read_text(encoding="utf-8")
    assert "CryptoShield 2027 — Executive Readiness Report" in html_text
    assert "#f3ede2" in html_text
    assert "#dcfce7" not in html_text
    assert "MTC-TLS 1.3" in html_text
    assert "PQ-TreeKEM" in html_text
    assert "FIPS 204 ML-DSA-44" in html_text


def test_live_http_treekem_and_dossier_endpoints():
    srv = create_server("127.0.0.1", 0)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        base = f"http://127.0.0.1:{port}"
        req = urllib.request.Request(
            f"{base}/api/treekem/demo",
            data=json.dumps({"group_size": 4}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with opener.open(req) as resp:
            tk = json.loads(resp.read().decode("utf-8"))
            assert tk["epoch1_ologn_refresh"]["xwing_hpke_ciphertexts_sent"] == 2
            assert tk["epoch2_broadcast"]["all_evicted_blocked"] is True

        with opener.open(f"{base}/api/dossier.html") as resp:
            assert resp.status == 200
            body = resp.read().decode("utf-8")
            assert "CERTIFIED_2027_READY" in body
    finally:
        srv.shutdown()
        srv.server_close()
