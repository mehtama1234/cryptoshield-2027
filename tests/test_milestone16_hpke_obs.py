"""Milestone 16 Tests: RFC 9180 X-Wing HPKE, TLS ECH SNI Privacy, Multi-Recipient & Prometheus /metrics."""

from __future__ import annotations

import json
import threading
import urllib.request

import pytest

from cryptoshield.crypto import hpke_pqc, hybrid
from cryptoshield.observability.metrics import MetricsRegistry
from cryptoshield.server import create_server


def test_rfc9180_hpke_xwing_base_and_psk_modes():
    bundle = hybrid.generate_agile_bundle("hpke-test")
    # Base mode multi-message + export
    enc, s = hpke_pqc.setup_base_sender(bundle, info=b"ohttp-2027")
    r = hpke_pqc.setup_base_receiver(enc, bundle, info=b"ohttp-2027")
    assert len(enc) == 1120
    for i in range(3):
        pt = f"sequential-msg-{i}".encode("utf-8")
        ct = s.seal(pt, aad=b"hdr")
        assert r.open(ct, aad=b"hdr") == pt
    assert s.export(b"tls-export", 32) == r.export(b"tls-export", 32)

    # PSK mode: matching PSK succeeds, wrong PSK fails
    enc_p, sp = hpke_pqc.setup_base_sender(bundle, info=b"psk-chan", psk=b"shared-psk-32-bytes-0123456789ab", psk_id=b"id1")
    rp_ok = hpke_pqc.setup_base_receiver(enc_p, bundle, info=b"psk-chan", psk=b"shared-psk-32-bytes-0123456789ab", psk_id=b"id1")
    rp_bad = hpke_pqc.setup_base_receiver(enc_p, bundle, info=b"psk-chan", psk=b"wrong-psk-32-bytes-0000000000000", psk_id=b"id1")
    ct_p = sp.seal(b"psk-secret")
    assert rp_ok.open(ct_p) == b"psk-secret"
    with pytest.raises(ValueError):
        rp_bad.open(ct_p)


def test_hpke_ech_sni_privacy_and_multi_recipient_lab():
    res = hpke_pqc.run_hpke_ech_and_multi_recipient_lab()
    assert res["xwing_enc_bytes"] == 1120
    assert res["ech_sni_privacy"]["sensitive_sni_hidden_on_wire"] is True
    assert res["ech_sni_privacy"]["inner_decrypted_sni"] == "treasury-swift.internal"
    assert res["ech_sni_privacy"]["seq2_roundtrip_ok"] is True
    assert res["ech_sni_privacy"]["exporter_secret_match"] is True
    assert res["multi_recipient_envelope"]["all_authorized_decrypted"] is True
    assert res["multi_recipient_envelope"]["unauthorized_blocked"] is True


def test_prometheus_metrics_and_slo_alert_engine():
    reg = MetricsRegistry()
    reg.inc_request()
    reg.inc_handshake()
    reg.inc_downgrade_blocked()
    reg.update_state(kms_coverage_pct=50.0, scan_score=40.0, policy_compliant=False)

    alerts = reg.evaluate_alerts()
    assert alerts["healthy"] is False
    ids = {a["id"] for a in alerts["alerts"]}
    assert "P0_NON_COMPLIANT_POLICY" in ids
    assert "P1_VAULT_BELOW_100_PQC" in ids
    assert "P1_REPO_BELOW_2027_GATE" in ids

    text = reg.render_prometheus_text()
    assert "# TYPE cryptoshield_api_requests_total counter" in text
    assert "cryptoshield_downgrades_blocked_total 1" in text
    assert "cryptoshield_kms_pqc_coverage_ratio 0.5" in text


def test_live_http_metrics_alerts_and_hpke_endpoints():
    srv = create_server("127.0.0.1", 0)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        base = f"http://127.0.0.1:{port}"
        with opener.open(f"{base}/metrics") as resp:
            assert resp.status == 200
            body = resp.read().decode("utf-8")
            assert "cryptoshield_api_requests_total" in body

        with opener.open(f"{base}/api/alerts") as resp:
            alerts = json.loads(resp.read().decode("utf-8"))
            assert "alerts" in alerts

        req = urllib.request.Request(
            f"{base}/api/hpke/lab",
            data=b"{}",
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with opener.open(req) as resp:
            hpke = json.loads(resp.read().decode("utf-8"))
            assert hpke["ech_sni_privacy"]["sensitive_sni_hidden_on_wire"] is True
            assert hpke["multi_recipient_envelope"]["all_authorized_decrypted"] is True
    finally:
        srv.shutdown()
        srv.server_close()
