"""End-to-End HTTP Integration Tests for All 5 Commercial Product Pillars & Academy Live Checker."""

from __future__ import annotations

import json
import threading
import urllib.request

from cryptoshield.server import create_server


def _post_json(opener, url: str, payload: dict) -> dict:
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"}, method="POST")
    with opener.open(req) as resp:
        assert resp.status == 200
        return json.loads(resp.read().decode("utf-8"))


def test_all_five_product_pillars_and_academy_checker_over_http():
    srv = create_server("127.0.0.1", 0)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    base = f"http://127.0.0.1:{port}"
    try:
        # Pillar 1: Native Speed Bridge & Benchmark
        p1 = _post_json(opener, f"{base}/api/native/benchmark", {"iterations": 1})
        assert p1["equivalence_verified"] is True
        assert "timings_ms" in p1

        # Pillar 2: Passive Live-Traffic Sniffer
        p2_old = _post_json(opener, f"{base}/api/sniffer/inspect", {"sni": "old.bank.internal", "hybrid_pqc": False})
        assert p2_old["classification"] == "CLASSICAL_ONLY_EXPOSED"
        p2_new = _post_json(opener, f"{base}/api/sniffer/inspect", {"sni": "new.bank.internal", "hybrid_pqc": True})
        assert p2_new["classification"] == "DUAL_METHOD_SAFE"

        # Pillar 3: Self-Serve PR Bot Webhook
        p3 = _post_json(opener, f"{base}/api/pr-bot/webhook", {"provider": "github", "event": "push"})
        assert p3["accepted"] is True
        assert p3["pull_request_draft"]["after_score"] == 100

        # Pillar 4: Internal ACME Paired-Fingerprint Tree Cert Server
        p4 = _post_json(opener, f"{base}/api/acme/enroll", {"dns_names": ["payments.internal"]})
        assert p4["verification"]["all_dns_verified"] is True
        assert p4["size_comparison"]["wire_reduction_pct"] >= 70.0

        # Pillar 5: Scheduled Continuous Assurance + Zero-Green Coffee & Cream SVG Badge
        p5 = _post_json(opener, f"{base}/api/assurance/run", {"org_name": "Acme Financial"})
        assert p5["bundle_verified"] is True
        assert p5["ledger"]["valid"] is True
        assert "<svg" in p5["badge_svg"]
        assert "#22c55e" not in p5["badge_svg"].lower()

        # Bonus: Academy Live Snippet Readiness Checker
        ck = _post_json(
            opener,
            f"{base}/api/academy/check-snippet",
            {
                "filename": "nginx.conf",
                "snippet": "ssl_protocols TLSv1.2;\nssl_ecdh_curve prime256v1;\n",
            },
        )
        assert ck["total_findings"] >= 1
        assert ck["readiness_score"] < 100
    finally:
        srv.shutdown()
        srv.server_close()
