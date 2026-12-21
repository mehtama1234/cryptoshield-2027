"""Tests for Pillar 5: Scheduled Continuous 'Emergency Switch' Readiness Assurance."""

from __future__ import annotations

import copy
import hashlib
import json
import re
import sqlite3
from pathlib import Path

import pytest

from cryptoshield.audit.continuous_assurance import (
    GENESIS_HASH,
    PALETTE_CARD,
    PALETTE_ESPRESSO,
    PALETTE_PAPER,
    PALETTE_RUST,
    ContinuousAssuranceEngine,
    render_trust_badge_svg,
    verify_assurance_bundle,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
SAMPLE_REPO = REPO_ROOT / "sample_enterprise_repo"


def _assert_zero_green_in_svg(svg: str) -> None:
    """Assert that an SVG string contains strictly zero green hex codes or green CSS color names."""
    lower = svg.lower()
    forbidden_names = [
        "green",
        "lime",
        "emerald",
        "teal",
        "olive",
        "mint",
        "chartreuse",
        "seagreen",
        "forestgreen",
        "springgreen",
    ]
    for name in forbidden_names:
        assert name not in lower, f"Forbidden green color keyword '{name}' found in SVG"

    hex_codes = re.findall(r"#([0-9a-fA-F]{6}|[0-9a-fA-F]{3})\b", svg)
    assert len(hex_codes) > 0, "Expected Coffee & Cream hex colors in SVG"
    for code in hex_codes:
        if len(code) == 3:
            r, g, b = (int(c * 2, 16) for c in code)
        else:
            r, g, b = int(code[0:2], 16), int(code[2:4], 16), int(code[4:6], 16)
        # In the Coffee & Cream warm palette, green must never exceed red
        assert not (g > r), f"Green-leaning hex color '#{code}' (RGB={r},{g},{b}) found in SVG"


def test_sequential_runs_hash_chain_and_mldsa_ledger(tmp_path: Path) -> None:
    db_path = tmp_path / "assurance.db"

    with ContinuousAssuranceEngine(db_path) as engine:
        run1 = engine.run_scheduled_check("Acme Financial Corp", target_repo=SAMPLE_REPO)
        run2 = engine.run_scheduled_check("Acme Financial Corp", target_repo=SAMPLE_REPO)

        assert run1["status"] == "PASS"
        assert run1["readiness_score"] == 100
        assert run1["stages_passed"] == 6
        assert run1["total_stages"] == 6
        assert run1["elapsed_ms"] > 0
        assert run1["prev_run_hash"] == GENESIS_HASH
        assert len(run1["run_hash"]) == 64
        assert run1["mldsa44_signature_verified"] is True
        assert run1["regression_detected"] is False

        assert run2["status"] == "PASS"
        assert run2["readiness_score"] == 100
        assert run2["prev_run_hash"] == run1["run_hash"]
        assert run2["run_hash"] != run1["run_hash"]
        assert run2["mldsa44_signature_verified"] is True
        assert run2["regression_detected"] is False

        integrity = engine.verify_ledger_integrity()
        assert integrity["valid"] is True
        assert integrity["total_runs"] == 2
        assert integrity["verified_runs"] == 2
        assert integrity["latest_run_hash"] == run2["run_hash"]
        assert integrity["errors"] == []

    # Re-open from disk with a fresh engine instance and confirm ledger still verifies
    with ContinuousAssuranceEngine(db_path) as reopened:
        integrity2 = reopened.verify_ledger_integrity()
        assert integrity2["valid"] is True
        assert integrity2["total_runs"] == 2
        assert integrity2["verified_runs"] == 2


def test_ledger_detects_direct_sqlite_tampering(tmp_path: Path) -> None:
    db_path = tmp_path / "tamper.db"

    with ContinuousAssuranceEngine(db_path) as engine:
        run1 = engine.run_scheduled_check("Northstar Bank", target_repo=SAMPLE_REPO)
        run2 = engine.run_scheduled_check("Northstar Bank", target_repo=SAMPLE_REPO)
        assert engine.verify_ledger_integrity()["valid"] is True

    # Tamper directly with row 1 in SQLite
    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute(
            "UPDATE assurance_runs SET readiness_score = 42 WHERE run_id = ?",
            (run1["run_id"],),
        )
        conn.commit()
    finally:
        conn.close()

    with ContinuousAssuranceEngine(db_path) as engine:
        integrity = engine.verify_ledger_integrity()
        assert integrity["valid"] is False
        assert integrity["total_runs"] == 2
        assert integrity["verified_runs"] == 1
        assert len(integrity["errors"]) == 1
        err = integrity["errors"][0]
        assert err["run_id"] == run1["run_id"]
        reasons_joined = " ".join(err["reasons"])
        assert "run_hash mismatch" in reasons_joined
        assert "ML-DSA-44 signature verification failed" in reasons_joined

    # Also test tampering run_hash on row 1 so row 2's prev_run_hash chain link breaks
    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute(
            "UPDATE assurance_runs SET run_hash = ? WHERE run_id = ?",
            ("f" * 64, run1["run_id"]),
        )
        conn.commit()
    finally:
        conn.close()

    with ContinuousAssuranceEngine(db_path) as engine:
        integrity = engine.verify_ledger_integrity()
        assert integrity["valid"] is False
        error_run_ids = {e["run_id"] for e in integrity["errors"]}
        assert run1["run_id"] in error_run_ids
        assert run2["run_id"] in error_run_ids


def test_simulated_regression_detection_against_prior_pass(tmp_path: Path) -> None:
    db_path = tmp_path / "regression.db"

    with ContinuousAssuranceEngine(db_path) as engine:
        baseline = engine.run_scheduled_check(
            "Meridian Health", target_repo=SAMPLE_REPO, simulate_regression=False
        )
        assert baseline["status"] == "PASS"
        assert baseline["readiness_score"] == 100
        assert baseline["regression_detected"] is False

        regressed = engine.run_scheduled_check(
            "Meridian Health", target_repo=SAMPLE_REPO, simulate_regression=True
        )
        assert regressed["status"] == "FAIL"
        assert regressed["overall_verdict"] == "ACTION_REQUIRED"
        assert regressed["readiness_score"] < 100
        assert regressed["stages_passed"] == 5
        assert regressed["total_stages"] == 6
        assert regressed["simulated_regression"] is True
        assert regressed["regression_detected"] is True
        assert regressed["regression_details"]["previous_run_id"] == baseline["run_id"]
        assert regressed["regression_details"]["previous_status"] == "PASS"
        assert regressed["regression_details"]["score_delta"] < 0
        assert len(regressed["regression_details"]["regressed_stages"]) == 1

        # Even a failing/regressed drill is faithfully recorded in the tamper-evident ledger
        integrity = engine.verify_ledger_integrity()
        assert integrity["valid"] is True
        assert integrity["total_runs"] == 2
        assert integrity["verified_runs"] == 2


def test_coffee_and_cream_svg_badge_has_zero_green() -> None:
    svg_pass = render_trust_badge_svg("Acme & Co <2027>", "PASS", "CS27-RUN-0001")
    svg_fail = ContinuousAssuranceEngine.render_trust_badge_svg("Acme & Co", "FAIL", "CS27-RUN-0002")

    for svg in (svg_pass, svg_fail):
        assert svg.startswith("<svg ")
        assert svg.strip().endswith("</svg>")
        assert PALETTE_PAPER in svg
        assert PALETTE_CARD in svg
        assert PALETTE_ESPRESSO in svg
        assert PALETTE_RUST in svg
        _assert_zero_green_in_svg(svg)

    assert "Acme &amp; Co &lt;2027&gt;" in svg_pass
    assert "PASS" in svg_pass
    assert "CS27-RUN-0001" in svg_pass
    assert "FAIL" in svg_fail
    assert "ACTION REQUIRED" in svg_fail


def test_insurer_bundle_export_and_offline_verification(tmp_path: Path) -> None:
    db_path = tmp_path / "bundle.db"

    with ContinuousAssuranceEngine(db_path) as engine:
        run1 = engine.run_scheduled_check("Citadel Trust", target_repo=SAMPLE_REPO)
        bundle = engine.export_insurer_bundle()
        bundle_by_id = engine.export_insurer_bundle(run_id=run1["run_id"])

    # Round-trip through JSON to prove full offline portability
    portable_bundle = json.loads(json.dumps(bundle))
    assert portable_bundle["payload"]["run_id"] == run1["run_id"]
    assert portable_bundle["payload"]["organization"] == "Citadel Trust"
    assert portable_bundle["signature_algorithm"] == "NIST-FIPS-204-ML-DSA-44"
    assert "public_key" in portable_bundle
    assert "CryptoShield 2027 Continuous Assurance Bundle" in portable_bundle["markdown_report"]
    assert "Citadel Trust" in portable_bundle["markdown_report"]

    # Standalone offline verification succeeds
    ver = verify_assurance_bundle(portable_bundle)
    assert ver["valid"] is True
    assert ver["digest_valid"] is True
    assert ver["fingerprint_valid"] is True
    assert ver["signature_valid"] is True
    assert ver["errors"] == []

    # Static method alias also succeeds
    assert ContinuousAssuranceEngine.verify_assurance_bundle(bundle_by_id)["valid"] is True

    # Tampering #1: Modify payload without updating digest or signature
    tampered_payload = copy.deepcopy(portable_bundle)
    tampered_payload["payload"]["readiness_score"] = 50
    res1 = verify_assurance_bundle(tampered_payload)
    assert res1["valid"] is False
    assert res1["digest_valid"] is False
    assert res1["signature_valid"] is False

    # Tampering #2: Attacker modifies payload AND recomputes SHA3-256 digest (no ML-DSA-44 secret key)
    tampered_with_digest = copy.deepcopy(portable_bundle)
    tampered_with_digest["payload"]["status"] = "FAIL"
    recomputed = hashlib.sha3_256(
        json.dumps(tampered_with_digest["payload"], sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    tampered_with_digest["payload_sha3_256"] = recomputed
    res2 = verify_assurance_bundle(tampered_with_digest)
    assert res2["valid"] is False
    assert res2["digest_valid"] is True
    assert res2["signature_valid"] is False

    # Tampering #3: Corrupt signature challenge bytes
    tampered_sig = copy.deepcopy(portable_bundle)
    orig_c = tampered_sig["signature"]["c_tilde"]
    flipped = ("0" if orig_c[0] != "0" else "1") + orig_c[1:]
    tampered_sig["signature"]["c_tilde"] = flipped
    res3 = verify_assurance_bundle(tampered_sig)
    assert res3["valid"] is False
    assert res3["digest_valid"] is True
    assert res3["signature_valid"] is False

    # Requesting a non-existent run_id raises ValueError
    with ContinuousAssuranceEngine(db_path) as engine:
        with pytest.raises(ValueError, match="Assurance run not found"):
            engine.export_insurer_bundle(run_id="CS27-RUN-DOES-NOT-EXIST")
