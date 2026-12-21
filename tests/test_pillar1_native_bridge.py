"""Tests for Pillar 1: Verified Native Speed Bridge & Side-by-Side Benchmark."""

from __future__ import annotations

import hashlib

import pytest

from cryptoshield.crypto import mlkem
from cryptoshield.crypto.native_bridge import (
    BACKEND_PURE_PYTHON,
    NativeLibraryProbe,
    VerifiedSpeedBridge,
    run_backend_benchmark,
    run_constant_time_check,
)


def test_native_library_probe_structure() -> None:
    """NativeLibraryProbe reports exact structure for all 4 target native libs."""
    probe = NativeLibraryProbe()
    report = probe.probe_all()

    assert isinstance(report["platform"], str) and report["platform"]
    assert isinstance(report["python_version"], str) and report["python_version"]
    assert isinstance(report["available_native_libs"], list)
    assert isinstance(report["constant_time_native_available"], bool)
    assert report["fallback_backend"] == BACKEND_PURE_PYTHON
    assert isinstance(report["recommended_backend"], str)

    expected_libs = {"liboqs", "mlkem_native", "libcrux", "openssl_libcrypto"}
    assert set(report["libraries"].keys()) == expected_libs

    for lib_name, entry in report["libraries"].items():
        assert entry["name"] == lib_name
        assert isinstance(entry["available"], bool)
        assert entry["library_path"] is None or isinstance(entry["library_path"], str)
        assert entry["version"] is None or isinstance(entry["version"], str)
        assert isinstance(entry["detected_symbols"], list)
        assert isinstance(entry["constant_time"], bool)
        assert isinstance(entry["capabilities"], dict)
        assert "ml_kem_768" in entry["capabilities"]
        assert "ml_dsa_44" in entry["capabilities"]
        assert isinstance(entry["reason"], str) and len(entry["reason"]) > 0


def test_bridge_mlkem768_roundtrip_and_tamper_implicit_rejection() -> None:
    """ML-KEM-768 keygen/encaps/decaps roundtrip and FO implicit rejection via bridge."""
    bridge = VerifiedSpeedBridge()

    ek, dk = bridge.mlkem768_keygen()
    assert len(ek) == mlkem.EK_BYTES == 1184
    assert len(dk) == mlkem.DK_BYTES == 2400

    ss_enc, ct = bridge.mlkem768_encaps(ek)
    assert len(ss_enc) == mlkem.SS_BYTES == 32
    assert len(ct) == mlkem.CT_BYTES == 1088

    ss_dec = bridge.mlkem768_decaps(dk, ct)
    assert ss_dec == ss_enc

    # Flip 1 bit in ciphertext -> must trigger Fujisaki-Okamoto implicit rejection
    tampered = bytearray(ct)
    tampered[0] ^= 0x01
    ct_tampered = bytes(tampered)

    ss_tampered = bridge.mlkem768_decaps(dk, ct_tampered)
    assert len(ss_tampered) == 32
    assert ss_tampered != ss_enc

    # Verify exact FIPS 203 implicit rejection formula: SHAKE256(z || ct_tampered)[:32]
    z_secret = dk[-32:]
    expected_k_bar = hashlib.shake_256(z_secret + ct_tampered).digest(32)
    assert ss_tampered == expected_k_bar


def test_bridge_mldsa44_roundtrip_and_tamper_rejection() -> None:
    """ML-DSA-44 keygen/sign/verify roundtrip and tamper rejection via bridge."""
    bridge = VerifiedSpeedBridge()
    msg = b"CryptoShield 2027 Pillar 1 ML-DSA-44 verification payload"

    pk, sk = bridge.mldsa44_keygen()
    sig = bridge.mldsa44_sign(sk, msg)

    assert bridge.mldsa44_verify(pk, msg, sig) is True
    assert bridge.mldsa44_verify(pk, msg + b"x", sig) is False

    # Tamper with c_tilde in signature
    bad_sig = dict(sig)
    bad_sig["c_tilde"] = ("00" * 32) if sig["c_tilde"] != ("00" * 32) else ("ff" * 32)
    assert bridge.mldsa44_verify(pk, msg, bad_sig) is False


def test_bridge_prefer_native_false_uses_pure_python() -> None:
    """Disabling native preference deterministically routes to pure-Python reference."""
    bridge = VerifiedSpeedBridge(prefer_native=False)
    assert bridge.active_backend == BACKEND_PURE_PYTHON
    assert bridge.active_kem_backend == BACKEND_PURE_PYTHON
    assert bridge.active_dsa_backend == BACKEND_PURE_PYTHON
    assert bridge.constant_time_backend is False


def test_verify_backend_equivalence_deterministic() -> None:
    """verify_backend_equivalence passes all KAT/interop checks deterministically."""
    bridge = VerifiedSpeedBridge()
    rep1 = bridge.verify_backend_equivalence()
    rep2 = bridge.verify_backend_equivalence()

    assert rep1["verified"] is True
    assert rep2["verified"] is True
    assert all(rep1["checks"].values())
    assert rep1["checks"]["mlkem768_sizes_valid"] is True
    assert rep1["checks"]["mlkem768_deterministic_kat"] is True
    assert rep1["checks"]["mlkem768_decaps_equivalence"] is True
    assert rep1["checks"]["mlkem768_implicit_rejection_exact"] is True
    assert rep1["checks"]["mldsa44_deterministic_kat"] is True
    assert rep1["checks"]["mldsa44_verify_valid"] is True
    assert rep1["checks"]["mldsa44_reject_tampered_msg"] is True

    # KAT digests must be 100% reproducible across repeated runs
    assert rep1["kat_digests"] == rep2["kat_digests"]


def test_run_constant_time_check() -> None:
    """run_constant_time_check returns non-flaky timing & Welch's t diagnostics."""
    report = run_constant_time_check(samples=8)

    assert report["samples"] == 8
    assert report["implicit_rejection_verified"] is True
    assert report["diagnostic_status"] in {"SYMMETRIC", "HOST_JITTER_OBSERVED"}
    assert report["valid_median_ms"] >= 0.0
    assert report["tampered_median_ms"] >= 0.0
    assert report["timing_ratio"] >= 1.0
    assert report["welch_t_statistic"] >= 0.0
    assert isinstance(report["note"], str) and len(report["note"]) > 0


def test_run_backend_benchmark() -> None:
    """run_backend_benchmark returns complete timings, equivalence, CT report, and summary."""
    bench = run_backend_benchmark(iterations=3, constant_time_samples=6)

    assert isinstance(bench["active_backend"], str) and bench["active_backend"]
    assert isinstance(bench["available_native_libs"], list)
    assert bench["iterations"] == 3
    assert bench["equivalence_verified"] is True

    expected_ops = {
        "mlkem768_keygen",
        "mlkem768_encaps",
        "mlkem768_decaps",
        "mldsa44_keygen",
        "mldsa44_sign",
        "mldsa44_verify",
    }
    assert set(bench["timings_ms"].keys()) == expected_ops

    for op_name, stats in bench["timings_ms"].items():
        assert stats["median"] >= 0.0, f"{op_name} median must be non-negative"
        assert stats["p95"] >= stats["median"], f"{op_name} p95 must be >= median"
        assert stats["ops_per_sec"] >= 0.0, f"{op_name} ops_per_sec must be non-negative"

    ct_rep = bench["constant_time_report"]
    assert ct_rep["implicit_rejection_verified"] is True
    assert ct_rep["diagnostic_status"] in {"SYMMETRIC", "HOST_JITTER_OBSERVED"}

    summary = bench["summary"]
    assert isinstance(summary, str)
    assert "Active backend:" in summary
    assert "ML-KEM-768" in summary
    assert "ML-DSA-44" in summary
    assert "Equivalence verified: True" in summary
