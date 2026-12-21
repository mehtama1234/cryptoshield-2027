"""Milestone 13 tests: Code-Based HQC Backup KEM, Pluggable Backend Registry & Tri-KEM."""

from __future__ import annotations

import json
import secrets
from types import SimpleNamespace

import pytest

from cryptoshield.crypto import aead, backend, hqc_kem


# ---------------------------------------------------------------------------
# 1. HQC Binary Polynomial Arithmetic & Repetition Code
# ---------------------------------------------------------------------------


def test_hqc_polynomial_ring_axioms() -> None:
    """Verify F_2[X] / (X^N - 1) ring properties: wrap-around, commutativity, associativity, distributivity."""
    # X^(N-1) * X == 1 mod (X^N - 1)
    x_top = 1 << (hqc_kem.N - 1)
    x_one = 1 << 1
    assert hqc_kem.poly_mul(x_top, x_one) == 1

    a = hqc_kem.sample_dense_poly(b"\x01" * 32)
    b = hqc_kem.sample_sparse_poly(b"\x02" * 32, 3, b"TEST-B:")
    c = hqc_kem.sample_sparse_poly(b"\x03" * 32, 4, b"TEST-C:")

    # Identity & zero
    assert hqc_kem.poly_mul(a, 1) == a
    assert hqc_kem.poly_mul(a, 0) == 0
    assert hqc_kem.poly_add(a, a) == 0

    # Commutativity
    assert hqc_kem.poly_mul(a, b) == hqc_kem.poly_mul(b, a)

    # Associativity
    lhs = hqc_kem.poly_mul(hqc_kem.poly_mul(a, b), c)
    rhs = hqc_kem.poly_mul(a, hqc_kem.poly_mul(b, c))
    assert lhs == rhs

    # Distributivity over XOR
    dist_lhs = hqc_kem.poly_mul(a, hqc_kem.poly_add(b, c))
    dist_rhs = hqc_kem.poly_add(hqc_kem.poly_mul(a, b), hqc_kem.poly_mul(a, c))
    assert dist_lhs == dist_rhs


def test_hqc_repetition_code_worst_case_error_correction() -> None:
    """Repetition code (rep=21) must recover exact message with 10 errors in EVERY 21-bit block."""
    msg = secrets.token_bytes(hqc_kem.K_BYTES)
    cw = hqc_kem.rep_encode(msg)
    assert hqc_kem.rep_decode(cw) == msg

    # Inject THRESHOLD (10) bit flips into every single one of the 256 blocks (2560 total errors)
    noise = 0
    block_err = (1 << hqc_kem.THRESHOLD) - 1  # 10 bits set in each 21-bit block
    for i in range(hqc_kem.K_BITS):
        noise |= block_err << (i * hqc_kem.REP)

    assert hqc_kem.rep_decode(cw ^ noise) == msg


def test_hqc_sparse_sampler_exact_weight_and_determinism() -> None:
    seed = b"deterministic-hqc-sparse-seed-32"
    p1 = hqc_kem.sample_sparse_poly(seed, hqc_kem.W, b"DOM-A:")
    p2 = hqc_kem.sample_sparse_poly(seed, hqc_kem.W, b"DOM-A:")
    p3 = hqc_kem.sample_sparse_poly(seed, hqc_kem.W, b"DOM-B:")
    assert p1 == p2
    assert p1 != p3
    assert p1.bit_count() == hqc_kem.W
    assert p3.bit_count() == hqc_kem.W


# ---------------------------------------------------------------------------
# 2. HQC KEM KeyGen / Encaps / Decaps & Fujisaki-Okamoto Implicit Rejection
# ---------------------------------------------------------------------------


def test_hqc_kem_sizes_and_deterministic_roundtrip() -> None:
    seed = (b"\x11" * 32, b"\x22" * 32, b"\x33" * 32)
    ek, dk = hqc_kem.keygen(seed=seed)
    assert len(ek) == hqc_kem.EK_BYTES == 704
    assert len(dk) == hqc_kem.DK_BYTES == 800

    ek2, dk2 = hqc_kem.keygen(seed=seed)
    assert ek == ek2 and dk == dk2

    m = b"\x44" * 32
    ss_enc, ct = hqc_kem.encaps(ek, m=m)
    assert len(ss_enc) == hqc_kem.SS_BYTES == 32
    assert len(ct) == hqc_kem.CT_BYTES == 1344

    ss_dec = hqc_kem.decaps(dk, ct)
    assert ss_dec == ss_enc


def test_hqc_kem_zero_dfr_over_50_randomized_trials() -> None:
    """50 independent randomized HQC KEM runs must achieve 100% decryption success (DFR = 0)."""
    info = hqc_kem.parameter_info()
    assert info["guaranteed_zero_dfr"] is True
    assert info["max_total_error_weight"] <= info["error_correction_capacity_per_block"]

    for _ in range(50):
        ek, dk = hqc_kem.keygen()
        ss_enc, ct = hqc_kem.encaps(ek)
        ss_dec = hqc_kem.decaps(dk, ct)
        assert ss_dec == ss_enc


def test_hqc_kem_fujisaki_okamoto_implicit_rejection() -> None:
    """Even a 1-bit flip in ct (correctable by rep_decode) must be rejected by FO re-encryption."""
    ek, dk = hqc_kem.keygen()
    ss_enc, ct = hqc_kem.encaps(ek)

    # Flip 1 bit in u (first half)
    ct_u_bad = bytearray(ct)
    ct_u_bad[0] ^= 0x01
    ss_u_bad_1 = hqc_kem.decaps(dk, bytes(ct_u_bad))
    ss_u_bad_2 = hqc_kem.decaps(dk, bytes(ct_u_bad))
    assert len(ss_u_bad_1) == 32
    assert ss_u_bad_1 != ss_enc
    assert ss_u_bad_1 == ss_u_bad_2  # Deterministic pseudorandom rejection key

    # Flip 1 bit in v (second half)
    ct_v_bad = bytearray(ct)
    ct_v_bad[hqc_kem.POLY_BYTES] ^= 0x80
    ss_v_bad = hqc_kem.decaps(dk, bytes(ct_v_bad))
    assert len(ss_v_bad) == 32
    assert ss_v_bad != ss_enc
    assert ss_v_bad != ss_u_bad_1


def test_hqc_kem_input_validation() -> None:
    ek, dk = hqc_kem.keygen()
    _, ct = hqc_kem.encaps(ek)

    with pytest.raises(ValueError):
        hqc_kem.encaps(ek[:-1])
    with pytest.raises(ValueError):
        hqc_kem.encaps(ek, m=b"short")
    with pytest.raises(ValueError):
        hqc_kem.decaps(dk[:-1], ct)
    with pytest.raises(ValueError):
        hqc_kem.decaps(dk, ct[:-1])


# ---------------------------------------------------------------------------
# 3. Pluggable Backend Detection & Capability Matrix
# ---------------------------------------------------------------------------


def test_detect_backends_structure_and_pure_python_fallback() -> None:
    report = backend.detect_backends()
    assert report["active_backend"] in (
        backend.BACKEND_OQS,
        backend.BACKEND_OPENSSL_35,
        backend.BACKEND_PURE_PYTHON,
    )
    assert report["fallback_backend"] == backend.BACKEND_PURE_PYTHON

    pure = report["backends"][backend.BACKEND_PURE_PYTHON]
    assert pure["available"] is True
    assert all(pure["capabilities"].values())

    matrix = report["capability_matrix"]
    for alg in ("x25519", "ml_kem_768", "ml_kem_1024", "hqc_kem", "ml_dsa_44", "tri_kem"):
        assert alg in matrix
        assert matrix[alg][backend.BACKEND_PURE_PYTHON] is True


def test_detect_backends_fallback_and_openssl_version_parsing(monkeypatch: pytest.MonkeyPatch) -> None:
    # Case 1: Neither oqs nor openssl available -> pure-python-fips-reference
    monkeypatch.setattr(backend.importlib.util, "find_spec", lambda name: None)
    monkeypatch.setattr(backend.shutil, "which", lambda name: None)
    rep1 = backend.detect_backends()
    assert rep1["active_backend"] == backend.BACKEND_PURE_PYTHON
    assert rep1["backends"][backend.BACKEND_OQS]["available"] is False
    assert rep1["backends"][backend.BACKEND_OPENSSL_35]["available"] is False

    # Case 2: OpenSSL 3.0.12 (< 3.5) -> still selects pure-python-fips-reference
    monkeypatch.setattr(backend.shutil, "which", lambda name: "/usr/bin/openssl")
    monkeypatch.setattr(
        backend.subprocess,
        "run",
        lambda *args, **kwargs: SimpleNamespace(stdout="OpenSSL 3.0.12 24 Oct 2023\n", stderr=""),
    )
    rep2 = backend.detect_backends()
    assert rep2["backends"][backend.BACKEND_OPENSSL_35]["available"] is False
    assert rep2["backends"][backend.BACKEND_OPENSSL_35]["version"] == "3.0.12"
    assert rep2["active_backend"] == backend.BACKEND_PURE_PYTHON

    # Case 3: OpenSSL 3.5.0 (>= 3.5) -> selects openssl-3.5+
    monkeypatch.setattr(
        backend.subprocess,
        "run",
        lambda *args, **kwargs: SimpleNamespace(stdout="OpenSSL 3.5.0 8 Apr 2025\n", stderr=""),
    )
    rep3 = backend.detect_backends()
    assert rep3["backends"][backend.BACKEND_OPENSSL_35]["available"] is True
    assert rep3["backends"][backend.BACKEND_OPENSSL_35]["capabilities"]["ml_kem_768"] is True
    assert rep3["active_backend"] == backend.BACKEND_OPENSSL_35


# ---------------------------------------------------------------------------
# 4. Tri-KEM Combiner (X25519 + ML-KEM-768 + HQC) & Dual-Break Survival
# ---------------------------------------------------------------------------


def test_tri_kem_roundtrip_and_serialization() -> None:
    kp = backend.tri_kem_keygen()
    ss_enc, ct, components = backend.tri_kem_encaps(kp.public_key())
    assert len(ss_enc) == 32
    assert set(components.keys()) == {"ss_x25519", "ss_mlkem", "ss_hqc"}

    # Roundtrip via JSON-serializable dict
    ct_restored = backend.TriKEMCiphertext.from_dict(ct.to_dict())
    ss_dec = backend.tri_kem_decaps(kp, ct_restored)
    assert ss_dec == ss_enc

    # Also accepts TriKEMKeypair directly in encaps
    ss_enc2, ct2, _ = backend.tri_kem_encaps(kp)
    assert backend.tri_kem_decaps(kp, ct2) == ss_enc2


def test_tri_kem_tamper_implicit_rejection_all_components() -> None:
    kp = backend.tri_kem_keygen()
    ss_enc, ct, _ = backend.tri_kem_encaps(kp.public_key())

    # Tamper ML-KEM-768 ciphertext
    bad_mlkem = bytearray(ct.mlkem_ct)
    bad_mlkem[5] ^= 0x04
    ss_bad_m = backend.tri_kem_decaps(
        kp, backend.TriKEMCiphertext(ct.x25519_epk, bytes(bad_mlkem), ct.hqc_ct)
    )
    assert ss_bad_m != ss_enc and len(ss_bad_m) == 32

    # Tamper HQC ciphertext
    bad_hqc = bytearray(ct.hqc_ct)
    bad_hqc[10] ^= 0x02
    ss_bad_h = backend.tri_kem_decaps(
        kp, backend.TriKEMCiphertext(ct.x25519_epk, ct.mlkem_ct, bytes(bad_hqc))
    )
    assert ss_bad_h != ss_enc and len(ss_bad_h) == 32


def test_tri_kem_survives_any_dual_family_compromise() -> None:
    """Even if an adversary breaks ANY TWO of (ECC, Lattice, Code-Based), the combined key is safe."""
    kp = backend.tri_kem_keygen()
    ss_enc, ct, comp = backend.tri_kem_encaps(kp.public_key())

    nonce = secrets.token_bytes(12)
    payload = b"classified-tri-kem-payload"
    aead_ct, tag = aead.aead_encrypt(ss_enc, nonce, payload, b"trikem")

    # Scenario A: ECC + Lattice broken, Code-Based (HQC) intact
    adv_a = backend.tri_kem_combiner(
        comp["ss_x25519"], comp["ss_mlkem"], b"\x00" * 32,
        ct.x25519_epk, kp.x25519_pk, ct.mlkem_ct, ct.hqc_ct,
    )
    assert adv_a != ss_enc
    with pytest.raises(ValueError):
        aead.aead_decrypt(adv_a, nonce, aead_ct, tag, b"trikem")

    # Scenario B: ECC + Code-Based broken, Lattice (ML-KEM-768) intact
    adv_b = backend.tri_kem_combiner(
        comp["ss_x25519"], b"\x00" * 32, comp["ss_hqc"],
        ct.x25519_epk, kp.x25519_pk, ct.mlkem_ct, ct.hqc_ct,
    )
    assert adv_b != ss_enc

    # Scenario C: Lattice + Code-Based broken, ECC (X25519) intact
    adv_c = backend.tri_kem_combiner(
        b"\x00" * 32, comp["ss_mlkem"], comp["ss_hqc"],
        ct.x25519_epk, kp.x25519_pk, ct.mlkem_ct, ct.hqc_ct,
    )
    assert adv_c != ss_enc


def test_run_tri_kem_lab_end_to_end() -> None:
    report = backend.run_tri_kem_lab()
    assert report["scheme"] == backend.TRI_KEM_SCHEME
    assert report["roundtrip_match"] is True
    assert report["legitimate_decrypt_ok"] is True
    assert report["dual_family_break_simulation"]["survived_dual_break"] is True
    assert report["tamper_implicit_rejection_ok"] is True
    assert report["hqc_parameters"]["guaranteed_zero_dfr"] is True
    assert report["sizes_bytes"]["shared_secret"] == 32
    # Must be cleanly JSON-serializable for API/dashboard consumption
    serialized = json.dumps(report)
    assert len(serialized) > 100
