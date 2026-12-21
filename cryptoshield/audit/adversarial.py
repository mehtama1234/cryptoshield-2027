"""Adversarial Security Gauntlet: Downgrade, Replay, ML-KEM CCA2, ML-DSA & AEAD Fuzzing."""

from __future__ import annotations

import json
import secrets
from typing import Any, Dict, List

from cryptoshield.crypto import aead, hybrid, mldsa, mlkem
from cryptoshield.proxy.sidecar import ReplayGuard, open_tunnel_frame, seal_tunnel_frame


def run_adversarial_gauntlet() -> Dict[str, Any]:
    """Execute 5 live adversarial attack vectors against CryptoShield 2027 primitives & sidecar."""
    checks: List[Dict[str, Any]] = []

    # 1. Protocol Downgrade Attack (Classical X25519 injected into 2027 Hybrid Sidecar)
    rec_bundle = hybrid.generate_agile_bundle("gauntlet-rec")
    sender_pk, sender_sk = mldsa.keygen()
    downgraded_frame = seal_tunnel_frame(
        b"downgrade-probe", rec_bundle, sender_sk, suite=hybrid.SUITE_CLASSICAL
    )
    try:
        open_tunnel_frame(downgraded_frame, rec_bundle, sender_pk, min_suite=hybrid.SUITE_HYBRID_2027)
        downgrade_blocked = False
    except ValueError as exc:
        downgrade_blocked = "DOWNGRADE_BLOCKED" in str(exc)
    checks.append(
        {
            "vector": "MitM Classical Downgrade Attack",
            "passed": downgrade_blocked,
            "status": "DOWNGRADE_BLOCKED" if downgrade_blocked else "VULNERABLE",
            "detail": "Sidecar rejected validly-signed X25519-only frame under 2027 Hybrid policy.",
        }
    )

    # 2. Tunnel Frame Replay Attack
    guard = ReplayGuard()
    valid_frame = seal_tunnel_frame(b"wire-transfer-100M", rec_bundle, sender_sk, suite=hybrid.SUITE_HYBRID_2027)
    first_ok = open_tunnel_frame(valid_frame, rec_bundle, sender_pk, replay_guard=guard) == b"wire-transfer-100M"
    try:
        open_tunnel_frame(valid_frame, rec_bundle, sender_pk, replay_guard=guard)
        replay_blocked = False
    except ValueError as exc:
        replay_blocked = "REPLAY_BLOCKED" in str(exc)
    checks.append(
        {
            "vector": "Encrypted Tunnel Replay Attack",
            "passed": first_ok and replay_blocked,
            "status": "REPLAY_BLOCKED" if (first_ok and replay_blocked) else "VULNERABLE",
            "detail": "First frame succeeded; replayed identical Hybrid PQC frame was blocked by ReplayGuard.",
        }
    )

    # 3. FIPS 203 ML-KEM-768 CCA2 Chosen-Ciphertext Fuzzing (8 mutations)
    ek, dk = mlkem.keygen()
    ss_true, ct = mlkem.encaps(ek)
    mutated_keys = set()
    deterministic_ok = True
    for pos in (0, 17, 128, 311, 512, 777, 999, mlkem.CT_BYTES - 1):
        bad_ct = bytearray(ct)
        bad_ct[pos] ^= 0x5A
        k1 = mlkem.decaps(dk, bytes(bad_ct))
        k2 = mlkem.decaps(dk, bytes(bad_ct))
        if k1 != k2 or k1 == ss_true:
            deterministic_ok = False
        mutated_keys.add(k1)
    cca2_ok = deterministic_ok and len(mutated_keys) == 8
    checks.append(
        {
            "vector": "FIPS 203 ML-KEM-768 CCA2 Ciphertext Fuzzing (8x)",
            "passed": cca2_ok,
            "status": "CCA2_IMPLICIT_REJECTION_OK" if cca2_ok else "VULNERABLE",
            "detail": "All 8 mutated ciphertexts produced distinct, deterministic implicit-rejection keys != true shared secret.",
        }
    )

    # 4. FIPS 204 ML-DSA-44 Forgery, Norm-Bound & Hint-Overflow Fuzzing
    msg = b"Gauntlet ML-DSA-44 Target"
    sig = mldsa.sign(sender_sk, msg)
    # 4a: Norm bound overflow (z >= gamma1 - beta)
    bad_norm = json.loads(json.dumps(sig))
    bad_norm["z"][0][0] = mldsa.GAMMA1
    # 4b: Hint overflow (> omega = 80)
    bad_hints = json.loads(json.dumps(sig))
    bad_hints["hints"][0] = [1] * 90 + [0] * (mldsa.N - 90)
    # 4c: Challenge hash bit flip
    bad_c = json.loads(json.dumps(sig))
    bad_c["c_tilde"] = ("ff" if not sig["c_tilde"].startswith("ff") else "00") + sig["c_tilde"][2:]

    mldsa_ok = (
        mldsa.verify(sender_pk, msg, sig)
        and not mldsa.verify(sender_pk, msg, bad_norm)
        and not mldsa.verify(sender_pk, msg, bad_hints)
        and not mldsa.verify(sender_pk, msg, bad_c)
    )
    checks.append(
        {
            "vector": "FIPS 204 ML-DSA-44 Norm/Hint/Challenge Fuzzing",
            "passed": mldsa_ok,
            "status": "MLDSA_FORGERY_BLOCKED" if mldsa_ok else "VULNERABLE",
            "detail": "Rejected z-norm overflow, >omega hint overflow, and challenge bit-flip mutations.",
        }
    )

    # 5. ChaCha20-Poly1305 Cross-Tenant AAD Substitution Attack
    key = secrets.token_bytes(32)
    nonce = secrets.token_bytes(12)
    ct_aead, tag_aead = aead.aead_encrypt(key, nonce, b"tenant-A-secret", aad=b"tenant:A")
    try:
        aead.aead_decrypt(key, nonce, ct_aead, tag_aead, aad=b"tenant:B")
        aad_blocked = False
    except ValueError:
        aad_blocked = True
    checks.append(
        {
            "vector": "Cross-Tenant AEAD AAD Substitution Attack",
            "passed": aad_blocked,
            "status": "AEAD_TAMPER_BLOCKED" if aad_blocked else "VULNERABLE",
            "detail": "Poly1305 rejected ciphertext transplanted from tenant:A to tenant:B context.",
        }
    )

    passed_count = sum(1 for c in checks if c["passed"])
    return {
        "all_passed": passed_count == len(checks),
        "passed_count": passed_count,
        "total_vectors": len(checks),
        "checks": checks,
    }
