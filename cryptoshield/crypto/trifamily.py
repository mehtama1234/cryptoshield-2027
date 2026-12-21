"""Tri-Family Crypto-Agile Signature Engine (ECC + FIPS 204 Lattice + Hash-Based).

Combines three mathematically independent hardness assumptions:
1. Ed25519 (Elliptic Curve Discrete Logarithm)
2. FIPS 204 ML-DSA-44 (Module-LWE / Module-SIS Lattice)
3. WOTS+-Merkle-SHA256 (Cryptographic Hash Preimage Resistance)
"""

from __future__ import annotations

import base64
import time
from dataclasses import dataclass
from typing import Any, Dict

from cryptoshield.crypto import mldsa, signatures


@dataclass
class TriFamilyKeypair:
    ed_sk: bytes
    ed_pk: bytes
    mldsa_pk: mldsa.MLDSA44PublicKey
    mldsa_sk: mldsa.MLDSA44SecretKey
    hash_kp: signatures.PQCHashKeypair


def generate_trifamily_keypair() -> TriFamilyKeypair:
    ed_sk, ed_pk = signatures.ed25519_keygen()
    m_pk, m_sk = mldsa.keygen()
    h_kp = signatures.pqc_sig_keygen()
    return TriFamilyKeypair(ed_sk=ed_sk, ed_pk=ed_pk, mldsa_pk=m_pk, mldsa_sk=m_sk, hash_kp=h_kp)


def trifamily_sign(kp: TriFamilyKeypair, message: bytes) -> Dict[str, Any]:
    t0 = time.perf_counter()
    ed_sig = signatures.ed25519_sign(kp.ed_sk, message)
    t1 = time.perf_counter()
    mldsa_sig = mldsa.sign(kp.mldsa_sk, message)
    t2 = time.perf_counter()
    hash_sig = signatures.pqc_sig_sign(kp.hash_kp, message)
    t3 = time.perf_counter()

    return {
        "scheme": "TriFamily-Ed25519+MLDSA44+WOTS-Merkle",
        "ed25519_sig": base64.b64encode(ed_sig).decode("ascii"),
        "mldsa44_sig": mldsa_sig,
        "hash_sig": hash_sig,
        "timings_ms": {
            "ed25519_sign_ms": round((t1 - t0) * 1000.0, 2),
            "mldsa44_sign_ms": round((t2 - t1) * 1000.0, 2),
            "hash_sign_ms": round((t3 - t2) * 1000.0, 2),
            "total_sign_ms": round((t3 - t0) * 1000.0, 2),
        },
    }


def trifamily_verify(
    kp: TriFamilyKeypair,
    message: bytes,
    sig: Dict[str, Any],
    require_ecc: bool = True,
    require_lattice: bool = True,
    require_hash: bool = True,
) -> Dict[str, Any]:
    t0 = time.perf_counter()
    ecc_ok = signatures.ed25519_verify(kp.ed_pk, message, base64.b64decode(sig["ed25519_sig"]))
    t1 = time.perf_counter()
    lat_ok = mldsa.verify(kp.mldsa_pk, message, sig["mldsa44_sig"])
    t2 = time.perf_counter()
    hash_ok = signatures.pqc_sig_verify(
        kp.hash_kp.pub_seed, kp.hash_kp.merkle_root, message, sig["hash_sig"]
    )
    t3 = time.perf_counter()

    valid = (
        (ecc_ok or not require_ecc)
        and (lat_ok or not require_lattice)
        and (hash_ok or not require_hash)
    )
    return {
        "valid": valid,
        "families": {
            "ecc_ed25519": ecc_ok,
            "lattice_mldsa44": lat_ok,
            "hash_wots_merkle": hash_ok,
        },
        "families_passed": int(ecc_ok) + int(lat_ok) + int(hash_ok),
        "timings_ms": {
            "ed25519_verify_ms": round((t1 - t0) * 1000.0, 2),
            "mldsa44_verify_ms": round((t2 - t1) * 1000.0, 2),
            "hash_verify_ms": round((t3 - t2) * 1000.0, 2),
            "total_verify_ms": round((t3 - t0) * 1000.0, 2),
        },
        "policy": {
            "require_ecc": require_ecc,
            "require_lattice": require_lattice,
            "require_hash": require_hash,
        },
    }


def run_trifamily_lab(message: str = "FIPS 204 ML-DSA-44 + Ed25519 + Hash-Based Tri-Family Root Attestation") -> Dict[str, Any]:
    msg = message.encode("utf-8")
    t0 = time.perf_counter()
    kp = generate_trifamily_keypair()
    keygen_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    sig = trifamily_sign(kp, msg)
    ver_ok = trifamily_verify(kp, msg, sig)
    ver_tampered = trifamily_verify(kp, msg + b"!", sig)

    return {
        "scheme": sig["scheme"],
        "keygen_ms": keygen_ms,
        "sign_timings_ms": sig["timings_ms"],
        "verify_timings_ms": ver_ok["timings_ms"],
        "mldsa44_rejection_attempts": sig["mldsa44_sig"]["rejection_attempts"],
        "mldsa44_hint_count": sig["mldsa44_sig"]["hint_count"],
        "mldsa44_fips204_sig_bytes": sig["mldsa44_sig"]["fips204_sig_bytes"],
        "verification": ver_ok,
        "tamper_rejected": not ver_tampered["valid"] and ver_tampered["families_passed"] == 0,
    }
