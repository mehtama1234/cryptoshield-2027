"""Shamir's Secret Sharing over GF(256) + Hybrid X25519MLKEM768 Custodian Ceremonies.

Provides M-of-N break-glass recovery for Root CA / KMS Master Keys where every
custodian's share is individually sealed under their own Hybrid Post-Quantum key bundle.
"""

from __future__ import annotations

import hashlib
import secrets
from typing import Any, Dict, List, Tuple

from cryptoshield.crypto import hybrid


def _gf_mul(a: int, b: int) -> int:
    """Multiply two bytes in GF(2^8) modulo x^8 + x^4 + x^3 + x + 1 (0x11b)."""
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= 0x1B
        b >>= 1
    return p


def _gf_pow(a: int, exp: int) -> int:
    res = 1
    base = a
    while exp > 0:
        if exp & 1:
            res = _gf_mul(res, base)
        base = _gf_mul(base, base)
        exp >>= 1
    return res


def _gf_inv(a: int) -> int:
    if a == 0:
        raise ZeroDivisionError("Cannot invert 0 in GF(256)")
    return _gf_pow(a, 254)


def split_secret(secret: bytes, threshold_k: int, total_n: int) -> List[Tuple[int, bytes]]:
    """Split arbitrary-length secret into total_n Shamir shares with threshold_k over GF(256)."""
    if not (2 <= threshold_k <= total_n <= 255):
        raise ValueError("Require 2 <= threshold_k <= total_n <= 255")
    if not secret:
        raise ValueError("Secret must be non-empty")

    shares = [bytearray(len(secret)) for _ in range(total_n)]
    for byte_idx, secret_byte in enumerate(secret):
        coeffs = [secret_byte] + [secrets.randbelow(256) for _ in range(threshold_k - 1)]
        for share_idx in range(total_n):
            x = share_idx + 1
            # Horner evaluation of polynomial at x in GF(256)
            y = 0
            for c in reversed(coeffs):
                y = _gf_mul(y, x) ^ c
            shares[share_idx][byte_idx] = y

    return [(i + 1, bytes(shares[i])) for i in range(total_n)]


def reconstruct_secret(shares: List[Tuple[int, bytes]]) -> bytes:
    """Reconstruct secret at x=0 using Lagrange interpolation over GF(256)."""
    if len(shares) < 2:
        raise ValueError("Need at least 2 shares to reconstruct")
    xs = [s[0] for s in shares]
    if len(set(xs)) != len(xs):
        raise ValueError("Duplicate share x-coordinates")
    length = len(shares[0][1])
    if any(len(s[1]) != length for s in shares):
        raise ValueError("Inconsistent share byte lengths")

    # Precompute Lagrange basis coefficients L_i(0)
    lambdas: List[int] = []
    for i, x_i in enumerate(xs):
        num = 1
        den = 1
        for j, x_j in enumerate(xs):
            if i == j:
                continue
            num = _gf_mul(num, x_j)
            den = _gf_mul(den, x_j ^ x_i)
        lambdas.append(_gf_mul(num, _gf_inv(den)))

    out = bytearray(length)
    for byte_idx in range(length):
        val = 0
        for i, (_, y_bytes) in enumerate(shares):
            val ^= _gf_mul(y_bytes[byte_idx], lambdas[i])
        out[byte_idx] = val
    return bytes(out)


def run_pqc_threshold_ceremony(
    master_secret: bytes | None = None,
    threshold_k: int = 3,
    total_n: int = 5,
) -> Dict[str, Any]:
    """Run an end-to-end M-of-N Hybrid PQC Root-Key Ceremony and recovery proof."""
    secret = master_secret or secrets.token_bytes(32)
    custodian_roles = [
        "CISO",
        "VP-Security-Engineering",
        "Chief-Cryptographer",
        "Audit-Committee-Chair",
        "General-Counsel",
    ]
    custodians = [
        (
            custodian_roles[i] if i < len(custodian_roles) else f"Custodian-{i + 1}",
            hybrid.generate_agile_bundle(key_id=f"custodian-{i + 1}"),
        )
        for i in range(total_n)
    ]

    raw_shares = split_secret(secret, threshold_k=threshold_k, total_n=total_n)
    sealed_shares: List[Dict[str, Any]] = []
    for (x_coord, y_bytes), (role, bundle) in zip(raw_shares, custodians):
        env = hybrid.seal_envelope(
            y_bytes,
            bundle,
            suite=hybrid.SUITE_HYBRID_2027,
            aad_context=f"shamir-share:{x_coord}:{role}",
        )
        sealed_shares.append(
            {
                "custodian": role,
                "share_index": x_coord,
                "suite": env["suite"],
                "envelope_bytes": env["metrics"]["envelope_bytes"],
                "envelope": env,
                "bundle": bundle,
            }
        )

    # Test 1: Insufficient quorum (k - 1 shares) -> CANNOT reconstruct master secret
    under_quorum = [
        (s["share_index"], hybrid.open_envelope(s["envelope"], s["bundle"]))
        for s in sealed_shares[: threshold_k - 1]
    ]
    wrong_secret = reconstruct_secret(under_quorum)
    under_quorum_blocked = wrong_secret != secret

    # Test 2: Valid M-of-N quorum (non-contiguous indices: 0, 2, 4 when 3-of-5)
    quorum_indices = list(range(0, total_n, 2))[:threshold_k]
    if len(quorum_indices) < threshold_k:
        quorum_indices = list(range(threshold_k))
    quorum_shares = [
        (sealed_shares[idx]["share_index"], hybrid.open_envelope(sealed_shares[idx]["envelope"], sealed_shares[idx]["bundle"]))
        for idx in quorum_indices
    ]
    recovered = reconstruct_secret(quorum_shares)
    quorum_exact = recovered == secret

    return {
        "scheme": f"{threshold_k}-of-{total_n} Shamir GF(256) + X25519MLKEM768 Custodian Envelopes",
        "threshold_k": threshold_k,
        "total_n": total_n,
        "master_secret_sha256": hashlib.sha256(secret).hexdigest()[:24],
        "insufficient_quorum_test": {
            "shares_used": threshold_k - 1,
            "blocked": under_quorum_blocked,
            "status": "ZERO_KNOWLEDGE_BLOCKED" if under_quorum_blocked else "LEAKED",
        },
        "valid_quorum_recovery": {
            "custodians_used": [sealed_shares[i]["custodian"] for i in quorum_indices],
            "exact_match": quorum_exact,
            "status": "RECOVERED_EXACT" if quorum_exact else "FAILED",
        },
        "custodian_envelopes": [
            {
                "custodian": s["custodian"],
                "share_index": s["share_index"],
                "suite": s["suite"],
                "envelope_bytes": s["envelope_bytes"],
            }
            for s in sealed_shares
        ],
    }
