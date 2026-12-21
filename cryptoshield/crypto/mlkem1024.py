"""Pure-Python NIST FIPS 203 ML-KEM-1024 (NSA CNSA 2.0 Level 5) & Crypto-Agile Negotiator.

Parameters:
  n = 256, q = 3329, k = 4, eta1 = 2, eta2 = 2, du = 11, dv = 5.
  Exact FIPS 203 sizes: ek = 1568 B, dk = 3168 B, ct = 1568 B, ss = 32 B.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
from typing import Any, Dict, List, Tuple

from cryptoshield.crypto import mlkem, x25519

N = 256
Q = 3329
K = 4
ETA1 = 2
ETA2 = 2
DU = 11
DV = 5

EK_BYTES = 384 * K + 32  # 1568
DK_PKE_BYTES = 384 * K  # 1536
DK_BYTES = 768 * K + 96  # 3168
CT_BYTES = 32 * (DU * K + DV)  # 1568
SS_BYTES = 32

HYBRID_1024_LABEL = b"CryptoShield2027-X25519MLKEM1024-CNSA2-v1"

# Ordered preference rank (higher = stronger quantum/CNSA 2.0 posture)
SUITE_PRIORITY: Dict[str, int] = {
    "X25519MLKEM1024-ChaCha20Poly1305": 100,
    "MLKEM1024-ChaCha20Poly1305": 95,
    "X25519MLKEM768-ChaCha20Poly1305": 85,
    "MLKEM768-ChaCha20Poly1305": 80,
    "X25519-ChaCha20Poly1305": 10,
}


def _kpke_keygen(d_seed: bytes) -> Tuple[bytes, bytes]:
    rho, sigma = mlkem._hash_g(d_seed + bytes([K]))
    a_hat = [[mlkem._sample_ntt(rho, j, i) for j in range(K)] for i in range(K)]

    n_ctr = 0
    s = []
    for _ in range(K):
        s.append(mlkem._sample_poly_cbd(ETA1, mlkem._prf(ETA1, sigma, n_ctr)))
        n_ctr += 1
    e = []
    for _ in range(K):
        e.append(mlkem._sample_poly_cbd(ETA1, mlkem._prf(ETA1, sigma, n_ctr)))
        n_ctr += 1

    s_hat = [mlkem.ntt(p) for p in s]
    e_hat = [mlkem.ntt(p) for p in e]

    t_hat = []
    for i in range(K):
        acc = [0] * N
        for j in range(K):
            acc = mlkem._poly_add(acc, mlkem.multiply_ntts(a_hat[i][j], s_hat[j]))
        t_hat.append(mlkem._poly_add(acc, e_hat[i]))

    ek_pke = b"".join(mlkem._byte_encode(12, p) for p in t_hat) + rho
    dk_pke = b"".join(mlkem._byte_encode(12, p) for p in s_hat)
    return ek_pke, dk_pke


def _kpke_encrypt(ek_pke: bytes, m: bytes, r_seed: bytes) -> bytes:
    t_hat = [mlkem._byte_decode(12, ek_pke[384 * i : 384 * (i + 1)]) for i in range(K)]
    rho = ek_pke[384 * K : 384 * K + 32]
    a_hat = [[mlkem._sample_ntt(rho, j, i) for j in range(K)] for i in range(K)]

    n_ctr = 0
    y = []
    for _ in range(K):
        y.append(mlkem._sample_poly_cbd(ETA1, mlkem._prf(ETA1, r_seed, n_ctr)))
        n_ctr += 1
    e1 = []
    for _ in range(K):
        e1.append(mlkem._sample_poly_cbd(ETA2, mlkem._prf(ETA2, r_seed, n_ctr)))
        n_ctr += 1
    e2 = mlkem._sample_poly_cbd(ETA2, mlkem._prf(ETA2, r_seed, n_ctr))

    y_hat = [mlkem.ntt(p) for p in y]

    u = []
    for i in range(K):
        acc = [0] * N
        for j in range(K):
            acc = mlkem._poly_add(acc, mlkem.multiply_ntts(a_hat[j][i], y_hat[j]))
        u.append(mlkem._poly_add(mlkem.intt(acc), e1[i]))

    mu = [mlkem._decompress(1, c) for c in mlkem._byte_decode(1, m)]
    v_acc = [0] * N
    for i in range(K):
        v_acc = mlkem._poly_add(v_acc, mlkem.multiply_ntts(t_hat[i], y_hat[i]))
    v = mlkem._poly_add(mlkem._poly_add(mlkem.intt(v_acc), e2), mu)

    c1 = b"".join(mlkem._byte_encode(DU, [mlkem._compress(DU, c) for c in u_i]) for u_i in u)
    c2 = mlkem._byte_encode(DV, [mlkem._compress(DV, c) for c in v])
    return c1 + c2


def _kpke_decrypt(dk_pke: bytes, ct: bytes) -> bytes:
    c1_len = 32 * DU * K
    c1 = ct[:c1_len]
    c2 = ct[c1_len:]

    u = []
    for i in range(K):
        chunk = c1[32 * DU * i : 32 * DU * (i + 1)]
        u.append([mlkem._decompress(DU, c) for c in mlkem._byte_decode(DU, chunk)])
    v = [mlkem._decompress(DV, c) for c in mlkem._byte_decode(DV, c2)]

    s_hat = [mlkem._byte_decode(12, dk_pke[384 * i : 384 * (i + 1)]) for i in range(K)]
    acc = [0] * N
    for i in range(K):
        acc = mlkem._poly_add(acc, mlkem.multiply_ntts(s_hat[i], mlkem.ntt(u[i])))
    w = mlkem._poly_sub(v, mlkem.intt(acc))
    return mlkem._byte_encode(1, [mlkem._compress(1, c) for c in w])


def keygen(seed: Tuple[bytes, bytes] | None = None) -> Tuple[bytes, bytes]:
    """FIPS 203 ML-KEM-1024 KeyGen -> (ek [1568 B], dk [3168 B])."""
    d, z = (secrets.token_bytes(32), secrets.token_bytes(32)) if seed is None else seed
    ek_pke, dk_pke = _kpke_keygen(d)
    ek = ek_pke
    dk = dk_pke + ek + mlkem._hash_h(ek) + z
    return ek, dk


def encaps(ek: bytes, m: bytes | None = None) -> Tuple[bytes, bytes]:
    """FIPS 203 ML-KEM-1024 Encaps -> (ss [32 B], ct [1568 B])."""
    if len(ek) != EK_BYTES:
        raise ValueError(f"Invalid ML-KEM-1024 ek length: {len(ek)} != {EK_BYTES}")
    if m is None:
        m = secrets.token_bytes(32)
    k_shared, r_seed = mlkem._hash_g(m + mlkem._hash_h(ek))
    ct = _kpke_encrypt(ek, m, r_seed)
    return k_shared, ct


def decaps(dk: bytes, ct: bytes) -> bytes:
    """FIPS 203 ML-KEM-1024 Decaps with Fujisaki-Okamoto implicit rejection."""
    if len(dk) != DK_BYTES or len(ct) != CT_BYTES:
        raise ValueError("Invalid ML-KEM-1024 dk or ct length")
    dk_pke = dk[:DK_PKE_BYTES]
    ek_pke = dk[DK_PKE_BYTES : DK_PKE_BYTES + EK_BYTES]
    h = dk[DK_PKE_BYTES + EK_BYTES : DK_PKE_BYTES + EK_BYTES + 32]
    z = dk[DK_PKE_BYTES + EK_BYTES + 32 : DK_PKE_BYTES + EK_BYTES + 64]

    m_prime = _kpke_decrypt(dk_pke, ct)
    k_prime, r_prime = mlkem._hash_g(m_prime + h)
    k_bar = mlkem._hash_j(z + ct)
    ct_prime = _kpke_encrypt(ek_pke, m_prime, r_prime)
    return k_prime if hmac.compare_digest(ct, ct_prime) else k_bar


def hybrid_1024_encaps(peer_x25519_pk: bytes, peer_mlkem1024_ek: bytes) -> Tuple[bytes, bytes, bytes]:
    """Hybrid X25519 + ML-KEM-1024 encapsulation -> (shared_secret, x25519_epk, mlkem1024_ct)."""
    eph_sk, eph_pk = x25519.generate_keypair()
    ss_x = x25519.derive_shared_secret(eph_sk, peer_x25519_pk)
    ss_m, ct_m = encaps(peer_mlkem1024_ek)
    ss = hashlib.sha3_256(HYBRID_1024_LABEL + ss_m + ss_x + eph_pk + peer_x25519_pk).digest()
    return ss, eph_pk, ct_m


def hybrid_1024_decaps(
    x25519_sk: bytes,
    x25519_pk: bytes,
    mlkem1024_dk: bytes,
    eph_pk: bytes,
    ct_m: bytes,
) -> bytes:
    ss_x = x25519.derive_shared_secret(x25519_sk, eph_pk)
    ss_m = decaps(mlkem1024_dk, ct_m)
    return hashlib.sha3_256(HYBRID_1024_LABEL + ss_m + ss_x + eph_pk + x25519_pk).digest()


def negotiate_cnsa2_suite(
    client_offered: List[str],
    require_cnsa2_level5: bool = False,
    allow_classical_fallback: bool = False,
) -> Dict[str, Any]:
    """Downgrade-resistant crypto-agile suite negotiation."""
    min_rank = 95 if require_cnsa2_level5 else (10 if allow_classical_fallback else 80)
    eligible = [s for s in client_offered if SUITE_PRIORITY.get(s, 0) >= min_rank]
    if not eligible:
        return {
            "negotiated": False,
            "selected_suite": None,
            "reason": "NO_COMPLIANT_SUITE: All offered suites violate minimum 2027/CNSA 2.0 policy",
        }
    best = max(eligible, key=lambda s: SUITE_PRIORITY[s])
    return {
        "negotiated": True,
        "selected_suite": best,
        "security_level": "NIST Level 5 (CNSA 2.0)" if "1024" in best else "NIST Level 3 (MS SFI 2027)",
        "priority_rank": SUITE_PRIORITY[best],
    }
