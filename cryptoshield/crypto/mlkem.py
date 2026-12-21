"""Pure-Python FIPS 203 ML-KEM-768 (Module-Lattice-Based Key-Encapsulation Mechanism).

Implements NIST FIPS 203 algorithms for ML-KEM-768:
  n = 256, q = 3329, k = 3, eta1 = 2, eta2 = 2, du = 10, dv = 4.
  Key / ciphertext sizes: ek = 1184 B, dk = 2400 B, ct = 1088 B, ss = 32 B.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
from typing import List, Tuple

N = 256
Q = 3329
K = 3
ETA1 = 2
ETA2 = 2
DU = 10
DV = 4
ZETA = 17
INV_128 = 3303  # 128^-1 mod 3329

EK_BYTES = 384 * K + 32  # 1184
DK_PKE_BYTES = 384 * K  # 1152
DK_BYTES = 768 * K + 96  # 2400
CT_BYTES = 32 * (DU * K + DV)  # 1088
SS_BYTES = 32


def _bit_rev7(i: int) -> int:
    r = 0
    for _ in range(7):
        r = (r << 1) | (i & 1)
        i >>= 1
    return r


ZETAS_NTT = [pow(ZETA, _bit_rev7(i), Q) for i in range(128)]
ZETAS_BASE = [pow(ZETA, 2 * _bit_rev7(i) + 1, Q) for i in range(128)]


def _hash_h(data: bytes) -> bytes:
    return hashlib.sha3_256(data).digest()


def _hash_g(data: bytes) -> Tuple[bytes, bytes]:
    d = hashlib.sha3_512(data).digest()
    return d[:32], d[32:]


def _hash_j(data: bytes) -> bytes:
    return hashlib.shake_256(data).digest(32)


def _prf(eta: int, s: bytes, b: int) -> bytes:
    return hashlib.shake_256(s + bytes([b])).digest(64 * eta)


def _xof(rho: bytes, i: int, j: int, length: int = 840) -> bytes:
    return hashlib.shake_128(rho + bytes([i, j])).digest(length)


def ntt(f: List[int]) -> List[int]:
    """FIPS 203 Algorithm 9: NTT."""
    f_hat = f.copy()
    i = 1
    length = 128
    while length >= 2:
        for start in range(0, 256, 2 * length):
            zeta = ZETAS_NTT[i]
            i += 1
            for j in range(start, start + length):
                t = (zeta * f_hat[j + length]) % Q
                f_hat[j + length] = (f_hat[j] - t) % Q
                f_hat[j] = (f_hat[j] + t) % Q
        length //= 2
    return f_hat


def intt(f_hat: List[int]) -> List[int]:
    """FIPS 203 Algorithm 10: NTT^-1."""
    f = f_hat.copy()
    i = 127
    length = 2
    while length <= 128:
        for start in range(0, 256, 2 * length):
            zeta = ZETAS_NTT[i]
            i -= 1
            for j in range(start, start + length):
                t = f[j]
                f[j] = (t + f[j + length]) % Q
                f[j + length] = (zeta * (f[j + length] - t)) % Q
        length *= 2
    return [(c * INV_128) % Q for c in f]


def multiply_ntts(f_hat: List[int], g_hat: List[int]) -> List[int]:
    """FIPS 203 Algorithm 11 & 12: MultiplyNTTs / BaseCaseMultiply."""
    h_hat = [0] * N
    for i in range(128):
        a0, a1 = f_hat[2 * i], f_hat[2 * i + 1]
        b0, b1 = g_hat[2 * i], g_hat[2 * i + 1]
        gamma = ZETAS_BASE[i]
        h_hat[2 * i] = (a0 * b0 + a1 * b1 * gamma) % Q
        h_hat[2 * i + 1] = (a0 * b1 + a1 * b0) % Q
    return h_hat


def _poly_add(a: List[int], b: List[int]) -> List[int]:
    return [(x + y) % Q for x, y in zip(a, b)]


def _poly_sub(a: List[int], b: List[int]) -> List[int]:
    return [(x - y) % Q for x, y in zip(a, b)]


def _sample_ntt(rho: bytes, i: int, j: int) -> List[int]:
    """FIPS 203 Algorithm 7: SampleNTT."""
    # 840 bytes is almost always sufficient; extend if needed.
    stream = _xof(rho, i, j, 840)
    a_hat: List[int] = []
    pos = 0
    while len(a_hat) < N:
        if pos + 3 > len(stream):
            stream = _xof(rho, i, j, len(stream) + 512)
        b0, b1, b2 = stream[pos], stream[pos + 1], stream[pos + 2]
        pos += 3
        d1 = b0 + 256 * (b1 & 0x0F)
        d2 = (b1 >> 4) + 16 * b2
        if d1 < Q:
            a_hat.append(d1)
        if d2 < Q and len(a_hat) < N:
            a_hat.append(d2)
    return a_hat


def _sample_poly_cbd(eta: int, data: bytes) -> List[int]:
    """FIPS 203 Algorithm 8: SamplePolyCBD_eta."""
    bits = int.from_bytes(data, "little")
    f = [0] * N
    for i in range(N):
        x = 0
        for j in range(eta):
            x += (bits >> (2 * i * eta + j)) & 1
        y = 0
        for j in range(eta):
            y += (bits >> (2 * i * eta + eta + j)) & 1
        f[i] = (x - y) % Q
    return f


def _compress(d: int, x: int) -> int:
    return (((x << d) + (Q // 2)) // Q) & ((1 << d) - 1)


def _decompress(d: int, y: int) -> int:
    return ((y * Q) + (1 << (d - 1))) >> d


def _byte_encode(d: int, coeffs: List[int]) -> bytes:
    """FIPS 203 Algorithm 5: ByteEncode_d."""
    acc = 0
    mask = (1 << d) - 1
    for i, c in enumerate(coeffs):
        acc |= (c & mask) << (i * d)
    return acc.to_bytes(32 * d, "little")


def _byte_decode(d: int, data: bytes) -> List[int]:
    """FIPS 203 Algorithm 6: ByteDecode_d."""
    acc = int.from_bytes(data, "little")
    mask = (1 << d) - 1
    mod = Q if d == 12 else (1 << d)
    return [((acc >> (i * d)) & mask) % mod for i in range(N)]


def _kpke_keygen(d_seed: bytes) -> Tuple[bytes, bytes]:
    """FIPS 203 Algorithm 13: K-PKE.KeyGen."""
    rho, sigma = _hash_g(d_seed + bytes([K]))
    a_hat = [[_sample_ntt(rho, j, i) for j in range(K)] for i in range(K)]

    n_ctr = 0
    s: List[List[int]] = []
    for _ in range(K):
        s.append(_sample_poly_cbd(ETA1, _prf(ETA1, sigma, n_ctr)))
        n_ctr += 1
    e: List[List[int]] = []
    for _ in range(K):
        e.append(_sample_poly_cbd(ETA1, _prf(ETA1, sigma, n_ctr)))
        n_ctr += 1

    s_hat = [ntt(p) for p in s]
    e_hat = [ntt(p) for p in e]

    t_hat: List[List[int]] = []
    for i in range(K):
        acc = [0] * N
        for j in range(K):
            acc = _poly_add(acc, multiply_ntts(a_hat[i][j], s_hat[j]))
        t_hat.append(_poly_add(acc, e_hat[i]))

    ek_pke = b"".join(_byte_encode(12, p) for p in t_hat) + rho
    dk_pke = b"".join(_byte_encode(12, p) for p in s_hat)
    return ek_pke, dk_pke


def _kpke_encrypt(ek_pke: bytes, m: bytes, r_seed: bytes) -> bytes:
    """FIPS 203 Algorithm 14: K-PKE.Encrypt."""
    t_hat = [_byte_decode(12, ek_pke[384 * i : 384 * (i + 1)]) for i in range(K)]
    rho = ek_pke[384 * K : 384 * K + 32]
    a_hat = [[_sample_ntt(rho, j, i) for j in range(K)] for i in range(K)]

    n_ctr = 0
    y: List[List[int]] = []
    for _ in range(K):
        y.append(_sample_poly_cbd(ETA1, _prf(ETA1, r_seed, n_ctr)))
        n_ctr += 1
    e1: List[List[int]] = []
    for _ in range(K):
        e1.append(_sample_poly_cbd(ETA2, _prf(ETA2, r_seed, n_ctr)))
        n_ctr += 1
    e2 = _sample_poly_cbd(ETA2, _prf(ETA2, r_seed, n_ctr))

    y_hat = [ntt(p) for p in y]

    u: List[List[int]] = []
    for i in range(K):
        acc = [0] * N
        for j in range(K):
            acc = _poly_add(acc, multiply_ntts(a_hat[j][i], y_hat[j]))
        u.append(_poly_add(intt(acc), e1[i]))

    mu = [_decompress(1, c) for c in _byte_decode(1, m)]
    v_acc = [0] * N
    for i in range(K):
        v_acc = _poly_add(v_acc, multiply_ntts(t_hat[i], y_hat[i]))
    v = _poly_add(_poly_add(intt(v_acc), e2), mu)

    c1 = b"".join(_byte_encode(DU, [_compress(DU, c) for c in u_i]) for u_i in u)
    c2 = _byte_encode(DV, [_compress(DV, c) for c in v])
    return c1 + c2


def _kpke_decrypt(dk_pke: bytes, ct: bytes) -> bytes:
    """FIPS 203 Algorithm 15: K-PKE.Decrypt."""
    c1_len = 32 * DU * K
    c1 = ct[:c1_len]
    c2 = ct[c1_len:]

    u: List[List[int]] = []
    for i in range(K):
        chunk = c1[32 * DU * i : 32 * DU * (i + 1)]
        u.append([_decompress(DU, c) for c in _byte_decode(DU, chunk)])
    v = [_decompress(DV, c) for c in _byte_decode(DV, c2)]

    s_hat = [_byte_decode(12, dk_pke[384 * i : 384 * (i + 1)]) for i in range(K)]
    acc = [0] * N
    for i in range(K):
        acc = _poly_add(acc, multiply_ntts(s_hat[i], ntt(u[i])))
    w = _poly_sub(v, intt(acc))
    return _byte_encode(1, [_compress(1, c) for c in w])


def keygen(seed: Tuple[bytes, bytes] | None = None) -> Tuple[bytes, bytes]:
    """FIPS 203 Algorithm 19: ML-KEM.KeyGen (ML-KEM-768).

    Returns (encapsulation_key [1184 B], decapsulation_key [2400 B]).
    """
    if seed is None:
        d, z = secrets.token_bytes(32), secrets.token_bytes(32)
    else:
        d, z = seed
    ek_pke, dk_pke = _kpke_keygen(d)
    ek = ek_pke
    dk = dk_pke + ek + _hash_h(ek) + z
    return ek, dk


def encaps(ek: bytes, m: bytes | None = None) -> Tuple[bytes, bytes]:
    """FIPS 203 Algorithm 20: ML-KEM.Encaps (ML-KEM-768).

    Returns (shared_secret [32 B], ciphertext [1088 B]).
    """
    if len(ek) != EK_BYTES:
        raise ValueError(f"Invalid ML-KEM-768 encapsulation key length: {len(ek)} != {EK_BYTES}")
    if m is None:
        m = secrets.token_bytes(32)
    k_shared, r_seed = _hash_g(m + _hash_h(ek))
    ct = _kpke_encrypt(ek, m, r_seed)
    return k_shared, ct


def decaps(dk: bytes, ct: bytes) -> bytes:
    """FIPS 203 Algorithm 21: ML-KEM.Decaps (ML-KEM-768) with implicit rejection.

    Returns 32-byte shared secret.
    """
    if len(dk) != DK_BYTES:
        raise ValueError(f"Invalid ML-KEM-768 decapsulation key length: {len(dk)} != {DK_BYTES}")
    if len(ct) != CT_BYTES:
        raise ValueError(f"Invalid ML-KEM-768 ciphertext length: {len(ct)} != {CT_BYTES}")

    dk_pke = dk[:DK_PKE_BYTES]
    ek_pke = dk[DK_PKE_BYTES : DK_PKE_BYTES + EK_BYTES]
    h = dk[DK_PKE_BYTES + EK_BYTES : DK_PKE_BYTES + EK_BYTES + 32]
    z = dk[DK_PKE_BYTES + EK_BYTES + 32 : DK_PKE_BYTES + EK_BYTES + 64]

    m_prime = _kpke_decrypt(dk_pke, ct)
    k_prime, r_prime = _hash_g(m_prime + h)
    k_bar = _hash_j(z + ct)
    ct_prime = _kpke_encrypt(ek_pke, m_prime, r_prime)

    # Constant-time comparison for Fujisaki-Okamoto implicit rejection
    if hmac.compare_digest(ct, ct_prime):
        return k_prime
    return k_bar
