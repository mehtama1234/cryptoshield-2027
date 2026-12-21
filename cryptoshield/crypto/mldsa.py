"""Pure-Python NIST FIPS 204 ML-DSA-44 (Module-Lattice Digital Signature Algorithm / Dilithium).

Implements the full FIPS 204 ML-DSA-44 mathematical core:
  n = 256, q = 8380417, d = 13, k = 4, l = 4, eta = 2, tau = 39,
  gamma1 = 2^17 (131072), gamma2 = (q-1)/88 (95232), beta = 78, omega = 80.
Uses NTT/INTT over Z_q[X]/(X^256+1), Power2Round, Decompose, HighBits/LowBits,
MakeHint/UseHint, SampleInBall, and Fiat-Shamir with Aborts rejection sampling.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
from dataclasses import dataclass
from typing import Any, Dict, List, Tuple

N = 256
Q = 8380417
ZETA = 1753
INV_256 = 8347681  # 256^-1 mod 8380417

D = 13
K = 4
L = 4
ETA = 2
TAU = 39
GAMMA1 = 1 << 17  # 131072
GAMMA2 = (Q - 1) // 88  # 95232
BETA = TAU * ETA  # 78
OMEGA = 80
M_HIGH = (Q - 1) // (2 * GAMMA2)  # 44


def _bit_rev8(i: int) -> int:
    r = 0
    for _ in range(8):
        r = (r << 1) | (i & 1)
        i >>= 1
    return r


ZETAS = [pow(ZETA, _bit_rev8(i), Q) for i in range(256)]


def ntt(w: List[int]) -> List[int]:
    """FIPS 204 Algorithm 41: NTT over Z_8380417."""
    a = [c % Q for c in w]
    m = 0
    length = 128
    while length >= 1:
        for start in range(0, 256, 2 * length):
            m += 1
            z = ZETAS[m]
            for j in range(start, start + length):
                t = (z * a[j + length]) % Q
                a[j + length] = (a[j] - t) % Q
                a[j] = (a[j] + t) % Q
        length //= 2
    return a


def intt(w_hat: List[int]) -> List[int]:
    """FIPS 204 Algorithm 42: NTT^-1 over Z_8380417."""
    a = [c % Q for c in w_hat]
    m = 256
    length = 1
    while length < 256:
        for start in range(0, 256, 2 * length):
            m -= 1
            z = (Q - ZETAS[m]) % Q
            for j in range(start, start + length):
                t = a[j]
                a[j] = (t + a[j + length]) % Q
                a[j + length] = (z * (t - a[j + length])) % Q
        length *= 2
    return [(c * INV_256) % Q for c in a]


def _poly_add(a: List[int], b: List[int]) -> List[int]:
    return [(x + y) % Q for x, y in zip(a, b)]


def _poly_sub(a: List[int], b: List[int]) -> List[int]:
    return [(x - y) % Q for x, y in zip(a, b)]


def _poly_mul_ntt(a_hat: List[int], b_hat: List[int]) -> List[int]:
    return [(x * y) % Q for x, y in zip(a_hat, b_hat)]


def _mod_centered(r: int, alpha: int) -> int:
    r = r % alpha
    if r > alpha // 2:
        r -= alpha
    return r


def _inf_norm(poly: List[int]) -> int:
    return max(abs(_mod_centered(c, Q)) for c in poly)


def _vec_inf_norm(vec: List[List[int]]) -> int:
    return max(_inf_norm(p) for p in vec)


def _power2round(r: int) -> Tuple[int, int]:
    r_plus = r % Q
    r0 = _mod_centered(r_plus, 1 << D)
    r1 = (r_plus - r0) >> D
    return r1, r0


def _decompose(r: int) -> Tuple[int, int]:
    r_plus = r % Q
    r0 = _mod_centered(r_plus, 2 * GAMMA2)
    if r_plus - r0 == Q - 1:
        return 0, r0 - 1
    return (r_plus - r0) // (2 * GAMMA2), r0


def _high_bits(r: int) -> int:
    return _decompose(r)[0]


def _low_bits(r: int) -> int:
    return _decompose(r)[1]


def _make_hint(z: int, r: int) -> int:
    return 1 if _high_bits(r) != _high_bits((r + z) % Q) else 0


def _use_hint(h: int, r: int) -> int:
    r1, r0 = _decompose(r)
    if h == 1:
        if r0 > 0:
            return (r1 + 1) % M_HIGH
        return (r1 - 1) % M_HIGH
    return r1


def _rej_ntt_poly(rho: bytes, s_idx: int, r_idx: int) -> List[int]:
    """FIPS 204 Algorithm 30: RejNTTPoly via SHAKE128."""
    stream = hashlib.shake_128(rho + bytes([s_idx, r_idx])).digest(864)
    poly: List[int] = []
    pos = 0
    while len(poly) < N:
        if pos + 3 > len(stream):
            stream = hashlib.shake_128(rho + bytes([s_idx, r_idx])).digest(len(stream) + 512)
        b0, b1, b2 = stream[pos], stream[pos + 1], stream[pos + 2]
        pos += 3
        val = b0 | (b1 << 8) | ((b2 & 0x7F) << 16)
        if val < Q:
            poly.append(val)
    return poly


def _rej_bounded_poly(rho_prime: bytes, nonce: int) -> List[int]:
    """FIPS 204 Algorithm 31: RejBoundedPoly for eta=2 via SHAKE256."""
    seed = rho_prime + nonce.to_bytes(2, "little")
    stream = hashlib.shake_256(seed).digest(256)
    poly: List[int] = []
    pos = 0
    while len(poly) < N:
        if pos >= len(stream):
            stream = hashlib.shake_256(seed).digest(len(stream) + 128)
        b = stream[pos]
        pos += 1
        z0 = b & 0x0F
        z1 = b >> 4
        if z0 < 15:
            poly.append((ETA - (z0 % 5)) % Q)
        if z1 < 15 and len(poly) < N:
            poly.append((ETA - (z1 % 5)) % Q)
    return poly


def _expand_mask(rho_pp: bytes, mu_ctr: int) -> List[List[int]]:
    """FIPS 204 Algorithm 34: ExpandMask for gamma1=2^17 (18 bits per coeff)."""
    y: List[List[int]] = []
    for r in range(L):
        seed = rho_pp + (mu_ctr + r).to_bytes(2, "little")
        raw = hashlib.shake_256(seed).digest(576)  # 256 * 18 / 8 = 576 bytes
        bits = int.from_bytes(raw, "little")
        mask = (1 << 18) - 1
        poly = [(GAMMA1 - ((bits >> (18 * i)) & mask)) % Q for i in range(N)]
        y.append(poly)
    return y


def _sample_in_ball(c_tilde: bytes) -> List[int]:
    """FIPS 204 Algorithm 29: SampleInBall with tau=39."""
    stream = hashlib.shake_256(c_tilde).digest(256)
    signs = int.from_bytes(stream[:8], "little")
    pos = 8
    c = [0] * N
    for i in range(N - TAU, N):
        while True:
            if pos >= len(stream):
                stream = hashlib.shake_256(c_tilde).digest(len(stream) + 128)
            j = stream[pos]
            pos += 1
            if j <= i:
                break
        c[i] = c[j]
        c[j] = (Q - 1) if (signs & 1) else 1
        signs >>= 1
    return c


def _encode_w1(w1: List[List[int]]) -> bytes:
    """Pack high-bits vector w1 (values in 0..43, 6 bits each) into deterministic bytes."""
    out = bytearray()
    for poly in w1:
        acc = 0
        for i, c in enumerate(poly):
            acc |= (c & 0x3F) << (6 * i)
        out.extend(acc.to_bytes(192, "little"))
    return bytes(out)


def _expand_a(rho: bytes) -> List[List[List[int]]]:
    return [[_rej_ntt_poly(rho, j, i) for j in range(L)] for i in range(K)]


@dataclass(frozen=True)
class MLDSA44PublicKey:
    rho: bytes
    t1: List[List[int]]

    def fingerprint(self) -> bytes:
        acc = bytearray(self.rho)
        for poly in self.t1:
            for c in poly:
                acc.extend(c.to_bytes(2, "little"))
        return hashlib.shake_256(bytes(acc)).digest(64)


@dataclass(frozen=True)
class MLDSA44SecretKey:
    rho: bytes
    k_seed: bytes
    tr: bytes
    s1: List[List[int]]
    s2: List[List[int]]
    t0: List[List[int]]


def keygen(seed: bytes | None = None) -> Tuple[MLDSA44PublicKey, MLDSA44SecretKey]:
    """FIPS 204 ML-DSA-44 KeyGen."""
    xi = seed if seed is not None else secrets.token_bytes(32)
    expanded = hashlib.shake_256(xi + bytes([K, L])).digest(128)
    rho = expanded[:32]
    rho_prime = expanded[32:96]
    k_seed = expanded[96:128]

    a_hat = _expand_a(rho)
    s1 = [_rej_bounded_poly(rho_prime, r) for r in range(L)]
    s2 = [_rej_bounded_poly(rho_prime, L + r) for r in range(K)]

    s1_hat = [ntt(p) for p in s1]
    t: List[List[int]] = []
    for i in range(K):
        acc = [0] * N
        for j in range(L):
            acc = _poly_add(acc, _poly_mul_ntt(a_hat[i][j], s1_hat[j]))
        t.append(_poly_add(intt(acc), s2[i]))

    t1: List[List[int]] = []
    t0: List[List[int]] = []
    for poly in t:
        p1, p0 = [], []
        for c in poly:
            c1, c0 = _power2round(c)
            p1.append(c1)
            p0.append(c0 % Q)
        t1.append(p1)
        t0.append(p0)

    pk = MLDSA44PublicKey(rho=rho, t1=t1)
    tr = pk.fingerprint()
    sk = MLDSA44SecretKey(rho=rho, k_seed=k_seed, tr=tr, s1=s1, s2=s2, t0=t0)
    return pk, sk


def sign(sk: MLDSA44SecretKey, message: bytes, deterministic: bool = False) -> Dict[str, Any]:
    """FIPS 204 ML-DSA-44 Sign (Fiat-Shamir with Aborts)."""
    a_hat = _expand_a(sk.rho)
    s1_hat = [ntt(p) for p in sk.s1]
    s2_hat = [ntt(p) for p in sk.s2]
    t0_hat = [ntt(p) for p in sk.t0]

    mu = hashlib.shake_256(sk.tr + b"\x00\x00" + message).digest(64)
    rnd = b"\x00" * 32 if deterministic else secrets.token_bytes(32)
    rho_pp = hashlib.shake_256(sk.k_seed + rnd + mu).digest(64)

    kappa = 0
    attempts = 0
    while True:
        attempts += 1
        y = _expand_mask(rho_pp, kappa)
        kappa += L
        y_hat = [ntt(p) for p in y]

        w: List[List[int]] = []
        for i in range(K):
            acc = [0] * N
            for j in range(L):
                acc = _poly_add(acc, _poly_mul_ntt(a_hat[i][j], y_hat[j]))
            w.append(intt(acc))

        w1 = [[_high_bits(c) for c in poly] for poly in w]
        c_tilde = hashlib.shake_256(mu + _encode_w1(w1)).digest(32)
        c_poly = _sample_in_ball(c_tilde)
        c_hat = ntt(c_poly)

        z = [_poly_add(y[j], intt(_poly_mul_ntt(c_hat, s1_hat[j]))) for j in range(L)]
        if _vec_inf_norm(z) >= GAMMA1 - BETA:
            continue

        cs2 = [intt(_poly_mul_ntt(c_hat, s2_hat[i])) for i in range(K)]
        w_minus_cs2 = [_poly_sub(w[i], cs2[i]) for i in range(K)]
        r0 = [[_low_bits(c) % Q for c in poly] for poly in w_minus_cs2]
        if _vec_inf_norm(r0) >= GAMMA2 - BETA:
            continue

        ct0 = [intt(_poly_mul_ntt(c_hat, t0_hat[i])) for i in range(K)]
        if _vec_inf_norm(ct0) >= GAMMA2:
            continue

        hints: List[List[int]] = []
        hint_count = 0
        for i in range(K):
            h_poly: List[int] = []
            for coeff_idx in range(N):
                neg_ct0 = (Q - ct0[i][coeff_idx]) % Q
                w_plus = (w_minus_cs2[i][coeff_idx] + ct0[i][coeff_idx]) % Q
                h_bit = _make_hint(neg_ct0, w_plus)
                h_poly.append(h_bit)
                hint_count += h_bit
            hints.append(h_poly)

        if hint_count > OMEGA:
            continue

        return {
            "alg": "ML-DSA-44",
            "c_tilde": c_tilde.hex(),
            "z": [[_mod_centered(c, Q) for c in poly] for poly in z],
            "hints": hints,
            "hint_count": hint_count,
            "rejection_attempts": attempts,
            "fips204_sig_bytes": 2420,
        }


def verify(pk: MLDSA44PublicKey, message: bytes, sig: Dict[str, Any]) -> bool:
    """FIPS 204 ML-DSA-44 Verify."""
    try:
        c_tilde = bytes.fromhex(sig["c_tilde"])
        z = [[c % Q for c in poly] for poly in sig["z"]]
        hints = sig["hints"]
    except Exception:
        return False

    if len(c_tilde) != 32 or len(z) != L or len(hints) != K:
        return False
    if _vec_inf_norm(z) >= GAMMA1 - BETA:
        return False
    if sum(sum(1 for b in poly if b == 1) for poly in hints) > OMEGA:
        return False

    a_hat = _expand_a(pk.rho)
    tr = pk.fingerprint()
    mu = hashlib.shake_256(tr + b"\x00\x00" + message).digest(64)
    c_hat = ntt(_sample_in_ball(c_tilde))
    z_hat = [ntt(p) for p in z]

    w1_prime: List[List[int]] = []
    for i in range(K):
        acc = [0] * N
        for j in range(L):
            acc = _poly_add(acc, _poly_mul_ntt(a_hat[i][j], z_hat[j]))
        t1_scaled_hat = ntt([(c << D) % Q for c in pk.t1[i]])
        w_approx = intt(_poly_sub(acc, _poly_mul_ntt(c_hat, t1_scaled_hat)))
        w1_prime.append([_use_hint(hints[i][idx], w_approx[idx]) for idx in range(N)])

    c_tilde_prime = hashlib.shake_256(mu + _encode_w1(w1_prime)).digest(32)
    return hmac.compare_digest(c_tilde, c_tilde_prime)
