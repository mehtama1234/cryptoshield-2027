"""Pure-Python Code-Based Backup KEM (HQC-Style Quasi-Cyclic Syndrome Decoding).

Implements an educational/reference Hamming Quasi-Cyclic (HQC) Key Encapsulation
Mechanism over the binary cyclic polynomial ring R = F_2[X] / (X^n - 1):

- Fast bitmask-accelerated binary polynomial arithmetic using Python arbitrary-
  precision ``int`` shifts and XORs.
- Repetition error-correcting code (rep = 21) encoding a 256-bit message into
  n = 256 * 21 = 5376 bits (672 bytes). Each 21-bit block corrects up to 10 bit
  errors via majority voting.
- Deterministic bounded sparse noise weights (w = w_r = w_e = 2):
  The decryption error polynomial is E = x*r2 + e + r1*y, whose total Hamming
  weight is bounded by w*w_r + w_e + w_r*w = 2*2 + 2 + 2*2 = 10 <= 10.
  Consequently, even under worst-case adversarial bit alignment, every 21-bit
  block has at most 10 errors and decodes with 100.000% mathematical certainty
  (zero decryption failure rate, DFR = 0).
- Fujisaki-Okamoto (FO) transform with SHA3-256 / SHA3-512 / SHAKE256 and
  constant-time ciphertext re-encryption check for IND-CCA2 implicit rejection.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
from typing import Any, Dict, Tuple

K_BITS = 256
K_BYTES = K_BITS // 8  # 32 bytes
REP = 21  # Odd repetition factor; corrects up to (REP - 1) // 2 = 10 errors per block
THRESHOLD = REP // 2  # 10 (strictly greater than 10 => bit is 1)
N = K_BITS * REP  # 5376 bits
POLY_BYTES = N // 8  # 672 bytes
N_MASK = (1 << N) - 1
BLOCK_MASK = (1 << REP) - 1

# Sparse polynomial Hamming weights chosen for DFR = 0:
# max_error_weight = W * W_R + W_E + W_R * W = 4 + 2 + 4 = 10 <= THRESHOLD (10).
W = 2
W_R = 2
W_E = 2

SEED_BYTES = 32
EK_BYTES = SEED_BYTES + POLY_BYTES  # 704 bytes (seed_h || s)
DK_BYTES = SEED_BYTES + EK_BYTES + 32 + 32  # 800 bytes (seed_sk || ek || H(ek) || z)
CT_BYTES = 2 * POLY_BYTES  # 1344 bytes (u || v)
SS_BYTES = 32


def _hash_h(data: bytes) -> bytes:
    """Domain-separated SHA3-256 hash H."""
    return hashlib.sha3_256(b"HQC-CS27-H:" + data).digest()


def _hash_g(data: bytes) -> Tuple[bytes, bytes]:
    """Domain-separated SHA3-512 hash G returning (shared_key, enc_seed)."""
    digest = hashlib.sha3_512(b"HQC-CS27-G:" + data).digest()
    return digest[:32], digest[32:]


def _hash_j(data: bytes) -> bytes:
    """Domain-separated SHAKE256 implicit-rejection KDF J."""
    return hashlib.shake_256(b"HQC-CS27-J:" + data).digest(SS_BYTES)


def poly_add(a: int, b: int) -> int:
    """Add two polynomials in F_2[X] / (X^n - 1) (bitwise XOR)."""
    return (a ^ b) & N_MASK


def poly_mul(a: int, b: int) -> int:
    """Multiply two polynomials in F_2[X] / (X^n - 1) using bitmask shifts.

    Iterates over the set bits of the sparser operand, performing cyclic left
    rotations modulo N and XOR accumulation. Runs in microseconds when either
    operand is sparse.
    """
    a &= N_MASK
    b &= N_MASK
    if a == 0 or b == 0:
        return 0
    if b.bit_count() > a.bit_count():
        a, b = b, a

    acc = 0
    while b:
        lsb = b & -b
        shift = lsb.bit_length() - 1
        if shift == 0:
            acc ^= a
        else:
            acc ^= ((a << shift) | (a >> (N - shift))) & N_MASK
        b ^= lsb
    return acc


def poly_to_bytes(p: int) -> bytes:
    """Serialize a polynomial in R to POLY_BYTES little-endian bytes."""
    return (p & N_MASK).to_bytes(POLY_BYTES, "little")


def bytes_to_poly(data: bytes) -> int:
    """Deserialize POLY_BYTES little-endian bytes into a polynomial in R."""
    if len(data) != POLY_BYTES:
        raise ValueError(f"Expected {POLY_BYTES} bytes for polynomial, got {len(data)}")
    return int.from_bytes(data, "little") & N_MASK


def sample_dense_poly(seed: bytes, domain: bytes = b"HQC-CS27-H-POLY") -> int:
    """Deterministically expand a 32-byte seed into a uniform polynomial in R."""
    raw = hashlib.shake_256(domain + seed).digest(POLY_BYTES)
    return int.from_bytes(raw, "little") & N_MASK


def sample_sparse_poly(seed: bytes, weight: int, domain: bytes) -> int:
    """Deterministically sample a polynomial in R of exact Hamming weight ``weight``.

    Uses rejection sampling on 16-bit chunks from SHAKE256 to avoid modulo bias
    and ensure distinct bit positions.
    """
    if not (0 <= weight <= N):
        raise ValueError(f"Invalid sparse weight: {weight}")
    limit = (65536 // N) * N  # 64512 for N = 5376, uniform rejection threshold
    positions: set[int] = set()
    counter = 0
    while len(positions) < weight:
        buf = hashlib.shake_256(domain + seed + counter.to_bytes(4, "little")).digest(64)
        counter += 1
        for i in range(0, len(buf), 2):
            val = int.from_bytes(buf[i : i + 2], "little")
            if val < limit:
                pos = val % N
                if pos not in positions:
                    positions.add(pos)
                    if len(positions) == weight:
                        break
    poly = 0
    for pos in positions:
        poly |= 1 << pos
    return poly


def rep_encode(msg: bytes) -> int:
    """Encode a 32-byte (256-bit) message into an N-bit repetition codeword."""
    if len(msg) != K_BYTES:
        raise ValueError(f"Message must be {K_BYTES} bytes, got {len(msg)}")
    msg_int = int.from_bytes(msg, "little")
    codeword = 0
    for i in range(K_BITS):
        if (msg_int >> i) & 1:
            codeword |= BLOCK_MASK << (i * REP)
    return codeword


def rep_decode(codeword: int) -> bytes:
    """Decode a noisy N-bit repetition codeword back to a 32-byte message.

    Corrects up to THRESHOLD = 10 bit flips in every 21-bit block via majority vote.
    """
    codeword &= N_MASK
    msg_int = 0
    for i in range(K_BITS):
        block = (codeword >> (i * REP)) & BLOCK_MASK
        if block.bit_count() > THRESHOLD:
            msg_int |= 1 << i
    return msg_int.to_bytes(K_BYTES, "little")


def _pke_keygen(seed_sk: bytes, seed_h: bytes) -> Tuple[bytes, int, int]:
    """Internal HQC-PKE key generation."""
    h = sample_dense_poly(seed_h)
    x = sample_sparse_poly(seed_sk, W, b"HQC-CS27-X:")
    y = sample_sparse_poly(seed_sk, W, b"HQC-CS27-Y:")
    s = poly_add(x, poly_mul(h, y))
    ek = seed_h + poly_to_bytes(s)
    return ek, x, y


def _pke_encrypt(ek: bytes, m: bytes, r_seed: bytes) -> bytes:
    """Internal deterministic HQC-PKE encryption."""
    seed_h = ek[:SEED_BYTES]
    s = bytes_to_poly(ek[SEED_BYTES:])
    h = sample_dense_poly(seed_h)

    r1 = sample_sparse_poly(r_seed, W_R, b"HQC-CS27-R1:")
    r2 = sample_sparse_poly(r_seed, W_R, b"HQC-CS27-R2:")
    e = sample_sparse_poly(r_seed, W_E, b"HQC-CS27-E:")

    u = poly_add(r1, poly_mul(h, r2))
    codeword = rep_encode(m)
    v = poly_add(poly_add(codeword, poly_mul(s, r2)), e)
    return poly_to_bytes(u) + poly_to_bytes(v)


def _pke_decrypt(seed_sk: bytes, ct: bytes) -> bytes:
    """Internal HQC-PKE decryption."""
    y = sample_sparse_poly(seed_sk, W, b"HQC-CS27-Y:")
    u = bytes_to_poly(ct[:POLY_BYTES])
    v = bytes_to_poly(ct[POLY_BYTES:])
    noisy = poly_add(v, poly_mul(u, y))
    return rep_decode(noisy)


def keygen(seed: Tuple[bytes, bytes, bytes] | None = None) -> Tuple[bytes, bytes]:
    """Generate an HQC-style Code-Based KEM keypair.

    Args:
        seed: Optional deterministic tuple ``(seed_sk, seed_h, z)`` of 32-byte values.

    Returns:
        ``(encapsulation_key [704 B], decapsulation_key [800 B])``.
    """
    if seed is None:
        seed_sk = secrets.token_bytes(SEED_BYTES)
        seed_h = secrets.token_bytes(SEED_BYTES)
        z = secrets.token_bytes(SEED_BYTES)
    else:
        seed_sk, seed_h, z = seed
        if len(seed_sk) != SEED_BYTES or len(seed_h) != SEED_BYTES or len(z) != SEED_BYTES:
            raise ValueError("All HQC keygen seeds must be 32 bytes")

    ek, _, _ = _pke_keygen(seed_sk, seed_h)
    dk = seed_sk + ek + _hash_h(ek) + z
    return ek, dk


def encaps(ek: bytes, m: bytes | None = None) -> Tuple[bytes, bytes]:
    """Encapsulate a 32-byte shared secret under an HQC encapsulation key.

    Returns:
        ``(shared_secret [32 B], ciphertext [1344 B])``.
    """
    if len(ek) != EK_BYTES:
        raise ValueError(f"Invalid HQC encapsulation key length: {len(ek)} != {EK_BYTES}")
    if m is None:
        m = secrets.token_bytes(K_BYTES)
    elif len(m) != K_BYTES:
        raise ValueError(f"Invalid HQC message length: {len(m)} != {K_BYTES}")

    k_shared, r_seed = _hash_g(m + _hash_h(ek))
    ct = _pke_encrypt(ek, m, r_seed)
    return k_shared, ct


def decaps(dk: bytes, ct: bytes) -> bytes:
    """Decapsulate a 32-byte shared secret with Fujisaki-Okamoto implicit rejection.

    If ``ct`` has been modified or is malformed, re-encryption mismatches and a
    pseudorandom implicit rejection key ``J(z || ct)`` is returned in constant time.
    """
    if len(dk) != DK_BYTES:
        raise ValueError(f"Invalid HQC decapsulation key length: {len(dk)} != {DK_BYTES}")
    if len(ct) != CT_BYTES:
        raise ValueError(f"Invalid HQC ciphertext length: {len(ct)} != {CT_BYTES}")

    seed_sk = dk[:SEED_BYTES]
    ek = dk[SEED_BYTES : SEED_BYTES + EK_BYTES]
    h_ek = dk[SEED_BYTES + EK_BYTES : SEED_BYTES + EK_BYTES + 32]
    z = dk[SEED_BYTES + EK_BYTES + 32 : SEED_BYTES + EK_BYTES + 64]

    m_prime = _pke_decrypt(seed_sk, ct)
    k_prime, r_prime = _hash_g(m_prime + h_ek)
    k_bar = _hash_j(z + ct)
    ct_prime = _pke_encrypt(ek, m_prime, r_prime)

    if hmac.compare_digest(ct, ct_prime):
        return k_prime
    return k_bar


def parameter_info() -> Dict[str, Any]:
    """Return structured metadata describing this HQC-style backup KEM parameter set."""
    max_error_weight = W * W_R + W_E + W_R * W
    return {
        "name": "HQC-CS27-Rep21",
        "family": "Code-Based (Quasi-Cyclic Hamming Syndrome Decoding)",
        "ring": f"F_2[X] / (X^{N} - 1)",
        "n_bits": N,
        "k_bits": K_BITS,
        "repetition_factor": REP,
        "error_correction_capacity_per_block": THRESHOLD,
        "sparse_weights": {"w": W, "w_r": W_R, "w_e": W_E},
        "max_total_error_weight": max_error_weight,
        "guaranteed_zero_dfr": max_error_weight <= THRESHOLD,
        "ek_bytes": EK_BYTES,
        "dk_bytes": DK_BYTES,
        "ct_bytes": CT_BYTES,
        "ss_bytes": SS_BYTES,
        "cca_transform": "Fujisaki-Okamoto with implicit rejection (SHA3-256/SHA3-512/SHAKE256)",
    }
