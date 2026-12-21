"""Hybrid Post-Quantum Digital Signatures: RFC 8032 Ed25519 + Hash-Based PQC (WOTS+ Merkle)."""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
from dataclasses import dataclass
from typing import Any, Dict, List, Tuple

# --- RFC 8032 Ed25519 (Pure Python) ---
_ED_P = (1 << 255) - 19
_ED_L = (1 << 252) + 27742317777372353535851937790883648493
_ED_D = (-121665 * pow(121666, _ED_P - 2, _ED_P)) % _ED_P
_ED_I = pow(2, (_ED_P - 1) // 4, _ED_P)


def _ed_recover_x(y: int, sign: int) -> int:
    if y >= _ED_P:
        raise ValueError("Invalid Ed25519 y coordinate")
    x2 = ((y * y - 1) * pow(_ED_D * y * y + 1, _ED_P - 2, _ED_P)) % _ED_P
    if x2 == 0:
        if sign:
            raise ValueError("Invalid Ed25519 point")
        return 0
    x = pow(x2, (_ED_P + 3) // 8, _ED_P)
    if (x * x - x2) % _ED_P != 0:
        x = (x * _ED_I) % _ED_P
    if (x * x - x2) % _ED_P != 0:
        raise ValueError("Invalid Ed25519 point (not on curve)")
    if (x & 1) != sign:
        x = _ED_P - x
    return x


_ED_BY = (4 * pow(5, _ED_P - 2, _ED_P)) % _ED_P
_ED_BX = _ed_recover_x(_ED_BY, 0)
_ED_B = (_ED_BX, _ED_BY, 1, (_ED_BX * _ED_BY) % _ED_P)
_ED_ZERO = (0, 1, 1, 0)


def _ed_add(p: Tuple[int, int, int, int], q: Tuple[int, int, int, int]) -> Tuple[int, int, int, int]:
    x1, y1, z1, t1 = p
    x2, y2, z2, t2 = q
    a = ((y1 - x1) * (y2 - x2)) % _ED_P
    b = ((y1 + x1) * (y2 + x2)) % _ED_P
    c = (t1 * 2 * _ED_D * t2) % _ED_P
    d = (z1 * 2 * z2) % _ED_P
    e = (b - a) % _ED_P
    f = (d - c) % _ED_P
    g = (d + c) % _ED_P
    h = (b + a) % _ED_P
    return ((e * f) % _ED_P, (g * h) % _ED_P, (f * g) % _ED_P, (e * h) % _ED_P)


def _ed_mul(s: int, p: Tuple[int, int, int, int]) -> Tuple[int, int, int, int]:
    res = _ED_ZERO
    addend = p
    while s > 0:
        if s & 1:
            res = _ed_add(res, addend)
        addend = _ed_add(addend, addend)
        s >>= 1
    return res


def _ed_encode(p: Tuple[int, int, int, int]) -> bytes:
    x, y, z, _ = p
    zi = pow(z, _ED_P - 2, _ED_P)
    x = (x * zi) % _ED_P
    y = (y * zi) % _ED_P
    bits = y | ((x & 1) << 255)
    return bits.to_bytes(32, "little")


def _ed_decode(b: bytes) -> Tuple[int, int, int, int]:
    if len(b) != 32:
        raise ValueError("Invalid Ed25519 encoded point")
    val = int.from_bytes(b, "little")
    y = val & ((1 << 255) - 1)
    sign = val >> 255
    x = _ed_recover_x(y, sign)
    return (x, y, 1, (x * y) % _ED_P)


def ed25519_keygen(seed: bytes | None = None) -> Tuple[bytes, bytes]:
    """Generate RFC 8032 Ed25519 (seed_32b, public_key_32b)."""
    sk = seed if seed is not None else secrets.token_bytes(32)
    h = bytearray(hashlib.sha512(sk).digest())
    h[0] &= 248
    h[31] &= 127
    h[31] |= 64
    a = int.from_bytes(h[:32], "little")
    pk = _ed_encode(_ed_mul(a, _ED_B))
    return sk, pk


def ed25519_sign(sk: bytes, message: bytes) -> bytes:
    """Sign message with RFC 8032 Ed25519."""
    h = bytearray(hashlib.sha512(sk).digest())
    h[0] &= 248
    h[31] &= 127
    h[31] |= 64
    a = int.from_bytes(h[:32], "little")
    prefix = bytes(h[32:])
    pk = _ed_encode(_ed_mul(a, _ED_B))

    r = int.from_bytes(hashlib.sha512(prefix + message).digest(), "little") % _ED_L
    r_enc = _ed_encode(_ed_mul(r, _ED_B))
    k = int.from_bytes(hashlib.sha512(r_enc + pk + message).digest(), "little") % _ED_L
    s = (r + k * a) % _ED_L
    return r_enc + s.to_bytes(32, "little")


def ed25519_verify(pk: bytes, message: bytes, signature: bytes) -> bool:
    """Verify RFC 8032 Ed25519 signature."""
    if len(pk) != 32 or len(signature) != 64:
        return False
    try:
        a_pt = _ed_decode(pk)
        r_pt = _ed_decode(signature[:32])
    except ValueError:
        return False
    s = int.from_bytes(signature[32:], "little")
    if s >= _ED_L:
        return False
    k = int.from_bytes(hashlib.sha512(signature[:32] + pk + message).digest(), "little") % _ED_L
    lhs = _ed_mul(s, _ED_B)
    rhs = _ed_add(r_pt, _ed_mul(k, a_pt))
    return hmac.compare_digest(_ed_encode(lhs), _ed_encode(rhs))


# --- Hash-Based Post-Quantum Signatures (WOTS+ with SHA-256, w=16, 16-leaf Merkle Tree) ---
# Security relies purely on SHA-256 preimage/second-preimage resistance (quantum-resistant &
# immune to algebraic/lattice cryptanalysis breaks).
_WOTS_W = 16
_WOTS_LEN1 = 64  # 256-bit digest / 4 bits per nibble
_WOTS_LEN2 = 3   # checksum nibbles (max checksum = 64 * 15 = 960 < 16^3 = 4096)
_WOTS_LEN = _WOTS_LEN1 + _WOTS_LEN2  # 67 chains
_TREE_HEIGHT = 4  # 16 one-time leaves per key epoch


def _wots_chain(x: bytes, start: int, steps: int, pub_seed: bytes, chain_idx: int) -> bytes:
    val = x
    for step in range(start, start + steps):
        val = hashlib.sha256(b"WOTS+" + pub_seed + bytes([chain_idx, step]) + val).digest()
    return val


def _wots_digest_nibbles(msg_hash: bytes) -> List[int]:
    nibbles: List[int] = []
    for byte in msg_hash:
        nibbles.append(byte >> 4)
        nibbles.append(byte & 0x0F)
    csum = sum((_WOTS_W - 1) - n for n in nibbles)
    nibbles.append((csum >> 8) & 0x0F)
    nibbles.append((csum >> 4) & 0x0F)
    nibbles.append(csum & 0x0F)
    return nibbles


def _wots_leaf_sk(sk_seed: bytes, leaf_idx: int) -> List[bytes]:
    return [
        hashlib.sha256(b"WOTS-SK" + sk_seed + bytes([leaf_idx, i])).digest()
        for i in range(_WOTS_LEN)
    ]


def _wots_leaf_pk(sk_seed: bytes, pub_seed: bytes, leaf_idx: int) -> bytes:
    sks = _wots_leaf_sk(sk_seed, leaf_idx)
    pks = [_wots_chain(sks[i], 0, _WOTS_W - 1, pub_seed, i) for i in range(_WOTS_LEN)]
    return hashlib.sha256(b"WOTS-PK" + pub_seed + bytes([leaf_idx]) + b"".join(pks)).digest()


def _merkle_node(left: bytes, right: bytes, pub_seed: bytes) -> bytes:
    return hashlib.sha256(b"MERKLE" + pub_seed + left + right).digest()


@dataclass
class PQCHashKeypair:
    """Hash-based Post-Quantum Signature keypair (WOTS+ / Merkle-16, SHA-256)."""

    sk_seed: bytes
    pub_seed: bytes
    merkle_root: bytes
    leaves: List[bytes]
    next_leaf: int = 0


def pqc_sig_keygen() -> PQCHashKeypair:
    sk_seed = secrets.token_bytes(32)
    pub_seed = secrets.token_bytes(16)
    num_leaves = 1 << _TREE_HEIGHT
    leaves = [_wots_leaf_pk(sk_seed, pub_seed, i) for i in range(num_leaves)]
    level = leaves
    while len(level) > 1:
        level = [_merkle_node(level[i], level[i + 1], pub_seed) for i in range(0, len(level), 2)]
    return PQCHashKeypair(
        sk_seed=sk_seed,
        pub_seed=pub_seed,
        merkle_root=level[0],
        leaves=leaves,
        next_leaf=0,
    )


def pqc_sig_sign(kp: PQCHashKeypair, message: bytes) -> Dict[str, Any]:
    """Sign message using next unused WOTS+ leaf and emit Merkle authentication path."""
    leaf_idx = kp.next_leaf % len(kp.leaves)
    kp.next_leaf += 1

    msg_hash = hashlib.sha256(b"CS27-PQC-MSG" + kp.pub_seed + message).digest()
    nibbles = _wots_digest_nibbles(msg_hash)
    sks = _wots_leaf_sk(kp.sk_seed, leaf_idx)
    sig_chains = [_wots_chain(sks[i], 0, nibbles[i], kp.pub_seed, i) for i in range(_WOTS_LEN)]

    # Build Merkle authentication path
    auth_path: List[str] = []
    idx = leaf_idx
    level = kp.leaves
    while len(level) > 1:
        sibling = level[idx ^ 1]
        auth_path.append(base64.b64encode(sibling).decode("ascii"))
        level = [_merkle_node(level[i], level[i + 1], kp.pub_seed) for i in range(0, len(level), 2)]
        idx >>= 1

    return {
        "alg": "WOTS+-Merkle-SHA256",
        "leaf_idx": leaf_idx,
        "chains": base64.b64encode(b"".join(sig_chains)).decode("ascii"),
        "auth_path": auth_path,
    }


def pqc_sig_verify(pub_seed: bytes, merkle_root: bytes, message: bytes, sig: Dict[str, Any]) -> bool:
    """Verify WOTS+ Merkle hash-based PQC signature."""
    try:
        leaf_idx = int(sig["leaf_idx"])
        raw_chains = base64.b64decode(sig["chains"])
        if len(raw_chains) != _WOTS_LEN * 32:
            return False
        auth_path = [base64.b64decode(x) for x in sig["auth_path"]]
        if len(auth_path) != _TREE_HEIGHT:
            return False
    except Exception:
        return False

    msg_hash = hashlib.sha256(b"CS27-PQC-MSG" + pub_seed + message).digest()
    nibbles = _wots_digest_nibbles(msg_hash)
    reconstructed: List[bytes] = []
    for i in range(_WOTS_LEN):
        chunk = raw_chains[32 * i : 32 * (i + 1)]
        rem = (_WOTS_W - 1) - nibbles[i]
        reconstructed.append(_wots_chain(chunk, nibbles[i], rem, pub_seed, i))

    node = hashlib.sha256(b"WOTS-PK" + pub_seed + bytes([leaf_idx]) + b"".join(reconstructed)).digest()
    idx = leaf_idx
    for sibling in auth_path:
        if idx & 1:
            node = _merkle_node(sibling, node, pub_seed)
        else:
            node = _merkle_node(node, sibling, pub_seed)
        idx >>= 1
    return hmac.compare_digest(node, merkle_root)


@dataclass
class HybridSigningKeypair:
    """Dual classical (Ed25519) + Post-Quantum (WOTS+-Merkle-SHA256) signing identity."""

    ed_sk: bytes
    ed_pk: bytes
    pqc_kp: PQCHashKeypair


def generate_hybrid_signing_keypair() -> HybridSigningKeypair:
    ed_sk, ed_pk = ed25519_keygen()
    pqc_kp = pqc_sig_keygen()
    return HybridSigningKeypair(ed_sk=ed_sk, ed_pk=ed_pk, pqc_kp=pqc_kp)


def hybrid_sign(kp: HybridSigningKeypair, message: bytes) -> Dict[str, Any]:
    ed_sig = ed25519_sign(kp.ed_sk, message)
    pqc_sig = pqc_sig_sign(kp.pqc_kp, message)
    return {
        "scheme": "Ed25519+WOTS+-Merkle-SHA256",
        "ed25519_sig": base64.b64encode(ed_sig).decode("ascii"),
        "pqc_sig": pqc_sig,
    }


def hybrid_verify(
    ed_pk: bytes,
    pqc_pub_seed: bytes,
    pqc_merkle_root: bytes,
    message: bytes,
    signature: Dict[str, Any],
    require_classical: bool = True,
    require_pqc: bool = True,
) -> Dict[str, Any]:
    """Verify hybrid signature with crypto-agile policy flags."""
    ed_ok = ed25519_verify(ed_pk, message, base64.b64decode(signature["ed25519_sig"]))
    pqc_ok = pqc_sig_verify(pqc_pub_seed, pqc_merkle_root, message, signature["pqc_sig"])
    valid = (ed_ok or not require_classical) and (pqc_ok or not require_pqc)
    return {
        "valid": valid,
        "ed25519_valid": ed_ok,
        "pqc_valid": pqc_ok,
        "policy": {"require_classical": require_classical, "require_pqc": require_pqc},
    }
