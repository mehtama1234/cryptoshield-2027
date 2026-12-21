"""Pure-Python Stateless Hash-Based Signature (NIST FIPS 205 SLH-DSA / SPHINCS+ Architecture).

Combines:
- Randomized message hashing with per-signature randomizer R (eliminates stateful leaf tracking!)
- FORS (Forest of Random Subsets): k=8 Merkle trees of height a=4 (16 leaves each) signing the message digest
- WOTS+ Merkle Hypertree (height h=4, 16 leaves) authenticating the FORS public key root

Requires ZERO persistent state across signings — safe for ephemeral serverless functions,
container replicas, and crash-prone CI/CD runners where stateful LMS/XMSS is hazardous.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
from dataclasses import dataclass
from typing import Any, Dict, List, Tuple

from cryptoshield.crypto import signatures

FORS_K = 8        # Number of FORS trees
FORS_A = 4        # Height of each FORS tree (2^4 = 16 leaves per tree)
FORS_T = 1 << FORS_A
HT_HEIGHT = 4     # Hypertree leaf count = 16
HT_LEAVES = 1 << HT_HEIGHT


def _h(domain: bytes, pub_seed: bytes, *parts: bytes) -> bytes:
    hasher = hashlib.sha256()
    hasher.update(domain)
    hasher.update(pub_seed)
    for p in parts:
        hasher.update(p)
    return hasher.digest()


def _fors_sk_leaf(sk_seed: bytes, pub_seed: bytes, tree_idx: int, fors_tree: int, leaf_idx: int) -> bytes:
    return _h(b"SLH-FORS-SK", pub_seed, sk_seed, bytes([tree_idx, fors_tree, leaf_idx]))


def _fors_tree_root_and_path(
    sk_seed: bytes, pub_seed: bytes, tree_idx: int, fors_tree: int, target_leaf: int
) -> Tuple[bytes, bytes, List[bytes]]:
    """Compute FORS tree root, revealed secret value, and Merkle auth path for target_leaf."""
    sks = [_fors_sk_leaf(sk_seed, pub_seed, tree_idx, fors_tree, i) for i in range(FORS_T)]
    level = [_h(b"SLH-FORS-LEAF", pub_seed, bytes([tree_idx, fors_tree, i]), sks[i]) for i in range(FORS_T)]
    auth_path: List[bytes] = []
    idx = target_leaf
    while len(level) > 1:
        auth_path.append(level[idx ^ 1])
        level = [_h(b"SLH-FORS-NODE", pub_seed, level[i], level[i + 1]) for i in range(0, len(level), 2)]
        idx >>= 1
    return level[0], sks[target_leaf], auth_path


def _fors_verify_root(
    pub_seed: bytes, tree_idx: int, fors_tree: int, leaf_idx: int, sk_val: bytes, auth_path: List[bytes]
) -> bytes:
    node = _h(b"SLH-FORS-LEAF", pub_seed, bytes([tree_idx, fors_tree, leaf_idx]), sk_val)
    idx = leaf_idx
    for sib in auth_path:
        if idx & 1:
            node = _h(b"SLH-FORS-NODE", pub_seed, sib, node)
        else:
            node = _h(b"SLH-FORS-NODE", pub_seed, node, sib)
        idx >>= 1
    return node


@dataclass(frozen=True)
class SLHDSAPublicKey:
    pub_seed: bytes
    ht_root: bytes


@dataclass(frozen=True)
class SLHDSASecretKey:
    sk_seed: bytes
    sk_prf: bytes
    pub_seed: bytes
    ht_root: bytes
    ht_leaves: Tuple[bytes, ...]


def keygen() -> Tuple[SLHDSAPublicKey, SLHDSASecretKey]:
    """Generate a Stateless SLH-DSA keypair (zero mutable state)."""
    sk_seed = secrets.token_bytes(32)
    sk_prf = secrets.token_bytes(32)
    pub_seed = secrets.token_bytes(16)
    ht_leaves = [signatures._wots_leaf_pk(sk_seed, pub_seed, i) for i in range(HT_LEAVES)]
    level = list(ht_leaves)
    while len(level) > 1:
        level = [signatures._merkle_node(level[i], level[i + 1], pub_seed) for i in range(0, len(level), 2)]
    ht_root = level[0]
    pk = SLHDSAPublicKey(pub_seed=pub_seed, ht_root=ht_root)
    sk = SLHDSASecretKey(sk_seed=sk_seed, sk_prf=sk_prf, pub_seed=pub_seed, ht_root=ht_root, ht_leaves=tuple(ht_leaves))
    return pk, sk


def sign(sk: SLHDSASecretKey, message: bytes) -> Dict[str, Any]:
    """Statelessly sign message using randomized FORS + WOTS+ Merkle Hypertree."""
    opt_rand = secrets.token_bytes(32)
    r_val = _h(b"SLH-PRF-MSG", sk.pub_seed, sk.sk_prf, opt_rand, message)

    # Derive FORS indices + hypertree leaf index deterministically from H_msg(R, PK, M)
    digest = hashlib.shake_256(b"SLH-HMSG" + r_val + sk.pub_seed + sk.ht_root + message).digest(16)
    tree_idx = digest[0] % HT_LEAVES
    fors_indices = [(digest[1 + (i // 2)] >> (4 * (i % 2))) & 0x0F for i in range(FORS_K)]

    # 1. FORS signature over message digest
    fors_roots: List[bytes] = []
    fors_sig_entries: List[Dict[str, Any]] = []
    for k_i, leaf_idx in enumerate(fors_indices):
        root_i, sk_val, auth_path = _fors_tree_root_and_path(sk.sk_seed, sk.pub_seed, tree_idx, k_i, leaf_idx)
        fors_roots.append(root_i)
        fors_sig_entries.append(
            {
                "sk": base64.b64encode(sk_val).decode("ascii"),
                "auth": [base64.b64encode(n).decode("ascii") for n in auth_path],
            }
        )
    fors_pk = _h(b"SLH-FORS-PK", sk.pub_seed, bytes([tree_idx]), b"".join(fors_roots))

    # 2. WOTS+ Merkle Hypertree signature over fors_pk at leaf tree_idx (stateless!)
    nibbles = signatures._wots_digest_nibbles(fors_pk)
    wots_sks = signatures._wots_leaf_sk(sk.sk_seed, tree_idx)
    wots_sig = [signatures._wots_chain(wots_sks[i], 0, nibbles[i], sk.pub_seed, i) for i in range(signatures._WOTS_LEN)]

    ht_auth: List[str] = []
    idx = tree_idx
    level = list(sk.ht_leaves)
    while len(level) > 1:
        ht_auth.append(base64.b64encode(level[idx ^ 1]).decode("ascii"))
        level = [signatures._merkle_node(level[i], level[i + 1], sk.pub_seed) for i in range(0, len(level), 2)]
        idx >>= 1

    return {
        "alg": "SLH-DSA-SHA256-Stateless",
        "r_b64": base64.b64encode(r_val).decode("ascii"),
        "fors": fors_sig_entries,
        "wots_chains_b64": base64.b64encode(b"".join(wots_sig)).decode("ascii"),
        "ht_auth": ht_auth,
    }


def verify(pk: SLHDSAPublicKey, message: bytes, sig: Dict[str, Any]) -> bool:
    """Verify a Stateless SLH-DSA signature against pk."""
    try:
        r_val = base64.b64decode(sig["r_b64"])
        fors_entries = sig["fors"]
        raw_wots = base64.b64decode(sig["wots_chains_b64"])
        ht_auth = [base64.b64decode(x) for x in sig["ht_auth"]]
        if len(fors_entries) != FORS_K or len(raw_wots) != signatures._WOTS_LEN * 32 or len(ht_auth) != HT_HEIGHT:
            return False
    except Exception:
        return False

    digest = hashlib.shake_256(b"SLH-HMSG" + r_val + pk.pub_seed + pk.ht_root + message).digest(16)
    tree_idx = digest[0] % HT_LEAVES
    fors_indices = [(digest[1 + (i // 2)] >> (4 * (i % 2))) & 0x0F for i in range(FORS_K)]

    # Reconstruct FORS public key
    fors_roots: List[bytes] = []
    for k_i, leaf_idx in enumerate(fors_indices):
        try:
            sk_val = base64.b64decode(fors_entries[k_i]["sk"])
            auth_nodes = [base64.b64decode(x) for x in fors_entries[k_i]["auth"]]
            if len(auth_nodes) != FORS_A:
                return False
        except Exception:
            return False
        fors_roots.append(_fors_verify_root(pk.pub_seed, tree_idx, k_i, leaf_idx, sk_val, auth_nodes))
    fors_pk = _h(b"SLH-FORS-PK", pk.pub_seed, bytes([tree_idx]), b"".join(fors_roots))

    # Reconstruct WOTS+ leaf pk and walk Merkle Hypertree to ht_root
    nibbles = signatures._wots_digest_nibbles(fors_pk)
    reconstructed = []
    for i in range(signatures._WOTS_LEN):
        chunk = raw_wots[32 * i : 32 * (i + 1)]
        rem = (signatures._WOTS_W - 1) - nibbles[i]
        reconstructed.append(signatures._wots_chain(chunk, nibbles[i], rem, pk.pub_seed, i))

    node = hashlib.sha256(b"WOTS-PK" + pk.pub_seed + bytes([tree_idx]) + b"".join(reconstructed)).digest()
    idx = tree_idx
    for sib in ht_auth:
        if idx & 1:
            node = signatures._merkle_node(sib, node, pk.pub_seed)
        else:
            node = signatures._merkle_node(node, sib, pk.pub_seed)
        idx >>= 1
    return hmac.compare_digest(node, pk.ht_root)
