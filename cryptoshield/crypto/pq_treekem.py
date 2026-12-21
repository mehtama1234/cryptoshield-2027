"""Post-Quantum TreeKEM (RFC 9420 MLS-Style O(log N) Group E2EE over X-Wing HPKE).

Organizes N group members (enterprise cluster nodes or AI agents) at the leaves of a
binary Ratchet Tree where every node carries a Hybrid X25519 + ML-KEM-768 keypair.
- Key updates & member evictions propagate along the direct path to the root in O(log N)
  X-Wing HPKE encryptions to copath nodes.
- Proves instant cryptographic eviction: a removed/compromised member cannot derive
  the new epoch group secret or decrypt subsequent group broadcasts.
"""

from __future__ import annotations

import hashlib
import secrets
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set, Tuple

from cryptoshield.crypto import aead, hpke_pqc, hybrid, mlkem, x25519


def _derive_node_bundle(path_secret: bytes, node_id: int) -> hybrid.AgileKeyBundle:
    """Deterministically derive an AgileKeyBundle (X25519 + ML-KEM-768) from a TreeKEM path secret."""
    x_sk = aead.hkdf_sha256(path_secret, salt=b"TKEM-X25519", info=f"node-{node_id}".encode(), length=32)
    x_pk = x25519.x25519(x_sk, x25519.BASEPOINT)
    d_seed = aead.hkdf_sha256(path_secret, salt=b"TKEM-MLKEM-D", info=f"node-{node_id}".encode(), length=32)
    z_seed = aead.hkdf_sha256(path_secret, salt=b"TKEM-MLKEM-Z", info=f"node-{node_id}".encode(), length=32)
    m_ek, m_dk = mlkem.keygen(seed=(d_seed, z_seed))
    return hybrid.AgileKeyBundle(
        key_id=f"tkem-n{node_id}",
        x25519_sk=x_sk,
        x25519_pk=x_pk,
        mlkem_ek=m_ek,
        mlkem_dk=m_dk,
    )


def _next_path_secret(path_secret: bytes) -> bytes:
    return aead.hkdf_sha256(path_secret, salt=b"TKEM-NEXT", info=b"path", length=32)


@dataclass
class TreeKEMGroup:
    """Binary Ratchet Tree for N=2^k members supporting O(log N) X-Wing HPKE commits & evictions."""

    member_names: List[str]
    epoch: int = 0
    revoked_leaves: Set[int] = field(default_factory=set)
    # 1-indexed binary heap array: node 1 is root, leaves are [N .. 2N-1]
    nodes: Dict[int, Optional[hybrid.AgileKeyBundle]] = field(default_factory=dict)
    # Per-member view of secrets they hold along their direct path to root
    member_epoch_keys: Dict[int, bytes] = field(default_factory=dict)

    def __post_init__(self) -> None:
        n = len(self.member_names)
        if n < 2 or (n & (n - 1)) != 0:
            raise ValueError("TreeKEMGroup requires power-of-2 member count >= 2 (e.g. 4, 8, 16)")
        self.n = n
        # Initialize leaf keypairs
        for i in range(n):
            leaf_node = n + i
            self.nodes[leaf_node] = hybrid.generate_agile_bundle(f"leaf-{i}-{self.member_names[i]}")
        # Initialize internal nodes bottom-up
        for node_id in range(n - 1, 0, -1):
            self.nodes[node_id] = _derive_node_bundle(secrets.token_bytes(32), node_id)
        # Distribute initial epoch 0 group key to all members
        init_secret = secrets.token_bytes(32)
        for i in range(n):
            self.member_epoch_keys[i] = aead.hkdf_sha256(init_secret, salt=b"TKEM-EP0", info=b"group-key", length=32)

    def _resolution(self, node_id: int) -> List[int]:
        """RFC 9420 Resolution: return active non-blank node(s) covering subtree rooted at node_id."""
        if node_id >= self.n:
            leaf_idx = node_id - self.n
            return [] if leaf_idx in self.revoked_leaves else [node_id]
        if self.nodes.get(node_id) is not None:
            return [node_id]
        return self._resolution(2 * node_id) + self._resolution(2 * node_id + 1)

    def _direct_path(self, leaf_idx: int) -> List[int]:
        node = self.n + leaf_idx
        path = []
        while node > 1:
            node //= 2
            path.append(node)
        return path

    def _copath(self, leaf_idx: int) -> List[int]:
        node = self.n + leaf_idx
        copath = []
        while node > 1:
            copath.append(node ^ 1)
            node //= 2
        return copath

    def commit_update(self, committer_idx: int, evict_idx: Optional[int] = None) -> Dict[str, Any]:
        """Execute an O(log N) PQ-TreeKEM Commit (optionally evicting a compromised member)."""
        if committer_idx in self.revoked_leaves:
            raise ValueError("Evicted member cannot commit")
        if evict_idx is not None:
            if evict_idx == committer_idx:
                raise ValueError("Committer cannot evict self")
            self.revoked_leaves.add(evict_idx)
            # Blank evicted leaf and its direct path ancestors (RFC 9420 blanking)
            self.nodes[self.n + evict_idx] = None
            for anc in self._direct_path(evict_idx):
                self.nodes[anc] = None

        # Committer generates fresh leaf path secret & updates its direct path up to root
        path_secret = secrets.token_bytes(32)
        self.nodes[self.n + committer_idx] = _derive_node_bundle(path_secret, self.n + committer_idx)

        direct = self._direct_path(committer_idx)
        copath = self._copath(committer_idx)
        path_secrets: Dict[int, bytes] = {}
        hpke_encryptions: List[Tuple[int, int, bytes, bytes]] = []  # (target_node, level_node, enc, ct)

        for level_node, sibling_node in zip(direct, copath):
            path_secret = _next_path_secret(path_secret)
            path_secrets[level_node] = path_secret
            self.nodes[level_node] = _derive_node_bundle(path_secret, level_node)

            # Encrypt this level's path_secret via RFC 9180 X-Wing HPKE to each node in sibling's resolution
            for target_node in self._resolution(sibling_node):
                target_bundle = self.nodes[target_node]
                assert target_bundle is not None
                enc, ctx = hpke_pqc.setup_base_sender(
                    target_bundle, info=f"TKEM-EP{self.epoch + 1}-N{level_node}".encode()
                )
                ct = ctx.seal(path_secret, aad=f"target:{target_node}".encode())
                hpke_encryptions.append((target_node, level_node, enc, ct))

        root_secret = path_secrets[1]
        self.epoch += 1
        new_group_key = aead.hkdf_sha256(
            root_secret, salt=f"TKEM-EP{self.epoch}".encode(), info=b"group-key", length=32
        )

        # Committer knows new_group_key directly
        self.member_epoch_keys[committer_idx] = new_group_key

        # Every other active member decrypts ONLY the single X-Wing HPKE ciphertext covering their subtree!
        for m_idx in range(self.n):
            if m_idx == committer_idx or m_idx in self.revoked_leaves:
                continue
            my_ancestors = set([self.n + m_idx] + self._direct_path(m_idx))
            recovered_root: Optional[bytes] = None
            for target_node, level_node, enc, ct in hpke_encryptions:
                if target_node in my_ancestors:
                    target_bundle = self.nodes[target_node]
                    assert target_bundle is not None
                    ctx = hpke_pqc.setup_base_receiver(
                        enc, target_bundle, info=f"TKEM-EP{self.epoch}-N{level_node}".encode()
                    )
                    ps = ctx.open(ct, aad=f"target:{target_node}".encode())
                    # Advance path_secret from level_node up to root (node 1)
                    curr = level_node
                    while curr > 1:
                        curr //= 2
                        ps = _next_path_secret(ps)
                    recovered_root = ps
                    break
            assert recovered_root == root_secret
            self.member_epoch_keys[m_idx] = aead.hkdf_sha256(
                recovered_root, salt=f"TKEM-EP{self.epoch}".encode(), info=b"group-key", length=32
            )

        return {
            "epoch": self.epoch,
            "committer": self.member_names[committer_idx],
            "evicted": self.member_names[evict_idx] if evict_idx is not None else None,
            "active_members": self.n - len(self.revoked_leaves),
            "xwing_hpke_ciphertexts_sent": len(hpke_encryptions),
            "group_key_fingerprint": hashlib.sha256(new_group_key).hexdigest()[:16],
        }

    def broadcast_and_verify(self, sender_idx: int, message: bytes) -> Dict[str, Any]:
        """Encrypt a group message under sender's current epoch key and test decryption by all members."""
        key = self.member_epoch_keys[sender_idx]
        nonce = secrets.token_bytes(12)
        aad = f"TKEM-BCAST|ep={self.epoch}".encode()
        ct, tag = aead.aead_encrypt(key, nonce, message, aad=aad)

        active_decrypted = 0
        evicted_blocked = 0
        for idx in range(self.n):
            try:
                pt = aead.aead_decrypt(self.member_epoch_keys[idx], nonce, ct, tag, aad=aad)
                ok = pt == message
            except ValueError:
                ok = False
            if idx in self.revoked_leaves:
                if not ok:
                    evicted_blocked += 1
            else:
                if ok:
                    active_decrypted += 1

        return {
            "epoch": self.epoch,
            "active_members_decrypted": active_decrypted,
            "expected_active": self.n - len(self.revoked_leaves),
            "evicted_members_blocked": evicted_blocked,
            "expected_evicted": len(self.revoked_leaves),
            "all_active_ok": active_decrypted == (self.n - len(self.revoked_leaves)),
            "all_evicted_blocked": evicted_blocked == len(self.revoked_leaves),
        }


def run_pq_treekem_demo(group_size: int = 8) -> Dict[str, Any]:
    """Run an 8-member PQ-TreeKEM group E2EE lifecycle: init -> commit -> evict compromised member -> verify lockout."""
    names = [f"node-{i:02d}" for i in range(group_size)]
    grp = TreeKEMGroup(member_names=names)

    ep0_check = grp.broadcast_and_verify(0, b"Epoch 0: All 8 cluster nodes synchronized")
    ep1_commit = grp.commit_update(committer_idx=0)  # Pure O(log N) key refresh = 3 HPKE cts for N=8!
    ep1_check = grp.broadcast_and_verify(1, b"Epoch 1: Post-rotation broadcast (all 8 nodes)")

    # Compromised node-03 detected -> node-00 evicts node-03 in O(log N)!
    ep2_evict = grp.commit_update(committer_idx=0, evict_idx=3)
    ep2_check = grp.broadcast_and_verify(0, b"Epoch 2: Secret Treasury Sync (node-03 evicted!)")

    return {
        "protocol": "RFC 9420 PQ-TreeKEM (X-Wing: X25519 + ML-KEM-768)",
        "group_size": group_size,
        "epoch0_broadcast": ep0_check,
        "epoch1_ologn_refresh": ep1_commit,
        "epoch1_broadcast": ep1_check,
        "epoch2_eviction_commit": ep2_evict,
        "epoch2_broadcast": ep2_check,
    }
