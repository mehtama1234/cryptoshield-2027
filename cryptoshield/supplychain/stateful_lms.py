"""CNSA 2.0 Crash-Safe Stateful Hash-Based Firmware Signing (LMS / WOTS+ Merkle).

Implements RFC 8554 / NIST SP 800-208 inspired Stateful LMS (Leighton-Micali
Signatures) with WOTS+ (SHA-256, w=16) over a configurable-height Merkle tree
and hardened non-volatile state management:

1. Crash-Safety: SQLite WAL mode (PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;)
   with atomic BEGIN IMMEDIATE reservation of one-time leaf index `q` BEFORE any
   signing operation begins. A crash after reservation permanently burns leaf `q`.
2. Thread-Safe Concurrency: Atomic SQLite BEGIN IMMEDIATE transactions + busy
   timeout + witness synchronization guarantee strictly unique, non-overlapping
   leaf indices across concurrent signing threads with 0 collisions.
3. Tree Exhaustion Guard: Enforces strict 2^H leaf ceiling and raises
   RuntimeError("TREE_EXHAUSTED: Rotate LMS firmware root key immediately") once
   all one-time keys are consumed.
4. Rollback / State-Clone Detection: Maintains an external monotonic witness
   counter; if the SQLite DB `next_leaf` is rolled back below the witness (e.g.,
   VM snapshot restore or backup clone), raises
   RuntimeError("STATE_ROLLBACK_DETECTED: Potential one-time key reuse prevented").
"""

from __future__ import annotations

import base64
import concurrent.futures
import datetime as dt
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import tempfile
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional

# --- WOTS+ SHA-256 Parameters (w = 16 -> 4-bit nibbles, 64 + 3 = 67 chains) ---
_WOTS_W = 16
_WOTS_LEN1 = 64  # 256-bit digest / 4 bits per nibble
_WOTS_LEN2 = 3   # Checksum nibbles: max checksum = 64 * 15 = 960 < 16^3 = 4096
_WOTS_LEN = _WOTS_LEN1 + _WOTS_LEN2  # 67 hash chains per one-time key

TREE_EXHAUSTED_MSG = "TREE_EXHAUSTED: Rotate LMS firmware root key immediately"
STATE_ROLLBACK_MSG = "STATE_ROLLBACK_DETECTED: Potential one-time key reuse prevented"


class SimulatedCrashError(RuntimeError):
    """Raised when simulating a power-loss / process crash right after leaf reservation."""


# ---------------------------------------------------------------------------
# Pure-Python SHA-256 WOTS+ & Domain-Separated Merkle Tree Primitives
# ---------------------------------------------------------------------------

def _wots_chain(
    x: bytes,
    start: int,
    steps: int,
    pub_seed: bytes,
    tree_id: bytes,
    leaf_idx: int,
    chain_idx: int,
) -> bytes:
    """Iterate the domain-separated WOTS+ SHA-256 hash chain."""
    val = x
    prefix = b"LMS-WOTS-CHAIN" + pub_seed + tree_id + leaf_idx.to_bytes(4, "big") + chain_idx.to_bytes(2, "big")
    for step in range(start, start + steps):
        val = hashlib.sha256(prefix + bytes([step]) + val).digest()
    return val


def _wots_digest_nibbles(msg_hash: bytes) -> List[int]:
    """Split a 32-byte digest into 64 nibbles + 3 big-endian checksum nibbles."""
    nibbles: List[int] = []
    for byte in msg_hash:
        nibbles.append(byte >> 4)
        nibbles.append(byte & 0x0F)
    csum = sum((_WOTS_W - 1) - n for n in nibbles)
    nibbles.append((csum >> 8) & 0x0F)
    nibbles.append((csum >> 4) & 0x0F)
    nibbles.append(csum & 0x0F)
    return nibbles


def _wots_leaf_sk(sk_seed: bytes, tree_id: bytes, leaf_idx: int) -> List[bytes]:
    """Deterministically derive the 67 WOTS+ secret chain seeds for leaf `q`."""
    prefix = b"LMS-WOTS-SK" + tree_id + leaf_idx.to_bytes(4, "big")
    return [
        hashlib.sha256(prefix + i.to_bytes(2, "big") + sk_seed).digest()
        for i in range(_WOTS_LEN)
    ]


def _wots_leaf_pk(sk_seed: bytes, pub_seed: bytes, tree_id: bytes, leaf_idx: int) -> bytes:
    """Compute the compressed 32-byte WOTS+ public key for leaf `q`."""
    sks = _wots_leaf_sk(sk_seed, tree_id, leaf_idx)
    pks = [
        _wots_chain(sks[i], 0, _WOTS_W - 1, pub_seed, tree_id, leaf_idx, i)
        for i in range(_WOTS_LEN)
    ]
    return hashlib.sha256(
        b"LMS-WOTS-PK" + pub_seed + tree_id + leaf_idx.to_bytes(4, "big") + b"".join(pks)
    ).digest()


def _merkle_node(
    left: bytes,
    right: bytes,
    pub_seed: bytes,
    tree_id: bytes,
    level: int,
    node_idx: int,
) -> bytes:
    """Domain-separated internal Merkle tree node hash."""
    return hashlib.sha256(
        b"LMS-MERKLE-NODE"
        + pub_seed
        + tree_id
        + bytes([level])
        + node_idx.to_bytes(4, "big")
        + left
        + right
    ).digest()


def _firmware_msg_hash(pub_seed: bytes, tree_id: bytes, leaf_idx: int, firmware: bytes) -> bytes:
    """Domain-separated message digest binding the firmware image to (tree_id, leaf_idx)."""
    return hashlib.sha256(
        b"LMS-FW-MSG" + pub_seed + tree_id + leaf_idx.to_bytes(4, "big") + firmware
    ).digest()


def _compute_merkle_root(leaves: List[bytes], pub_seed: bytes, tree_id: bytes) -> bytes:
    """Compute the Merkle root from a power-of-two list of leaf hashes."""
    level_nodes = list(leaves)
    level = 0
    while len(level_nodes) > 1:
        next_level: List[bytes] = []
        for idx in range(0, len(level_nodes), 2):
            next_level.append(
                _merkle_node(
                    level_nodes[idx],
                    level_nodes[idx + 1],
                    pub_seed,
                    tree_id,
                    level,
                    idx // 2,
                )
            )
        level_nodes = next_level
        level += 1
    return level_nodes[0]


def _build_auth_path(leaves: List[bytes], leaf_idx: int, pub_seed: bytes, tree_id: bytes) -> List[bytes]:
    """Compute the Merkle authentication path for `leaf_idx`."""
    auth_path: List[bytes] = []
    level_nodes = list(leaves)
    idx = leaf_idx
    level = 0
    while len(level_nodes) > 1:
        auth_path.append(level_nodes[idx ^ 1])
        level_nodes = [
            _merkle_node(
                level_nodes[i],
                level_nodes[i + 1],
                pub_seed,
                tree_id,
                level,
                i // 2,
            )
            for i in range(0, len(level_nodes), 2)
        ]
        idx >>= 1
        level += 1
    return auth_path


# ---------------------------------------------------------------------------
# Public Key & Verification
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class LMSPublicKey:
    """Public verification key for a CNSA 2.0 Stateful LMS Merkle tree."""

    tree_id: bytes
    pub_seed: bytes
    merkle_root: bytes
    tree_height: int

    @property
    def max_leaves(self) -> int:
        return 1 << self.tree_height

    def to_dict(self) -> Dict[str, Any]:
        return {
            "algorithm": f"LMS-WOTS+-SHA256-H{self.tree_height}",
            "tree_id": self.tree_id.hex(),
            "pub_seed": base64.b64encode(self.pub_seed).decode("ascii"),
            "merkle_root": self.merkle_root.hex(),
            "tree_height": self.tree_height,
            "max_leaves": self.max_leaves,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "LMSPublicKey":
        return cls(
            tree_id=bytes.fromhex(data["tree_id"]),
            pub_seed=base64.b64decode(data["pub_seed"]),
            merkle_root=bytes.fromhex(data["merkle_root"]),
            tree_height=int(data["tree_height"]),
        )


def verify_firmware_signature(
    public_key: LMSPublicKey | Dict[str, Any],
    firmware_bytes: bytes,
    signature: Dict[str, Any],
) -> bool:
    """Verify a stateful LMS / WOTS+ Merkle firmware signature against the root public key."""
    try:
        pk = public_key if isinstance(public_key, LMSPublicKey) else LMSPublicKey.from_dict(public_key)
        leaf_idx = int(signature["leaf_index"])
        if leaf_idx < 0 or leaf_idx >= pk.max_leaves:
            return False
        if signature.get("tree_id") != pk.tree_id.hex():
            return False
        if int(signature.get("tree_height", -1)) != pk.tree_height:
            return False

        # Verify declared firmware digest matches actual image bytes
        actual_fw_hash = hashlib.sha256(firmware_bytes).hexdigest()
        if not hmac.compare_digest(actual_fw_hash, str(signature.get("firmware_sha256", ""))):
            return False

        raw_chains = base64.b64decode(signature["wots_chains"])
        if len(raw_chains) != _WOTS_LEN * 32:
            return False

        auth_path = [base64.b64decode(x) for x in signature["auth_path"]]
        if len(auth_path) != pk.tree_height or any(len(s) != 32 for s in auth_path):
            return False
    except Exception:
        return False

    msg_hash = _firmware_msg_hash(pk.pub_seed, pk.tree_id, leaf_idx, firmware_bytes)
    nibbles = _wots_digest_nibbles(msg_hash)

    reconstructed_pks: List[bytes] = []
    for i in range(_WOTS_LEN):
        chunk = raw_chains[32 * i : 32 * (i + 1)]
        rem = (_WOTS_W - 1) - nibbles[i]
        reconstructed_pks.append(
            _wots_chain(chunk, nibbles[i], rem, pk.pub_seed, pk.tree_id, leaf_idx, i)
        )

    node = hashlib.sha256(
        b"LMS-WOTS-PK"
        + pk.pub_seed
        + pk.tree_id
        + leaf_idx.to_bytes(4, "big")
        + b"".join(reconstructed_pks)
    ).digest()

    idx = leaf_idx
    for level, sibling in enumerate(auth_path):
        parent_idx = idx >> 1
        if idx & 1:
            node = _merkle_node(sibling, node, pk.pub_seed, pk.tree_id, level, parent_idx)
        else:
            node = _merkle_node(node, sibling, pk.pub_seed, pk.tree_id, level, parent_idx)
        idx = parent_idx

    return hmac.compare_digest(node, pk.merkle_root)


# ---------------------------------------------------------------------------
# Monotonic External Witness Store (Anti-Rollback / Anti-State-Cloning)
# ---------------------------------------------------------------------------

class MonotonicWitnessStore:
    """External monotonic witness counter persisted outside the SQLite database.

    In production HSM/KMS deployments this corresponds to a hardware monotonic
    counter, TPM NV index, or remote Raft/consensus witness. Here it is backed
    by an fsynced atomic-replace JSON file on a separate path so any rollback
    or snapshot restoration of the SQLite state DB is immediately detected.
    """

    def __init__(self, witness_path: str | Path) -> None:
        self.path = Path(witness_path)
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def read_counter(self, tree_id_hex: str) -> int:
        if not self.path.exists():
            return 0
        raw = json.loads(self.path.read_text(encoding="utf-8"))
        if raw.get("tree_id") != tree_id_hex:
            # New tree or mismatched witness tree_id
            return 0
        return int(raw.get("next_leaf_witness", 0))

    def advance_counter(self, tree_id_hex: str, new_next_leaf: int) -> int:
        current = self.read_counter(tree_id_hex)
        monotonic_val = max(current, int(new_next_leaf))
        payload = {
            "tree_id": tree_id_hex,
            "next_leaf_witness": monotonic_val,
            "updated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        }
        tmp_path = self.path.with_name(f"{self.path.name}.{secrets.token_hex(6)}.tmp")
        data = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        with open(tmp_path, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, self.path)
        return monotonic_val


# ---------------------------------------------------------------------------
# Crash-Safe, Thread-Safe Stateful LMS Firmware Signer
# ---------------------------------------------------------------------------

# Process-wide lock registry keyed by resolved DB path so multiple threads or
# signer instances sharing a DB + witness file coordinate cleanly.
_DB_LOCKS_GUARD = threading.Lock()
_DB_LOCKS: Dict[str, threading.Lock] = {}


def _get_path_lock(db_path: Path) -> threading.Lock:
    key = str(db_path.resolve()).lower()
    with _DB_LOCKS_GUARD:
        lock = _DB_LOCKS.get(key)
        if lock is None:
            lock = threading.Lock()
            _DB_LOCKS[key] = lock
        return lock


class StatefulLMSSigner:
    """CNSA 2.0 Crash-Safe Stateful LMS/WOTS+ Merkle Firmware Signer.

    Uses SQLite WAL mode (`PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;`)
    with `BEGIN IMMEDIATE` atomic leaf reservation before signing, paired with
    an external monotonic witness counter to prevent one-time key reuse across
    crashes, concurrent threads, tree exhaustion, or DB snapshot rollbacks.
    """

    def __init__(
        self,
        db_path: str | Path,
        witness_path: str | Path | None = None,
        tree_height: int = 4,
    ) -> None:
        if not (1 <= tree_height <= 12):
            raise ValueError("tree_height must be between 1 and 12")

        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.witness_path = (
            Path(witness_path)
            if witness_path is not None
            else self.db_path.with_suffix(self.db_path.suffix + ".witness.json")
        )
        self.witness = MonotonicWitnessStore(self.witness_path)
        self._lock = _get_path_lock(self.db_path)

        self._sk_seed: bytes = b""
        self._pub_seed: bytes = b""
        self._tree_id: bytes = b""
        self._merkle_root: bytes = b""
        self._leaves: List[bytes] = []
        self._tree_height: int = tree_height
        self._max_leaves: int = 1 << tree_height

        self._init_or_load_state(tree_height)

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(
            str(self.db_path),
            timeout=30.0,
            isolation_level=None,  # Explicit BEGIN IMMEDIATE / COMMIT / ROLLBACK
            check_same_thread=False,
        )
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=FULL;")
        conn.execute("PRAGMA busy_timeout=15000;")
        return conn

    def _init_or_load_state(self, requested_height: int) -> None:
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE;")
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS lms_state (
                        id INTEGER PRIMARY KEY CHECK (id = 1),
                        tree_id BLOB NOT NULL,
                        sk_seed BLOB NOT NULL,
                        pub_seed BLOB NOT NULL,
                        merkle_root BLOB NOT NULL,
                        tree_height INTEGER NOT NULL,
                        max_leaves INTEGER NOT NULL,
                        next_leaf INTEGER NOT NULL,
                        leaves_b64 TEXT NOT NULL,
                        created_at TEXT NOT NULL
                    );
                    """
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS lms_leaf_audit (
                        leaf_index INTEGER PRIMARY KEY,
                        status TEXT NOT NULL,
                        firmware_name TEXT,
                        firmware_sha256 TEXT,
                        reserved_at TEXT NOT NULL,
                        signed_at TEXT
                    );
                    """
                )
                row = conn.execute(
                    "SELECT tree_id, sk_seed, pub_seed, merkle_root, tree_height, max_leaves, next_leaf, leaves_b64 "
                    "FROM lms_state WHERE id = 1;"
                ).fetchone()

                if row is None:
                    tree_id = secrets.token_bytes(16)
                    sk_seed = secrets.token_bytes(32)
                    pub_seed = secrets.token_bytes(16)
                    max_leaves = 1 << requested_height
                    leaves = [_wots_leaf_pk(sk_seed, pub_seed, tree_id, q) for q in range(max_leaves)]
                    merkle_root = _compute_merkle_root(leaves, pub_seed, tree_id)
                    leaves_b64 = json.dumps([base64.b64encode(lf).decode("ascii") for lf in leaves])
                    now = dt.datetime.now(dt.timezone.utc).isoformat()
                    conn.execute(
                        """
                        INSERT INTO lms_state (
                            id, tree_id, sk_seed, pub_seed, merkle_root,
                            tree_height, max_leaves, next_leaf, leaves_b64, created_at
                        ) VALUES (1, ?, ?, ?, ?, ?, ?, 0, ?, ?);
                        """,
                        (
                            tree_id,
                            sk_seed,
                            pub_seed,
                            merkle_root,
                            requested_height,
                            max_leaves,
                            leaves_b64,
                            now,
                        ),
                    )
                    conn.execute("COMMIT;")
                    self.witness.advance_counter(tree_id.hex(), 0)

                    self._tree_id = tree_id
                    self._sk_seed = sk_seed
                    self._pub_seed = pub_seed
                    self._merkle_root = merkle_root
                    self._tree_height = requested_height
                    self._max_leaves = max_leaves
                    self._leaves = leaves
                else:
                    conn.execute("COMMIT;")
                    self._tree_id = bytes(row[0])
                    self._sk_seed = bytes(row[1])
                    self._pub_seed = bytes(row[2])
                    self._merkle_root = bytes(row[3])
                    self._tree_height = int(row[4])
                    self._max_leaves = int(row[5])
                    self._leaves = [base64.b64decode(x) for x in json.loads(row[7])]
            except Exception:
                try:
                    conn.execute("ROLLBACK;")
                except sqlite3.Error:
                    pass
                raise
            finally:
                conn.close()

    @property
    def public_key(self) -> LMSPublicKey:
        return LMSPublicKey(
            tree_id=self._tree_id,
            pub_seed=self._pub_seed,
            merkle_root=self._merkle_root,
            tree_height=self._tree_height,
        )

    def get_state_summary(self) -> Dict[str, Any]:
        """Return current non-secret signer state, WAL journal mode, and leaf audit counts."""
        with self._lock:
            conn = self._connect()
            try:
                journal_mode = conn.execute("PRAGMA journal_mode;").fetchone()[0]
                synchronous = conn.execute("PRAGMA synchronous;").fetchone()[0]
                next_leaf, max_leaves, tree_height = conn.execute(
                    "SELECT next_leaf, max_leaves, tree_height FROM lms_state WHERE id = 1;"
                ).fetchone()
                rows = conn.execute(
                    "SELECT status, COUNT(*) FROM lms_leaf_audit GROUP BY status;"
                ).fetchall()
                counts = {status: cnt for status, cnt in rows}
            finally:
                conn.close()
            witness_val = self.witness.read_counter(self._tree_id.hex())
            return {
                "tree_id": self._tree_id.hex(),
                "merkle_root": self._merkle_root.hex(),
                "tree_height": int(tree_height),
                "max_leaves": int(max_leaves),
                "next_leaf": int(next_leaf),
                "remaining_leaves": max(0, int(max_leaves) - int(next_leaf)),
                "witness_next_leaf": witness_val,
                "journal_mode": str(journal_mode).lower(),
                "synchronous": int(synchronous),
                "signed_count": counts.get("SIGNED", 0),
                "burned_count": counts.get("RESERVED", 0),
            }

    def _reserve_next_leaf(self, firmware_name: str, firmware_sha256: str) -> int:
        """Atomically reserve and durably burn the next one-time leaf index `q`.

        Enforces rollback detection and tree exhaustion checks inside a single
        SQLite `BEGIN IMMEDIATE` transaction before committing `next_leaf = q + 1`
        and advancing the external monotonic witness counter.
        """
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE;")
                row = conn.execute(
                    "SELECT next_leaf, max_leaves FROM lms_state WHERE id = 1;"
                ).fetchone()
                if row is None:
                    raise RuntimeError("LMS state table is uninitialized")

                db_next_leaf, max_leaves = int(row[0]), int(row[1])
                witness_next_leaf = self.witness.read_counter(self._tree_id.hex())

                # 1. Anti-rollback / state-clone detection
                if db_next_leaf < witness_next_leaf:
                    conn.execute("ROLLBACK;")
                    raise RuntimeError(STATE_ROLLBACK_MSG)

                # 2. Tree exhaustion guard
                if db_next_leaf >= max_leaves:
                    conn.execute("ROLLBACK;")
                    raise RuntimeError(TREE_EXHAUSTED_MSG)

                reserved_q = db_next_leaf
                now = dt.datetime.now(dt.timezone.utc).isoformat()

                conn.execute(
                    "UPDATE lms_state SET next_leaf = ? WHERE id = 1;",
                    (reserved_q + 1,),
                )
                conn.execute(
                    """
                    INSERT INTO lms_leaf_audit (
                        leaf_index, status, firmware_name, firmware_sha256, reserved_at, signed_at
                    ) VALUES (?, 'RESERVED', ?, ?, ?, NULL);
                    """,
                    (reserved_q, firmware_name, firmware_sha256, now),
                )
                conn.execute("COMMIT;")

                # Persist external monotonic witness after durable DB commit
                self.witness.advance_counter(self._tree_id.hex(), reserved_q + 1)
                return reserved_q
            except Exception:
                try:
                    if conn.in_transaction:
                        conn.execute("ROLLBACK;")
                except sqlite3.Error:
                    pass
                raise
            finally:
                conn.close()

    def _mark_leaf_signed(self, leaf_idx: int) -> None:
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE;")
                conn.execute(
                    "UPDATE lms_leaf_audit SET status = 'SIGNED', signed_at = ? WHERE leaf_index = ?;",
                    (dt.datetime.now(dt.timezone.utc).isoformat(), leaf_idx),
                )
                conn.execute("COMMIT;")
            finally:
                conn.close()

    def sign_firmware(
        self,
        firmware_bytes: bytes,
        firmware_name: str = "firmware.bin",
        *,
        simulate_crash_after_reserve: bool = False,
    ) -> Dict[str, Any]:
        """Sign a firmware image with a crash-safe one-time LMS/WOTS+ leaf.

        Args:
            firmware_bytes: Raw firmware binary image bytes.
            firmware_name: Human-readable artifact name for audit records.
            simulate_crash_after_reserve: If True, raises SimulatedCrashError
                immediately AFTER committing the leaf reservation to SQLite WAL
                and the external witness, proving leaf `q` is permanently burned
                and never reused on subsequent calls.
        """
        firmware_sha256 = hashlib.sha256(firmware_bytes).hexdigest()

        # Step 1: Durably reserve & burn leaf `q` BEFORE touching the WOTS+ key
        leaf_idx = self._reserve_next_leaf(firmware_name, firmware_sha256)

        # Step 2: Optional crash injection right after durable reservation
        if simulate_crash_after_reserve:
            raise SimulatedCrashError(
                f"Simulated process crash after reserving leaf {leaf_idx}; leaf permanently burned"
            )

        # Step 3: Compute WOTS+ one-time signature + Merkle authentication path
        msg_hash = _firmware_msg_hash(self._pub_seed, self._tree_id, leaf_idx, firmware_bytes)
        nibbles = _wots_digest_nibbles(msg_hash)
        sks = _wots_leaf_sk(self._sk_seed, self._tree_id, leaf_idx)
        sig_chains = [
            _wots_chain(sks[i], 0, nibbles[i], self._pub_seed, self._tree_id, leaf_idx, i)
            for i in range(_WOTS_LEN)
        ]
        auth_path = _build_auth_path(self._leaves, leaf_idx, self._pub_seed, self._tree_id)

        # Step 4: Mark audit record as SIGNED
        self._mark_leaf_signed(leaf_idx)

        return {
            "algorithm": f"LMS-WOTS+-SHA256-H{self._tree_height}",
            "standard": "CNSA 2.0 / RFC 8554 / NIST SP 800-208",
            "tree_id": self._tree_id.hex(),
            "tree_height": self._tree_height,
            "max_leaves": self._max_leaves,
            "leaf_index": leaf_idx,
            "firmware_name": firmware_name,
            "firmware_sha256": firmware_sha256,
            "wots_chains": base64.b64encode(b"".join(sig_chains)).decode("ascii"),
            "auth_path": [base64.b64encode(node).decode("ascii") for node in auth_path],
            "public_key": self.public_key.to_dict(),
            "signed_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        }


# ---------------------------------------------------------------------------
# End-to-End Demonstration of All 4 Safety Guarantees
# ---------------------------------------------------------------------------

def run_stateful_lms_demo() -> Dict[str, Any]:
    """Execute a full self-contained demonstration of all 4 CNSA 2.0 LMS safety guarantees.

    Returns a clean JSON-serializable summary covering:
      1. Valid firmware signing & cryptographic verification
      2. Crash-safety (leaf burn & non-reuse after simulated crash)
      3. Thread-safe 6-way concurrent signing with 0 leaf collisions
      4. Tree exhaustion guard (H=3 -> 8 leaves)
      5. Rollback / state-clone detection via external monotonic witness
    """
    t0 = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix="cs27_lms_demo_") as tmpdir:
        tmp = Path(tmpdir)

        # --- Guarantee 1 & 2: Valid sign/verify + Crash-Safety (H=4, 16 leaves) ---
        db_main = tmp / "lms_main.db"
        witness_main = tmp / "lms_main.witness.json"
        signer = StatefulLMSSigner(db_main, witness_main, tree_height=4)
        pk = signer.public_key

        fw0 = b"CRYPTOSHIELD-2027-FW-v1.0.0-BOOTLOADER"
        sig0 = signer.sign_firmware(fw0, firmware_name="bootloader-v1.0.0.bin")
        sig0_valid = verify_firmware_signature(pk, fw0, sig0)
        tamper_rejected = not verify_firmware_signature(pk, fw0 + b"\x00", sig0)

        # Simulated crash after reserving leaf 1
        crash_triggered = False
        try:
            signer.sign_firmware(
                b"CRYPTOSHIELD-2027-FW-CRASHED",
                firmware_name="crashed-build.bin",
                simulate_crash_after_reserve=True,
            )
        except SimulatedCrashError:
            crash_triggered = True

        # Re-open fresh signer instance (simulating reboot) -> must resume at leaf 2, never reuse leaf 1
        signer_restarted = StatefulLMSSigner(db_main, witness_main, tree_height=4)
        fw2 = b"CRYPTOSHIELD-2027-FW-v1.0.1-RECOVERED"
        sig2 = signer_restarted.sign_firmware(fw2, firmware_name="bootloader-v1.0.1.bin")
        sig2_valid = verify_firmware_signature(pk, fw2, sig2)

        # --- Guarantee 3: Thread-Safe Concurrency (6 concurrent threads) ---
        def _worker(idx: int) -> Dict[str, Any]:
            payload = f"CRYPTOSHIELD-CONCURRENT-FW-{idx}".encode("utf-8")
            sig = signer_restarted.sign_firmware(payload, firmware_name=f"concurrent-{idx}.bin")
            return {
                "leaf_index": sig["leaf_index"],
                "verified": verify_firmware_signature(pk, payload, sig),
            }

        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
            concurrent_results = list(pool.map(_worker, range(6)))

        concurrent_leaves = sorted(r["leaf_index"] for r in concurrent_results)
        concurrent_unique = len(set(concurrent_leaves)) == 6
        concurrent_all_valid = all(r["verified"] for r in concurrent_results)
        main_state = signer_restarted.get_state_summary()

        # --- Guarantee 4: Tree Exhaustion Guard (H=3 -> 8 leaves) ---
        db_exh = tmp / "lms_exhaust.db"
        witness_exh = tmp / "lms_exhaust.witness.json"
        exh_signer = StatefulLMSSigner(db_exh, witness_exh, tree_height=3)
        exh_leaves: List[int] = []
        for i in range(8):
            s = exh_signer.sign_firmware(f"FW-EXHAUST-{i}".encode("utf-8"), firmware_name=f"fw-{i}.bin")
            exh_leaves.append(s["leaf_index"])

        exhaustion_error = ""
        try:
            exh_signer.sign_firmware(b"FW-EXHAUST-OVERFLOW", firmware_name="fw-overflow.bin")
        except RuntimeError as exc:
            exhaustion_error = str(exc)

        # --- Guarantee 5: Rollback / State-Clone Detection ---
        # Simulate restoring an older SQLite snapshot where next_leaf is rolled back from 8 to 2
        conn = sqlite3.connect(str(db_exh), isolation_level=None)
        try:
            conn.execute("UPDATE lms_state SET next_leaf = 2 WHERE id = 1;")
        finally:
            conn.close()

        rollback_error = ""
        try:
            exh_signer.sign_firmware(b"FW-AFTER-ROLLBACK", firmware_name="fw-rollback.bin")
        except RuntimeError as exc:
            rollback_error = str(exc)

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    return {
        "scheme": "CNSA 2.0 Crash-Safe Stateful LMS/WOTS+ Merkle",
        "sqlite_journal_mode": main_state["journal_mode"],
        "sqlite_synchronous_full": main_state["synchronous"] >= 2,
        "guarantees": {
            "cryptographic_sign_verify": {
                "passed": bool(sig0_valid and tamper_rejected and sig2_valid),
                "initial_leaf": sig0["leaf_index"],
                "tamper_rejected": tamper_rejected,
            },
            "crash_safety": {
                "passed": bool(crash_triggered and sig2["leaf_index"] == 2 and main_state["burned_count"] == 1),
                "burned_leaf": 1,
                "post_crash_leaf": sig2["leaf_index"],
                "leaf_reused": sig2["leaf_index"] == 1,
            },
            "thread_safe_concurrency": {
                "passed": bool(concurrent_unique and concurrent_all_valid),
                "threads": 6,
                "assigned_leaves": concurrent_leaves,
                "collisions": 6 - len(set(concurrent_leaves)),
                "all_signatures_verified": concurrent_all_valid,
            },
            "tree_exhaustion_guard": {
                "passed": exhaustion_error == TREE_EXHAUSTED_MSG,
                "tree_height": 3,
                "max_leaves": 8,
                "consumed_leaves": exh_leaves,
                "error": exhaustion_error,
            },
            "rollback_detection": {
                "passed": rollback_error == STATE_ROLLBACK_MSG,
                "db_rolled_back_to": 2,
                "witness_counter": 8,
                "error": rollback_error,
            },
        },
        "all_guarantees_passed": bool(
            sig0_valid
            and tamper_rejected
            and crash_triggered
            and sig2["leaf_index"] == 2
            and sig2_valid
            and concurrent_unique
            and concurrent_all_valid
            and exhaustion_error == TREE_EXHAUSTED_MSG
            and rollback_error == STATE_ROLLBACK_MSG
        ),
        "elapsed_ms": elapsed_ms,
    }
