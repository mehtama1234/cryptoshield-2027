"""Milestone 12 Tests: CNSA 2.0 Crash-Safe Stateful LMS/WOTS+ Merkle Firmware Signing."""

from __future__ import annotations

import base64
import concurrent.futures
import json
import shutil
import sqlite3
import threading
from pathlib import Path

import pytest

from cryptoshield.supplychain.stateful_lms import (
    STATE_ROLLBACK_MSG,
    TREE_EXHAUSTED_MSG,
    LMSPublicKey,
    SimulatedCrashError,
    StatefulLMSSigner,
    run_stateful_lms_demo,
    verify_firmware_signature,
)


def test_valid_firmware_sign_verify_and_tamper_rejection(tmp_path: Path) -> None:
    """Valid firmware signatures verify against the Merkle root; any tampering fails."""
    db_path = tmp_path / "lms_valid.db"
    witness_path = tmp_path / "lms_valid.witness.json"
    signer = StatefulLMSSigner(db_path, witness_path, tree_height=4)
    pk = signer.public_key

    state = signer.get_state_summary()
    assert state["journal_mode"] == "wal"
    assert state["synchronous"] >= 2  # FULL (2) or EXTRA (3)
    assert state["max_leaves"] == 16
    assert state["next_leaf"] == 0

    fw_bytes = b"CNSA2.0-FIRMWARE-IMAGE-v2027.1-SHA256-SIGNED"
    sig = signer.sign_firmware(fw_bytes, firmware_name="router-fw-v2027.1.bin")

    assert sig["leaf_index"] == 0
    assert sig["tree_height"] == 4
    assert sig["max_leaves"] == 16
    assert len(sig["auth_path"]) == 4

    # Verifies with both LMSPublicKey object and serialized dict
    assert verify_firmware_signature(pk, fw_bytes, sig) is True
    assert verify_firmware_signature(pk.to_dict(), fw_bytes, sig) is True

    # Tampered firmware bytes must fail verification
    assert verify_firmware_signature(pk, fw_bytes + b"\x01", sig) is False

    # Tampered leaf_index must fail verification
    tampered_leaf = dict(sig, leaf_index=1)
    assert verify_firmware_signature(pk, fw_bytes, tampered_leaf) is False

    # Tampered Merkle auth path must fail verification
    bad_path = list(sig["auth_path"])
    raw_first = bytearray(base64.b64decode(bad_path[0]))
    raw_first[0] ^= 0xFF
    bad_path[0] = base64.b64encode(bytes(raw_first)).decode("ascii")
    tampered_path = dict(sig, auth_path=bad_path)
    assert verify_firmware_signature(pk, fw_bytes, tampered_path) is False

    # Wrong root public key must fail verification
    other_signer = StatefulLMSSigner(tmp_path / "other.db", tmp_path / "other.witness.json", tree_height=4)
    assert verify_firmware_signature(other_signer.public_key, fw_bytes, sig) is False


def test_crash_after_reserve_permanently_burns_leaf_no_reuse(tmp_path: Path) -> None:
    """Simulated crash after leaf reservation permanently burns leaf q; next sign uses q+1."""
    db_path = tmp_path / "lms_crash.db"
    witness_path = tmp_path / "lms_crash.witness.json"
    signer = StatefulLMSSigner(db_path, witness_path, tree_height=4)
    pk = signer.public_key

    # Leaf 0 succeeds
    sig0 = signer.sign_firmware(b"FW-0", firmware_name="fw0.bin")
    assert sig0["leaf_index"] == 0
    assert verify_firmware_signature(pk, b"FW-0", sig0) is True

    # Leaf 1 crashes right after durable SQLite WAL + witness reservation
    with pytest.raises(SimulatedCrashError):
        signer.sign_firmware(
            b"FW-1-CRASH",
            firmware_name="fw1-crash.bin",
            simulate_crash_after_reserve=True,
        )

    # Simulate full process restart by creating a new StatefulLMSSigner on the same DB
    restarted = StatefulLMSSigner(db_path, witness_path, tree_height=4)
    assert restarted.public_key == pk

    state_before = restarted.get_state_summary()
    assert state_before["next_leaf"] == 2
    assert state_before["witness_next_leaf"] == 2
    assert state_before["burned_count"] == 1
    assert state_before["signed_count"] == 1

    # Next sign MUST use leaf 2 (NEVER reuse burned leaf 1)
    sig2 = restarted.sign_firmware(b"FW-2-RECOVERED", firmware_name="fw2.bin")
    assert sig2["leaf_index"] == 2
    assert verify_firmware_signature(pk, b"FW-2-RECOVERED", sig2) is True

    # Consecutive crashes burn leaves 3 and 4, next sign uses leaf 5
    for _ in range(2):
        with pytest.raises(SimulatedCrashError):
            restarted.sign_firmware(b"FW-CRASH-LOOP", simulate_crash_after_reserve=True)

    sig5 = restarted.sign_firmware(b"FW-5", firmware_name="fw5.bin")
    assert sig5["leaf_index"] == 5
    assert verify_firmware_signature(pk, b"FW-5", sig5) is True


def test_six_thread_concurrent_signing_unique_leaves(tmp_path: Path) -> None:
    """6 concurrent threads signing simultaneously get strictly unique, valid leaves."""
    db_path = tmp_path / "lms_concurrent.db"
    witness_path = tmp_path / "lms_concurrent.witness.json"
    signer = StatefulLMSSigner(db_path, witness_path, tree_height=4)
    pk = signer.public_key

    num_threads = 6
    barrier = threading.Barrier(num_threads)

    def worker(worker_id: int) -> tuple[int, bool]:
        payload = f"CONCURRENT-FIRMWARE-BUILD-{worker_id}".encode("utf-8")
        barrier.wait(timeout=10.0)
        sig = signer.sign_firmware(payload, firmware_name=f"fw-worker-{worker_id}.bin")
        valid = verify_firmware_signature(pk, payload, sig)
        return sig["leaf_index"], valid

    with concurrent.futures.ThreadPoolExecutor(max_workers=num_threads) as pool:
        futures = [pool.submit(worker, i) for i in range(num_threads)]
        results = [f.result(timeout=30.0) for f in futures]

    leaves = [r[0] for r in results]
    verifications = [r[1] for r in results]

    assert len(set(leaves)) == num_threads, f"Leaf collision detected: {leaves}"
    assert sorted(leaves) == list(range(num_threads))
    assert all(verifications), "Every concurrently signed firmware must verify cleanly"

    summary = signer.get_state_summary()
    assert summary["next_leaf"] == num_threads
    assert summary["witness_next_leaf"] == num_threads
    assert summary["signed_count"] == num_threads
    assert summary["burned_count"] == 0


def test_tree_exhaustion_guard(tmp_path: Path) -> None:
    """Consuming all 2^H leaves triggers TREE_EXHAUSTED on the next sign attempt."""
    db_path = tmp_path / "lms_exhaust.db"
    witness_path = tmp_path / "lms_exhaust.witness.json"
    signer = StatefulLMSSigner(db_path, witness_path, tree_height=3)  # 2^3 = 8 leaves
    pk = signer.public_key

    used_leaves = []
    for i in range(8):
        payload = f"RELEASE-FIRMWARE-{i}".encode("utf-8")
        sig = signer.sign_firmware(payload, firmware_name=f"release-{i}.bin")
        assert verify_firmware_signature(pk, payload, sig) is True
        used_leaves.append(sig["leaf_index"])

    assert used_leaves == list(range(8))
    assert signer.get_state_summary()["remaining_leaves"] == 0

    with pytest.raises(RuntimeError, match="TREE_EXHAUSTED: Rotate LMS firmware root key immediately") as exc_info:
        signer.sign_firmware(b"RELEASE-FIRMWARE-9-OVERFLOW", firmware_name="release-9.bin")

    assert str(exc_info.value) == TREE_EXHAUSTED_MSG


def test_rollback_and_state_clone_detection(tmp_path: Path) -> None:
    """Rolling back SQLite next_leaf below the external witness raises STATE_ROLLBACK_DETECTED."""
    db_path = tmp_path / "lms_rollback.db"
    witness_path = tmp_path / "lms_rollback.witness.json"
    signer = StatefulLMSSigner(db_path, witness_path, tree_height=4)

    # Sign 3 firmware images -> next_leaf = 3, witness = 3
    for i in range(3):
        signer.sign_firmware(f"FW-{i}".encode("utf-8"), firmware_name=f"fw-{i}.bin")

    assert signer.get_state_summary()["next_leaf"] == 3
    assert signer.get_state_summary()["witness_next_leaf"] == 3

    # Take a VM snapshot of the SQLite DB (checkpointing WAL into main DB file first)
    snapshot_db = tmp_path / "lms_snapshot_at_3.db"
    conn = sqlite3.connect(str(db_path), isolation_level=None)
    try:
        conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
    finally:
        conn.close()
    shutil.copy2(db_path, snapshot_db)

    # Advance live signer to leaf 5 -> next_leaf = 5, witness = 5
    signer.sign_firmware(b"FW-3", firmware_name="fw-3.bin")
    signer.sign_firmware(b"FW-4", firmware_name="fw-4.bin")
    assert signer.get_state_summary()["next_leaf"] == 5
    assert signer.get_state_summary()["witness_next_leaf"] == 5

    # Simulate VM snapshot rollback: overwrite live DB with stale snapshot (next_leaf=3 < witness=5)
    for suffix in ("-wal", "-shm"):
        sidecar = Path(str(db_path) + suffix)
        if sidecar.exists():
            sidecar.unlink()
    shutil.copy2(snapshot_db, db_path)

    cloned_signer = StatefulLMSSigner(db_path, witness_path, tree_height=4)
    with pytest.raises(
        RuntimeError,
        match="STATE_ROLLBACK_DETECTED: Potential one-time key reuse prevented",
    ) as exc_info:
        cloned_signer.sign_firmware(b"FW-CLONE-ATTACK", firmware_name="fw-clone.bin")

    assert str(exc_info.value) == STATE_ROLLBACK_MSG


def test_run_stateful_lms_demo_json_serializable() -> None:
    """run_stateful_lms_demo() exercises all guarantees and returns clean JSON-serializable output."""
    report = run_stateful_lms_demo()

    # Must be strictly JSON-serializable
    serialized = json.dumps(report)
    decoded = json.loads(serialized)

    assert decoded["all_guarantees_passed"] is True
    assert decoded["sqlite_journal_mode"] == "wal"
    assert decoded["sqlite_synchronous_full"] is True
    assert decoded["guarantees"]["cryptographic_sign_verify"]["passed"] is True
    assert decoded["guarantees"]["crash_safety"]["passed"] is True
    assert decoded["guarantees"]["crash_safety"]["leaf_reused"] is False
    assert decoded["guarantees"]["thread_safe_concurrency"]["passed"] is True
    assert decoded["guarantees"]["thread_safe_concurrency"]["collisions"] == 0
    assert decoded["guarantees"]["tree_exhaustion_guard"]["passed"] is True
    assert decoded["guarantees"]["tree_exhaustion_guard"]["error"] == TREE_EXHAUSTED_MSG
    assert decoded["guarantees"]["rollback_detection"]["passed"] is True
    assert decoded["guarantees"]["rollback_detection"]["error"] == STATE_ROLLBACK_MSG
