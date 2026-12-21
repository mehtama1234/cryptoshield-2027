"""SQLite-Backed Crypto-Agile KMS Vault, Batch Fleet Rotation & Hybrid-Signed Audit Ledger."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import sqlite3
import time
from pathlib import Path
from typing import Any, Dict, List

from cryptoshield.crypto import hybrid, signatures


class CryptoAgileKMSVault:
    """Multi-tenant encrypted vault with versioned key rings, atomic PQC fleet re-wrap, and hash-chained audit ledger."""

    def __init__(self, db_path: str | Path = ":memory:") -> None:
        self.db_path = str(db_path)
        self._conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._key_ring: Dict[str, hybrid.AgileKeyBundle] = {}
        self._audit_kp = signatures.generate_hybrid_signing_keypair()

        # Bootstrap initial v1 key
        k1 = hybrid.generate_agile_bundle(key_id="kms-key-v1")
        self._key_ring[k1.key_id] = k1
        self._active_key_id = k1.key_id

        self._init_schema()
        self._append_audit("KMS_BOOTSTRAP", {"active_key_id": self._active_key_id})

    def _init_schema(self) -> None:
        cur = self._conn.cursor()
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS secrets_vault (
                record_id TEXT PRIMARY KEY,
                tenant TEXT NOT NULL,
                classification TEXT NOT NULL,
                suite TEXT NOT NULL,
                key_id TEXT NOT NULL,
                envelope_json TEXT NOT NULL,
                plaintext_sha256 TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
            """
        )
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS audit_ledger (
                seq_id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                event_type TEXT NOT NULL,
                detail_json TEXT NOT NULL,
                prev_hash TEXT NOT NULL,
                entry_hash TEXT NOT NULL,
                hybrid_sig_json TEXT NOT NULL
            )
            """
        )
        self._conn.commit()

    def _append_audit(self, event_type: str, detail: Dict[str, Any]) -> Dict[str, Any]:
        cur = self._conn.cursor()
        row = cur.execute("SELECT entry_hash FROM audit_ledger ORDER BY seq_id DESC LIMIT 1").fetchone()
        prev_hash = row["entry_hash"] if row else ("0" * 64)
        ts = dt.datetime.now(dt.timezone.utc).isoformat()
        detail_json = json.dumps(detail, sort_keys=True, separators=(",", ":"))
        canonical = f"{prev_hash}|{ts}|{event_type}|{detail_json}".encode("utf-8")
        entry_hash = hashlib.sha256(canonical).hexdigest()
        sig = signatures.hybrid_sign(self._audit_kp, entry_hash.encode("ascii"))
        sig_json = json.dumps(sig, separators=(",", ":"))

        cur.execute(
            """
            INSERT INTO audit_ledger (timestamp, event_type, detail_json, prev_hash, entry_hash, hybrid_sig_json)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (ts, event_type, detail_json, prev_hash, entry_hash, sig_json),
        )
        self._conn.commit()
        return {"event_type": event_type, "entry_hash": entry_hash}

    def put_secret(
        self,
        record_id: str,
        tenant: str,
        classification: str,
        plaintext: str,
        suite: str = hybrid.SUITE_CLASSICAL,
    ) -> Dict[str, Any]:
        bundle = self._key_ring[self._active_key_id]
        pt_bytes = plaintext.encode("utf-8")
        pt_hash = hashlib.sha256(pt_bytes).hexdigest()
        env = hybrid.seal_envelope(pt_bytes, bundle, suite=suite, aad_context=f"{tenant}:{record_id}")
        now = dt.datetime.now(dt.timezone.utc).isoformat()
        self._conn.execute(
            """
            INSERT OR REPLACE INTO secrets_vault
            (record_id, tenant, classification, suite, key_id, envelope_json, plaintext_sha256, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (record_id, tenant, classification, suite, bundle.key_id, json.dumps(env), pt_hash, now),
        )
        self._conn.commit()
        self._append_audit(
            "SECRET_PUT",
            {"record_id": record_id, "tenant": tenant, "suite": suite, "key_id": bundle.key_id},
        )
        return {"record_id": record_id, "suite": suite, "key_id": bundle.key_id}

    def get_secret(self, record_id: str) -> str:
        row = self._conn.execute(
            "SELECT key_id, envelope_json, plaintext_sha256 FROM secrets_vault WHERE record_id = ?",
            (record_id,),
        ).fetchone()
        if not row:
            raise KeyError(f"Secret not found: {record_id}")
        bundle = self._key_ring[row["key_id"]]
        pt_bytes = hybrid.open_envelope(json.loads(row["envelope_json"]), bundle)
        if hashlib.sha256(pt_bytes).hexdigest() != row["plaintext_sha256"]:
            raise ValueError(f"Integrity checksum mismatch for {record_id}")
        return pt_bytes.decode("utf-8")

    def seed_enterprise_vault(self) -> Dict[str, Any]:
        """Seed 6 realistic enterprise records (5 legacy classical, 1 already hybrid PQC)."""
        samples = [
            ("rec-treasury-01", "finserv-core", "TREASURY", "SWIFT BIC=ACMEUS33 | Settlement Key=9941-ALPHA", hybrid.SUITE_CLASSICAL),
            ("rec-hipaa-02", "biomed-trials", "HIPAA-PHI", "Cohort-2027-Phase3 | Genomic Biomarker Map", hybrid.SUITE_CLASSICAL),
            ("rec-pci-03", "payments-gw", "PCI-DSS", "Card Vault Master KEK | PAN Tokenization Seed", hybrid.SUITE_CLASSICAL),
            ("rec-iam-04", "cloud-iam", "IAM-ROOT", "Break-Glass Root Federation Recovery Key", hybrid.SUITE_CLASSICAL),
            ("rec-hsm-05", "iot-fleet", "OT-FIRMWARE", "Firmware OTA Signing Root Seed v2", hybrid.SUITE_CLASSICAL),
            ("rec-pilot-06", "pqc-pilot", "TELEMETRY", "Zero-Trust Telemetry Stream Secret (Already Hybrid)", hybrid.SUITE_HYBRID_2027),
        ]
        for rec_id, tenant, cls, pt, suite in samples:
            self.put_secret(rec_id, tenant, cls, pt, suite=suite)
        return self.status()

    def rotate_fleet(self, target_suite: str = hybrid.SUITE_HYBRID_2027) -> Dict[str, Any]:
        """Rotate KMS active key and atomically re-wrap all vault records to target_suite."""
        if target_suite not in hybrid.VALID_SUITES:
            raise ValueError(f"Unsupported target suite: {target_suite}")

        t0 = time.perf_counter()
        new_version = len(self._key_ring) + 1
        new_bundle = hybrid.generate_agile_bundle(key_id=f"kms-key-v{new_version}")
        self._key_ring[new_bundle.key_id] = new_bundle
        self._active_key_id = new_bundle.key_id

        rows = self._conn.execute(
            "SELECT record_id, tenant, suite, key_id, envelope_json, plaintext_sha256 FROM secrets_vault"
        ).fetchall()

        migrated = 0
        skipped = 0
        now = dt.datetime.now(dt.timezone.utc).isoformat()

        for row in rows:
            if row["suite"] == target_suite and row["key_id"] == new_bundle.key_id:
                skipped += 1
                continue
            old_bundle = self._key_ring[row["key_id"]]
            old_env = json.loads(row["envelope_json"])
            new_env = hybrid.rewrap_envelope(old_env, old_bundle, new_bundle, target_suite=target_suite)

            # Verify 100% plaintext integrity immediately after re-wrap
            verified_pt = hybrid.open_envelope(new_env, new_bundle)
            if hashlib.sha256(verified_pt).hexdigest() != row["plaintext_sha256"]:
                raise RuntimeError(f"Re-wrap integrity verification failed for {row['record_id']}")

            self._conn.execute(
                """
                UPDATE secrets_vault
                SET suite = ?, key_id = ?, envelope_json = ?, updated_at = ?
                WHERE record_id = ?
                """,
                (target_suite, new_bundle.key_id, json.dumps(new_env), now, row["record_id"]),
            )
            migrated += 1

        self._conn.commit()
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        self._append_audit(
            "FLEET_ROTATE_REWRAP",
            {
                "new_key_id": new_bundle.key_id,
                "target_suite": target_suite,
                "records_migrated": migrated,
                "elapsed_ms": elapsed_ms,
            },
        )
        return {
            "new_key_id": new_bundle.key_id,
            "target_suite": target_suite,
            "records_migrated": migrated,
            "records_skipped": skipped,
            "elapsed_ms": elapsed_ms,
            "throughput_rec_per_sec": round(migrated / max(elapsed_ms / 1000.0, 0.001), 1),
            "vault_status": self.status(),
        }

    def verify_audit_ledger(self) -> Dict[str, Any]:
        """Verify hash chain continuity AND Hybrid PQC signatures on every ledger entry."""
        rows = self._conn.execute("SELECT * FROM audit_ledger ORDER BY seq_id ASC").fetchall()
        prev = "0" * 64
        for row in rows:
            if row["prev_hash"] != prev:
                return {
                    "valid": False,
                    "entries_checked": row["seq_id"],
                    "error": f"Hash chain broken at seq_id={row['seq_id']}",
                }
            canonical = f"{row['prev_hash']}|{row['timestamp']}|{row['event_type']}|{row['detail_json']}".encode("utf-8")
            expected_hash = hashlib.sha256(canonical).hexdigest()
            if expected_hash != row["entry_hash"]:
                return {
                    "valid": False,
                    "entries_checked": row["seq_id"],
                    "error": f"Tampered payload detected at seq_id={row['seq_id']}",
                }
            sig = json.loads(row["hybrid_sig_json"])
            ver = signatures.hybrid_verify(
                self._audit_kp.ed_pk,
                self._audit_kp.pqc_kp.pub_seed,
                self._audit_kp.pqc_kp.merkle_root,
                expected_hash.encode("ascii"),
                sig,
            )
            if not ver["valid"]:
                return {
                    "valid": False,
                    "entries_checked": row["seq_id"],
                    "error": f"Hybrid signature invalid at seq_id={row['seq_id']}",
                }
            prev = expected_hash

        return {
            "valid": True,
            "total_entries": len(rows),
            "latest_hash": prev,
            "signature_scheme": "Ed25519+WOTS+-Merkle-SHA256",
        }

    def status(self) -> Dict[str, Any]:
        rows = self._conn.execute(
            "SELECT record_id, tenant, classification, suite, key_id, updated_at FROM secrets_vault ORDER BY record_id"
        ).fetchall()
        records = [dict(r) for r in rows]
        by_suite: Dict[str, int] = {}
        for r in records:
            by_suite[r["suite"]] = by_suite.get(r["suite"], 0) + 1
        pqc_count = sum(
            cnt for s, cnt in by_suite.items() if s in (hybrid.SUITE_HYBRID_2027, hybrid.SUITE_PQC_STRICT)
        )
        pct = round((pqc_count / len(records)) * 100.0, 1) if records else 100.0
        return {
            "active_key_id": self._active_key_id,
            "key_versions": len(self._key_ring),
            "total_records": len(records),
            "pqc_protected_records": pqc_count,
            "pqc_coverage_pct": pct,
            "suite_distribution": by_suite,
            "records": records,
            "audit_ledger": self.verify_audit_ledger(),
        }

    def close(self) -> None:
        self._conn.close()
