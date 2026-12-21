"""Pillar 5: Scheduled Continuous "Emergency Switch" Readiness Assurance.

Executes recurring 6-stage cryptographic emergency-switch drills (`wargame.py`),
records every run in a tamper-evident SHA3-256 hash-chained SQLite ledger signed
with NIST FIPS 204 ML-DSA-44, detects readiness regressions against prior runs,
renders Coffee & Cream SVG trust badges, and exports offline-verifiable
board/customer/cyber-insurer assurance bundles.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import hmac
import html
import json
import secrets
import sqlite3
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

from cryptoshield.audit.wargame import run_2027_zeroday_wargame
from cryptoshield.crypto import mldsa

GENESIS_HASH = "0" * 64

# Coffee & Cream design palette (strictly zero green anywhere)
PALETTE_PAPER = "#f3ede2"
PALETTE_CARD = "#fbf7f0"
PALETTE_ESPRESSO = "#3a2e26"
PALETTE_MUTED = "#6b5a4e"
PALETTE_BORDER = "#d8ccb8"
PALETTE_CREAM_PILL = "#eae1d2"
PALETTE_RUST = "#9a4a22"
PALETTE_RUST_LIGHT = "#f5e6dc"


def _canonical_json_bytes(obj: Any) -> bytes:
    """Deterministic UTF-8 JSON serialization for hashing and ML-DSA-44 signing."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _serialize_public_key(pk: mldsa.MLDSA44PublicKey) -> Dict[str, Any]:
    return {
        "alg": "ML-DSA-44",
        "rho": pk.rho.hex(),
        "t1": pk.t1,
    }


def _deserialize_public_key(data: Dict[str, Any]) -> mldsa.MLDSA44PublicKey:
    rho = bytes.fromhex(data["rho"])
    t1 = [[int(c) for c in poly] for poly in data["t1"]]
    if len(rho) != 32 or len(t1) != mldsa.K or any(len(p) != mldsa.N for p in t1):
        raise ValueError("Invalid ML-DSA-44 public key dimensions")
    return mldsa.MLDSA44PublicKey(rho=rho, t1=t1)


def _default_target_repo() -> Path:
    candidate = Path(__file__).resolve().parents[2] / "sample_enterprise_repo"
    if candidate.exists():
        return candidate
    return Path.cwd()


def render_trust_badge_svg(org_name: str, status: str, run_id: str) -> str:
    """Render a crisp Coffee & Cream SVG trust badge (strictly zero green anywhere)."""
    safe_org = html.escape(str(org_name).strip() or "Enterprise Organization", quote=True)
    raw_status = str(status).strip().upper() or "UNKNOWN"
    safe_status = html.escape(raw_status, quote=True)
    safe_run = html.escape(str(run_id).strip() or "N/A", quote=True)

    is_pass = raw_status in {"PASS", "PASSED", "VERIFIED", "CERTIFIED_2027_READY", "READY"}
    pill_bg = PALETTE_ESPRESSO if is_pass else PALETTE_RUST
    pill_fg = PALETTE_CARD
    accent_bar = PALETTE_ESPRESSO if is_pass else PALETTE_RUST
    status_label = f"{safe_status} · 2027 READY" if is_pass else f"{safe_status} · ACTION REQUIRED"

    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="520" height="118" viewBox="0 0 520 118" '
        f'role="img" aria-label="CryptoShield 2027 Continuous Assurance Badge for {safe_org}: {safe_status}">\n'
        f'  <title>CryptoShield 2027 Continuous Assurance — {safe_org} ({safe_status})</title>\n'
        f'  <rect x="0" y="0" width="520" height="118" rx="12" fill="{PALETTE_PAPER}"/>\n'
        f'  <rect x="8" y="8" width="504" height="102" rx="9" fill="{PALETTE_CARD}" '
        f'stroke="{PALETTE_BORDER}" stroke-width="1.25"/>\n'
        f'  <rect x="8" y="8" width="7" height="102" rx="3" fill="{accent_bar}"/>\n'
        f'  <!-- Shield Emblem -->\n'
        f'  <g transform="translate(28, 25)">\n'
        f'    <path d="M22 2 L40 9 L40 26 C40 39 32 49 22 54 C12 49 4 39 4 26 L4 9 Z" '
        f'fill="{PALETTE_CREAM_PILL}" stroke="{PALETTE_ESPRESSO}" stroke-width="2"/>\n'
        f'    <path d="M22 10 L33 15 L33 26 C33 34 28 41 22 45 C16 41 11 34 11 26 L11 15 Z" '
        f'fill="{PALETTE_RUST}"/>\n'
        f'    <text x="22" y="31" text-anchor="middle" fill="{PALETTE_CARD}" '
        f'font-family="Georgia, \'Times New Roman\', serif" font-size="11" font-weight="700">27</text>\n'
        f'  </g>\n'
        f'  <!-- Header & Org -->\n'
        f'  <text x="86" y="34" fill="{PALETTE_RUST}" '
        f'font-family="system-ui, -apple-system, Segoe UI, sans-serif" font-size="10" '
        f'font-weight="700" letter-spacing="1.2">CRYPTOSHIELD 2027 · EMERGENCY SWITCH ASSURANCE</text>\n'
        f'  <text x="86" y="57" fill="{PALETTE_ESPRESSO}" '
        f'font-family="Georgia, \'Times New Roman\', serif" font-size="18" font-weight="700">{safe_org}</text>\n'
        f'  <!-- Status Pill -->\n'
        f'  <rect x="86" y="69" width="184" height="24" rx="12" fill="{pill_bg}"/>\n'
        f'  <text x="178" y="85" text-anchor="middle" fill="{pill_fg}" '
        f'font-family="system-ui, -apple-system, Segoe UI, sans-serif" font-size="10.5" '
        f'font-weight="700" letter-spacing="0.6">{status_label}</text>\n'
        f'  <!-- Run Metadata -->\n'
        f'  <text x="282" y="80" fill="{PALETTE_MUTED}" '
        f'font-family="ui-monospace, SFMono-Regular, Consolas, monospace" font-size="10">RUN: {safe_run}</text>\n'
        f'  <text x="282" y="94" fill="{PALETTE_MUTED}" '
        f'font-family="system-ui, -apple-system, Segoe UI, sans-serif" font-size="9.5">'
        f'SHA3-256 Chain · FIPS 204 ML-DSA-44 Signed</text>\n'
        f'</svg>\n'
    )


def verify_assurance_bundle(bundle: Dict[str, Any]) -> Dict[str, Any]:
    """Standalone offline third-party verifier for exported insurer/board assurance bundles.

    Verifies:
      1. Canonical SHA3-256 digest of `bundle["payload"]` matches `bundle["payload_sha3_256"]`.
      2. Embedded ML-DSA-44 public key matches `bundle["public_key_fingerprint"]` (when present).
      3. FIPS 204 ML-DSA-44 signature over the canonical payload bytes is cryptographically valid.
    """
    errors: List[str] = []
    if not isinstance(bundle, dict):
        return {
            "valid": False,
            "digest_valid": False,
            "fingerprint_valid": False,
            "signature_valid": False,
            "errors": ["Bundle must be a JSON object/dict"],
        }

    payload = bundle.get("payload")
    claimed_sha3 = bundle.get("payload_sha3_256")
    pub_key_dict = bundle.get("public_key")
    signature = bundle.get("signature")

    if not isinstance(payload, dict):
        errors.append("Missing or invalid 'payload' object")
    if not isinstance(claimed_sha3, str) or len(claimed_sha3) != 64:
        errors.append("Missing or invalid 'payload_sha3_256' hex digest")
    if not isinstance(pub_key_dict, dict):
        errors.append("Missing or invalid 'public_key' object")
    if not isinstance(signature, dict):
        errors.append("Missing or invalid 'signature' object")

    if errors:
        return {
            "valid": False,
            "digest_valid": False,
            "fingerprint_valid": False,
            "signature_valid": False,
            "errors": errors,
        }

    canonical_bytes = _canonical_json_bytes(payload)
    computed_sha3 = hashlib.sha3_256(canonical_bytes).hexdigest()
    digest_valid = hmac.compare_digest(computed_sha3, claimed_sha3)
    if not digest_valid:
        errors.append("SHA3-256 payload digest mismatch (payload may have been modified)")

    computed_fp: Optional[str] = None
    fingerprint_valid = False
    signature_valid = False
    try:
        pk = _deserialize_public_key(pub_key_dict)
        computed_fp = pk.fingerprint().hex()
        claimed_fp = bundle.get("public_key_fingerprint")
        if claimed_fp is not None:
            fingerprint_valid = isinstance(claimed_fp, str) and hmac.compare_digest(computed_fp, claimed_fp)
            if not fingerprint_valid:
                errors.append("ML-DSA-44 public key fingerprint mismatch")
        else:
            fingerprint_valid = True

        signature_valid = mldsa.verify(pk, canonical_bytes, signature)
        if not signature_valid:
            errors.append("FIPS 204 ML-DSA-44 signature verification failed")
    except Exception as exc:
        errors.append(f"Public key or signature parse error: {exc}")

    return {
        "valid": bool(digest_valid and fingerprint_valid and signature_valid and not errors),
        "digest_valid": digest_valid,
        "fingerprint_valid": fingerprint_valid,
        "signature_valid": signature_valid,
        "computed_sha3_256": computed_sha3,
        "claimed_sha3_256": claimed_sha3,
        "public_key_fingerprint": computed_fp,
        "run_id": payload.get("run_id"),
        "organization": payload.get("organization"),
        "status": payload.get("status"),
        "readiness_score": payload.get("readiness_score"),
        "errors": errors,
    }


def _render_insurer_markdown(payload: Dict[str, Any], payload_sha3: str, pk_fingerprint: str) -> str:
    """Render a plain-English assurance report for boards, customers, and cyber-insurers."""
    status_phrase = (
        "PASSED — Emergency Switch Verified Ready"
        if payload["status"] == "PASS"
        else "FAILED — Action Required Before 2027 Readiness Certification"
    )
    reg_line = (
        "YES — Readiness regressed compared to the previous scheduled drill."
        if payload["regression_detected"]
        else "NO — No regression detected relative to the prior drill."
    )
    chain = payload["ledger_chain"]
    lines = [
        f"# CryptoShield 2027 Continuous Assurance Bundle — `{payload['run_id']}`",
        "",
        f"**Organization:** {payload['organization']}  ",
        f"**Drill Executed (UTC):** {payload['executed_at']}  ",
        f"**Status:** **{status_phrase}**  ",
        f"**Readiness Score:** `{payload['readiness_score']}/100` "
        f"(`{payload['stages_passed']}/{payload['total_stages']}` stages passed in `{payload['elapsed_ms']} ms`)  ",
        f"**Regression Detected:** {reg_line}",
        "",
        "## Plain-English Assurance Summary",
        "",
        "This bundle attests that the organization executed an automated 6-stage cryptographic "
        '"Emergency Switch" readiness drill covering asset discovery (CBOM + X.509), emergency '
        "policy kill-switch hot-swapping, live hybrid TLS 1.3 / JWT / PQ-Ratchet transport defense, "
        "KMS fleet evacuation with 3-of-5 threshold recovery, automated codebase remediation + "
        "adversarial fuzzing, and FIPS 204 ML-DSA-44 cryptographic certification.",
        "",
        "## 6-Stage Emergency Switch Drill Results",
        "",
        "| Stage | Result | Verified Evidence |",
        "|---|---|---|",
    ]
    for st in payload["stages"]:
        badge = "PASS" if st["passed"] else "FAIL"
        lines.append(f"| **{st['stage']}** | `{badge}` | {st['summary']} |")

    lines.extend(
        [
            "",
            "## Tamper-Evident Ledger & Offline Cryptographic Proof",
            "",
            f"- **Ledger Sequence ID:** `{chain['seq_id']}` (of `{chain['total_ledger_runs']}` total recorded runs)",
            f"- **Ledger Integrity Verified:** `{chain['ledger_verified']}`",
            f"- **Previous Run Hash (SHA3-256):** `{chain['prev_run_hash']}`",
            f"- **This Run Hash (SHA3-256):** `{chain['run_hash']}`",
            f"- **Bundle Payload SHA3-256:** `{payload_sha3}`",
            f"- **Signing Algorithm:** `NIST FIPS 204 ML-DSA-44`",
            f"- **Signer Public Key Fingerprint (SHAKE256):** `{pk_fingerprint}`",
            f"- **Standards Aligned:** {', '.join(payload['standards_alignment'])}",
            "",
            "> Third-party auditors, boards, customers, and cyber-insurers can verify this bundle "
            "completely offline using `verify_assurance_bundle(bundle)` without contacting the issuer.",
            "",
        ]
    )
    return "\n".join(lines)


class ContinuousAssuranceEngine:
    """SQLite-backed Continuous Emergency-Switch Readiness Assurance Engine."""

    def __init__(self, db_path: str | Path, signing_seed: bytes | None = None) -> None:
        self.db_path = str(db_path)
        if self.db_path != ":memory:":
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()
        self._pk, self._sk = self._load_or_create_signing_keypair(signing_seed)

    def __enter__(self) -> "ContinuousAssuranceEngine":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def close(self) -> None:
        self._conn.close()

    def _init_schema(self) -> None:
        cur = self._conn.cursor()
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS assurance_metadata (
                meta_key TEXT PRIMARY KEY,
                meta_value TEXT NOT NULL
            )
            """
        )
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS assurance_runs (
                seq_id INTEGER PRIMARY KEY AUTOINCREMENT,
                run_id TEXT UNIQUE NOT NULL,
                org_name TEXT NOT NULL,
                executed_at TEXT NOT NULL,
                status TEXT NOT NULL,
                overall_verdict TEXT NOT NULL,
                readiness_score INTEGER NOT NULL,
                stages_passed INTEGER NOT NULL,
                total_stages INTEGER NOT NULL,
                elapsed_ms REAL NOT NULL,
                simulated_regression INTEGER NOT NULL,
                regression_detected INTEGER NOT NULL,
                regression_details_json TEXT NOT NULL,
                stages_json TEXT NOT NULL,
                certificate_id TEXT NOT NULL,
                certificate_sha3_256 TEXT NOT NULL,
                prev_run_hash TEXT NOT NULL,
                run_hash TEXT NOT NULL,
                public_key_fingerprint TEXT NOT NULL,
                public_key_json TEXT NOT NULL,
                mldsa44_signature_json TEXT NOT NULL
            )
            """
        )
        self._conn.commit()

    def _load_or_create_signing_keypair(
        self, signing_seed: bytes | None
    ) -> tuple[mldsa.MLDSA44PublicKey, mldsa.MLDSA44SecretKey]:
        if signing_seed is not None:
            return mldsa.keygen(seed=signing_seed)

        row = self._conn.execute(
            "SELECT meta_value FROM assurance_metadata WHERE meta_key = 'mldsa44_seed_hex'"
        ).fetchone()
        if row is not None:
            seed = bytes.fromhex(row["meta_value"])
            return mldsa.keygen(seed=seed)

        seed = secrets.token_bytes(32)
        self._conn.execute(
            "INSERT INTO assurance_metadata (meta_key, meta_value) VALUES ('mldsa44_seed_hex', ?)",
            (seed.hex(),),
        )
        self._conn.commit()
        return mldsa.keygen(seed=seed)

    @staticmethod
    def _build_run_canonical_record(
        *,
        run_id: str,
        org_name: str,
        executed_at: str,
        status: str,
        overall_verdict: str,
        readiness_score: int,
        stages_passed: int,
        total_stages: int,
        elapsed_ms: float,
        simulated_regression: bool,
        regression_detected: bool,
        regression_details: Dict[str, Any],
        stages: List[Dict[str, Any]],
        certificate_id: str,
        certificate_sha3_256: str,
        prev_run_hash: str,
        public_key_fingerprint: str,
    ) -> Dict[str, Any]:
        return {
            "run_id": run_id,
            "org_name": org_name,
            "executed_at": executed_at,
            "status": status,
            "overall_verdict": overall_verdict,
            "readiness_score": int(readiness_score),
            "stages_passed": int(stages_passed),
            "total_stages": int(total_stages),
            "elapsed_ms": float(elapsed_ms),
            "simulated_regression": bool(simulated_regression),
            "regression_detected": bool(regression_detected),
            "regression_details": regression_details,
            "stages": stages,
            "certificate_id": certificate_id,
            "certificate_sha3_256": certificate_sha3_256,
            "prev_run_hash": prev_run_hash,
            "public_key_fingerprint": public_key_fingerprint,
        }

    def run_scheduled_check(
        self,
        org_name: str,
        target_repo: str | Path | None = None,
        simulate_regression: bool = False,
    ) -> Dict[str, Any]:
        """Execute the real 6-stage emergency switch drill and record it in the signed hash-chained ledger."""
        t0 = time.perf_counter()
        repo = Path(target_repo) if target_repo is not None else _default_target_repo()
        wargame = run_2027_zeroday_wargame(repo)
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)

        cert = wargame["certificate"]
        stages: List[Dict[str, Any]] = [
            {
                "stage": str(s["stage"]),
                "passed": bool(s["passed"]),
                "summary": str(s["summary"]),
            }
            for s in cert["stages"]
        ]

        if simulate_regression and len(stages) >= 2:
            # Inject a realistic emergency-switch regression into Stage 2
            stages[1]["passed"] = False
            stages[1]["summary"] = (
                "SIMULATED REGRESSION: Emergency kill-switch policy drifted back to classical-legacy "
                "TLS/RSA fallback; hybrid survival gate failed."
            )

        total_stages = len(stages)
        stages_passed = sum(1 for s in stages if s["passed"])
        readiness_score = round((stages_passed / total_stages) * 100) if total_stages else 0
        all_passed = stages_passed == total_stages and total_stages > 0
        status = "PASS" if all_passed else "FAIL"
        overall_verdict = "CERTIFIED_2027_READY" if all_passed else "ACTION_REQUIRED"

        # Fetch latest run overall (for hash-chain link) and latest run for this org (for regression detection)
        cur = self._conn.cursor()
        latest_chain_row = cur.execute(
            "SELECT seq_id, run_hash FROM assurance_runs ORDER BY seq_id DESC LIMIT 1"
        ).fetchone()
        prev_run_hash = latest_chain_row["run_hash"] if latest_chain_row else GENESIS_HASH
        next_seq = (latest_chain_row["seq_id"] + 1) if latest_chain_row else 1

        prev_org_row = cur.execute(
            """
            SELECT run_id, status, readiness_score, stages_json
            FROM assurance_runs
            WHERE org_name = ?
            ORDER BY seq_id DESC
            LIMIT 1
            """,
            (org_name,),
        ).fetchone()

        regression_detected = False
        regressed_stages: List[str] = []
        previous_run_id: Optional[str] = None
        previous_status: Optional[str] = None
        previous_score: Optional[int] = None
        score_delta = 0

        if prev_org_row is not None:
            previous_run_id = prev_org_row["run_id"]
            previous_status = prev_org_row["status"]
            previous_score = int(prev_org_row["readiness_score"])
            score_delta = readiness_score - previous_score
            prev_stages = json.loads(prev_org_row["stages_json"])
            prev_passed_map = {s["stage"]: bool(s["passed"]) for s in prev_stages}
            for s in stages:
                if prev_passed_map.get(s["stage"], False) and not s["passed"]:
                    regressed_stages.append(s["stage"])
            if (
                (previous_status == "PASS" and status != "PASS")
                or score_delta < 0
                or bool(regressed_stages)
            ):
                regression_detected = True

        regression_details = {
            "previous_run_id": previous_run_id,
            "previous_status": previous_status,
            "previous_score": previous_score,
            "score_delta": score_delta,
            "regressed_stages": regressed_stages,
            "simulated": bool(simulate_regression),
        }

        now = dt.datetime.now(dt.timezone.utc)
        executed_at = now.isoformat()
        run_id = f"CS27-RUN-{next_seq:04d}-{now.strftime('%Y%m%d%H%M%S')}-{secrets.token_hex(3)}"
        pk_dict = _serialize_public_key(self._pk)
        pk_fingerprint = self._pk.fingerprint().hex()

        canonical_record = self._build_run_canonical_record(
            run_id=run_id,
            org_name=org_name,
            executed_at=executed_at,
            status=status,
            overall_verdict=overall_verdict,
            readiness_score=readiness_score,
            stages_passed=stages_passed,
            total_stages=total_stages,
            elapsed_ms=elapsed_ms,
            simulated_regression=simulate_regression,
            regression_detected=regression_detected,
            regression_details=regression_details,
            stages=stages,
            certificate_id=str(cert["certificate_id"]),
            certificate_sha3_256=str(wargame["certificate_sha3_256"]),
            prev_run_hash=prev_run_hash,
            public_key_fingerprint=pk_fingerprint,
        )
        canonical_bytes = _canonical_json_bytes(canonical_record)
        run_hash = hashlib.sha3_256(canonical_bytes).hexdigest()
        sig = mldsa.sign(self._sk, canonical_bytes)
        sig_verified = mldsa.verify(self._pk, canonical_bytes, sig)

        cur.execute(
            """
            INSERT INTO assurance_runs (
                run_id, org_name, executed_at, status, overall_verdict,
                readiness_score, stages_passed, total_stages, elapsed_ms,
                simulated_regression, regression_detected, regression_details_json,
                stages_json, certificate_id, certificate_sha3_256,
                prev_run_hash, run_hash, public_key_fingerprint,
                public_key_json, mldsa44_signature_json
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                run_id,
                org_name,
                executed_at,
                status,
                overall_verdict,
                readiness_score,
                stages_passed,
                total_stages,
                elapsed_ms,
                1 if simulate_regression else 0,
                1 if regression_detected else 0,
                json.dumps(regression_details, sort_keys=True, separators=(",", ":")),
                json.dumps(stages, sort_keys=True, separators=(",", ":")),
                str(cert["certificate_id"]),
                str(wargame["certificate_sha3_256"]),
                prev_run_hash,
                run_hash,
                pk_fingerprint,
                json.dumps(pk_dict, separators=(",", ":")),
                json.dumps(sig, separators=(",", ":")),
            ),
        )
        seq_id = cur.lastrowid
        self._conn.commit()

        return {
            "seq_id": seq_id,
            "run_id": run_id,
            "org_name": org_name,
            "executed_at": executed_at,
            "status": status,
            "overall_verdict": overall_verdict,
            "readiness_score": readiness_score,
            "stages_passed": stages_passed,
            "total_stages": total_stages,
            "elapsed_ms": elapsed_ms,
            "simulated_regression": bool(simulate_regression),
            "regression_detected": regression_detected,
            "regression_details": regression_details,
            "stages": stages,
            "certificate_id": str(cert["certificate_id"]),
            "certificate_sha3_256": str(wargame["certificate_sha3_256"]),
            "prev_run_hash": prev_run_hash,
            "run_hash": run_hash,
            "public_key_fingerprint": pk_fingerprint,
            "mldsa44_signature_verified": sig_verified,
            "mldsa44_c_tilde": sig["c_tilde"],
        }

    def list_runs(self, org_name: str | None = None, limit: int = 50) -> List[Dict[str, Any]]:
        """Return recent assurance runs ordered newest first."""
        if org_name is not None:
            rows = self._conn.execute(
                "SELECT * FROM assurance_runs WHERE org_name = ? ORDER BY seq_id DESC LIMIT ?",
                (org_name, int(limit)),
            ).fetchall()
        else:
            rows = self._conn.execute(
                "SELECT * FROM assurance_runs ORDER BY seq_id DESC LIMIT ?",
                (int(limit),),
            ).fetchall()

        out: List[Dict[str, Any]] = []
        for r in rows:
            out.append(
                {
                    "seq_id": r["seq_id"],
                    "run_id": r["run_id"],
                    "org_name": r["org_name"],
                    "executed_at": r["executed_at"],
                    "status": r["status"],
                    "overall_verdict": r["overall_verdict"],
                    "readiness_score": r["readiness_score"],
                    "stages_passed": r["stages_passed"],
                    "total_stages": r["total_stages"],
                    "elapsed_ms": r["elapsed_ms"],
                    "simulated_regression": bool(r["simulated_regression"]),
                    "regression_detected": bool(r["regression_detected"]),
                    "regression_details": json.loads(r["regression_details_json"]),
                    "prev_run_hash": r["prev_run_hash"],
                    "run_hash": r["run_hash"],
                    "public_key_fingerprint": r["public_key_fingerprint"],
                }
            )
        return out

    def verify_ledger_integrity(self) -> Dict[str, Any]:
        """Walk the full SQLite hash chain from genesis to latest run and verify every SHA3-256 link and ML-DSA-44 signature."""
        rows = self._conn.execute(
            "SELECT * FROM assurance_runs ORDER BY seq_id ASC"
        ).fetchall()

        expected_prev = GENESIS_HASH
        verified_runs = 0
        errors: List[Dict[str, Any]] = []
        latest_hash = GENESIS_HASH

        for row in rows:
            row_errors: List[str] = []
            seq_id = row["seq_id"]
            run_id = row["run_id"]

            if not hmac.compare_digest(row["prev_run_hash"], expected_prev):
                row_errors.append(
                    f"prev_run_hash mismatch (expected {expected_prev[:16]}..., got {row['prev_run_hash'][:16]}...)"
                )

            try:
                regression_details = json.loads(row["regression_details_json"])
                stages = json.loads(row["stages_json"])
                canonical_record = self._build_run_canonical_record(
                    run_id=row["run_id"],
                    org_name=row["org_name"],
                    executed_at=row["executed_at"],
                    status=row["status"],
                    overall_verdict=row["overall_verdict"],
                    readiness_score=row["readiness_score"],
                    stages_passed=row["stages_passed"],
                    total_stages=row["total_stages"],
                    elapsed_ms=row["elapsed_ms"],
                    simulated_regression=bool(row["simulated_regression"]),
                    regression_detected=bool(row["regression_detected"]),
                    regression_details=regression_details,
                    stages=stages,
                    certificate_id=row["certificate_id"],
                    certificate_sha3_256=row["certificate_sha3_256"],
                    prev_run_hash=row["prev_run_hash"],
                    public_key_fingerprint=row["public_key_fingerprint"],
                )
                canonical_bytes = _canonical_json_bytes(canonical_record)
            except Exception as exc:
                row_errors.append(f"Failed to reconstruct canonical record: {exc}")
                canonical_bytes = b""

            if canonical_bytes:
                computed_hash = hashlib.sha3_256(canonical_bytes).hexdigest()
                if not hmac.compare_digest(computed_hash, row["run_hash"]):
                    row_errors.append("SHA3-256 run_hash mismatch (record tampered)")

                try:
                    pk = _deserialize_public_key(json.loads(row["public_key_json"]))
                    fp = pk.fingerprint().hex()
                    if not hmac.compare_digest(fp, row["public_key_fingerprint"]):
                        row_errors.append("ML-DSA-44 public key fingerprint mismatch")
                    sig = json.loads(row["mldsa44_signature_json"])
                    if not mldsa.verify(pk, canonical_bytes, sig):
                        row_errors.append("FIPS 204 ML-DSA-44 signature verification failed")
                except Exception as exc:
                    row_errors.append(f"Signature or public key error: {exc}")

            if row_errors:
                errors.append({"seq_id": seq_id, "run_id": run_id, "reasons": row_errors})
            else:
                verified_runs += 1

            expected_prev = row["run_hash"]
            latest_hash = row["run_hash"]

        return {
            "valid": len(errors) == 0,
            "total_runs": len(rows),
            "verified_runs": verified_runs,
            "genesis_hash": GENESIS_HASH,
            "latest_run_hash": latest_hash,
            "errors": errors,
            "checked_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        }

    @staticmethod
    def render_trust_badge_svg(org_name: str, status: str, run_id: str) -> str:
        """Render a Coffee & Cream SVG trust badge (strictly zero green anywhere)."""
        return render_trust_badge_svg(org_name=org_name, status=status, run_id=run_id)

    def export_insurer_bundle(self, run_id: str | None = None) -> Dict[str, Any]:
        """Export a self-contained, ML-DSA-44 signed JSON + Markdown assurance bundle for boards, customers, and cyber-insurers."""
        if run_id is not None:
            row = self._conn.execute(
                "SELECT * FROM assurance_runs WHERE run_id = ?", (run_id,)
            ).fetchone()
            if row is None:
                raise ValueError(f"Assurance run not found: {run_id}")
        else:
            row = self._conn.execute(
                "SELECT * FROM assurance_runs ORDER BY seq_id DESC LIMIT 1"
            ).fetchone()
            if row is None:
                raise ValueError("No assurance runs recorded in ledger yet")

        ledger_check = self.verify_ledger_integrity()
        stages = json.loads(row["stages_json"])
        regression_details = json.loads(row["regression_details_json"])
        pk_dict = _serialize_public_key(self._pk)
        pk_fingerprint = self._pk.fingerprint().hex()

        payload: Dict[str, Any] = {
            "bundle_version": "1.0",
            "bundle_type": "CryptoShield-2027-Continuous-Assurance-Bundle",
            "exported_at": dt.datetime.now(dt.timezone.utc).isoformat(),
            "organization": row["org_name"],
            "run_id": row["run_id"],
            "executed_at": row["executed_at"],
            "status": row["status"],
            "overall_verdict": row["overall_verdict"],
            "readiness_score": int(row["readiness_score"]),
            "stages_passed": int(row["stages_passed"]),
            "total_stages": int(row["total_stages"]),
            "elapsed_ms": float(row["elapsed_ms"]),
            "simulated_regression": bool(row["simulated_regression"]),
            "regression_detected": bool(row["regression_detected"]),
            "regression_details": regression_details,
            "certificate_id": row["certificate_id"],
            "certificate_sha3_256": row["certificate_sha3_256"],
            "stages": stages,
            "ledger_chain": {
                "seq_id": int(row["seq_id"]),
                "prev_run_hash": row["prev_run_hash"],
                "run_hash": row["run_hash"],
                "ledger_verified": bool(ledger_check["valid"]),
                "total_ledger_runs": int(ledger_check["total_runs"]),
            },
            "standards_alignment": [
                "Microsoft SFI Dec 2027",
                "NIST FIPS 203 (ML-KEM-768/1024)",
                "NIST FIPS 204 (ML-DSA-44)",
                "NSA CNSA 2.0",
            ],
        }

        # Compute digest & sign canonical payload
        canonical_bytes = _canonical_json_bytes(payload)
        payload_sha3 = hashlib.sha3_256(canonical_bytes).hexdigest()
        sig = mldsa.sign(self._sk, canonical_bytes)
        markdown_report = _render_insurer_markdown(payload, payload_sha3, pk_fingerprint)

        return {
            "payload": payload,
            "payload_sha3_256": payload_sha3,
            "signature_algorithm": "NIST-FIPS-204-ML-DSA-44",
            "public_key": pk_dict,
            "public_key_fingerprint": pk_fingerprint,
            "signature": sig,
            "markdown_report": markdown_report,
        }

    @staticmethod
    def verify_assurance_bundle(bundle: Dict[str, Any]) -> Dict[str, Any]:
        """Standalone offline third-party verifier for exported assurance bundles."""
        return verify_assurance_bundle(bundle)
