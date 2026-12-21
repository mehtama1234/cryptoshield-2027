"""CycloneDX 1.6 CBOM Scanner & 2027 AI-Accelerated Cryptanalysis Risk Engine."""

from __future__ import annotations

import datetime as dt
import hashlib
import os
import re
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Dict, List, Pattern, Tuple

MS_2027_DEADLINE = dt.date(2027, 12, 31)

SCANNABLE_EXTENSIONS = {
    ".py", ".js", ".ts", ".tsx", ".jsx", ".go", ".java", ".cs", ".rs", ".c", ".cpp", ".h",
    ".conf", ".cfg", ".ini", ".yaml", ".yml", ".json", ".toml", ".tf", ".env",
    ".pem", ".crt", ".cer", ".key", ".sh", ".ps1",
}

IGNORED_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build", ".pytest_cache"}


@dataclass(frozen=True)
class CryptoRule:
    rule_id: str
    algorithm: str
    primitive: str  # key-exchange | signature | hash | cipher | protocol | certificate
    quantum_status: str  # BROKEN_CLASSICAL | VULNERABLE_AI_AND_QUANTUM | WEAKENED_GROVER | QUANTUM_SAFE
    severity: str  # CRITICAL | HIGH | MEDIUM | LOW | INFO
    ai_break_risk: str  # EXTREME | HIGH | MODERATE | LOW
    hndl_risk: bool
    recommended_replacement: str
    standard_ref: str
    pattern: Pattern[str]


RULES: Tuple[CryptoRule, ...] = (
    CryptoRule(
        rule_id="CS27-RSA-KEYEX",
        algorithm="RSA-2048/4096",
        primitive="key-exchange",
        quantum_status="VULNERABLE_AI_AND_QUANTUM",
        severity="CRITICAL",
        ai_break_risk="EXTREME",
        hndl_risk=True,
        recommended_replacement="Hybrid X25519 + ML-KEM-768 (FIPS 203)",
        standard_ref="NIST FIPS 203 / MS SFI 2027",
        pattern=re.compile(
            r"\b(RSA[-_ ]?(1024|2048|3072|4096)|rsa\.generate_private_key|RSA_generate_key|RSA-OAEP|PKCS1v15|BEGIN RSA PRIVATE KEY)\b",
            re.IGNORECASE,
        ),
    ),
    CryptoRule(
        rule_id="CS27-RSA-SIG",
        algorithm="RSA-Signature (RS256/PS256)",
        primitive="signature",
        quantum_status="VULNERABLE_AI_AND_QUANTUM",
        severity="HIGH",
        ai_break_risk="HIGH",
        hndl_risk=False,
        recommended_replacement="Hybrid Ed25519 + ML-DSA-65 (FIPS 204) or SLH-DSA (FIPS 205)",
        standard_ref="NIST FIPS 204 / FIPS 205",
        pattern=re.compile(r"\b(RS256|RS384|RS512|PS256|sha256WithRSAEncryption)\b"),
    ),
    CryptoRule(
        rule_id="CS27-ECDSA-SIG",
        algorithm="ECDSA (P-256/P-384/ES256)",
        primitive="signature",
        quantum_status="VULNERABLE_AI_AND_QUANTUM",
        severity="HIGH",
        ai_break_risk="HIGH",
        hndl_risk=False,
        recommended_replacement="Hybrid ECDSA/Ed25519 + ML-DSA-65 (FIPS 204)",
        standard_ref="NIST FIPS 204 / MS SFI 2027",
        pattern=re.compile(r"\b(ES256|ES384|ECDSA|secp256r1|secp384r1|prime256v1|BEGIN EC PRIVATE KEY)\b"),
    ),
    CryptoRule(
        rule_id="CS27-ECDH-CLASSICAL",
        algorithm="Classical ECDH / X25519-only",
        primitive="key-exchange",
        quantum_status="VULNERABLE_AI_AND_QUANTUM",
        severity="CRITICAL",
        ai_break_risk="EXTREME",
        hndl_risk=True,
        recommended_replacement="Hybrid X25519MLKEM768 (IETF TLS Hybrid / FIPS 203)",
        standard_ref="IETF draft-ietf-tls-hybrid-design / FIPS 203",
        pattern=re.compile(r"\b(ECDHE[-_]RSA|ECDHE[-_]ECDSA|ssl_ecdh_curve\s+(?!X25519MLKEM768)|X25519-ChaCha20Poly1305|ec\.ECDH)\b"),
    ),
    CryptoRule(
        rule_id="CS27-LEGACY-HASH",
        algorithm="MD5 / SHA-1",
        primitive="hash",
        quantum_status="BROKEN_CLASSICAL",
        severity="CRITICAL",
        ai_break_risk="EXTREME",
        hndl_risk=False,
        recommended_replacement="SHA-256 / SHA-384 / SHA3-256",
        standard_ref="NIST SP 800-131A / FIPS 202",
        pattern=re.compile(r"\b(hashlib\.(md5|sha1)|HMAC[-_]?SHA1|sha1WithRSA|crypto\.createHash\(['\"](md5|sha1)['\"]\)|MD5)\b", re.IGNORECASE),
    ),
    CryptoRule(
        rule_id="CS27-LEGACY-TLS",
        algorithm="TLS 1.0 / 1.1 / 1.2 (Non-Hybrid)",
        primitive="protocol",
        quantum_status="VULNERABLE_AI_AND_QUANTUM",
        severity="HIGH",
        ai_break_risk="HIGH",
        hndl_risk=True,
        recommended_replacement="TLS 1.3 with X25519MLKEM768 hybrid key share",
        standard_ref="RFC 8446 / MS SFI 2027",
        pattern=re.compile(r"\b(TLSv1(\.0|\.1|\.2)?(?![.\d])|ssl_protocols\s+[^\n]*TLSv1\.2)\b"),
    ),
    CryptoRule(
        rule_id="CS27-WEAK-CIPHER",
        algorithm="DES / 3DES / RC4 / AES-ECB",
        primitive="cipher",
        quantum_status="BROKEN_CLASSICAL",
        severity="CRITICAL",
        ai_break_risk="EXTREME",
        hndl_risk=True,
        recommended_replacement="AES-256-GCM or ChaCha20-Poly1305",
        standard_ref="NIST SP 800-38D / RFC 8439",
        pattern=re.compile(r"\b(3DES|DES[-_]CBC|RC4|AES[-_](128[-_])?ECB|MODE_ECB)\b", re.IGNORECASE),
    ),
    CryptoRule(
        rule_id="CS27-PQC-HYBRID-KEM",
        algorithm="Hybrid X25519MLKEM768 / ML-KEM-768",
        primitive="key-exchange",
        quantum_status="QUANTUM_SAFE",
        severity="INFO",
        ai_break_risk="LOW",
        hndl_risk=False,
        recommended_replacement="Compliant (maintain crypto-agility)",
        standard_ref="NIST FIPS 203 / MS SFI 2027",
        pattern=re.compile(r"\b(X25519MLKEM768|ML-KEM-(768|1024)|MLKEM768)\b"),
    ),
    CryptoRule(
        rule_id="CS27-PQC-SIG",
        algorithm="ML-DSA / SLH-DSA / WOTS+-Merkle",
        primitive="signature",
        quantum_status="QUANTUM_SAFE",
        severity="INFO",
        ai_break_risk="LOW",
        hndl_risk=False,
        recommended_replacement="Compliant (maintain crypto-agility)",
        standard_ref="NIST FIPS 204 / FIPS 205",
        pattern=re.compile(r"\b(ML-DSA-(44|65|87)|SLH-DSA|WOTS\+-Merkle-SHA256)\b"),
    ),
)


@dataclass
class CBOMFinding:
    finding_id: str
    rule_id: str
    algorithm: str
    primitive: str
    quantum_status: str
    severity: str
    ai_break_risk: str
    hndl_risk: bool
    file_path: str
    line_number: int
    snippet: str
    recommended_replacement: str
    standard_ref: str
    deadline_status: str


def _compute_deadline_status(
    quantum_status: str,
    hndl_risk: bool,
    data_shelf_life_years: float,
    migration_months: float,
    today: dt.date,
) -> str:
    if quantum_status == "QUANTUM_SAFE":
        return "COMPLIANT_2027"
    if quantum_status == "BROKEN_CLASSICAL":
        return "EXPOSED_NOW"
    months_to_2027 = max(0.0, (MS_2027_DEADLINE - today).days / 30.4375)
    # Mosca + AI-accelerated deadline check:
    # If data shelf-life + migration time exceeds remaining window to Dec 2027, HNDL exposure is active now.
    if hndl_risk and (data_shelf_life_years * 12.0 + migration_months) > months_to_2027:
        return "HNDL_EXPOSED_NOW"
    if migration_months >= months_to_2027:
        return "MISSED_2027_WINDOW"
    return "REMEDIATE_BEFORE_DEC_2027"


def scan_directory(
    target_path: str | Path,
    data_shelf_life_years: float = 5.0,
    migration_months: float = 6.0,
    today: dt.date | None = None,
    max_files: int = 400,
    max_file_bytes: int = 262_144,
) -> Dict[str, Any]:
    """Scan a directory and produce findings, 2027 readiness score, and CycloneDX 1.6 CBOM."""
    root = Path(target_path).resolve()
    if not root.exists():
        raise FileNotFoundError(f"Scan target does not exist: {root}")
    ref_date = today or dt.date.today()

    findings: List[CBOMFinding] = []
    files_scanned = 0

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in IGNORED_DIRS]
        for fname in sorted(filenames):
            if files_scanned >= max_files:
                break
            fpath = Path(dirpath) / fname
            if fpath.suffix.lower() not in SCANNABLE_EXTENSIONS:
                continue
            try:
                if fpath.stat().st_size > max_file_bytes:
                    continue
                text = fpath.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            files_scanned += 1
            rel_path = str(fpath.relative_to(root)).replace("\\", "/")

            for line_no, line in enumerate(text.splitlines(), start=1):
                stripped = line.strip()
                if not stripped or stripped.startswith(("#", "//", "/*", "*")):
                    continue
                for rule in RULES:
                    if rule.pattern.search(stripped):
                        fid = hashlib.sha256(
                            f"{rule.rule_id}:{rel_path}:{line_no}".encode("utf-8")
                        ).hexdigest()[:12]
                        findings.append(
                            CBOMFinding(
                                finding_id=fid,
                                rule_id=rule.rule_id,
                                algorithm=rule.algorithm,
                                primitive=rule.primitive,
                                quantum_status=rule.quantum_status,
                                severity=rule.severity,
                                ai_break_risk=rule.ai_break_risk,
                                hndl_risk=rule.hndl_risk,
                                file_path=rel_path,
                                line_number=line_no,
                                snippet=stripped[:160],
                                recommended_replacement=rule.recommended_replacement,
                                standard_ref=rule.standard_ref,
                                deadline_status=_compute_deadline_status(
                                    rule.quantum_status,
                                    rule.hndl_risk,
                                    data_shelf_life_years,
                                    migration_months,
                                    ref_date,
                                ),
                            )
                        )

    severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    for f in findings:
        severity_counts[f.severity] = severity_counts.get(f.severity, 0) + 1

    # Readiness score: start at 100, penalize critical/high classical vulnerabilities, reward PQC assets
    penalty = (
        severity_counts["CRITICAL"] * 18
        + severity_counts["HIGH"] * 10
        + severity_counts["MEDIUM"] * 5
    )
    bonus = min(15, severity_counts["INFO"] * 5)
    readiness_score = max(0, min(100, 100 - penalty + bonus))

    months_remaining = max(0.0, round((MS_2027_DEADLINE - ref_date).days / 30.4375, 1))

    # Build CycloneDX 1.6 CBOM
    cbom_components = []
    for f in findings:
        cbom_components.append(
            {
                "type": "cryptographic-asset",
                "bom-ref": f"crypto-{f.finding_id}",
                "name": f.algorithm,
                "evidence": {
                    "occurrences": [{"location": f"{f.file_path}:{f.line_number}"}]
                },
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "algorithmProperties": {
                        "primitive": f.primitive,
                        "classicalSecurityLevel": 0 if f.quantum_status == "BROKEN_CLASSICAL" else 128,
                        "nistQuantumSecurityLevel": 3 if f.quantum_status == "QUANTUM_SAFE" else 0,
                    },
                },
                "properties": [
                    {"name": "cs27:severity", "value": f.severity},
                    {"name": "cs27:ai_break_risk", "value": f.ai_break_risk},
                    {"name": "cs27:hndl_risk", "value": str(f.hndl_risk).lower()},
                    {"name": "cs27:deadline_status", "value": f.deadline_status},
                    {"name": "cs27:recommended_replacement", "value": f.recommended_replacement},
                ],
            }
        )

    cyclonedx_cbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "timestamp": dt.datetime.now(dt.timezone.utc).isoformat(),
            "tools": [{"name": "CryptoShield-2027", "version": "1.0.0"}],
            "component": {"type": "application", "name": root.name},
        },
        "components": cbom_components,
    }

    # Prioritized remediation phases
    remediation_plan = [
        {
            "phase": "P0 — Immediate (0–30 days)",
            "focus": "Eliminate classically broken primitives (MD5, SHA-1, 3DES, ECB) & rotate exposed keys",
            "matching_findings": sum(1 for f in findings if f.quantum_status == "BROKEN_CLASSICAL"),
        },
        {
            "phase": "P1 — Q1–Q2 2027 (HNDL & AI-Break Containment)",
            "focus": "Deploy Hybrid X25519MLKEM768 on TLS 1.3 ingress & long-lived data envelopes",
            "matching_findings": sum(1 for f in findings if f.hndl_risk and f.quantum_status != "QUANTUM_SAFE"),
        },
        {
            "phase": "P2 — Q3–Q4 2027 (Microsoft Dec 2027 SFI Target)",
            "focus": "Migrate RSA/ECDSA signing, JWTs & internal PKI to Hybrid Ed25519 + ML-DSA/SLH-DSA with crypto-agility",
            "matching_findings": sum(
                1 for f in findings if f.primitive == "signature" and f.quantum_status != "QUANTUM_SAFE"
            ),
        },
    ]

    return {
        "target": str(root),
        "scanned_at": ref_date.isoformat(),
        "ms_2027_deadline": MS_2027_DEADLINE.isoformat(),
        "months_to_ms_2027_deadline": months_remaining,
        "files_scanned": files_scanned,
        "total_findings": len(findings),
        "readiness_score": readiness_score,
        "severity_counts": severity_counts,
        "hndl_exposed_count": sum(1 for f in findings if f.hndl_risk),
        "quantum_safe_count": sum(1 for f in findings if f.quantum_status == "QUANTUM_SAFE"),
        "remediation_plan": remediation_plan,
        "findings": [asdict(f) for f in findings],
        "cyclonedx_cbom": cyclonedx_cbom,
    }
