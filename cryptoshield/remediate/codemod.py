"""Automated 2027 PQC Codemod, Unified Diff Generator & Before/After CBOM Verifier."""

from __future__ import annotations

import difflib
import os
import re
import shutil
import tempfile
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Dict, List, Pattern, Tuple

from cryptoshield.cbom.scanner import IGNORED_DIRS, SCANNABLE_EXTENSIONS, scan_directory


@dataclass(frozen=True)
class CodemodTransform:
    transform_id: str
    description: str
    pattern: Pattern[str]
    replacement: str


TRANSFORMS: Tuple[CodemodTransform, ...] = (
    CodemodTransform(
        transform_id="CM-TLS13-PROTO",
        description="Upgrade legacy TLS 1.0/1.1/1.2 protocols to TLS 1.3 only",
        pattern=re.compile(r"ssl_protocols\s+[^;]+;"),
        replacement="ssl_protocols TLSv1.3;",
    ),
    CodemodTransform(
        transform_id="CM-TLS13-HYBRID-CURVE",
        description="Enable Hybrid X25519MLKEM768 key share on TLS ingress",
        pattern=re.compile(r"ssl_ecdh_curve\s+[^;]+;"),
        replacement="ssl_ecdh_curve X25519MLKEM768:X25519;",
    ),
    CodemodTransform(
        transform_id="CM-TLS13-CIPHERS",
        description="Replace classical ECDHE-RSA/ECDSA cipher lists with TLS 1.3 AEAD suites",
        pattern=re.compile(r"ssl_ciphers\s+[^;]+;"),
        replacement="ssl_ciphers TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256;",
    ),
    CodemodTransform(
        transform_id="CM-HASH-SHA3",
        description="Migrate broken hashlib.sha1/md5 calls to SHA3-256",
        pattern=re.compile(r"\bhashlib\.(sha1|md5)\("),
        replacement="hashlib.sha3_256(",
    ),
    CodemodTransform(
        transform_id="CM-CIPHER-AEAD",
        description="Replace broken AES-ECB / 3DES with ChaCha20-Poly1305 AEAD",
        pattern=re.compile(r"\b(AES-128-ECB|AES-256-ECB|AES-ECB|3DES)\b"),
        replacement="ChaCha20-Poly1305",
    ),
    CodemodTransform(
        transform_id="CM-JWT-HYBRID-SIG",
        description="Upgrade classical RS256/ES256 signing identifiers to Hybrid Ed25519+ML-DSA-65",
        pattern=re.compile(r'"(RS256|RS384|RS512|ES256|ES384)"'),
        replacement='"ML-DSA-65"',
    ),
    CodemodTransform(
        transform_id="CM-RSA-KEYEX-HYBRID",
        description="Upgrade classical RSA-2048/4096 key exchange to Hybrid X25519MLKEM768",
        pattern=re.compile(r'"RSA-(2048|3072|4096)"'),
        replacement='"X25519MLKEM768"',
    ),
    CodemodTransform(
        transform_id="CM-RSA-KEYGEN-AGILE",
        description="Replace classical rsa.generate_private_key with crypto-agile X25519MLKEM768 bundle",
        pattern=re.compile(r"rsa\.generate_private_key\([^)]*\)"),
        replacement='hybrid.generate_agile_bundle(suite="X25519MLKEM768")',
    ),
)


@dataclass
class FilePatch:
    file_path: str
    transforms_applied: List[str]
    unified_diff: str


def _transform_text(text: str) -> Tuple[str, List[str]]:
    updated = text
    applied: List[str] = []
    for tr in TRANSFORMS:
        new_text, count = tr.pattern.subn(tr.replacement, updated)
        if count > 0:
            updated = new_text
            applied.append(f"{tr.transform_id} ({count}x)")
    return updated, applied


def generate_remediation_plan(
    target_path: str | Path,
    apply_in_place: bool = False,
) -> Dict[str, Any]:
    """Generate PQC 2027 codemod patches and verify Before vs. After CBOM readiness delta."""
    root = Path(target_path).resolve()
    before_report = scan_directory(root)

    patches: List[FilePatch] = []
    combined_diff_parts: List[str] = []

    with tempfile.TemporaryDirectory(prefix="cs27-staging-") as tmpdir:
        staging_root = Path(tmpdir) / root.name
        shutil.copytree(root, staging_root, ignore=shutil.ignore_patterns(*IGNORED_DIRS))

        for dirpath, dirnames, filenames in os.walk(staging_root):
            dirnames[:] = [d for d in dirnames if d not in IGNORED_DIRS]
            for fname in sorted(filenames):
                fpath = Path(dirpath) / fname
                if fpath.suffix.lower() not in SCANNABLE_EXTENSIONS:
                    continue
                try:
                    orig = fpath.read_text(encoding="utf-8", errors="ignore")
                except OSError:
                    continue
                new_text, applied = _transform_text(orig)
                if applied and new_text != orig:
                    rel = str(fpath.relative_to(staging_root)).replace("\\", "/")
                    diff = "".join(
                        difflib.unified_diff(
                            orig.splitlines(keepends=True),
                            new_text.splitlines(keepends=True),
                            fromfile=f"a/{rel}",
                            tofile=f"b/{rel}",
                        )
                    )
                    fpath.write_text(new_text, encoding="utf-8")
                    if apply_in_place:
                        (root / rel).write_text(new_text, encoding="utf-8")
                    patches.append(FilePatch(file_path=rel, transforms_applied=applied, unified_diff=diff))
                    combined_diff_parts.append(diff)

        after_report = scan_directory(staging_root)

    return {
        "target": str(root),
        "applied_in_place": apply_in_place,
        "files_modified": len(patches),
        "before": {
            "readiness_score": before_report["readiness_score"],
            "critical": before_report["severity_counts"]["CRITICAL"],
            "high": before_report["severity_counts"]["HIGH"],
            "hndl_exposed": before_report["hndl_exposed_count"],
            "quantum_safe": before_report["quantum_safe_count"],
        },
        "after": {
            "readiness_score": after_report["readiness_score"],
            "critical": after_report["severity_counts"]["CRITICAL"],
            "high": after_report["severity_counts"]["HIGH"],
            "hndl_exposed": after_report["hndl_exposed_count"],
            "quantum_safe": after_report["quantum_safe_count"],
        },
        "score_delta": after_report["readiness_score"] - before_report["readiness_score"],
        "patches": [asdict(p) for p in patches],
        "combined_patch": "\n".join(combined_diff_parts),
    }
