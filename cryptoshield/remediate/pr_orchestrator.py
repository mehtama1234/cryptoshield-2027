"""Automated End-to-End 2027 PQC Remediation PR Orchestrator.

Combines Python AST structural refactoring (ast_codemod.py), Nginx/Config refactoring,
Before/After CBOM + SARIF CI Gate verification (FAIL -> PASS), and FIPS 204 ML-DSA-44
cryptographic attestation of the generated Pull Request patch.
"""

from __future__ import annotations

import difflib
import hashlib
import os
import shutil
import tempfile
from pathlib import Path
from typing import Any, Dict, List

from cryptoshield.cbom.sarif import evaluate_ci_gate
from cryptoshield.cbom.scanner import IGNORED_DIRS, SCANNABLE_EXTENSIONS, scan_directory
from cryptoshield.crypto import mldsa
from cryptoshield.remediate import ast_codemod, codemod


def run_automated_pr_pipeline(
    target_path: str | Path,
    min_gate_score: int = 80,
) -> Dict[str, Any]:
    """Run full AST + Config remediation in an isolated staging repo and produce a signed PR bundle."""
    root = Path(target_path).resolve()
    before_scan = scan_directory(root)
    before_gate = evaluate_ci_gate(before_scan, min_score=min_gate_score)

    modified_files: List[Dict[str, Any]] = []
    diffs: List[str] = []

    with tempfile.TemporaryDirectory(prefix="cs27-pr-stage-") as tmp:
        stage = Path(tmp) / root.name
        shutil.copytree(root, stage, ignore=shutil.ignore_patterns(*IGNORED_DIRS))

        for dirpath, dirnames, filenames in os.walk(stage):
            dirnames[:] = sorted(d for d in dirnames if d not in IGNORED_DIRS)
            for fname in sorted(filenames):
                fpath = Path(dirpath) / fname
                rel = str(fpath.relative_to(stage)).replace("\\", "/")
                if fpath.suffix.lower() == ".py":
                    orig = fpath.read_text(encoding="utf-8", errors="ignore")
                    ast_res = ast_codemod.refactor_python_source(orig, filename=rel, verify_exec=False)
                    updated = ast_res["refactored_source"]
                    # Also apply remaining non-AST safe string/call transforms if any remain
                    updated2, extra = codemod._transform_text(updated)
                    if updated2 != orig:
                        fpath.write_text(updated2, encoding="utf-8")
                        diff = "".join(
                            difflib.unified_diff(
                                orig.splitlines(keepends=True),
                                updated2.splitlines(keepends=True),
                                fromfile=f"a/{rel}",
                                tofile=f"b/{rel}",
                            )
                        )
                        diffs.append(diff)
                        modified_files.append(
                            {
                                "file": rel,
                                "engine": "AST+Codemod",
                                "ast_changes": ast_res["changes_count"],
                                "syntax_valid": ast_res["syntax_valid"],
                                "extra_transforms": extra,
                            }
                        )
                elif fpath.suffix.lower() in SCANNABLE_EXTENSIONS:
                    orig = fpath.read_text(encoding="utf-8", errors="ignore")
                    updated, applied = codemod._transform_text(orig)
                    if applied and updated != orig:
                        fpath.write_text(updated, encoding="utf-8")
                        diff = "".join(
                            difflib.unified_diff(
                                orig.splitlines(keepends=True),
                                updated.splitlines(keepends=True),
                                fromfile=f"a/{rel}",
                                tofile=f"b/{rel}",
                            )
                        )
                        diffs.append(diff)
                        modified_files.append(
                            {
                                "file": rel,
                                "engine": "Config-Codemod",
                                "transforms": applied,
                            }
                        )

        after_scan = scan_directory(stage)
        after_gate = evaluate_ci_gate(after_scan, min_score=min_gate_score)

    combined_patch = "\n".join(diffs)
    patch_sha3 = hashlib.sha3_256(combined_patch.encode("utf-8")).hexdigest()
    pk, sk = mldsa.keygen()
    sig = mldsa.sign(sk, patch_sha3.encode("ascii"))
    sig_ok = mldsa.verify(pk, patch_sha3.encode("ascii"), sig)

    pr_title = f"feat(security): Automated 2027 PQC & Hybrid Crypto Migration ({before_scan['readiness_score']} -> {after_scan['readiness_score']}/100)"
    pr_md = "\n".join(
        [
            f"# {pr_title}",
            "",
            "## Automated Verification Summary",
            f"- **2027 Readiness Score:** `{before_scan['readiness_score']}/100` → **`{after_scan['readiness_score']}/100`**",
            f"- **CI/CD Policy Gate (min {min_gate_score}):** `{'PASS' if before_gate['passed'] else 'FAIL'}` → **`{'PASS' if after_gate['passed'] else 'FAIL'}`**",
            f"- **CRITICAL Findings:** `{before_scan['severity_counts']['CRITICAL']}` → **`{after_scan['severity_counts']['CRITICAL']}`**",
            f"- **HNDL-Exposed Assets:** `{before_scan['hndl_exposed_count']}` → **`{after_scan['hndl_exposed_count']}`**",
            f"- **Patch SHA3-256:** `{patch_sha3[:24]}...` | **FIPS 204 ML-DSA-44 Attestation:** `verified={sig_ok}`",
            "",
            "## Modified Files",
            *[f"- `{m['file']}` ({m['engine']})" for m in modified_files],
        ]
    ) + "\n"

    return {
        "pr_title": pr_title,
        "target": str(root),
        "before_gate_passed": before_gate["passed"],
        "after_gate_passed": after_gate["passed"],
        "before_score": before_scan["readiness_score"],
        "after_score": after_scan["readiness_score"],
        "files_modified": modified_files,
        "patch_sha3_256": patch_sha3,
        "mldsa44_attestation_verified": sig_ok,
        "pr_body_markdown": pr_md,
        "combined_patch": combined_patch,
    }
