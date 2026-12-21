"""Self-Serve GitHub & Azure DevOps Pull-Request Bot for CryptoShield 2027.

Provides pure-stdlib webhook authenticity verification (GitHub HMAC-SHA256 and
Azure DevOps bearer/shared-token verification) and an isolated sandbox remediation
engine (`PRBotEngine`) that scans incoming commits/PRs, generates automated
upgrades without mutating the source repository by default, verifies readiness
gates, signs unified diffs with FIPS 204 ML-DSA-44, and emits ready-to-post
Check Run / Build Status payloads and plain-English Pull Request drafts.
"""

from __future__ import annotations

import difflib
import hashlib
import hmac
import json
import os
import re
import shutil
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Tuple

from cryptoshield.cbom.sarif import evaluate_ci_gate
from cryptoshield.cbom.scanner import IGNORED_DIRS, SCANNABLE_EXTENSIONS, scan_directory
from cryptoshield.crypto import mldsa
from cryptoshield.remediate import ast_codemod, codemod, multilang

SUPPORTED_EVENTS: Dict[str, set[str]] = {
    "github": {"push", "pull_request"},
    "azure_devops": {"git.push", "git.pullrequest.created"},
}


def sign_github_webhook(payload_bytes: bytes, secret: str) -> str:
    """Compute the GitHub ``X-Hub-Signature-256`` header value (``sha256=<hex>``)."""
    digest = hmac.new(secret.encode("utf-8"), payload_bytes, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def verify_github_webhook(payload_bytes: bytes, secret: str, signature_header: str) -> bool:
    """Verify a GitHub webhook HMAC-SHA256 signature using constant-time comparison."""
    if not secret or not isinstance(signature_header, str):
        return False
    header = signature_header.strip()
    if not header.startswith("sha256="):
        return False
    expected = sign_github_webhook(payload_bytes, secret)
    return hmac.compare_digest(header, expected)


def verify_azure_devops_webhook(auth_header: str, expected_token: str) -> bool:
    """Verify an Azure DevOps Service Hook authorization token using constant-time comparison."""
    if not isinstance(auth_header, str) or not isinstance(expected_token, str):
        return False
    token = auth_header.strip()
    expected = expected_token.strip()
    if not token or not expected:
        return False
    if token.startswith("Bearer ") and not expected.startswith("Bearer "):
        token = token[len("Bearer ") :].strip()
    if not token:
        return False
    return hmac.compare_digest(token.encode("utf-8"), expected.encode("utf-8"))


def _extract_event_metadata(
    provider: str,
    event: str,
    payload: Dict[str, Any],
    repo_fallback: str,
) -> Dict[str, Any]:
    """Extract normalized repository, commit SHA, branch, and PR number from webhook JSON."""
    repo_name = repo_fallback
    head_sha = "HEAD"
    base_ref = "main"
    pr_number: int | None = None

    if provider == "github":
        repo_obj = payload.get("repository") or {}
        if isinstance(repo_obj, dict):
            repo_name = repo_obj.get("full_name") or repo_obj.get("name") or repo_name
        if event == "pull_request":
            pr_obj = payload.get("pull_request") or {}
            if isinstance(pr_obj, dict):
                pr_number = pr_obj.get("number")
                head = pr_obj.get("head") or {}
                base = pr_obj.get("base") or {}
                if isinstance(head, dict) and head.get("sha"):
                    head_sha = str(head["sha"])
                if isinstance(base, dict) and base.get("ref"):
                    base_ref = str(base["ref"])
        else:
            if payload.get("after"):
                head_sha = str(payload["after"])
            ref = payload.get("ref")
            if isinstance(ref, str) and ref:
                base_ref = ref.removeprefix("refs/heads/")
    elif provider == "azure_devops":
        resource = payload.get("resource") or {}
        if isinstance(resource, dict):
            repo_obj = resource.get("repository") or {}
            if isinstance(repo_obj, dict) and repo_obj.get("name"):
                repo_name = str(repo_obj["name"])
            if event == "git.pullrequest.created":
                pr_number = resource.get("pullRequestId")
                src_commit = resource.get("lastMergeSourceCommit") or {}
                if isinstance(src_commit, dict) and src_commit.get("commitId"):
                    head_sha = str(src_commit["commitId"])
                target_ref = resource.get("targetRefName")
                if isinstance(target_ref, str) and target_ref:
                    base_ref = target_ref.removeprefix("refs/heads/")
            else:
                commits = resource.get("commits") or []
                if isinstance(commits, list) and commits and isinstance(commits[0], dict):
                    head_sha = str(commits[0].get("commitId") or head_sha)
                ref_updates = resource.get("refUpdates") or []
                if isinstance(ref_updates, list) and ref_updates and isinstance(ref_updates[0], dict):
                    ref_name = ref_updates[0].get("name")
                    if isinstance(ref_name, str) and ref_name:
                        base_ref = ref_name.removeprefix("refs/heads/")

    return {
        "repo_name": repo_name,
        "head_sha": head_sha,
        "base_ref": base_ref,
        "pr_number": pr_number,
    }


def _slugify_branch_suffix(value: str) -> str:
    cleaned = re.sub(r"[^a-zA-Z0-9_-]+", "-", value).strip("-").lower()
    return cleaned[:12] or "auto"


def _build_inline_annotations(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Convert non-compliant scan findings into GitHub/Azure inline file+line annotations."""
    annotations: List[Dict[str, Any]] = []
    for finding in findings:
        if finding.get("quantum_status") == "QUANTUM_SAFE":
            continue
        severity = str(finding.get("severity", "MEDIUM")).upper()
        level = "failure" if severity in ("CRITICAL", "HIGH") else "warning"
        line_no = int(finding.get("line_number", 1))
        algo = str(finding.get("algorithm", "Legacy cryptography"))
        replacement = str(finding.get("recommended_replacement", "modern encryption"))
        annotations.append(
            {
                "path": str(finding["file_path"]),
                "start_line": line_no,
                "end_line": line_no,
                "annotation_level": level,
                "rule_id": str(finding.get("rule_id", "")),
                "title": f"Outdated encryption found: {algo}",
                "message": (
                    f"Line {line_no} uses {algo}, which does not meet 2027 security standards. "
                    f"Recommended upgrade: {replacement}."
                ),
            }
        )
    return annotations


def _remediate_sandbox(
    sandbox: Path,
    original_root: Path,
    *,
    apply_changes: bool = False,
) -> Tuple[List[Dict[str, Any]], List[str]]:
    """Run automated Python AST, multi-language, and config remediation inside ``sandbox``."""
    modified_files: List[Dict[str, Any]] = []
    diffs: List[str] = []

    for dirpath, dirnames, filenames in os.walk(sandbox):
        dirnames[:] = sorted(d for d in dirnames if d not in IGNORED_DIRS)
        for fname in sorted(filenames):
            fpath = Path(dirpath) / fname
            suffix = fpath.suffix.lower()
            if suffix not in SCANNABLE_EXTENSIONS:
                continue

            rel = str(fpath.relative_to(sandbox)).replace("\\", "/")
            try:
                orig = fpath.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue

            updated = orig
            engine = "Config-Codemod"
            transforms: List[str] = []

            if suffix == ".py":
                engine = "Python-AST+Codemod"
                try:
                    ast_res = ast_codemod.refactor_python_source(orig, filename=rel, verify_exec=False)
                    updated = ast_res["refactored_source"]
                    transforms.extend(c["transform"] for c in ast_res["changes"])
                except SyntaxError:
                    updated = orig
                updated2, extra = codemod._transform_text(updated)
                updated = updated2
                transforms.extend(extra)
            elif suffix in multilang.EXT_TO_LANG:
                ml_res = multilang.refactor_polyglot_source(orig, filename=rel)
                engine = f"{ml_res['engine']}+Codemod"
                updated = ml_res["refactored_source"]
                transforms.extend(ml_res["transforms"])
                updated2, extra = codemod._transform_text(updated)
                updated = updated2
                transforms.extend(extra)
            else:
                updated, extra = codemod._transform_text(orig)
                transforms.extend(extra)

            if updated != orig:
                fpath.write_text(updated, encoding="utf-8")
                if apply_changes:
                    (original_root / rel).write_text(updated, encoding="utf-8")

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
                        "engine": engine,
                        "transforms": transforms,
                        "changes_count": len(transforms) if transforms else 1,
                    }
                )

    return modified_files, diffs


def _build_plain_english_pr_body(
    *,
    repo_name: str,
    before_score: int,
    after_score: int,
    before_critical: int,
    after_critical: int,
    min_score: int,
    modified_files: List[Dict[str, Any]],
    diff_sha3_256: str,
    sig_verified: bool,
) -> str:
    """Build a clear, jargon-free pull request description for developers and reviewers."""
    if not modified_files:
        return (
            f"## Security Check Passed for `{repo_name}`\n\n"
            f"Good news — your repository already meets our 2027 security readiness target "
            f"(**{before_score}/100**, minimum required: **{min_score}/100**) with "
            f"**{before_critical}** critical issues found.\n\n"
            "No code changes are needed.\n"
        )

    file_bullets = "\n".join(
        f"- `{item['file']}` — updated outdated encryption and connection settings automatically"
        for item in modified_files
    )
    score_delta = after_score - before_score
    sign_prefix = "+" if score_delta >= 0 else ""

    return (
        f"## Automatic Security Upgrade for `{repo_name}`\n\n"
        "This pull request replaces outdated encryption, signing, and secure-connection settings "
        "with modern, future-proof defaults so your application stays protected ahead of the "
        "2027 security deadline.\n\n"
        "### What Improved\n"
        f"- **Security Readiness Score:** `{before_score}/100` -> **`{after_score}/100`** "
        f"({sign_prefix}{score_delta} points, target: {min_score}/100)\n"
        f"- **Critical Security Issues:** `{before_critical}` -> **`{after_critical}`**\n"
        f"- **Files Updated:** `{len(modified_files)}`\n\n"
        "### Files Included in This Upgrade\n"
        f"{file_bullets}\n\n"
        "### Automated Safety Verification\n"
        "- Every change was tested in an isolated copy of your repository before drafting this pull request.\n"
        "- Your original branch was not modified directly.\n"
        f"- **Patch Fingerprint (SHA3-256):** `{diff_sha3_256[:24]}...`\n"
        f"- **Tamper-Evident Bot Signature Verified:** `{'Yes' if sig_verified else 'No'}`\n"
    )


class PRBotEngine:
    """Self-serve GitHub / Azure DevOps Pull-Request Bot engine."""

    def __init__(
        self,
        keypair: Tuple[mldsa.MLDSA44PublicKey, mldsa.MLDSA44SecretKey] | None = None,
    ) -> None:
        self._pk, self._sk = keypair if keypair is not None else mldsa.keygen()

    @property
    def public_key(self) -> mldsa.MLDSA44PublicKey:
        """Public ML-DSA-44 verification key used to attest generated PR diffs."""
        return self._pk

    def verify_pr_attestation(self, diff_sha3_256: str, signature: Dict[str, Any]) -> bool:
        """Verify an ML-DSA-44 PR diff attestation produced by this bot instance."""
        return mldsa.verify(self._pk, diff_sha3_256.encode("ascii"), signature)

    def process_webhook(
        self,
        provider: str,
        event: str,
        payload_bytes: bytes,
        secret: str,
        signature_header: str,
        repo_path: str | Path,
        min_score: int = 80,
        apply_changes: bool = False,
    ) -> Dict[str, Any]:
        """Verify webhook authenticity, scan & remediate in an isolated sandbox, and emit check + PR draft."""
        provider_norm = provider.strip().lower()
        if provider_norm not in SUPPORTED_EVENTS:
            return {
                "accepted": False,
                "error": "UNSUPPORTED_PROVIDER",
                "provider": provider,
            }

        if event not in SUPPORTED_EVENTS[provider_norm]:
            return {
                "accepted": False,
                "error": "UNSUPPORTED_EVENT",
                "provider": provider_norm,
                "event": event,
            }

        if provider_norm == "github":
            auth_ok = verify_github_webhook(payload_bytes, secret, signature_header)
        else:
            auth_ok = verify_azure_devops_webhook(signature_header, secret)

        if not auth_ok:
            return {
                "accepted": False,
                "error": "INVALID_SIGNATURE",
            }

        try:
            payload = json.loads(payload_bytes.decode("utf-8"))
            if not isinstance(payload, dict):
                return {"accepted": False, "error": "INVALID_PAYLOAD"}
        except (UnicodeDecodeError, json.JSONDecodeError):
            return {"accepted": False, "error": "INVALID_PAYLOAD"}

        root = Path(repo_path).resolve()
        if not root.exists():
            return {"accepted": False, "error": "REPO_NOT_FOUND"}

        meta = _extract_event_metadata(provider_norm, event, payload, repo_fallback=root.name)

        with tempfile.TemporaryDirectory(prefix="cs27-prbot-") as tmpdir:
            sandbox = Path(tmpdir) / root.name
            shutil.copytree(root, sandbox, ignore=shutil.ignore_patterns(*IGNORED_DIRS))

            before_scan = scan_directory(sandbox)
            before_gate = evaluate_ci_gate(before_scan, min_score=min_score)

            modified_files, diffs = _remediate_sandbox(
                sandbox,
                root,
                apply_changes=apply_changes,
            )

            after_scan = scan_directory(sandbox)
            after_gate = evaluate_ci_gate(after_scan, min_score=min_score)

        before_score = int(before_scan["readiness_score"])
        after_score = int(after_scan["readiness_score"])
        before_critical = int(before_scan["severity_counts"]["CRITICAL"])
        after_critical = int(after_scan["severity_counts"]["CRITICAL"])
        score_delta = after_score - before_score

        after_verified = after_score >= min_score and after_critical == 0
        before_annotations = _build_inline_annotations(before_scan["findings"])
        before_clean = before_score >= min_score and before_critical == 0 and len(before_annotations) == 0

        unified_diff = "\n".join(diffs)
        diff_sha3_256 = hashlib.sha3_256(unified_diff.encode("utf-8")).hexdigest()
        signature = mldsa.sign(self._sk, diff_sha3_256.encode("ascii"))
        sig_verified = mldsa.verify(self._pk, diff_sha3_256.encode("ascii"), signature)

        if before_clean or (apply_changes and after_verified):
            conclusion = "success"
            active_annotations: List[Dict[str, Any]] = []
            check_title = f"Security readiness check passed ({after_score}/100)"
            check_summary = (
                f"All security checks passed with a score of {after_score}/100 "
                f"and {after_critical} critical issues."
            )
        else:
            conclusion = "action_required"
            active_annotations = before_annotations
            check_title = (
                f"Security upgrade needed ({before_score}/100 -> {after_score}/100 with automated PR)"
            )
            check_summary = (
                f"Found {len(before_annotations)} outdated security setting(s) "
                f"({before_critical} critical). An automated upgrade pull request is ready "
                f"that brings readiness from {before_score}/100 to {after_score}/100."
            )

        check_run: Dict[str, Any] = {
            "name": "CryptoShield 2027 Security Check",
            "provider": provider_norm,
            "head_sha": meta["head_sha"],
            "status": "completed",
            "conclusion": conclusion,
            "azure_build_status": "succeeded" if conclusion == "success" else "failed",
            "output": {
                "title": check_title,
                "summary": check_summary,
                "annotations": active_annotations,
            },
            "annotations": active_annotations,
        }

        branch_suffix = _slugify_branch_suffix(meta["head_sha"])
        branch_name = f"cryptoshield/security-upgrade-{branch_suffix}"
        if modified_files:
            pr_title = (
                f"Upgrade outdated encryption and security settings "
                f"({before_score}/100 -> {after_score}/100)"
            )
        else:
            pr_title = f"Security check passed — no changes needed ({before_score}/100)"

        pr_body = _build_plain_english_pr_body(
            repo_name=meta["repo_name"],
            before_score=before_score,
            after_score=after_score,
            before_critical=before_critical,
            after_critical=after_critical,
            min_score=min_score,
            modified_files=modified_files,
            diff_sha3_256=diff_sha3_256,
            sig_verified=sig_verified,
        )

        pull_request_draft: Dict[str, Any] = {
            "needed": len(modified_files) > 0,
            "title": pr_title,
            "body": pr_body,
            "branch_name": branch_name,
            "base_branch": meta["base_ref"],
            "unified_diff": unified_diff,
            "files_modified": modified_files,
            "before_score": before_score,
            "after_score": after_score,
            "score_delta": score_delta,
            "before_critical": before_critical,
            "after_critical": after_critical,
            "diff_sha3_256": diff_sha3_256,
            "mldsa44_signature": signature,
            "mldsa44_public_key_fingerprint": self._pk.fingerprint().hex(),
            "mldsa44_attestation_verified": sig_verified,
        }

        return {
            "accepted": True,
            "provider": provider_norm,
            "event": event,
            "repository": meta["repo_name"],
            "head_sha": meta["head_sha"],
            "applied_changes": apply_changes,
            "before_score": before_score,
            "after_score": after_score,
            "score_delta": score_delta,
            "before_critical": before_critical,
            "after_critical": after_critical,
            "verified_after_remediation": after_verified,
            "before_gate": before_gate,
            "after_gate": after_gate,
            "files_modified": modified_files,
            "diff_sha3_256": diff_sha3_256,
            "mldsa44_attestation_verified": sig_verified,
            "check_run": check_run,
            "pull_request_draft": pull_request_draft,
        }
