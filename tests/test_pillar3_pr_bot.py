"""Tests for Pillar 3: Self-Serve GitHub / Azure DevOps Pull-Request Bot."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from cryptoshield.crypto import mldsa
from cryptoshield.remediate.pr_bot import (
    PRBotEngine,
    sign_github_webhook,
    verify_azure_devops_webhook,
    verify_github_webhook,
)


def _create_vulnerable_repo(repo_dir: Path) -> dict[str, str]:
    """Populate a temporary repository with legacy crypto that scores 0/100 before remediation."""
    app_py = (
        "import hashlib\n"
        "import ssl\n\n"
        'JWT_SIGNING_ALG = "RS256"\n'
        'CIPHER_MODE = "AES-256-ECB"\n\n'
        "def hash_token(data: bytes) -> str:\n"
        "    return hashlib.md5(data).hexdigest()\n\n"
        "def hash_commit(data: bytes) -> str:\n"
        "    return hashlib.sha1(data).hexdigest()\n\n"
        "def make_key():\n"
        "    return rsa.generate_private_key(public_exponent=65537, key_size=2048)\n\n"
        "def make_tls():\n"
        "    return ssl.SSLContext(ssl.PROTOCOL_TLSv1_2)\n"
    )
    nginx_conf = (
        "server {\n"
        "    listen 443 ssl;\n"
        "    ssl_protocols TLSv1.2;\n"
        "    ssl_ecdh_curve secp256r1;\n"
        "    ssl_ciphers ECDHE-RSA-AES256-GCM-SHA384;\n"
        "}\n"
    )
    (repo_dir / "app.py").write_text(app_py, encoding="utf-8")
    (repo_dir / "nginx.conf").write_text(nginx_conf, encoding="utf-8")
    return {"app.py": app_py, "nginx.conf": nginx_conf}


def _create_clean_repo(repo_dir: Path) -> None:
    """Populate a temporary repository that is already upgraded and scores 100/100."""
    app_py = (
        "import hashlib\n"
        "import ssl\n\n"
        'JWT_SIGNING_ALG = "ML-DSA-65"\n'
        'KEM_SUITE = "X25519MLKEM768"\n\n'
        "def hash_token(data: bytes) -> str:\n"
        "    return hashlib.sha3_256(data).hexdigest()\n\n"
        "def make_tls():\n"
        "    return ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)\n"
    )
    nginx_conf = (
        "server {\n"
        "    listen 443 ssl;\n"
        "    ssl_protocols TLSv1.3;\n"
        "    ssl_ecdh_curve X25519MLKEM768:X25519;\n"
        "    ssl_ciphers TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256;\n"
        "}\n"
    )
    (repo_dir / "app.py").write_text(app_py, encoding="utf-8")
    (repo_dir / "nginx.conf").write_text(nginx_conf, encoding="utf-8")


def test_github_webhook_hmac_valid_and_tampered() -> None:
    secret = "whsec_cryptoshield_test_2027"
    payload = json.dumps({"ref": "refs/heads/main", "after": "abc1234"}).encode("utf-8")

    sig = sign_github_webhook(payload, secret)
    assert sig.startswith("sha256=")
    assert len(sig) == len("sha256=") + 64
    assert verify_github_webhook(payload, secret, sig) is True

    # Tampered payload must fail
    tampered_payload = payload + b" "
    assert verify_github_webhook(tampered_payload, secret, sig) is False

    # Wrong secret must fail
    assert verify_github_webhook(payload, "wrong-secret", sig) is False

    # Tampered signature or bad prefix must fail
    bad_sig = "sha256=" + ("0" * 64)
    assert verify_github_webhook(payload, secret, bad_sig) is False
    assert verify_github_webhook(payload, secret, sig.removeprefix("sha256=")) is False
    assert verify_github_webhook(payload, secret, "") is False


def test_azure_devops_webhook_token_verification() -> None:
    expected = "ado-hook-secret-token-2027"
    assert verify_azure_devops_webhook(expected, expected) is True
    assert verify_azure_devops_webhook(f"Bearer {expected}", expected) is True
    assert verify_azure_devops_webhook(f"Bearer {expected}-tampered", expected) is False
    assert verify_azure_devops_webhook("wrong-token", expected) is False
    assert verify_azure_devops_webhook("", expected) is False
    assert verify_azure_devops_webhook(expected, "") is False


def test_process_webhook_rejects_invalid_signatures(tmp_path: Path) -> None:
    _create_vulnerable_repo(tmp_path)
    engine = PRBotEngine()
    payload = json.dumps({"repository": {"full_name": "acme/payments"}, "after": "deadbeef"}).encode("utf-8")

    gh_res = engine.process_webhook(
        provider="github",
        event="push",
        payload_bytes=payload,
        secret="top-secret",
        signature_header="sha256=" + ("f" * 64),
        repo_path=tmp_path,
    )
    assert gh_res == {"accepted": False, "error": "INVALID_SIGNATURE"}

    ado_res = engine.process_webhook(
        provider="azure_devops",
        event="git.push",
        payload_bytes=payload,
        secret="ado-secret",
        signature_header="Bearer wrong-token",
        repo_path=tmp_path,
    )
    assert ado_res == {"accepted": False, "error": "INVALID_SIGNATURE"}


def test_end_to_end_github_webhook_vulnerable_repo_0_to_100(tmp_path: Path) -> None:
    originals = _create_vulnerable_repo(tmp_path)
    engine = PRBotEngine()

    secret = "gh-webhook-secret-2027"
    payload = json.dumps(
        {
            "repository": {"full_name": "acme/legacy-payments"},
            "pull_request": {
                "number": 42,
                "head": {"sha": "9f8e7d6c5b4a3210", "ref": "feature/checkout"},
                "base": {"ref": "main"},
            },
        }
    ).encode("utf-8")
    sig = sign_github_webhook(payload, secret)

    result = engine.process_webhook(
        provider="github",
        event="pull_request",
        payload_bytes=payload,
        secret=secret,
        signature_header=sig,
        repo_path=tmp_path,
        min_score=80,
    )

    assert result["accepted"] is True
    assert result["provider"] == "github"
    assert result["event"] == "pull_request"
    assert result["before_score"] == 0
    assert result["after_score"] == 100
    assert result["score_delta"] == 100
    assert result["before_critical"] > 0
    assert result["after_critical"] == 0
    assert result["verified_after_remediation"] is True
    assert result["applied_changes"] is False

    # Verify source repo was NEVER mutated
    for fname, original_content in originals.items():
        assert (tmp_path / fname).read_text(encoding="utf-8") == original_content

    # Verify check_run payload & inline file/line annotations
    check_run = result["check_run"]
    assert check_run["conclusion"] == "action_required"
    assert check_run["status"] == "completed"
    annotations = check_run["output"]["annotations"]
    assert len(annotations) >= 4
    annotated_paths = {a["path"] for a in annotations}
    assert "app.py" in annotated_paths
    assert "nginx.conf" in annotated_paths
    for ann in annotations:
        assert ann["start_line"] >= 1
        assert ann["end_line"] == ann["start_line"]
        assert ann["annotation_level"] in ("failure", "warning")

    # Verify PR draft contents, diff SHA3-256, and ML-DSA-44 attestation
    pr = result["pull_request_draft"]
    assert pr["needed"] is True
    assert pr["before_score"] == 0
    assert pr["after_score"] == 100
    assert pr["score_delta"] == 100
    assert pr["branch_name"].startswith("cryptoshield/security-upgrade-")
    assert "0/100 -> 100/100" in pr["title"]
    assert "--- a/app.py" in pr["unified_diff"]
    assert "--- a/nginx.conf" in pr["unified_diff"]

    # Plain-English PR body (no dense acronyms/jargon)
    body_lower = pr["body"].lower()
    assert "hndl" not in body_lower
    assert "cbom" not in body_lower
    assert "sarif" not in body_lower

    # Independently verify SHA3-256 of unified diff and ML-DSA-44 signature
    expected_sha3 = hashlib.sha3_256(pr["unified_diff"].encode("utf-8")).hexdigest()
    assert pr["diff_sha3_256"] == expected_sha3
    assert pr["mldsa44_attestation_verified"] is True
    assert engine.verify_pr_attestation(expected_sha3, pr["mldsa44_signature"]) is True
    assert mldsa.verify(engine.public_key, expected_sha3.encode("ascii"), pr["mldsa44_signature"]) is True


def test_clean_upgraded_repo_passes_github_and_azure_devops(tmp_path: Path) -> None:
    _create_clean_repo(tmp_path)
    engine = PRBotEngine()

    ado_token = "ado-clean-token-2027"
    ado_payload = json.dumps(
        {
            "resource": {
                "pullRequestId": 108,
                "repository": {"name": "quantum-ready-api"},
                "lastMergeSourceCommit": {"commitId": "112233445566"},
                "targetRefName": "refs/heads/main",
            }
        }
    ).encode("utf-8")

    result = engine.process_webhook(
        provider="azure_devops",
        event="git.pullrequest.created",
        payload_bytes=ado_payload,
        secret=ado_token,
        signature_header=f"Bearer {ado_token}",
        repo_path=tmp_path,
        min_score=80,
    )

    assert result["accepted"] is True
    assert result["provider"] == "azure_devops"
    assert result["before_score"] == 100
    assert result["after_score"] == 100
    assert result["score_delta"] == 0
    assert result["before_critical"] == 0
    assert result["after_critical"] == 0
    assert result["check_run"]["conclusion"] == "success"
    assert result["check_run"]["azure_build_status"] == "succeeded"
    assert result["check_run"]["output"]["annotations"] == []
    assert result["pull_request_draft"]["needed"] is False
    assert result["pull_request_draft"]["unified_diff"] == ""
    assert result["pull_request_draft"]["mldsa44_attestation_verified"] is True


def test_apply_changes_and_polyglot_remediation(tmp_path: Path) -> None:
    (tmp_path / "auth.ts").write_text(
        "import crypto from 'crypto';\n"
        "const digest = crypto.createHash('md5').update('tok').digest('hex');\n"
        "const tlsOpts = { minVersion: 'TLSv1.2' };\n"
        "const jwtOpts = { algorithm: 'RS256' };\n",
        encoding="utf-8",
    )
    engine = PRBotEngine()
    secret = "gh-apply-secret"
    payload = json.dumps(
        {
            "repository": {"full_name": "acme/polyglot-gateway"},
            "ref": "refs/heads/main",
            "after": "abcdef123456",
        }
    ).encode("utf-8")
    sig = sign_github_webhook(payload, secret)

    result = engine.process_webhook(
        provider="github",
        event="push",
        payload_bytes=payload,
        secret=secret,
        signature_header=sig,
        repo_path=tmp_path,
        min_score=80,
        apply_changes=True,
    )

    assert result["accepted"] is True
    assert result["applied_changes"] is True
    assert result["after_score"] == 100
    assert result["after_critical"] == 0
    assert result["check_run"]["conclusion"] == "success"
    updated_ts = (tmp_path / "auth.ts").read_text(encoding="utf-8")
    assert "sha3-256" in updated_ts
    assert "X25519MLKEM768" in updated_ts
    assert "ML-DSA-65" in updated_ts

