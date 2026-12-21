"""Tests for Milestone 14: True Python AST Structural PQC Codemod & Sandbox Verifier."""

from __future__ import annotations

import ast
import hashlib
import hmac
from pathlib import Path

from cryptoshield.remediate.ast_codemod import (
    refactor_python_file,
    refactor_python_source,
    run_ast_codemod_demo,
)


def test_hashlib_md5_and_sha1_rewritten_to_sha3_256() -> None:
    src = (
        "import hashlib\n"
        "d1 = hashlib.md5(b'alpha').hexdigest()\n"
        "d2 = hashlib.sha1(b'beta').hexdigest()\n"
        "assert d1 == hashlib.sha3_256(b'alpha').hexdigest()\n"
        "assert d2 == hashlib.sha3_256(b'beta').hexdigest()\n"
    )
    report = refactor_python_source(src, filename="hashes.py", verify_exec=True)

    assert report["syntax_valid"] is True
    assert report["sandbox_exec_ok"] is True
    assert report["changes_count"] == 2
    assert "hashlib.md5" not in report["refactored_source"]
    assert "hashlib.sha1" not in report["refactored_source"]
    assert report["refactored_source"].count("hashlib.sha3_256") == 4
    for ch in report["changes"]:
        assert set(ch.keys()) == {"line", "transform", "before", "after"}
        assert ch["transform"] == "AST-HASH-SHA3-256"
        assert ch["after"] == "hashlib.sha3_256"


def test_hmac_new_sha1_attr_string_and_keyword_digestmod() -> None:
    src = (
        "import hashlib\n"
        "import hmac\n"
        "a = hmac.new(b'k', b'm', hashlib.sha1).hexdigest()\n"
        "b = hmac.new(b'k', b'm', 'sha1').hexdigest()\n"
        "c = hmac.new(b'k', b'm', digestmod='sha1').hexdigest()\n"
        "d = hmac.new(b'k', b'm', digestmod=hashlib.sha1).hexdigest()\n"
        "assert a == b == c == d == hmac.new(b'k', b'm', hashlib.sha3_256).hexdigest()\n"
    )
    report = refactor_python_source(src, filename="hmac_mod.py", verify_exec=True)

    assert report["syntax_valid"] is True
    assert report["sandbox_exec_ok"] is True
    assert report["changes_count"] == 4
    assert all(ch["transform"] == "AST-HMAC-SHA3-256" for ch in report["changes"])
    assert "hashlib.sha1" not in report["refactored_source"]
    assert "'sha1'" not in report["refactored_source"]


def test_hmac_string_without_hashlib_import_injects_import() -> None:
    src = (
        "import hmac\n"
        "tag = hmac.new(b'key', b'msg', 'sha1').hexdigest()\n"
        "assert len(tag) == 64\n"
    )
    report = refactor_python_source(src, filename="hmac_only.py", verify_exec=True)

    assert report["syntax_valid"] is True
    assert report["sandbox_exec_ok"] is True
    assert "import hashlib\n" in report["refactored_source"]
    assert "hmac.new(b'key', b'msg', hashlib.sha3_256)" in report["refactored_source"]


def test_ssl_legacy_protocols_rewritten_to_tls_client() -> None:
    src = (
        "import ssl\n"
        "p1 = ssl.PROTOCOL_TLSv1\n"
        "p2 = ssl.PROTOCOL_TLSv1_1\n"
        "p3 = ssl.PROTOCOL_TLSv1_2\n"
        "ctx = ssl.SSLContext(ssl.PROTOCOL_TLSv1_2)\n"
        "assert p1 == p2 == p3 == ssl.PROTOCOL_TLS_CLIENT\n"
    )
    report = refactor_python_source(src, filename="tls_mod.py", verify_exec=True)

    assert report["syntax_valid"] is True
    assert report["sandbox_exec_ok"] is True
    assert report["changes_count"] == 4
    assert "PROTOCOL_TLSv1" not in report["refactored_source"]
    assert report["refactored_source"].count("ssl.PROTOCOL_TLS_CLIENT") == 5
    assert all(ch["transform"] == "AST-SSL-TLS-CLIENT" for ch in report["changes"])


def test_crypto_config_constants_rewritten_across_all_keywords() -> None:
    src = (
        'JWT_ALG = "RS256"\n'
        'SIGN_SUITE: str = "ES256"\n'
        'CIPHER_KEY = "RSA-2048"\n'
        'KEM_PROFILE = "RSA-4096"\n'
        'ALLOWED_JWT_ALGS = ["RS256", "ES256"]\n'
        'CFG = {"SIGN_ALG": "RS256", "KEM_SUITE": "RSA-2048"}\n'
        'class Settings:\n'
        '    def __init__(self) -> None:\n'
        '        self.jwt_alg = "ES256"\n'
        '        self.kem_key = "RSA-4096"\n'
        's = Settings()\n'
        'assert JWT_ALG == "ML-DSA-65"\n'
        'assert SIGN_SUITE == "ML-DSA-65"\n'
        'assert CIPHER_KEY == "X25519MLKEM768"\n'
        'assert KEM_PROFILE == "X25519MLKEM768"\n'
        'assert ALLOWED_JWT_ALGS == ["ML-DSA-65", "ML-DSA-65"]\n'
        'assert CFG == {"SIGN_ALG": "ML-DSA-65", "KEM_SUITE": "X25519MLKEM768"}\n'
        'assert s.jwt_alg == "ML-DSA-65" and s.kem_key == "X25519MLKEM768"\n'
    )
    report = refactor_python_source(src, filename="cfg.py", verify_exec=True)

    assert report["syntax_valid"] is True
    assert report["sandbox_exec_ok"] is True
    assert report["changes_count"] == 10


def test_comments_and_unrelated_string_literals_are_never_altered() -> None:
    src = (
        '"""Docstring mentioning RSA-2048, RSA-4096, RS256, ES256, hashlib.md5."""\n'
        "# Comment: migrate from RSA-2048 and RS256 and ssl.PROTOCOL_TLSv1_2\n"
        'BANNER_TEXT = "RSA-2048"\n'
        'HELP_MESSAGE = "RS256"\n'
        'NOTES = "Legacy ES256 and RSA-4096 inventory"\n'
        'JWT_ALG = "RS256"  # inline comment mentioning RSA-2048 and RS256\n'
    )
    report = refactor_python_source(src, filename="no_fp.py", verify_exec=True)

    assert report["syntax_valid"] is True
    assert report["sandbox_exec_ok"] is True
    assert report["changes_count"] == 1
    out = report["refactored_source"]
    assert '"""Docstring mentioning RSA-2048, RSA-4096, RS256, ES256, hashlib.md5."""' in out
    assert "# Comment: migrate from RSA-2048 and RS256 and ssl.PROTOCOL_TLSv1_2" in out
    assert 'BANNER_TEXT = "RSA-2048"' in out
    assert 'HELP_MESSAGE = "RS256"' in out
    assert 'NOTES = "Legacy ES256 and RSA-4096 inventory"' in out
    assert 'JWT_ALG = "ML-DSA-65"  # inline comment mentioning RSA-2048 and RS256' in out


def test_unicode_comments_preserve_exact_ast_byte_offsets() -> None:
    src = (
        "# PQC audit — café naïve 🚀 RSA-2048\n"
        'JWT_SIGN_ALG = "RS256"  # — keep comment RSA-2048\n'
    )
    report = refactor_python_source(src, filename="unicode_mod.py", verify_exec=True)

    assert report["syntax_valid"] is True
    assert report["sandbox_exec_ok"] is True
    assert report["changes_count"] == 1
    assert "# PQC audit — café naïve 🚀 RSA-2048" in report["refactored_source"]
    assert 'JWT_SIGN_ALG = "ML-DSA-65"  # — keep comment RSA-2048' in report["refactored_source"]


def test_verify_exec_false_and_runtime_failure_detection() -> None:
    src = 'JWT_ALG = "RS256"\n'
    report_no_exec = refactor_python_source(src, verify_exec=False)
    assert report_no_exec["syntax_valid"] is True
    assert report_no_exec["sandbox_exec_ok"] is None

    crashing_src = 'JWT_ALG = "RS256"\nraise RuntimeError("boom")\n'
    report_crash = refactor_python_source(crashing_src, verify_exec=True)
    assert report_crash["syntax_valid"] is True
    assert report_crash["sandbox_exec_ok"] is False
    assert "RuntimeError: boom" in (report_crash["sandbox_error"] or "")


def test_clean_pqc_module_produces_zero_changes_and_empty_diff() -> None:
    src = (
        "import hashlib\n"
        'JWT_ALG = "ML-DSA-65"\n'
        'KEM_SUITE = "X25519MLKEM768"\n'
        "digest = hashlib.sha3_256(b'ok').hexdigest()\n"
    )
    report = refactor_python_source(src, filename="clean.py", verify_exec=True)

    assert report["changes_count"] == 0
    assert report["changes"] == []
    assert report["unified_diff"] == ""
    assert report["syntax_valid"] is True
    assert report["sandbox_exec_ok"] is True
    assert report["refactored_source"] == src


def test_refactor_python_file_dry_run_and_in_place(tmp_path: Path) -> None:
    target = tmp_path / "service.py"
    original = 'import hashlib\nJWT_ALG = "RS256"\nh = hashlib.md5(b"x").hexdigest()\n'
    target.write_text(original, encoding="utf-8")

    dry = refactor_python_file(target, apply_in_place=False, verify_exec=True)
    assert dry["applied_in_place"] is False
    assert dry["changes_count"] == 2
    assert target.read_text(encoding="utf-8") == original

    applied = refactor_python_file(target, apply_in_place=True, verify_exec=True)
    assert applied["applied_in_place"] is True
    assert applied["sandbox_exec_ok"] is True
    written = target.read_text(encoding="utf-8")
    assert 'JWT_ALG = "ML-DSA-65"' in written
    assert 'hashlib.sha3_256(b"x")' in written


def test_run_ast_codemod_demo_end_to_end() -> None:
    report = run_ast_codemod_demo()

    assert report["syntax_valid"] is True
    assert report["sandbox_exec_ok"] is True
    assert report["sandbox_error"] is None
    assert report["changes_count"] == 7

    # Unified diff structure
    diff = report["unified_diff"]
    assert "--- a/legacy_payment_crypto.py" in diff
    assert "+++ b/legacy_payment_crypto.py" in diff
    assert "@@" in diff

    out = report["refactored_source"]
    # Verify AST parses cleanly
    ast.parse(out)

    # All legacy crypto calls/constants refactored
    assert "hashlib.md5(" not in out
    assert "hashlib.sha1(" not in out
    assert "hashlib.sha1)" not in out
    assert 'hmac.new(secret, body, "sha1")' not in out
    assert "ssl.PROTOCOL_TLSv1_2" not in out
    assert 'JWT_SIGNING_ALG = "ML-DSA-65"' in out
    assert 'KEM_KEY_EXCHANGE = "X25519MLKEM768"' in out
    assert "ssl.PROTOCOL_TLS_CLIENT" in out

    # Comment and unrelated doc note mentioning RSA-2048 MUST NOT be altered
    assert "# Compliance note: RSA-2048 keys are scheduled for deprecation in Q4 2027." in out
    assert 'MIGRATION_DOC_NOTE = "Audit reference: RSA-2048 and RS256 legacy inventory"' in out

    # Verify actual runtime behavior of the refactored demo module
    ns: dict = {}
    exec(compile(out, "demo.py", "exec"), ns, ns)  # noqa: S102
    assert ns["_FP"] == hashlib.sha3_256(b"cryptoshield-2027").hexdigest()
    assert ns["_CH"] == hashlib.sha3_256(b"cryptoshield-2027").hexdigest()
    expected_mac = hmac.new(b"secret-key", b"payload", hashlib.sha3_256).hexdigest()
    assert ns["_MAC"] == f"{expected_mac}:{expected_mac}"
