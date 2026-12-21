"""Multi-Language Enterprise PQC Codemod Engine (Go, Java JCE, TypeScript/Node.js, Python AST, Nginx).

Refactors classical/broken cryptographic APIs across heterogeneous polyglot enterprise repos
into NIST FIPS 203/204/205 & TLS 1.3 Hybrid PQC equivalents, emitting unified diffs and
Before/After CBOM readiness verification.
"""

from __future__ import annotations

import difflib
import re
from dataclasses import asdict, dataclass
from typing import Any, Dict, List, Pattern, Tuple

from cryptoshield.remediate import ast_codemod


@dataclass(frozen=True)
class LangTransform:
    language: str
    transform_id: str
    pattern: Pattern[str]
    replacement: str
    description: str


LANG_TRANSFORMS: Tuple[LangTransform, ...] = (
    # --- Go (crypto/tls, crypto/sha1, crypto/md5, crypto/rsa) ---
    LangTransform(
        language="go",
        transform_id="GO-TLS13-HYBRID",
        pattern=re.compile(r"MinVersion:\s*tls\.VersionTLS1[012]"),
        replacement="MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519}",
        description="Upgrade Go tls.Config from TLS 1.0/1.1/1.2 to TLS 1.3 with X25519MLKEM768",
    ),
    LangTransform(
        language="go",
        transform_id="GO-HASH-SHA3",
        pattern=re.compile(r"\b(sha1|md5)\.Sum\("),
        replacement="sha3.Sum256(",
        description="Migrate Go sha1.Sum / md5.Sum to sha3.Sum256",
    ),
    LangTransform(
        language="go",
        transform_id="GO-RSA-TO-MLKEM",
        pattern=re.compile(r"rsa\.GenerateKey\([^)]*\)"),
        replacement="mlkem.GenerateKey768()",
        description="Replace Go rsa.GenerateKey with stdlib Go 1.24+ crypto/mlkem.GenerateKey768",
    ),
    # --- Java (JCE / JSSE) ---
    LangTransform(
        language="java",
        transform_id="JAVA-HASH-SHA3",
        pattern=re.compile(r'MessageDigest\.getInstance\(\s*"(SHA-1|SHA1|MD5)"\s*\)'),
        replacement='MessageDigest.getInstance("SHA3-256")',
        description="Migrate Java MessageDigest SHA-1/MD5 to SHA3-256",
    ),
    LangTransform(
        language="java",
        transform_id="JAVA-CIPHER-GCM",
        pattern=re.compile(r'Cipher\.getInstance\(\s*"AES/ECB/PKCS5Padding"\s*\)'),
        replacement='Cipher.getInstance("AES/GCM/NoPadding")',
        description="Replace broken Java AES/ECB with AES/GCM/NoPadding",
    ),
    LangTransform(
        language="java",
        transform_id="JAVA-TLS13",
        pattern=re.compile(r'SSLContext\.getInstance\(\s*"TLSv1\.[012]"\s*\)'),
        replacement='SSLContext.getInstance("TLSv1.3")',
        description="Upgrade Java SSLContext from TLSv1.2 to TLSv1.3",
    ),
    LangTransform(
        language="java",
        transform_id="JAVA-KEYGEN-MLDSA",
        pattern=re.compile(r'KeyPairGenerator\.getInstance\(\s*"RSA"\s*\)'),
        replacement='KeyPairGenerator.getInstance("ML-DSA-65")',
        description="Migrate Java KeyPairGenerator RSA to JEP 497 ML-DSA-65",
    ),
    # --- TypeScript / Node.js ---
    LangTransform(
        language="node",
        transform_id="NODE-HASH-SHA3",
        pattern=re.compile(r"""crypto\.createHash\(\s*['"](md5|sha1)['"]\s*\)"""),
        replacement="crypto.createHash('sha3-256')",
        description="Migrate Node.js crypto.createHash md5/sha1 to sha3-256",
    ),
    LangTransform(
        language="node",
        transform_id="NODE-TLS13-HYBRID",
        pattern=re.compile(r"""minVersion:\s*['"]TLSv1\.[012]['"]"""),
        replacement="minVersion: 'TLSv1.3', ecdhCurve: 'X25519MLKEM768:X25519'",
        description="Upgrade Node.js TLS minVersion to TLSv1.3 with X25519MLKEM768",
    ),
    LangTransform(
        language="node",
        transform_id="NODE-JWT-MLDSA",
        pattern=re.compile(r"""algorithm:\s*['"](RS256|ES256)['"]"""),
        replacement="algorithm: 'ML-DSA-65'",
        description="Upgrade Node.js JWT signing algorithm RS256/ES256 to ML-DSA-65",
    ),
)

EXT_TO_LANG = {
    ".go": "go",
    ".java": "java",
    ".ts": "node",
    ".tsx": "node",
    ".js": "node",
    ".mjs": "node",
    ".py": "python",
}


def refactor_polyglot_source(source: str, filename: str) -> Dict[str, Any]:
    """Refactor a source file based on its language extension (Python uses AST; Go/Java/Node use language rules)."""
    ext = "." + filename.rsplit(".", 1)[-1].lower() if "." in filename else ""
    lang = EXT_TO_LANG.get(ext, "unknown")

    if lang == "python":
        res = ast_codemod.refactor_python_source(source, filename=filename, verify_exec=False)
        return {
            "filename": filename,
            "language": "python",
            "engine": "python-ast",
            "changes_count": res["changes_count"],
            "transforms": [c["transform"] for c in res["changes"]],
            "unified_diff": res["unified_diff"],
            "refactored_source": res["refactored_source"],
        }

    updated = source
    applied: List[str] = []
    for tr in LANG_TRANSFORMS:
        if tr.language != lang:
            continue
        new_src, count = tr.pattern.subn(tr.replacement, updated)
        if count > 0:
            updated = new_src
            applied.append(f"{tr.transform_id} ({count}x)")

    diff = (
        "".join(
            difflib.unified_diff(
                source.splitlines(keepends=True),
                updated.splitlines(keepends=True),
                fromfile=f"a/{filename}",
                tofile=f"b/{filename}",
            )
        )
        if updated != source
        else ""
    )
    return {
        "filename": filename,
        "language": lang,
        "engine": f"{lang}-codemod",
        "changes_count": len(applied),
        "transforms": applied,
        "unified_diff": diff,
        "refactored_source": updated,
    }


def run_multilang_codemod_demo() -> Dict[str, Any]:
    """Demonstrate automated 2027 PQC refactoring across Go, Java, TypeScript/Node.js, and Python."""
    samples = {
        "payments/tls_client.go": (
            "package payments\n\n"
            "func newTLS() *tls.Config {\n"
            "    key, _ := rsa.GenerateKey(rand.Reader, 2048)\n"
            "    _ = sha1.Sum([]byte(\"tx\"))\n"
            "    return &tls.Config{MinVersion: tls.VersionTLS12}\n"
            "}\n"
        ),
        "ledger/CryptoUtil.java": (
            "public class CryptoUtil {\n"
            "    void init() throws Exception {\n"
            "        MessageDigest md = MessageDigest.getInstance(\"SHA-1\");\n"
            "        Cipher c = Cipher.getInstance(\"AES/ECB/PKCS5Padding\");\n"
            "        SSLContext ctx = SSLContext.getInstance(\"TLSv1.2\");\n"
            "        KeyPairGenerator kpg = KeyPairGenerator.getInstance(\"RSA\");\n"
            "    }\n"
            "}\n"
        ),
        "gateway/auth.ts": (
            "import crypto from 'crypto';\n"
            "const digest = crypto.createHash('md5').update('tok').digest('hex');\n"
            "const tlsOpts = { minVersion: 'TLSv1.2' };\n"
            "const jwtOpts = { algorithm: 'RS256' };\n"
        ),
        "worker/sign.py": (
            "import hashlib, ssl\n"
            "JWT_ALG = 'RS256'\n"
            "def f(b): return hashlib.sha1(b).hexdigest()\n"
            "def t(): return ssl.SSLContext(ssl.PROTOCOL_TLSv1_2)\n"
        ),
    }

    results = [refactor_polyglot_source(src, fname) for fname, src in samples.items()]
    return {
        "languages_covered": ["go", "java", "node", "python"],
        "files_refactored": sum(1 for r in results if r["changes_count"] > 0),
        "total_transforms": sum(r["changes_count"] for r in results),
        "files": [
            {
                "filename": r["filename"],
                "language": r["language"],
                "engine": r["engine"],
                "changes_count": r["changes_count"],
                "transforms": r["transforms"],
                "unified_diff": r["unified_diff"],
            }
            for r in results
        ],
    }
