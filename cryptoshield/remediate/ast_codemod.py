"""True Python AST Structural PQC Codemod & Sandbox Verifier (Milestone 14).

Uses Python's standard library ``ast`` (``ast.parse``, ``ast.NodeTransformer``,
``ast.unparse``) — never regex — to structurally analyze and refactor legacy
cryptographic constructs into 2027 PQC-ready equivalents while preserving
comments, formatting, and unrelated string literals verbatim.
"""

from __future__ import annotations

import ast
import difflib
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple


CRYPTO_VAR_KEYWORDS: Tuple[str, ...] = (
    "ALG",
    "SUITE",
    "CIPHER",
    "KEY",
    "JWT",
    "SIGN",
    "KEM",
)

LEGACY_HASH_FUNCS: Tuple[str, ...] = ("md5", "sha1")

LEGACY_SSL_PROTOCOLS: Tuple[str, ...] = (
    "PROTOCOL_TLSv1",
    "PROTOCOL_TLSv1_1",
    "PROTOCOL_TLSv1_2",
)

LEGACY_CRYPTO_CONSTANTS: Dict[str, Tuple[str, str]] = {
    "RS256": ("ML-DSA-65", "AST-JWT-PQC-SIGN"),
    "ES256": ("ML-DSA-65", "AST-JWT-PQC-SIGN"),
    "RSA-2048": ("X25519MLKEM768", "AST-KEM-PQC-HYBRID"),
    "RSA-4096": ("X25519MLKEM768", "AST-KEM-PQC-HYBRID"),
}


@dataclass(frozen=True)
class AstChange:
    """Structured record of a single AST-level cryptographic transformation."""

    line: int
    transform: str
    before: str
    after: str


@dataclass(frozen=True)
class _SpanReplacement:
    """Exact source span replacement derived from an AST node transformation."""

    lineno: int
    col_offset: int
    end_lineno: int
    end_col_offset: int
    replacement: str
    preserve_string_quote: bool = False


def _is_crypto_var_name(name: str) -> bool:
    upper = name.upper()
    return any(keyword in upper for keyword in CRYPTO_VAR_KEYWORDS)


def _target_has_crypto_name(target: ast.AST) -> bool:
    if isinstance(target, ast.Name):
        return _is_crypto_var_name(target.id)
    if isinstance(target, ast.Attribute):
        return _is_crypto_var_name(target.attr)
    if isinstance(target, ast.Subscript):
        if isinstance(target.slice, ast.Constant) and isinstance(target.slice.value, str):
            if _is_crypto_var_name(target.slice.value):
                return True
        return _target_has_crypto_name(target.value)
    if isinstance(target, (ast.Tuple, ast.List)):
        return any(_target_has_crypto_name(elt) for elt in target.elts)
    return False


def _is_hashlib_attr(node: ast.AST, attrs: Sequence[str]) -> bool:
    return (
        isinstance(node, ast.Attribute)
        and isinstance(node.value, ast.Name)
        and node.value.id == "hashlib"
        and node.attr in attrs
    )


def _is_legacy_hmac_digestmod(node: ast.AST) -> bool:
    if _is_hashlib_attr(node, LEGACY_HASH_FUNCS):
        return True
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        normalized = node.value.strip().lower().replace("-", "")
        return normalized in LEGACY_HASH_FUNCS
    return False


def _make_attr_node(module_name: str, attr_name: str, template: ast.AST) -> ast.Attribute:
    new_node = ast.Attribute(
        value=ast.Name(id=module_name, ctx=ast.Load()),
        attr=attr_name,
        ctx=ast.Load(),
    )
    return ast.copy_location(new_node, template)


class PQCAstTransformer(ast.NodeTransformer):
    """AST NodeTransformer that upgrades legacy Python crypto calls and constants."""

    def __init__(self) -> None:
        super().__init__()
        self.changes: List[AstChange] = []
        self.replacements: List[_SpanReplacement] = []
        self.needs_hashlib_import: bool = False

    def _record_node_replacement(
        self,
        old_node: ast.AST,
        new_node: ast.AST,
        transform: str,
        *,
        preserve_string_quote: bool = False,
    ) -> None:
        before_code = ast.unparse(old_node)
        after_code = ast.unparse(new_node)
        line = getattr(old_node, "lineno", 1)
        self.changes.append(
            AstChange(
                line=line,
                transform=transform,
                before=before_code,
                after=after_code,
            )
        )
        if (
            old_node.lineno is not None
            and old_node.col_offset is not None
            and old_node.end_lineno is not None
            and old_node.end_col_offset is not None
        ):
            self.replacements.append(
                _SpanReplacement(
                    lineno=old_node.lineno,
                    col_offset=old_node.col_offset,
                    end_lineno=old_node.end_lineno,
                    end_col_offset=old_node.end_col_offset,
                    replacement=after_code,
                    preserve_string_quote=preserve_string_quote,
                )
            )

    def _rewrite_crypto_constant_expr(self, expr: ast.AST) -> ast.AST:
        """Rewrite legacy JWT/KEM string literals inside crypto-assigned values."""
        if isinstance(expr, ast.Constant) and isinstance(expr.value, str):
            mapping = LEGACY_CRYPTO_CONSTANTS.get(expr.value)
            if mapping is not None:
                replacement_val, transform_id = mapping
                new_const = ast.copy_location(ast.Constant(value=replacement_val), expr)
                self._record_node_replacement(
                    expr,
                    new_const,
                    transform_id,
                    preserve_string_quote=True,
                )
                return new_const
        elif isinstance(expr, (ast.List, ast.Tuple, ast.Set)):
            expr.elts = [self._rewrite_crypto_constant_expr(elt) for elt in expr.elts]
        elif isinstance(expr, ast.Dict):
            expr.values = [
                self._rewrite_crypto_constant_expr(val) if val is not None else val
                for val in expr.values
            ]
        return expr

    def visit_Assign(self, node: ast.Assign) -> ast.AST:
        if any(_target_has_crypto_name(t) for t in node.targets):
            node.value = self._rewrite_crypto_constant_expr(node.value)
        elif isinstance(node.value, ast.Dict):
            self._rewrite_crypto_dict_entries(node.value)
        self.generic_visit(node)
        return node

    def visit_AnnAssign(self, node: ast.AnnAssign) -> ast.AST:
        if node.value is not None:
            if _target_has_crypto_name(node.target):
                node.value = self._rewrite_crypto_constant_expr(node.value)
            elif isinstance(node.value, ast.Dict):
                self._rewrite_crypto_dict_entries(node.value)
        self.generic_visit(node)
        return node

    def _rewrite_crypto_dict_entries(self, dict_node: ast.Dict) -> None:
        for idx, (k, v) in enumerate(zip(dict_node.keys, dict_node.values)):
            if (
                isinstance(k, ast.Constant)
                and isinstance(k.value, str)
                and _is_crypto_var_name(k.value)
                and v is not None
            ):
                dict_node.values[idx] = self._rewrite_crypto_constant_expr(v)

    def visit_Call(self, node: ast.Call) -> ast.AST:
        # Rule 1: hashlib.md5(...) / hashlib.sha1(...) -> hashlib.sha3_256(...)
        if _is_hashlib_attr(node.func, LEGACY_HASH_FUNCS):
            old_func = node.func
            new_func = _make_attr_node("hashlib", "sha3_256", old_func)
            self._record_node_replacement(old_func, new_func, "AST-HASH-SHA3-256")
            node.func = new_func

        # Rule 2: hmac.new(k, m, hashlib.sha1 | "sha1" | hashlib.md5 | "md5") -> hashlib.sha3_256
        elif (
            isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id == "hmac"
            and node.func.attr == "new"
        ):
            if len(node.args) >= 3 and _is_legacy_hmac_digestmod(node.args[2]):
                old_arg = node.args[2]
                new_arg = _make_attr_node("hashlib", "sha3_256", old_arg)
                self._record_node_replacement(old_arg, new_arg, "AST-HMAC-SHA3-256")
                node.args[2] = new_arg
                self.needs_hashlib_import = True

            for kw in node.keywords:
                if kw.arg == "digestmod" and _is_legacy_hmac_digestmod(kw.value):
                    old_kw_val = kw.value
                    new_kw_val = _make_attr_node("hashlib", "sha3_256", old_kw_val)
                    self._record_node_replacement(old_kw_val, new_kw_val, "AST-HMAC-SHA3-256")
                    kw.value = new_kw_val
                    self.needs_hashlib_import = True

        self.generic_visit(node)
        return node

    def visit_Attribute(self, node: ast.Attribute) -> ast.AST:
        # Rule 3: ssl.PROTOCOL_TLSv1 / TLSv1_1 / TLSv1_2 -> ssl.PROTOCOL_TLS_CLIENT
        if (
            isinstance(node.value, ast.Name)
            and node.value.id == "ssl"
            and node.attr in LEGACY_SSL_PROTOCOLS
        ):
            new_node = _make_attr_node("ssl", "PROTOCOL_TLS_CLIENT", node)
            self._record_node_replacement(node, new_node, "AST-SSL-TLS-CLIENT")
            return new_node

        self.generic_visit(node)
        return node


def _has_hashlib_import(tree: ast.Module) -> bool:
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == "hashlib" and alias.asname is None:
                    return True
    return False


def _line_col_to_char_index(
    lines: List[str],
    line_starts: List[int],
    lineno: int,
    col_offset: int,
) -> int:
    line_text = lines[lineno - 1]
    line_bytes = line_text.encode("utf-8")
    char_col = len(line_bytes[:col_offset].decode("utf-8"))
    return line_starts[lineno - 1] + char_col


def _apply_span_replacements(
    source: str,
    replacements: Sequence[_SpanReplacement],
) -> str:
    """Splice AST-derived replacements into source without disturbing comments."""
    if not replacements:
        return source

    lines = source.splitlines(keepends=True)
    line_starts: List[int] = []
    offset = 0
    for line in lines:
        line_starts.append(offset)
        offset += len(line)

    indexed: List[Tuple[int, int, _SpanReplacement]] = []
    for rep in replacements:
        start_idx = _line_col_to_char_index(lines, line_starts, rep.lineno, rep.col_offset)
        end_idx = _line_col_to_char_index(lines, line_starts, rep.end_lineno, rep.end_col_offset)
        indexed.append((start_idx, end_idx, rep))

    # Apply right-to-left so earlier indices stay valid.
    indexed.sort(key=lambda item: (item[0], item[1]), reverse=True)

    result = source
    last_start = len(source) + 1
    for start_idx, end_idx, rep in indexed:
        if end_idx > last_start:
            # Skip any nested/overlapping span safely.
            continue
        replacement_text = rep.replacement
        if rep.preserve_string_quote and start_idx < end_idx:
            original_slice = source[start_idx:end_idx]
            if (
                len(original_slice) >= 2
                and original_slice[0] == '"'
                and original_slice[-1] == '"'
                and len(replacement_text) >= 2
                and replacement_text[0] == "'"
                and replacement_text[-1] == "'"
            ):
                inner = replacement_text[1:-1].replace('"', '\\"')
                replacement_text = f'"{inner}"'
        result = result[:start_idx] + replacement_text + result[end_idx:]
        last_start = start_idx

    return result


def _insert_hashlib_import(source: str, tree: ast.Module) -> str:
    """Insert ``import hashlib`` cleanly when HMAC rewrite introduces hashlib."""
    lines = source.splitlines(keepends=True)
    insert_line = 0
    for stmt in tree.body:
        if (
            isinstance(stmt, ast.Expr)
            and isinstance(stmt.value, ast.Constant)
            and isinstance(stmt.value.value, str)
            and insert_line == 0
        ):
            insert_line = stmt.end_lineno or stmt.lineno
            continue
        if isinstance(stmt, ast.ImportFrom) and stmt.module == "__future__":
            insert_line = stmt.end_lineno or stmt.lineno
            continue
        if isinstance(stmt, (ast.Import, ast.ImportFrom)):
            insert_line = stmt.end_lineno or stmt.lineno
            continue
        break

    lines.insert(insert_line, "import hashlib\n")
    return "".join(lines)


def refactor_python_source(
    source: str,
    *,
    filename: str = "module.py",
    verify_exec: bool = True,
) -> Dict[str, Any]:
    """Structurally refactor Python source code via AST and verify syntax + execution.

    Returns a structured report containing:
    - ``changes``: list of ``{line, transform, before, after}``
    - ``unified_diff``: ``difflib.unified_diff`` string
    - ``syntax_valid``: bool verified via ``ast.parse(refactored_source)``
    - ``sandbox_exec_ok``: bool (or ``None`` if ``verify_exec=False``)
    """
    tree = ast.parse(source, filename=filename)
    already_has_hashlib = _has_hashlib_import(tree)

    transformer = PQCAstTransformer()
    transformed_tree = transformer.visit(tree)
    ast.fix_missing_locations(transformed_tree)

    # Validate that the transformed AST itself unparses cleanly.
    _ = ast.unparse(transformed_tree)

    refactored_source = _apply_span_replacements(source, transformer.replacements)

    if transformer.needs_hashlib_import and not already_has_hashlib:
        refactored_source = _insert_hashlib_import(refactored_source, tree)
        transformer.changes.append(
            AstChange(
                line=1,
                transform="AST-IMPORT-HASHLIB",
                before="",
                after="import hashlib",
            )
        )

    # Verify syntax via ast.parse
    syntax_valid = True
    syntax_error: Optional[str] = None
    try:
        ast.parse(refactored_source, filename=filename)
    except SyntaxError as exc:
        syntax_valid = False
        syntax_error = f"{exc.__class__.__name__}: {exc}"

    # Build real unified diff
    unified_diff = "".join(
        difflib.unified_diff(
            source.splitlines(keepends=True),
            refactored_source.splitlines(keepends=True),
            fromfile=f"a/{filename}",
            tofile=f"b/{filename}",
        )
    )

    # Sandbox execution verification in isolated dict namespace
    sandbox_exec_ok: Optional[bool] = None
    sandbox_error: Optional[str] = None
    if verify_exec:
        if not syntax_valid:
            sandbox_exec_ok = False
            sandbox_error = syntax_error
        else:
            namespace: Dict[str, Any] = {"__name__": "__cryptoshield_sandbox__"}
            try:
                compiled = compile(refactored_source, filename, "exec")
                exec(compiled, namespace, namespace)  # noqa: S102
                sandbox_exec_ok = True
            except Exception as exc:  # noqa: BLE001
                sandbox_exec_ok = False
                sandbox_error = f"{exc.__class__.__name__}: {exc}"

    ordered_changes = sorted(transformer.changes, key=lambda c: c.line)

    return {
        "filename": filename,
        "original_source": source,
        "refactored_source": refactored_source,
        "changes_count": len(ordered_changes),
        "changes": [asdict(c) for c in ordered_changes],
        "unified_diff": unified_diff,
        "syntax_valid": syntax_valid,
        "syntax_error": syntax_error,
        "verify_exec": verify_exec,
        "sandbox_exec_ok": sandbox_exec_ok,
        "sandbox_error": sandbox_error,
    }


def refactor_python_file(
    file_path: str | Path,
    *,
    apply_in_place: bool = False,
    verify_exec: bool = True,
) -> Dict[str, Any]:
    """Refactor a Python file on disk using the structural AST codemod."""
    path = Path(file_path).resolve()
    source = path.read_text(encoding="utf-8")
    report = refactor_python_source(source, filename=path.name, verify_exec=verify_exec)
    report["file_path"] = str(path)
    report["applied_in_place"] = False
    if apply_in_place and report["syntax_valid"] and report["changes_count"] > 0:
        path.write_text(report["refactored_source"], encoding="utf-8")
        report["applied_in_place"] = True
    return report


DEMO_LEGACY_MODULE = '''"""Legacy payment gateway crypto helpers (pre-2027 PQC migration)."""

import hashlib
import hmac
import ssl

# Compliance note: RSA-2048 keys are scheduled for deprecation in Q4 2027.
MIGRATION_DOC_NOTE = "Audit reference: RSA-2048 and RS256 legacy inventory"

JWT_SIGNING_ALG = "RS256"
KEM_KEY_EXCHANGE = "RSA-2048"


def legacy_fingerprint(payload: bytes) -> str:
    return hashlib.md5(payload).hexdigest()


def legacy_commit_hash(payload: bytes) -> str:
    return hashlib.sha1(payload).hexdigest()


def sign_webhook(secret: bytes, body: bytes) -> str:
    mac_a = hmac.new(secret, body, hashlib.sha1).hexdigest()
    mac_b = hmac.new(secret, body, "sha1").hexdigest()
    return f"{mac_a}:{mac_b}"


def build_tls_context() -> ssl.SSLContext:
    return ssl.SSLContext(ssl.PROTOCOL_TLSv1_2)


# Exercise refactored functions during sandbox verification
_FP = legacy_fingerprint(b"cryptoshield-2027")
_CH = legacy_commit_hash(b"cryptoshield-2027")
_MAC = sign_webhook(b"secret-key", b"payload")
_CTX = build_tls_context()
'''


def run_ast_codemod_demo() -> Dict[str, Any]:
    """Run the AST structural PQC codemod against a realistic legacy Python module."""
    return refactor_python_source(
        DEMO_LEGACY_MODULE,
        filename="legacy_payment_crypto.py",
        verify_exec=True,
    )
