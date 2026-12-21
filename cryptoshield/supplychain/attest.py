"""Hybrid PQC Software Supply Chain Attestation (in-toto / SLSA v1.0 + Hybrid PKI + Transparency Log).

Signs release artifacts or source trees with dual Ed25519 + WOTS+-Merkle-SHA256 signatures
chained to a 3-tier Hybrid Code-Signing PKI and recorded in a verifiable Merkle Transparency Log.
"""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import hmac
import json
import os
from pathlib import Path
from typing import Any, Dict, List

from cryptoshield.cbom.scanner import IGNORED_DIRS
from cryptoshield.crypto import pki, signatures


def _canonical_json(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def compute_artifact_digests(target_path: str | Path) -> Dict[str, Any]:
    """Compute deterministic SHA-256 and SHA3-256 digests of a file or directory manifest."""
    path = Path(target_path).resolve()
    if not path.exists():
        raise FileNotFoundError(f"Artifact path not found: {path}")

    if path.is_file():
        data = path.read_bytes()
        return {
            "name": path.name,
            "kind": "file",
            "file_count": 1,
            "total_bytes": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),
            "sha3_256": hashlib.sha3_256(data).hexdigest(),
        }

    h256 = hashlib.sha256()
    h3 = hashlib.sha3_256()
    file_count = 0
    total_bytes = 0
    for dirpath, dirnames, filenames in os.walk(path):
        dirnames[:] = sorted(d for d in dirnames if d not in IGNORED_DIRS and not d.startswith("."))
        for fname in sorted(filenames):
            if fname.endswith((".slsa.json", ".cdx.json", ".sarif.json", ".patch")):
                continue
            fpath = Path(dirpath) / fname
            rel = str(fpath.relative_to(path)).replace("\\", "/")
            try:
                raw = fpath.read_bytes()
            except OSError:
                continue
            file_count += 1
            total_bytes += len(raw)
            entry = f"{rel}:{len(raw)}:{hashlib.sha256(raw).hexdigest()}\n".encode("utf-8")
            h256.update(entry)
            h3.update(entry)

    return {
        "name": path.name,
        "kind": "directory-manifest",
        "file_count": file_count,
        "total_bytes": total_bytes,
        "sha256": h256.hexdigest(),
        "sha3_256": h3.hexdigest(),
    }


class MerkleTransparencyLog:
    """Append-only SHA-256 Merkle Transparency Log (Rekor-style) with verifiable inclusion proofs."""

    def __init__(self) -> None:
        self._leaves: List[bytes] = []

    @staticmethod
    def _hash_leaf(data: bytes) -> bytes:
        return hashlib.sha256(b"\x00" + data).digest()

    @staticmethod
    def _hash_node(left: bytes, right: bytes) -> bytes:
        return hashlib.sha256(b"\x01" + left + right).digest()

    def append(self, entry_bytes: bytes) -> Dict[str, Any]:
        leaf = self._hash_leaf(entry_bytes)
        idx = len(self._leaves)
        self._leaves.append(leaf)
        root, proof = self._compute_root_and_proof(idx)
        return {
            "log_index": idx,
            "tree_size": len(self._leaves),
            "leaf_hash": leaf.hex(),
            "merkle_root": root.hex(),
            "inclusion_proof": [
                {"position": pos, "hash": h.hex()} for pos, h in proof
            ],
        }

    def _compute_root_and_proof(self, target_idx: int) -> tuple[bytes, List[tuple[str, bytes]]]:
        level = list(self._leaves)
        idx = target_idx
        proof: List[tuple[str, bytes]] = []
        while len(level) > 1:
            if len(level) % 2 == 1:
                level.append(level[-1])  # Duplicate last node for odd levels
            sibling_idx = idx ^ 1
            pos = "left" if sibling_idx < idx else "right"
            proof.append((pos, level[sibling_idx]))
            level = [self._hash_node(level[i], level[i + 1]) for i in range(0, len(level), 2)]
            idx >>= 1
        return level[0], proof

    @classmethod
    def verify_inclusion(cls, entry_bytes: bytes, log_proof: Dict[str, Any]) -> bool:
        try:
            node = cls._hash_leaf(entry_bytes)
            if node.hex() != log_proof["leaf_hash"]:
                return False
            for step in log_proof["inclusion_proof"]:
                sib = bytes.fromhex(step["hash"])
                if step["position"] == "left":
                    node = cls._hash_node(sib, node)
                else:
                    node = cls._hash_node(node, sib)
            return hmac.compare_digest(node.hex(), log_proof["merkle_root"])
        except Exception:
            return False


def create_slsa_attestation(
    target_path: str | Path,
    builder_id: str = "https://ci.cryptoshield-2027.internal/builders/pqc-release-v1",
    release_version: str = "2027.1.0",
    tlog: MerkleTransparencyLog | None = None,
) -> Dict[str, Any]:
    """Build and dual-sign a SLSA v1.0 Provenance Bundle anchored to Hybrid PKI + Transparency Log."""
    digests = compute_artifact_digests(target_path)
    pki_bundle = pki.create_demo_pki_chain(leaf_dns="codesign.cryptoshield-2027.internal")
    log = tlog or MerkleTransparencyLog()

    statement = {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [
            {
                "name": digests["name"],
                "digest": {
                    "sha256": digests["sha256"],
                    "sha3_256": digests["sha3_256"],
                },
            }
        ],
        "predicateType": "https://slsa.dev/provenance/v1",
        "predicate": {
            "buildDefinition": {
                "buildType": "https://cryptoshield-2027.internal/pqc-build/v1",
                "externalParameters": {
                    "release_version": release_version,
                    "file_count": digests["file_count"],
                    "total_bytes": digests["total_bytes"],
                },
            },
            "runDetails": {
                "builder": {"id": builder_id},
                "metadata": {
                    "finishedOn": dt.datetime.now(dt.timezone.utc).isoformat(),
                    "ms_2027_pqc_compliant": True,
                },
            },
        },
    }

    payload_bytes = _canonical_json(statement)
    sig = signatures.hybrid_sign(pki_bundle["leaf"].keypair, payload_bytes)
    tlog_entry = log.append(payload_bytes + _canonical_json(sig))

    return {
        "format": "CS27-SLSA-HybridBundle-v1",
        "statement": statement,
        "signature": sig,
        "certificate_chain": [c.to_dict() for c in pki_bundle["chain"]],
        "trust_anchor_fingerprint": pki_bundle["root"].cert.fingerprint_sha256(),
        "transparency_log": tlog_entry,
    }


def verify_slsa_attestation(
    bundle: Dict[str, Any],
    target_path: str | Path | None = None,
    require_classical: bool = True,
    require_pqc: bool = True,
) -> Dict[str, Any]:
    """Verify full Hybrid PQC SLSA Provenance bundle: digests -> signature -> PKI -> transparency log."""
    statement = bundle["statement"]
    sig = bundle["signature"]
    chain = [pki.HybridCertificate.from_dict(c) for c in bundle["certificate_chain"]]
    tlog_proof = bundle["transparency_log"]

    # 1. Verify artifact digests on disk if path provided
    digest_ok = True
    if target_path is not None:
        actual = compute_artifact_digests(target_path)
        expected = statement["subject"][0]["digest"]
        digest_ok = (
            actual["sha256"] == expected["sha256"] and actual["sha3_256"] == expected["sha3_256"]
        )

    # 2. Verify 3-tier Hybrid PKI chain
    pki_res = pki.verify_certificate_chain(
        chain,
        trust_anchor_root=chain[-1],
        expected_dns="codesign.cryptoshield-2027.internal",
        require_classical=require_classical,
        require_pqc=require_pqc,
    )

    # 3. Verify Hybrid signature over SLSA statement
    leaf_pks = chain[0].tbs["subject_public_keys"]
    payload_bytes = _canonical_json(statement)
    sig_res = signatures.hybrid_verify(
        base64.b64decode(leaf_pks["ed25519_pk"]),
        base64.b64decode(leaf_pks["pqc_pub_seed"]),
        base64.b64decode(leaf_pks["pqc_merkle_root"]),
        payload_bytes,
        sig,
        require_classical=require_classical,
        require_pqc=require_pqc,
    )

    # 4. Verify Merkle Transparency Log inclusion proof
    tlog_ok = MerkleTransparencyLog.verify_inclusion(
        payload_bytes + _canonical_json(sig), tlog_proof
    )

    overall = bool(digest_ok and pki_res["valid"] and sig_res["valid"] and tlog_ok)
    return {
        "verified": overall,
        "artifact_digest_ok": digest_ok,
        "pki_chain_ok": pki_res["valid"],
        "hybrid_signature_ok": sig_res["valid"],
        "ed25519_valid": sig_res["ed25519_valid"],
        "pqc_valid": sig_res["pqc_valid"],
        "transparency_log_ok": tlog_ok,
        "policy": {"require_classical": require_classical, "require_pqc": require_pqc},
    }
