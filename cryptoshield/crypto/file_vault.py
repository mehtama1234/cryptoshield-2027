"""Chunked Streaming Hybrid PQC File Vault (X25519MLKEM1024 + ChaCha20-Poly1305 + FIPS 204 ML-DSA-44).

Protects large files/archives at NIST Level 5 (CNSA 2.0):
- Wraps per-file 256-bit DEK under Hybrid X25519 + FIPS 203 ML-KEM-1024
- Encrypts arbitrary-size payloads in authenticated chunks with unique counter nonces
  and AAD binding (file_id | chunk_index | is_final) to prevent chunk reordering or truncation
- Signs the header + SHA3-256 tag-chain root with FIPS 204 ML-DSA-44
"""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
import time
from dataclasses import dataclass
from typing import Any, Dict, List

from cryptoshield.crypto import aead, mldsa, mlkem1024, x25519


@dataclass(frozen=True)
class CNSA2FileKeyBundle:
    x25519_sk: bytes
    x25519_pk: bytes
    mlkem1024_ek: bytes
    mlkem1024_dk: bytes
    mldsa_pk: mldsa.MLDSA44PublicKey
    mldsa_sk: mldsa.MLDSA44SecretKey


def generate_cnsa2_file_bundle() -> CNSA2FileKeyBundle:
    x_sk, x_pk = x25519.generate_keypair()
    m_ek, m_dk = mlkem1024.keygen()
    d_pk, d_sk = mldsa.keygen()
    return CNSA2FileKeyBundle(x_sk, x_pk, m_ek, m_dk, d_pk, d_sk)


def _chunk_nonce(base_nonce: bytes, chunk_idx: int) -> bytes:
    idx_bytes = chunk_idx.to_bytes(12, "big")
    return bytes(a ^ b for a, b in zip(base_nonce, idx_bytes))


def encrypt_chunked_vault(
    data: bytes,
    bundle: CNSA2FileKeyBundle,
    filename: str = "dataset.bin",
    chunk_size: int = 16384,
) -> Dict[str, Any]:
    """Encrypt arbitrary bytes into a chunked CNSA 2.0 Hybrid PQC vault container."""
    t0 = time.perf_counter()
    file_id = secrets.token_hex(12)
    base_nonce = secrets.token_bytes(12)

    ss, eph_pk, ct_1024 = mlkem1024.hybrid_1024_encaps(bundle.x25519_pk, bundle.mlkem1024_ek)
    dek = aead.hkdf_sha256(ss, salt=base_nonce, info=b"CS27-CNSA2-FILE-DEK", length=32)

    chunks: List[Dict[str, Any]] = []
    tag_chain = hashlib.sha3_256()
    total_chunks = max(1, (len(data) + chunk_size - 1) // chunk_size)

    for idx in range(total_chunks):
        chunk_pt = data[idx * chunk_size : (idx + 1) * chunk_size]
        is_final = idx == total_chunks - 1
        aad = f"CS27-VF|{file_id}|{idx}|{int(is_final)}".encode("ascii")
        ct, tag = aead.aead_encrypt(dek, _chunk_nonce(base_nonce, idx), chunk_pt, aad=aad)
        tag_chain.update(tag)
        chunks.append(
            {
                "idx": idx,
                "is_final": is_final,
                "ct": base64.b64encode(ct).decode("ascii"),
                "tag": base64.b64encode(tag).decode("ascii"),
            }
        )

    header = {
        "format": "CS27-VaultFile-v1",
        "suite": "X25519MLKEM1024-ChaCha20Poly1305",
        "signature_alg": "ML-DSA-44",
        "file_id": file_id,
        "filename": filename,
        "chunk_size": chunk_size,
        "total_chunks": total_chunks,
        "base_nonce": base64.b64encode(base_nonce).decode("ascii"),
        "x25519_epk": base64.b64encode(eph_pk).decode("ascii"),
        "mlkem1024_ct": base64.b64encode(ct_1024).decode("ascii"),
        "tag_chain_sha3": tag_chain.hexdigest(),
    }
    header_bytes = json.dumps(header, sort_keys=True, separators=(",", ":")).encode("utf-8")
    manifest_sig = mldsa.sign(bundle.mldsa_sk, header_bytes)

    return {
        "header": header,
        "manifest_sig": manifest_sig,
        "chunks": chunks,
        "metrics": {
            "encrypt_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            "plaintext_bytes": len(data),
            "total_chunks": total_chunks,
        },
    }


def decrypt_chunked_vault(vault: Dict[str, Any], bundle: CNSA2FileKeyBundle) -> bytes:
    """Verify ML-DSA-44 manifest, decapsulate X25519MLKEM1024, and decrypt every chunk in order."""
    header = vault["header"]
    header_bytes = json.dumps(header, sort_keys=True, separators=(",", ":")).encode("utf-8")
    if not mldsa.verify(bundle.mldsa_pk, header_bytes, vault["manifest_sig"]):
        raise ValueError("MANIFEST_AUTH_FAILED: FIPS 204 ML-DSA-44 file manifest signature invalid")

    chunks = vault["chunks"]
    if len(chunks) != header["total_chunks"]:
        raise ValueError("TRUNCATION_DETECTED: Chunk count does not match signed manifest")

    base_nonce = base64.b64decode(header["base_nonce"])
    eph_pk = base64.b64decode(header["x25519_epk"])
    ct_1024 = base64.b64decode(header["mlkem1024_ct"])

    ss = mlkem1024.hybrid_1024_decaps(
        bundle.x25519_sk, bundle.x25519_pk, bundle.mlkem1024_dk, eph_pk, ct_1024
    )
    dek = aead.hkdf_sha256(ss, salt=base_nonce, info=b"CS27-CNSA2-FILE-DEK", length=32)

    out = bytearray()
    tag_chain = hashlib.sha3_256()
    file_id = header["file_id"]

    for expected_idx, ch in enumerate(chunks):
        is_final = expected_idx == header["total_chunks"] - 1
        aad = f"CS27-VF|{file_id}|{expected_idx}|{int(is_final)}".encode("ascii")
        ct = base64.b64decode(ch["ct"])
        tag = base64.b64decode(ch["tag"])
        pt = aead.aead_decrypt(dek, _chunk_nonce(base_nonce, expected_idx), ct, tag, aad=aad)
        tag_chain.update(tag)
        out.extend(pt)

    if tag_chain.hexdigest() != header["tag_chain_sha3"]:
        raise ValueError("TAG_CHAIN_MISMATCH: Chunk stream altered")
    return bytes(out)


def run_cnsa2_vault_lab(payload_kb: int = 48) -> Dict[str, Any]:
    """Run live CNSA 2.0 ML-KEM-1024 + Chunked File Vault + Reorder/Truncation Rejection Proof."""
    bundle = generate_cnsa2_file_bundle()
    raw = secrets.token_bytes(payload_kb * 1024)
    vault = encrypt_chunked_vault(raw, bundle, filename=f"cnsa2-backup-{payload_kb}kb.bin", chunk_size=16384)
    decrypted = decrypt_chunked_vault(vault, bundle)
    roundtrip_ok = decrypted == raw

    # Attack 1: Chunk reordering (swap chunk 0 and chunk 1)
    reordered = json.loads(json.dumps(vault))
    reordered["chunks"][0], reordered["chunks"][1] = reordered["chunks"][1], reordered["chunks"][0]
    try:
        decrypt_chunked_vault(reordered, bundle)
        reorder_blocked = False
    except ValueError:
        reorder_blocked = True

    # Attack 2: Chunk truncation (drop last chunk)
    truncated = json.loads(json.dumps(vault))
    truncated["chunks"] = truncated["chunks"][:-1]
    try:
        decrypt_chunked_vault(truncated, bundle)
        truncation_blocked = False
    except ValueError:
        truncation_blocked = True

    # Suite negotiation test
    neg_cnsa2 = mlkem1024.negotiate_cnsa2_suite(
        ["X25519-ChaCha20Poly1305", "X25519MLKEM768-ChaCha20Poly1305", "X25519MLKEM1024-ChaCha20Poly1305"],
        require_cnsa2_level5=True,
    )
    neg_downgrade = mlkem1024.negotiate_cnsa2_suite(
        ["X25519-ChaCha20Poly1305"], require_cnsa2_level5=False, allow_classical_fallback=False
    )

    return {
        "suite": vault["header"]["suite"],
        "signature_alg": vault["header"]["signature_alg"],
        "mlkem1024_sizes": {"ek_bytes": mlkem1024.EK_BYTES, "dk_bytes": mlkem1024.DK_BYTES, "ct_bytes": mlkem1024.CT_BYTES},
        "metrics": vault["metrics"],
        "roundtrip_ok": roundtrip_ok,
        "chunk_reorder_blocked": reorder_blocked,
        "chunk_truncation_blocked": truncation_blocked,
        "cnsa2_negotiation": neg_cnsa2,
        "classical_downgrade_rejected": not neg_downgrade["negotiated"],
    }
