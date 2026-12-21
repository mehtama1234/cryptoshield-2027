"""Hybrid Post-Quantum KEM (X25519 + FIPS 203 ML-KEM-768) & Crypto-Agile Envelopes."""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
import time
from dataclasses import dataclass
from typing import Any, Dict, Tuple

from . import aead, mlkem, x25519

SUITE_CLASSICAL = "X25519-ChaCha20Poly1305"
SUITE_HYBRID_2027 = "X25519MLKEM768-ChaCha20Poly1305"
SUITE_PQC_STRICT = "MLKEM768-ChaCha20Poly1305"

VALID_SUITES = (SUITE_CLASSICAL, SUITE_HYBRID_2027, SUITE_PQC_STRICT)
HYBRID_LABEL = b"CryptoShield2027-X25519MLKEM768-v1"


@dataclass(frozen=True)
class AgileKeyBundle:
    """Crypto-agile keypair bundle containing both classical X25519 and FIPS 203 ML-KEM-768 keys."""

    key_id: str
    x25519_sk: bytes
    x25519_pk: bytes
    mlkem_ek: bytes
    mlkem_dk: bytes

    def public_bundle(self) -> Dict[str, str]:
        return {
            "key_id": self.key_id,
            "x25519_pk": base64.b64encode(self.x25519_pk).decode("ascii"),
            "mlkem768_ek": base64.b64encode(self.mlkem_ek).decode("ascii"),
        }


def generate_agile_bundle(key_id: str | None = None) -> AgileKeyBundle:
    """Generate a combined X25519 + ML-KEM-768 keypair bundle."""
    x_sk, x_pk = x25519.generate_keypair()
    m_ek, m_dk = mlkem.keygen()
    kid = key_id or f"cs27-{hashlib.sha256(x_pk + m_ek).hexdigest()[:12]}"
    return AgileKeyBundle(
        key_id=kid,
        x25519_sk=x_sk,
        x25519_pk=x_pk,
        mlkem_ek=m_ek,
        mlkem_dk=m_dk,
    )


def hybrid_combiner(
    ss_mlkem: bytes,
    ss_x25519: bytes,
    ct_x25519: bytes,
    pk_x25519: bytes,
) -> bytes:
    """X-Wing / IETF hybrid KEM combiner binding both shared secrets & classical transcript.

    Security guarantee: Even if an adversary with a frontier AI or quantum computer
    completely recovers ss_x25519 (or conversely breaks ML-KEM to recover ss_mlkem),
    the combined 32-byte key remains indistinguishable from random as long as at
    least one component KEM remains unbroken.
    """
    ikm = ss_mlkem + ss_x25519 + ct_x25519 + pk_x25519
    return hashlib.sha3_256(HYBRID_LABEL + ikm).digest()


def kem_encapsulate(
    suite: str,
    recipient_x25519_pk: bytes,
    recipient_mlkem_ek: bytes,
) -> Tuple[bytes, Dict[str, Any], Dict[str, bytes]]:
    """Encapsulate a 32-byte shared secret under the requested crypto-agile suite.

    Returns (shared_secret, kem_header_dict, raw_components_dict).
    """
    if suite not in VALID_SUITES:
        raise ValueError(f"Unsupported suite: {suite}")

    if suite == SUITE_CLASSICAL:
        eph_sk, eph_pk = x25519.generate_keypair()
        ss_x = x25519.derive_shared_secret(eph_sk, recipient_x25519_pk)
        ss = aead.hkdf_sha256(ss_x, salt=eph_pk, info=b"CS27-X25519-ONLY", length=32)
        header = {"x25519_epk": base64.b64encode(eph_pk).decode("ascii")}
        return ss, header, {"ss_x25519": ss_x, "eph_pk": eph_pk}

    if suite == SUITE_PQC_STRICT:
        ss_m, ct_m = mlkem.encaps(recipient_mlkem_ek)
        ss = aead.hkdf_sha256(ss_m, salt=ct_m[:32], info=b"CS27-MLKEM768-ONLY", length=32)
        header = {"mlkem768_ct": base64.b64encode(ct_m).decode("ascii")}
        return ss, header, {"ss_mlkem": ss_m, "ct_mlkem": ct_m}

    # SUITE_HYBRID_2027
    eph_sk, eph_pk = x25519.generate_keypair()
    ss_x = x25519.derive_shared_secret(eph_sk, recipient_x25519_pk)
    ss_m, ct_m = mlkem.encaps(recipient_mlkem_ek)
    ss = hybrid_combiner(ss_m, ss_x, eph_pk, recipient_x25519_pk)
    header = {
        "x25519_epk": base64.b64encode(eph_pk).decode("ascii"),
        "mlkem768_ct": base64.b64encode(ct_m).decode("ascii"),
    }
    return ss, header, {"ss_x25519": ss_x, "ss_mlkem": ss_m, "eph_pk": eph_pk, "ct_mlkem": ct_m}


def kem_decapsulate(suite: str, bundle: AgileKeyBundle, kem_header: Dict[str, Any]) -> bytes:
    """Decapsulate a 32-byte shared secret from a versioned envelope KEM header."""
    if suite == SUITE_CLASSICAL:
        eph_pk = base64.b64decode(kem_header["x25519_epk"])
        ss_x = x25519.derive_shared_secret(bundle.x25519_sk, eph_pk)
        return aead.hkdf_sha256(ss_x, salt=eph_pk, info=b"CS27-X25519-ONLY", length=32)

    if suite == SUITE_PQC_STRICT:
        ct_m = base64.b64decode(kem_header["mlkem768_ct"])
        ss_m = mlkem.decaps(bundle.mlkem_dk, ct_m)
        return aead.hkdf_sha256(ss_m, salt=ct_m[:32], info=b"CS27-MLKEM768-ONLY", length=32)

    if suite == SUITE_HYBRID_2027:
        eph_pk = base64.b64decode(kem_header["x25519_epk"])
        ct_m = base64.b64decode(kem_header["mlkem768_ct"])
        ss_x = x25519.derive_shared_secret(bundle.x25519_sk, eph_pk)
        ss_m = mlkem.decaps(bundle.mlkem_dk, ct_m)
        return hybrid_combiner(ss_m, ss_x, eph_pk, bundle.x25519_pk)

    raise ValueError(f"Unsupported suite: {suite}")


def seal_envelope(
    plaintext: bytes,
    bundle: AgileKeyBundle,
    suite: str = SUITE_HYBRID_2027,
    aad_context: str = "",
) -> Dict[str, Any]:
    """Encrypt plaintext into a crypto-agile CS27-v1 JSON envelope."""
    t0 = time.perf_counter()
    ss, kem_header, _ = kem_encapsulate(suite, bundle.x25519_pk, bundle.mlkem_ek)
    nonce = secrets.token_bytes(12)
    aead_key = aead.hkdf_sha256(ss, salt=nonce, info=f"CS27-AEAD-{suite}".encode("ascii"), length=32)
    aad = f"CS27-v1|{suite}|{bundle.key_id}|{aad_context}".encode("utf-8")
    ct, tag = aead.aead_encrypt(aead_key, nonce, plaintext, aad=aad)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0

    return {
        "format": "CS27-v1",
        "suite": suite,
        "key_id": bundle.key_id,
        "aad_context": aad_context,
        "kem": kem_header,
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "ciphertext": base64.b64encode(ct).decode("ascii"),
        "tag": base64.b64encode(tag).decode("ascii"),
        "metrics": {
            "seal_ms": round(elapsed_ms, 2),
            "plaintext_bytes": len(plaintext),
            "envelope_bytes": len(json.dumps(kem_header)) + len(ct) + len(tag) + len(nonce),
        },
    }


def open_envelope(envelope: Dict[str, Any], bundle: AgileKeyBundle) -> bytes:
    """Decrypt and authenticate a CS27-v1 envelope."""
    if envelope.get("format") != "CS27-v1":
        raise ValueError("Unknown envelope format")
    suite = envelope["suite"]
    ss = kem_decapsulate(suite, bundle, envelope["kem"])
    nonce = base64.b64decode(envelope["nonce"])
    ct = base64.b64decode(envelope["ciphertext"])
    tag = base64.b64decode(envelope["tag"])
    aad_context = envelope.get("aad_context", "")
    aead_key = aead.hkdf_sha256(ss, salt=nonce, info=f"CS27-AEAD-{suite}".encode("ascii"), length=32)
    aad = f"CS27-v1|{suite}|{envelope['key_id']}|{aad_context}".encode("utf-8")
    return aead.aead_decrypt(aead_key, nonce, ct, tag, aad=aad)


def rewrap_envelope(
    envelope: Dict[str, Any],
    old_bundle: AgileKeyBundle,
    new_bundle: AgileKeyBundle,
    target_suite: str = SUITE_HYBRID_2027,
) -> Dict[str, Any]:
    """Zero-data-loss crypto-agile migration: re-wrap an existing envelope to a stronger suite."""
    plaintext = open_envelope(envelope, old_bundle)
    new_env = seal_envelope(
        plaintext,
        new_bundle,
        suite=target_suite,
        aad_context=envelope.get("aad_context", ""),
    )
    new_env["migrated_from"] = envelope["suite"]
    return new_env
