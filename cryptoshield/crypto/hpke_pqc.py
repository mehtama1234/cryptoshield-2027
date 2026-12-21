"""RFC 9180 Hybrid Post-Quantum HPKE (X-Wing: X25519 + ML-KEM-768), ECH SNI & Multi-Recipient Encryption.

Implements:
- RFC 9180 LabeledExtract / LabeledExpand / KeySchedule (mode_base=0x00, mode_psk=0x01)
- Stateful sequence-numbered HPKESenderContext & HPKEReceiverContext with Export()
- TLS 1.3 Encrypted Client Hello (ECH) SNI Privacy Proof (hides sensitive SNI from wire sniffers)
- Multi-Recipient PQC Envelope (1x ChaCha20-Poly1305 payload + N independent X-Wing HPKE DEK wraps)
"""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
import struct
from dataclasses import dataclass
from typing import Any, Dict, List, Tuple

from cryptoshield.crypto import aead, hybrid, mlkem, x25519

HPKE_VERSION = b"HPKE-v1"
SUITE_ID_XWING = b"HPKE" + struct.pack("!HHH", 0x647A, 0x0001, 0x0003)  # X-Wing, HKDF-SHA256, ChaCha20Poly1305
MODE_BASE = 0x00
MODE_PSK = 0x01


def _labeled_extract(salt: bytes, label: bytes, ikm: bytes) -> bytes:
    labeled_ikm = HPKE_VERSION + SUITE_ID_XWING + label + ikm
    return aead.hkdf_extract(salt, labeled_ikm)


def _labeled_expand(prk: bytes, label: bytes, info: bytes, length: int) -> bytes:
    labeled_info = struct.pack("!H", length) + HPKE_VERSION + SUITE_ID_XWING + label + info
    return aead.hkdf_expand(prk, labeled_info, length)


@dataclass
class HPKEContext:
    """RFC 9180 Section 5.2 Stateful AEAD Encryption/Decryption Context."""

    key: bytes
    base_nonce: bytes
    exporter_secret: bytes
    seq: int = 0

    def _compute_nonce(self) -> bytes:
        seq_bytes = self.seq.to_bytes(12, "big")
        return bytes(a ^ b for a, b in zip(self.base_nonce, seq_bytes))

    def seal(self, plaintext: bytes, aad: bytes = b"") -> bytes:
        nonce = self._compute_nonce()
        ct, tag = aead.aead_encrypt(self.key, nonce, plaintext, aad=aad)
        self.seq += 1
        return ct + tag

    def open(self, ciphertext_and_tag: bytes, aad: bytes = b"") -> bytes:
        if len(ciphertext_and_tag) < 16:
            raise ValueError("HPKE ciphertext too short")
        nonce = self._compute_nonce()
        pt = aead.aead_decrypt(
            self.key, nonce, ciphertext_and_tag[:-16], ciphertext_and_tag[-16:], aad=aad
        )
        self.seq += 1
        return pt

    def export(self, exporter_context: bytes, length: int = 32) -> bytes:
        return _labeled_expand(self.exporter_secret, b"sec", exporter_context, length)


def _key_schedule(
    mode: int,
    shared_secret: bytes,
    info: bytes,
    psk: bytes = b"",
    psk_id: bytes = b"",
) -> HPKEContext:
    psk_id_hash = _labeled_extract(b"", b"psk_id_hash", psk_id)
    info_hash = _labeled_extract(b"", b"info_hash", info)
    ks_context = bytes([mode]) + psk_id_hash + info_hash

    secret = _labeled_extract(shared_secret, b"secret", psk)
    key = _labeled_expand(secret, b"key", ks_context, 32)
    base_nonce = _labeled_expand(secret, b"base_nonce", ks_context, 12)
    exporter_secret = _labeled_expand(secret, b"exp", ks_context, 32)
    return HPKEContext(key=key, base_nonce=base_nonce, exporter_secret=exporter_secret)


def setup_base_sender(
    recipient_bundle: hybrid.AgileKeyBundle,
    info: bytes = b"",
    psk: bytes = b"",
    psk_id: bytes = b"",
) -> Tuple[bytes, HPKEContext]:
    """HPKE SetupBaseS / SetupPSKS using X-Wing (X25519 + FIPS 203 ML-KEM-768)."""
    eph_sk, eph_pk = x25519.generate_keypair()
    ss_x = x25519.derive_shared_secret(eph_sk, recipient_bundle.x25519_pk)
    ss_m, ct_m = mlkem.encaps(recipient_bundle.mlkem_ek)
    ss = hybrid.hybrid_combiner(ss_m, ss_x, eph_pk, recipient_bundle.x25519_pk)
    enc = eph_pk + ct_m  # 32 + 1088 = 1120 bytes
    mode = MODE_PSK if psk else MODE_BASE
    return enc, _key_schedule(mode, ss, info, psk=psk, psk_id=psk_id)


def setup_base_receiver(
    enc: bytes,
    recipient_bundle: hybrid.AgileKeyBundle,
    info: bytes = b"",
    psk: bytes = b"",
    psk_id: bytes = b"",
) -> HPKEContext:
    """HPKE SetupBaseR / SetupPSKR using X-Wing (X25519 + FIPS 203 ML-KEM-768)."""
    if len(enc) != 32 + mlkem.CT_BYTES:
        raise ValueError(f"Invalid X-Wing HPKE enc length: {len(enc)}")
    eph_pk = enc[:32]
    ct_m = enc[32:]
    ss_x = x25519.derive_shared_secret(recipient_bundle.x25519_sk, eph_pk)
    ss_m = mlkem.decaps(recipient_bundle.mlkem_dk, ct_m)
    ss = hybrid.hybrid_combiner(ss_m, ss_x, eph_pk, recipient_bundle.x25519_pk)
    mode = MODE_PSK if psk else MODE_BASE
    return _key_schedule(mode, ss, info, psk=psk, psk_id=psk_id)


def seal_multi_recipient(
    plaintext: bytes,
    recipients: Dict[str, hybrid.AgileKeyBundle],
    aad_context: str = "multi-recipient-2027",
) -> Dict[str, Any]:
    """Encrypt payload once with ChaCha20-Poly1305 and wrap DEK for N recipients via X-Wing HPKE."""
    dek = secrets.token_bytes(32)
    nonce = secrets.token_bytes(12)
    ct, tag = aead.aead_encrypt(dek, nonce, plaintext, aad=aad_context.encode("utf-8"))

    wrapped_keys: Dict[str, Dict[str, str]] = {}
    for name, bundle in recipients.items():
        enc, ctx = setup_base_sender(bundle, info=f"CS27-MR|{name}|{aad_context}".encode("utf-8"))
        wrapped_dek = ctx.seal(dek, aad=name.encode("utf-8"))
        wrapped_keys[name] = {
            "key_id": bundle.key_id,
            "enc_b64": base64.b64encode(enc).decode("ascii"),
            "wrapped_dek_b64": base64.b64encode(wrapped_dek).decode("ascii"),
        }

    return {
        "format": "CS27-HPKE-MultiRecipient-v1",
        "kem": "X-Wing (X25519 + ML-KEM-768)",
        "aad_context": aad_context,
        "nonce_b64": base64.b64encode(nonce).decode("ascii"),
        "ciphertext_b64": base64.b64encode(ct).decode("ascii"),
        "tag_b64": base64.b64encode(tag).decode("ascii"),
        "recipients": wrapped_keys,
    }


def open_multi_recipient(
    envelope: Dict[str, Any],
    recipient_name: str,
    recipient_bundle: hybrid.AgileKeyBundle,
) -> bytes:
    """Decrypt a Multi-Recipient X-Wing HPKE envelope as one authorized recipient."""
    entry = envelope["recipients"][recipient_name]
    enc = base64.b64decode(entry["enc_b64"])
    wrapped_dek = base64.b64decode(entry["wrapped_dek_b64"])
    ctx = setup_base_receiver(
        enc,
        recipient_bundle,
        info=f"CS27-MR|{recipient_name}|{envelope['aad_context']}".encode("utf-8"),
    )
    dek = ctx.open(wrapped_dek, aad=recipient_name.encode("utf-8"))
    return aead.aead_decrypt(
        dek,
        base64.b64decode(envelope["nonce_b64"]),
        base64.b64decode(envelope["ciphertext_b64"]),
        base64.b64decode(envelope["tag_b64"]),
        aad=envelope["aad_context"].encode("utf-8"),
    )


def run_hpke_ech_and_multi_recipient_lab() -> Dict[str, Any]:
    """Run live RFC 9180 X-Wing HPKE multi-message, TLS ECH SNI privacy, and 3-recipient proofs."""
    # 1. Multi-message sequence-numbered HPKE + Export()
    edge_bundle = hybrid.generate_agile_bundle("ech-edge-gw")
    enc, sender = setup_base_sender(edge_bundle, info=b"tls-ech-2027")
    receiver = setup_base_receiver(enc, edge_bundle, info=b"tls-ech-2027")

    inner_ch = json.dumps({"sni": "treasury-swift.internal", "alpn": "h2", "client_random": secrets.token_hex(16)}).encode("utf-8")
    outer_aad = b"outer_sni=public-edge.cryptoshield.io"
    ech_payload = sender.seal(inner_ch, aad=outer_aad)
    decrypted_inner = json.loads(receiver.open(ech_payload, aad=outer_aad).decode("utf-8"))

    # Second sequential message on same HPKE context (seq=1)
    ct2 = sender.seal(b"ech-followup-frame", aad=b"seq1")
    pt2 = receiver.open(ct2, aad=b"seq1")
    exp_match = sender.export(b"app-binding", 32) == receiver.export(b"app-binding", 32)

    # Verify sensitive SNI is NOT visible in raw outer ECH wire bytes
    sni_hidden_on_wire = b"treasury-swift.internal" not in ech_payload

    # 2. Multi-Recipient 3-Party Envelope (CISO, DR-Vault, Compliance-Escrow)
    recips = {
        "CISO": hybrid.generate_agile_bundle("ciso-key"),
        "DR-Vault": hybrid.generate_agile_bundle("dr-vault-key"),
        "Compliance-Escrow": hybrid.generate_agile_bundle("escrow-key"),
    }
    secret = b"2027-M&A-Master-Audit-Key-Material"
    mr_env = seal_multi_recipient(secret, recips)
    all_recips_ok = all(open_multi_recipient(mr_env, name, bnd) == secret for name, bnd in recips.items())

    # Unauthorized party cannot decrypt
    outsider = hybrid.generate_agile_bundle("outsider-key")
    try:
        open_multi_recipient(mr_env, "CISO", outsider)
        outsider_blocked = False
    except ValueError:
        outsider_blocked = True

    return {
        "standard": "RFC 9180 HPKE + X-Wing (X25519 + FIPS 203 ML-KEM-768)",
        "xwing_enc_bytes": len(enc),
        "ech_sni_privacy": {
            "outer_visible_sni": "public-edge.cryptoshield.io",
            "inner_decrypted_sni": decrypted_inner["sni"],
            "sensitive_sni_hidden_on_wire": sni_hidden_on_wire,
            "seq2_roundtrip_ok": pt2 == b"ech-followup-frame",
            "exporter_secret_match": exp_match,
        },
        "multi_recipient_envelope": {
            "recipient_count": len(recips),
            "recipients": list(recips.keys()),
            "all_authorized_decrypted": all_recips_ok,
            "unauthorized_blocked": outsider_blocked,
            "payload_sha256": hashlib.sha256(secret).hexdigest()[:16],
        },
    }
