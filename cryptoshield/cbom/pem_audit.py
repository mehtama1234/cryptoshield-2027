"""Pure-Python ASN.1 DER / PEM X.509 Certificate Parser, OID Auditor & Hybrid Upgrade Engine.

Zero external dependencies: parses binary ASN.1 DER TLV trees from PEM blocks,
decodes real cryptographic OIDs (RSA, ECDSA P-256/P-384, Ed25519, NIST ML-KEM-768,
NIST ML-DSA-44/65), detects classical-only X.509 certificates, and issues
upgraded Hybrid Post-Quantum certificates.
"""

from __future__ import annotations

import base64
import re
from typing import Any, Dict, List, Tuple

from cryptoshield.crypto import pki

KNOWN_OIDS: Dict[str, Tuple[str, str]] = {
    "1.2.840.113549.1.1.1": ("rsaEncryption", "VULNERABLE_AI_AND_QUANTUM"),
    "1.2.840.113549.1.1.5": ("sha1WithRSAEncryption", "BROKEN_CLASSICAL"),
    "1.2.840.113549.1.1.11": ("sha256WithRSAEncryption", "VULNERABLE_AI_AND_QUANTUM"),
    "1.2.840.10045.2.1": ("id-ecPublicKey", "VULNERABLE_AI_AND_QUANTUM"),
    "1.2.840.10045.3.1.7": ("prime256v1 (P-256)", "VULNERABLE_AI_AND_QUANTUM"),
    "1.3.132.0.34": ("secp384r1 (P-384)", "VULNERABLE_AI_AND_QUANTUM"),
    "1.2.840.10045.4.3.2": ("ecdsa-with-SHA256", "VULNERABLE_AI_AND_QUANTUM"),
    "1.3.101.112": ("id-Ed25519", "VULNERABLE_AI_AND_QUANTUM"),
    "1.3.101.110": ("id-X25519", "VULNERABLE_AI_AND_QUANTUM"),
    "2.16.840.1.101.3.4.3.17": ("id-ml-dsa-44 (FIPS 204)", "QUANTUM_SAFE"),
    "2.16.840.1.101.3.4.3.18": ("id-ml-dsa-65 (FIPS 204)", "QUANTUM_SAFE"),
    "2.16.840.1.101.3.4.3.19": ("id-ml-dsa-87 (FIPS 204)", "QUANTUM_SAFE"),
    "2.16.840.1.101.3.4.4.2": ("id-alg-ml-kem-768 (FIPS 203)", "QUANTUM_SAFE"),
    "2.16.840.1.101.3.4.4.3": ("id-alg-ml-kem-1024 (FIPS 203)", "QUANTUM_SAFE"),
}

_PEM_RE = re.compile(
    r"-----BEGIN ([A-Z0-9 ]+)-----\s*([A-Za-z0-9+/=\s]+?)\s*-----END \1-----",
    re.MULTILINE,
)


def _der_encode_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def der_encode_tlv(tag: int, value: bytes) -> bytes:
    return bytes([tag]) + _der_encode_len(len(value)) + value


def der_encode_oid(oid_str: str) -> bytes:
    parts = [int(x) for x in oid_str.split(".")]
    if len(parts) < 2:
        raise ValueError("Invalid OID")
    out = bytearray([40 * parts[0] + parts[1]])
    for arc in parts[2:]:
        if arc == 0:
            out.append(0)
            continue
        chunks = []
        while arc > 0:
            chunks.append(arc & 0x7F)
            arc >>= 7
        chunks.reverse()
        for i, c in enumerate(chunks):
            out.append(c | (0x80 if i < len(chunks) - 1 else 0))
    return der_encode_tlv(0x06, bytes(out))


def der_decode_oid(raw: bytes) -> str:
    if not raw:
        return ""
    first = raw[0]
    arcs = [first // 40, first % 40]
    val = 0
    for b in raw[1:]:
        val = (val << 7) | (b & 0x7F)
        if not (b & 0x80):
            arcs.append(val)
            val = 0
    return ".".join(str(a) for a in arcs)


def extract_oids_from_der(data: bytes) -> List[str]:
    """Recursively walk ASN.1 DER TLV structure and extract all Object Identifier (0x06) strings."""
    oids: List[str] = []

    def _walk(buf: bytes, start: int, end: int) -> None:
        pos = start
        while pos < end:
            if pos + 2 > end:
                break
            tag = buf[pos]
            pos += 1
            length_byte = buf[pos]
            pos += 1
            if length_byte < 0x80:
                length = length_byte
            else:
                num_octets = length_byte & 0x7F
                if num_octets == 0 or pos + num_octets > end:
                    break
                length = int.from_bytes(buf[pos : pos + num_octets], "big")
                pos += num_octets
            val_end = pos + length
            if val_end > end:
                break
            if tag == 0x06:  # OBJECT IDENTIFIER
                oids.append(der_decode_oid(buf[pos:val_end]))
            elif tag & 0x20:  # Constructed (SEQUENCE, SET, context-specific)
                _walk(buf, pos, val_end)
            elif tag == 0x03 and length > 1:  # BIT STRING (may encapsulate DER SubjectPublicKey)
                _walk(buf, pos + 1, val_end)
            pos = val_end

    _walk(data, 0, len(data))
    return oids


def generate_sample_classical_pem(common_name: str = "legacy-api.acme.internal") -> str:
    """Build a valid binary ASN.1 DER classical RSA-2048/sha256WithRSA X.509-style PEM fixture."""
    cn_oid = der_encode_oid("2.5.4.3")
    cn_val = der_encode_tlv(0x0C, common_name.encode("utf-8"))
    rdn = der_encode_tlv(0x31, der_encode_tlv(0x30, cn_oid + cn_val))
    subject = der_encode_tlv(0x30, rdn)
    sig_alg = der_encode_tlv(0x30, der_encode_oid("1.2.840.113549.1.1.11") + der_encode_tlv(0x05, b""))
    pub_alg = der_encode_tlv(0x30, der_encode_oid("1.2.840.113549.1.1.1") + der_encode_tlv(0x05, b""))
    # Synthetic 2048-bit RSA modulus bit-string (256 bytes)
    fake_rsa_pub = der_encode_tlv(0x03, b"\x00" + b"\x30\x82" + b"\xAA" * 256)
    spki = der_encode_tlv(0x30, pub_alg + fake_rsa_pub)
    tbs = der_encode_tlv(0x30, sig_alg + subject + spki)
    cert_der = der_encode_tlv(0x30, tbs + sig_alg + der_encode_tlv(0x03, b"\x00" + b"\xBB" * 64))
    b64 = base64.b64encode(cert_der).decode("ascii")
    lines = [b64[i : i + 64] for i in range(0, len(b64), 64)]
    return "-----BEGIN CERTIFICATE-----\n" + "\n".join(lines) + "\n-----END CERTIFICATE-----\n"


def audit_pem_certificate(pem_text: str, upgrade_to_hybrid: bool = True) -> Dict[str, Any]:
    """Parse PEM/DER certificate(s), audit embedded cryptographic OIDs, and optionally issue Hybrid upgrade."""
    matches = list(_PEM_RE.finditer(pem_text))
    if not matches:
        raise ValueError("No valid PEM blocks found")

    detected_oids: List[Dict[str, str]] = []
    seen = set()
    block_types: List[str] = []

    for m in matches:
        block_types.append(m.group(1))
        der = base64.b64decode(re.sub(r"\s+", "", m.group(2)))
        for oid in extract_oids_from_der(der):
            if oid in KNOWN_OIDS and oid not in seen:
                seen.add(oid)
                name, status = KNOWN_OIDS[oid]
                detected_oids.append({"oid": oid, "algorithm": name, "quantum_status": status})

    has_pqc = any(o["quantum_status"] == "QUANTUM_SAFE" for o in detected_oids)
    has_vuln = any(o["quantum_status"] != "QUANTUM_SAFE" for o in detected_oids)

    verdict = "QUANTUM_SAFE" if (has_pqc and not has_vuln) else ("HYBRID_TRANSITIONAL" if has_pqc else "CLASSICAL_VULNERABLE_2027")

    upgraded_cert: Dict[str, Any] | None = None
    if upgrade_to_hybrid and verdict == "CLASSICAL_VULNERABLE_2027":
        chain_bundle = pki.create_demo_pki_chain(leaf_dns="upgraded-hybrid.acme.internal")
        upgraded_cert = {
            "upgraded_leaf_subject": chain_bundle["leaf"].cert.tbs["subject"],
            "upgraded_version": chain_bundle["leaf"].cert.tbs["version"],
            "pqc_alg": chain_bundle["leaf"].cert.tbs["subject_public_keys"]["pqc_alg"],
            "chain_length": len(chain_bundle["chain"]),
            "fingerprint_sha256": chain_bundle["leaf"].cert.fingerprint_sha256(),
        }

    return {
        "pem_blocks": block_types,
        "detected_oids": detected_oids,
        "verdict": verdict,
        "ms_2027_compliant": verdict in ("QUANTUM_SAFE", "HYBRID_TRANSITIONAL"),
        "upgraded_hybrid_certificate": upgraded_cert,
    }
