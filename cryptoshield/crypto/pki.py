"""Hybrid Post-Quantum PKI (Root CA -> Intermediate CA -> Leaf Service Certificate).

Every certificate carries both classical Ed25519 and post-quantum WOTS+-Merkle-SHA256
public keys and dual issuer signatures, enabling crypto-agile verification and
survival even if a frontier AI breaks classical Ed25519 globally.
"""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import json
from dataclasses import dataclass
from typing import Any, Dict, List, Set

from cryptoshield.crypto import signatures


def _canonical_tbs(tbs: Dict[str, Any]) -> bytes:
    return json.dumps(tbs, sort_keys=True, separators=(",", ":")).encode("utf-8")


@dataclass
class HybridCertificate:
    tbs: Dict[str, Any]
    signature: Dict[str, Any]

    def fingerprint_sha256(self) -> str:
        return hashlib.sha256(_canonical_tbs(self.tbs)).hexdigest()

    def to_dict(self) -> Dict[str, Any]:
        return {
            "tbs": self.tbs,
            "signature": self.signature,
            "fingerprint_sha256": self.fingerprint_sha256(),
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "HybridCertificate":
        return cls(tbs=data["tbs"], signature=data["signature"])


@dataclass
class HybridCAIdentity:
    subject: str
    keypair: signatures.HybridSigningKeypair
    cert: HybridCertificate


def issue_certificate(
    subject: str,
    subject_kp: signatures.HybridSigningKeypair,
    issuer_subject: str,
    issuer_kp: signatures.HybridSigningKeypair,
    is_ca: bool = False,
    san_dns: List[str] | None = None,
    validity_days: int = 365,
    serial: str | None = None,
) -> HybridCertificate:
    """Issue a dual-signed Hybrid Post-Quantum Certificate."""
    now = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
    tbs = {
        "version": "CS27-HybridCert-v1",
        "serial": serial or hashlib.sha256(f"{subject}:{now.isoformat()}".encode()).hexdigest()[:16],
        "subject": subject,
        "issuer": issuer_subject,
        "is_ca": is_ca,
        "san_dns": san_dns or [],
        "not_before": now.isoformat(),
        "not_after": (now + dt.timedelta(days=validity_days)).isoformat(),
        "subject_public_keys": {
            "ed25519_pk": base64.b64encode(subject_kp.ed_pk).decode("ascii"),
            "pqc_alg": "WOTS+-Merkle-SHA256",
            "pqc_pub_seed": base64.b64encode(subject_kp.pqc_kp.pub_seed).decode("ascii"),
            "pqc_merkle_root": base64.b64encode(subject_kp.pqc_kp.merkle_root).decode("ascii"),
        },
    }
    sig = signatures.hybrid_sign(issuer_kp, _canonical_tbs(tbs))
    return HybridCertificate(tbs=tbs, signature=sig)


def create_demo_pki_chain(leaf_dns: str = "api.cryptoshield-2027.internal") -> Dict[str, Any]:
    """Bootstrap a 3-tier Hybrid PKI: Root CA -> Intermediate CA -> Leaf Server."""
    root_kp = signatures.generate_hybrid_signing_keypair()
    root_cert = issue_certificate(
        subject="CN=CryptoShield-2027 Hybrid Root CA",
        subject_kp=root_kp,
        issuer_subject="CN=CryptoShield-2027 Hybrid Root CA",
        issuer_kp=root_kp,
        is_ca=True,
        validity_days=3650,
    )

    inter_kp = signatures.generate_hybrid_signing_keypair()
    inter_cert = issue_certificate(
        subject="CN=CryptoShield-2027 Enterprise Issuing CA",
        subject_kp=inter_kp,
        issuer_subject=root_cert.tbs["subject"],
        issuer_kp=root_kp,
        is_ca=True,
        validity_days=1825,
    )

    leaf_kp = signatures.generate_hybrid_signing_keypair()
    leaf_cert = issue_certificate(
        subject=f"CN={leaf_dns}",
        subject_kp=leaf_kp,
        issuer_subject=inter_cert.tbs["subject"],
        issuer_kp=inter_kp,
        is_ca=False,
        san_dns=[leaf_dns, "localhost"],
        validity_days=365,
    )

    return {
        "root": HybridCAIdentity(root_cert.tbs["subject"], root_kp, root_cert),
        "intermediate": HybridCAIdentity(inter_cert.tbs["subject"], inter_kp, inter_cert),
        "leaf": HybridCAIdentity(leaf_cert.tbs["subject"], leaf_kp, leaf_cert),
        "chain": [leaf_cert, inter_cert, root_cert],
    }


def verify_certificate_chain(
    chain: List[HybridCertificate],
    trust_anchor_root: HybridCertificate,
    expected_dns: str | None = None,
    revoked_serials: Set[str] | None = None,
    require_classical: bool = True,
    require_pqc: bool = True,
) -> Dict[str, Any]:
    """Verify a leaf -> intermediate -> root Hybrid PKI chain under crypto-agile policy."""
    revoked = revoked_serials or set()
    if not chain:
        return {"valid": False, "error": "Empty certificate chain", "steps": []}

    steps: List[Dict[str, Any]] = []
    # Check root matches trust anchor
    if chain[-1].fingerprint_sha256() != trust_anchor_root.fingerprint_sha256():
        return {"valid": False, "error": "Root certificate does not match trusted anchor", "steps": []}

    now = dt.datetime.now(dt.timezone.utc)
    for idx, cert in enumerate(chain):
        serial = cert.tbs["serial"]
        if serial in revoked:
            return {"valid": False, "error": f"Certificate revoked: {serial}", "steps": steps}

        not_before = dt.datetime.fromisoformat(cert.tbs["not_before"])
        not_after = dt.datetime.fromisoformat(cert.tbs["not_after"])
        if not (not_before <= now <= not_after):
            return {"valid": False, "error": f"Certificate expired or not yet valid: {cert.tbs['subject']}", "steps": steps}

        if idx == 0 and expected_dns and expected_dns not in cert.tbs.get("san_dns", []):
            return {"valid": False, "error": f"DNS SAN mismatch for {expected_dns}", "steps": steps}

        issuer_cert = cert if idx == len(chain) - 1 else chain[idx + 1]
        if idx < len(chain) - 1 and not issuer_cert.tbs.get("is_ca", False):
            return {"valid": False, "error": f"Issuer is not a CA: {issuer_cert.tbs['subject']}", "steps": steps}

        ipk = issuer_cert.tbs["subject_public_keys"]
        ver = signatures.hybrid_verify(
            base64.b64decode(ipk["ed25519_pk"]),
            base64.b64decode(ipk["pqc_pub_seed"]),
            base64.b64decode(ipk["pqc_merkle_root"]),
            _canonical_tbs(cert.tbs),
            cert.signature,
            require_classical=require_classical,
            require_pqc=require_pqc,
        )
        steps.append(
            {
                "subject": cert.tbs["subject"],
                "issuer": issuer_cert.tbs["subject"],
                "serial": serial,
                "ed25519_valid": ver["ed25519_valid"],
                "pqc_valid": ver["pqc_valid"],
                "valid": ver["valid"],
            }
        )
        if not ver["valid"]:
            return {
                "valid": False,
                "error": f"Signature verification failed for {cert.tbs['subject']}",
                "steps": steps,
            }

    return {
        "valid": True,
        "policy": {"require_classical": require_classical, "require_pqc": require_pqc},
        "chain_length": len(chain),
        "leaf_subject": chain[0].tbs["subject"],
        "steps": steps,
    }
