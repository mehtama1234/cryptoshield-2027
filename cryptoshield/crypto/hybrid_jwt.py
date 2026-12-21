"""Crypto-Agile Hybrid Post-Quantum JWT (JSON Web Token) & JWKS Engine.

Supports RFC 7519-style base64url 3-part tokens (header.payload.signature) with:
- alg="EdDSA" (classical Ed25519 only — vulnerable if Frontier AI breaks Ed25519)
- alg="Ed25519+WOTS+-Merkle-SHA256" (Hybrid 2027 — requires both signatures)
- alg="WOTS+-Merkle-SHA256" (PQC-only / Emergency Classical Kill-Switch)
"""

from __future__ import annotations

import base64
import hashlib
import json
import time
from typing import Any, Dict, Optional

from cryptoshield.crypto import signatures


def _b64u_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64u_decode(s: str) -> bytes:
    pad = "=" * ((4 - len(s) % 4) % 4)
    return base64.urlsafe_b64decode((s + pad).encode("ascii"))


ALG_CLASSICAL = "EdDSA"
ALG_HYBRID_2027 = "Ed25519+WOTS+-Merkle-SHA256"
ALG_PQC_ONLY = "WOTS+-Merkle-SHA256"


class HybridJWTAuthority:
    """Issues and verifies crypto-agile Hybrid Post-Quantum JWTs with JWKS publishing."""

    def __init__(self, issuer: str = "https://auth.cryptoshield-2027.internal") -> None:
        self.issuer = issuer
        self.kp = signatures.generate_hybrid_signing_keypair()
        self.kid = f"jwt-{hashlib.sha256(self.kp.ed_pk + self.kp.pqc_kp.merkle_root).hexdigest()[:12]}"

    def jwks(self) -> Dict[str, Any]:
        """Return public JWKS document containing both classical Ed25519 and PQC Merkle roots."""
        return {
            "keys": [
                {
                    "kty": "OKP+PQC-HASH",
                    "kid": self.kid,
                    "use": "sig",
                    "alg": ALG_HYBRID_2027,
                    "crv": "Ed25519",
                    "x": _b64u_encode(self.kp.ed_pk),
                    "pqc_alg": "WOTS+-Merkle-SHA256",
                    "pqc_pub_seed": _b64u_encode(self.kp.pqc_kp.pub_seed),
                    "pqc_merkle_root": _b64u_encode(self.kp.pqc_kp.merkle_root),
                }
            ]
        }

    def issue_token(
        self,
        subject: str,
        roles: list[str],
        alg: str = ALG_HYBRID_2027,
        audience: str = "cryptoshield-api",
        ttl_seconds: int = 3600,
    ) -> str:
        now = int(time.time())
        header = {"typ": "JWT", "alg": alg, "kid": self.kid}
        payload = {
            "iss": self.issuer,
            "sub": subject,
            "aud": audience,
            "roles": roles,
            "iat": now,
            "exp": now + ttl_seconds,
        }
        signing_input = f"{_b64u_encode(json.dumps(header, separators=(',', ':')).encode())}.{_b64u_encode(json.dumps(payload, separators=(',', ':')).encode())}"
        msg = signing_input.encode("ascii")

        if alg == ALG_CLASSICAL:
            sig_obj: Dict[str, Any] = {
                "ed25519_sig": base64.b64encode(signatures.ed25519_sign(self.kp.ed_sk, msg)).decode("ascii")
            }
        elif alg == ALG_PQC_ONLY:
            sig_obj = {"pqc_sig": signatures.pqc_sig_sign(self.kp.pqc_kp, msg)}
        elif alg == ALG_HYBRID_2027:
            sig_obj = signatures.hybrid_sign(self.kp, msg)
        else:
            raise ValueError(f"Unsupported JWT alg: {alg}")

        sig_b64 = _b64u_encode(json.dumps(sig_obj, separators=(",", ":")).encode("utf-8"))
        return f"{signing_input}.{sig_b64}"

    def verify_token(
        self,
        token: str,
        expected_audience: str = "cryptoshield-api",
        require_classical: bool = True,
        require_pqc: bool = True,
        now_ts: Optional[int] = None,
    ) -> Dict[str, Any]:
        parts = token.split(".")
        if len(parts) != 3:
            return {"valid": False, "error": "Malformed JWT (expected 3 segments)"}
        try:
            header = json.loads(_b64u_decode(parts[0]).decode("utf-8"))
            payload = json.loads(_b64u_decode(parts[1]).decode("utf-8"))
            sig_obj = json.loads(_b64u_decode(parts[2]).decode("utf-8"))
        except Exception as exc:
            return {"valid": False, "error": f"JWT decode error: {exc}"}

        now = int(time.time()) if now_ts is None else now_ts
        if payload.get("exp", 0) < now:
            return {"valid": False, "error": "Token expired"}
        if payload.get("aud") != expected_audience:
            return {"valid": False, "error": "Audience mismatch"}

        msg = f"{parts[0]}.{parts[1]}".encode("ascii")
        ed_ok = False
        pqc_ok = False
        if "ed25519_sig" in sig_obj:
            ed_ok = signatures.ed25519_verify(
                self.kp.ed_pk, msg, base64.b64decode(sig_obj["ed25519_sig"])
            )
        if "pqc_sig" in sig_obj:
            pqc_ok = signatures.pqc_sig_verify(
                self.kp.pqc_kp.pub_seed, self.kp.pqc_kp.merkle_root, msg, sig_obj["pqc_sig"]
            )

        valid = (ed_ok or not require_classical) and (pqc_ok or not require_pqc)
        return {
            "valid": valid,
            "alg": header.get("alg"),
            "kid": header.get("kid"),
            "ed25519_valid": ed_ok,
            "pqc_valid": pqc_ok,
            "claims": payload if valid else None,
            "error": None if valid else "Signature policy verification failed",
        }

    def simulate_ai_jwt_forgery(self, target_subject: str = "superadmin@corp.internal") -> Dict[str, Any]:
        """Simulate a Frontier-AI adversary that recovered the classical Ed25519 private key.

        The attacker attempts to forge a privileged admin JWT under:
        1) Classical-Only verifier (EdDSA) -> FORGERY_ACCEPTED (compromised!)
        2) Hybrid-2027 verifier (Ed25519 + WOTS+-Merkle) -> FORGERY_BLOCKED (safe!)
        """
        # Adversary forges a classical Ed25519 token using stolen Ed25519 key
        forged_classical = self.issue_token(
            subject=target_subject,
            roles=["root-admin", "wire-approver"],
            alg=ALG_CLASSICAL,
        )
        classical_check = self.verify_token(
            forged_classical, require_classical=True, require_pqc=False
        )

        # Adversary tries to forge a Hybrid-2027 token: valid Ed25519 sig, bogus PQC sig
        now = int(time.time())
        header = {"typ": "JWT", "alg": ALG_HYBRID_2027, "kid": self.kid}
        payload = {
            "iss": self.issuer,
            "sub": target_subject,
            "aud": "cryptoshield-api",
            "roles": ["root-admin", "wire-approver"],
            "iat": now,
            "exp": now + 3600,
        }
        signing_input = f"{_b64u_encode(json.dumps(header, separators=(',', ':')).encode())}.{_b64u_encode(json.dumps(payload, separators=(',', ':')).encode())}"
        forged_ed = signatures.ed25519_sign(self.kp.ed_sk, signing_input.encode("ascii"))
        bogus_sig = {
            "scheme": ALG_HYBRID_2027,
            "ed25519_sig": base64.b64encode(forged_ed).decode("ascii"),
            "pqc_sig": {"alg": "WOTS+-Merkle-SHA256", "leaf_idx": 0, "chains": "AAAA", "auth_path": []},
        }
        forged_hybrid = f"{signing_input}.{_b64u_encode(json.dumps(bogus_sig, separators=(',', ':')).encode())}"
        hybrid_check = self.verify_token(forged_hybrid, require_classical=True, require_pqc=True)

        # Legitimate Hybrid-2027 token still verifies cleanly
        legit_hybrid = self.issue_token(subject="alice@corp.internal", roles=["analyst"], alg=ALG_HYBRID_2027)
        legit_check = self.verify_token(legit_hybrid, require_classical=True, require_pqc=True)

        return {
            "oracle": "Frontier AI recovers Ed25519 signing key and forges root-admin JWT",
            "classical_verifier": {
                "status": "FORGERY_ACCEPTED" if classical_check["valid"] else "FORGERY_BLOCKED",
                "forged_token_accepted": classical_check["valid"],
                "forged_subject": (classical_check["claims"] or {}).get("sub"),
            },
            "hybrid_2027_verifier": {
                "status": "FORGERY_ACCEPTED" if hybrid_check["valid"] else "FORGERY_BLOCKED",
                "forged_token_accepted": hybrid_check["valid"],
                "ed25519_valid": hybrid_check["ed25519_valid"],
                "pqc_valid": hybrid_check["pqc_valid"],
            },
            "legitimate_hybrid_token_valid": legit_check["valid"],
            "token_sizes_bytes": {
                "classical_jwt": len(forged_classical),
                "hybrid_2027_jwt": len(legit_hybrid),
            },
        }
