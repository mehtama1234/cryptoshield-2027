"""t-of-n Post-Quantum Multi-Party Quorum Approval Governance (FIPS 204 ML-DSA-44 + Stateless SLH-DSA).

Enforces multi-party human/agent authorization for high-impact operations (e.g. $100M wire
settlement, root firmware OTA release, or activating the Global Classical Kill-Switch):
- Each approver signs the canonical operation digest with both ML-DSA-44 and Stateless SLH-DSA.
- Prevents single-party unilateral execution, duplicate-signer spoofing, and payload tampering.
"""

from __future__ import annotations

import hashlib
import json
import secrets
from dataclasses import dataclass
from typing import Any, Dict, List, Set

from cryptoshield.crypto import mldsa, slh_dsa


@dataclass(frozen=True)
class ApproverIdentity:
    role: str
    mldsa_pk: mldsa.MLDSA44PublicKey
    mldsa_sk: mldsa.MLDSA44SecretKey
    slh_pk: slh_dsa.SLHDSAPublicKey
    slh_sk: slh_dsa.SLHDSASecretKey


def create_quorum_council(roles: tuple[str, ...] = ("CISO", "CFO", "Chief-Cryptographer")) -> Dict[str, ApproverIdentity]:
    council: Dict[str, ApproverIdentity] = {}
    for role in roles:
        m_pk, m_sk = mldsa.keygen()
        s_pk, s_sk = slh_dsa.keygen()
        council[role] = ApproverIdentity(role=role, mldsa_pk=m_pk, mldsa_sk=m_sk, slh_pk=s_pk, slh_sk=s_sk)
    return council


def _canonical_op(operation: Dict[str, Any]) -> bytes:
    return json.dumps(operation, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sign_approval(approver: ApproverIdentity, operation: Dict[str, Any]) -> Dict[str, Any]:
    op_bytes = _canonical_op(operation)
    op_digest = hashlib.sha3_256(b"CS27-QUORUM|" + op_bytes).digest()
    return {
        "role": approver.role,
        "op_sha3": op_digest.hex(),
        "mldsa44_sig": mldsa.sign(approver.mldsa_sk, op_digest),
        "slhdsa_sig": slh_dsa.sign(approver.slh_sk, op_digest),
    }


def verify_quorum_approval(
    operation: Dict[str, Any],
    approvals: List[Dict[str, Any]],
    council: Dict[str, ApproverIdentity],
    threshold_t: int = 2,
) -> Dict[str, Any]:
    """Verify at least threshold_t distinct authorized approvers signed operation with ML-DSA-44 + SLH-DSA."""
    op_digest = hashlib.sha3_256(b"CS27-QUORUM|" + _canonical_op(operation)).digest()
    valid_signers: Set[str] = set()
    rejected: List[Dict[str, str]] = []

    for app in approvals:
        role = app.get("role", "")
        if role not in council:
            rejected.append({"role": role, "reason": "UNKNOWN_APPROVER"})
            continue
        if role in valid_signers:
            rejected.append({"role": role, "reason": "DUPLICATE_SIGNER_BLOCKED"})
            continue
        ident = council[role]
        m_ok = mldsa.verify(ident.mldsa_pk, op_digest, app["mldsa44_sig"])
        s_ok = slh_dsa.verify(ident.slh_pk, op_digest, app["slhdsa_sig"])
        if m_ok and s_ok:
            valid_signers.add(role)
        else:
            rejected.append({"role": role, "reason": "SIGNATURE_OR_PAYLOAD_INVALID"})

    approved = len(valid_signers) >= threshold_t
    return {
        "approved": approved,
        "status": "QUORUM_APPROVED" if approved else "QUORUM_DENIED",
        "threshold_t": threshold_t,
        "valid_signer_count": len(valid_signers),
        "valid_signers": sorted(valid_signers),
        "rejected": rejected,
    }


def run_quorum_governance_demo() -> Dict[str, Any]:
    """Prove 2-of-3 Dual-PQC Quorum Approval, 1-of-3 denial, duplicate-signer block, and tamper block."""
    council = create_quorum_council(("CISO", "CFO", "Chief-Cryptographer"))
    op = {
        "action": "ACTIVATE_GLOBAL_CLASSICAL_KILLSWITCH",
        "nonce": secrets.token_hex(12),
        "target_policy": "ai-emergency-killswitch",
        "scope": "all-production-clusters",
    }

    sig_ciso = sign_approval(council["CISO"], op)
    sig_cfo = sign_approval(council["CFO"], op)

    # 1. Valid 2-of-3 quorum (CISO + CFO) -> APPROVED
    valid_res = verify_quorum_approval(op, [sig_ciso, sig_cfo], council, threshold_t=2)

    # 2. Insufficient 1-of-3 (CISO alone) -> DENIED
    under_res = verify_quorum_approval(op, [sig_ciso], council, threshold_t=2)

    # 3. Duplicate signer spoofing (CISO + CISO) -> DENIED
    dup_res = verify_quorum_approval(op, [sig_ciso, sig_ciso], council, threshold_t=2)

    # 4. Tampered operation payload after signing -> DENIED
    tampered_op = {**op, "target_policy": "classical-legacy"}
    tamper_res = verify_quorum_approval(tampered_op, [sig_ciso, sig_cfo], council, threshold_t=2)

    return {
        "scheme": "2-of-3 Dual-PQC Quorum Governance (FIPS 204 ML-DSA-44 + Stateless SLH-DSA)",
        "valid_2_of_3": valid_res,
        "insufficient_1_of_3_blocked": not under_res["approved"],
        "duplicate_signer_blocked": not dup_res["approved"] and any(r["reason"] == "DUPLICATE_SIGNER_BLOCKED" for r in dup_res["rejected"]),
        "payload_tamper_blocked": not tamper_res["approved"],
    }
