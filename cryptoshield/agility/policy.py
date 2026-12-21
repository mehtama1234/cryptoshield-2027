"""Declarative Crypto-Agility Policy Engine & Frontier-AI Break Resilience Simulator."""

from __future__ import annotations

import base64
import hashlib
import secrets
from dataclasses import asdict, dataclass
from typing import Any, Dict, List

from cryptoshield.crypto import aead, hybrid, mlkem, x25519


@dataclass(frozen=True)
class CryptoPolicy:
    policy_id: str
    name: str
    kem_suite: str
    require_classical_sig: bool
    require_pqc_sig: bool
    ms_2027_compliant: bool
    description: str


POLICIES: Dict[str, CryptoPolicy] = {
    "classical-legacy": CryptoPolicy(
        policy_id="classical-legacy",
        name="Classical Legacy (Pre-2026)",
        kem_suite=hybrid.SUITE_CLASSICAL,
        require_classical_sig=True,
        require_pqc_sig=False,
        ms_2027_compliant=False,
        description="Classical X25519 + Ed25519 only. Vulnerable to AI-accelerated cryptanalysis and HNDL.",
    ),
    "hybrid-pqc-2027": CryptoPolicy(
        policy_id="hybrid-pqc-2027",
        name="Hybrid PQC 2027 (Microsoft SFI Target)",
        kem_suite=hybrid.SUITE_HYBRID_2027,
        require_classical_sig=True,
        require_pqc_sig=True,
        ms_2027_compliant=True,
        description="Combines X25519 + FIPS 203 ML-KEM-768 and Ed25519 + Hash-Based PQC. Survives a total break of either classical OR lattice math.",
    ),
    "pqc-strict-cnsa2": CryptoPolicy(
        policy_id="pqc-strict-cnsa2",
        name="PQC Strict (CNSA 2.0 Mode)",
        kem_suite=hybrid.SUITE_PQC_STRICT,
        require_classical_sig=False,
        require_pqc_sig=True,
        ms_2027_compliant=True,
        description="Pure ML-KEM-768 + Hash-Based PQC without classical fallback. Immune to classical breaks, but exposed if lattice math is weakened.",
    ),
    "ai-emergency-killswitch": CryptoPolicy(
        policy_id="ai-emergency-killswitch",
        name="Emergency Classical Kill-Switch",
        kem_suite=hybrid.SUITE_PQC_STRICT,
        require_classical_sig=False,
        require_pqc_sig=True,
        ms_2027_compliant=True,
        description="Incident-response policy activated via crypto-agility when a frontier AI breaks ECC/RSA in the wild.",
    ),
}


class AgilePolicyEngine:
    """Manages active cryptographic policy with zero-code-change hot-swap and envelope migration."""

    def __init__(self, initial_policy_id: str = "hybrid-pqc-2027") -> None:
        if initial_policy_id not in POLICIES:
            raise ValueError(f"Unknown policy: {initial_policy_id}")
        self._active = POLICIES[initial_policy_id]
        self._audit_log: List[Dict[str, str]] = [
            {"event": "init", "policy_id": self._active.policy_id}
        ]

    @property
    def active_policy(self) -> CryptoPolicy:
        return self._active

    def set_policy(self, policy_id: str, reason: str = "operator-update") -> CryptoPolicy:
        if policy_id not in POLICIES:
            raise ValueError(f"Unknown policy: {policy_id}")
        prev = self._active.policy_id
        self._active = POLICIES[policy_id]
        self._audit_log.append(
            {"event": "hot_swap", "from": prev, "to": policy_id, "reason": reason}
        )
        return self._active

    def audit_log(self) -> List[Dict[str, str]]:
        return list(self._audit_log)

    def seal(self, plaintext: bytes, bundle: hybrid.AgileKeyBundle, aad_context: str = "") -> Dict[str, Any]:
        return hybrid.seal_envelope(
            plaintext,
            bundle,
            suite=self._active.kem_suite,
            aad_context=aad_context,
        )

    def open(self, envelope: Dict[str, Any], bundle: hybrid.AgileKeyBundle) -> bytes:
        return hybrid.open_envelope(envelope, bundle)


def _adversary_attempt_decrypt(
    envelope: Dict[str, Any],
    bundle: hybrid.AgileKeyBundle,
    broken_classical: bool,
    broken_mlkem: bool,
) -> Dict[str, Any]:
    """Execute a live cryptographic attack attempt given the adversary's AI-break oracle."""
    suite = envelope["suite"]
    kem = envelope["kem"]
    nonce = base64.b64decode(envelope["nonce"])
    ct = base64.b64decode(envelope["ciphertext"])
    tag = base64.b64decode(envelope["tag"])
    aad = f"CS27-v1|{suite}|{envelope['key_id']}|{envelope.get('aad_context', '')}".encode("utf-8")

    # Adversary computes whatever component secret its AI oracle breaks, and must guess unbroken secrets
    if suite == hybrid.SUITE_CLASSICAL:
        eph_pk = base64.b64decode(kem["x25519_epk"])
        ss_x = (
            x25519.derive_shared_secret(bundle.x25519_sk, eph_pk)
            if broken_classical
            else secrets.token_bytes(32)
        )
        guessed_ss = aead.hkdf_sha256(ss_x, salt=eph_pk, info=b"CS27-X25519-ONLY", length=32)

    elif suite == hybrid.SUITE_PQC_STRICT:
        ct_m = base64.b64decode(kem["mlkem768_ct"])
        ss_m = mlkem.decaps(bundle.mlkem_dk, ct_m) if broken_mlkem else secrets.token_bytes(32)
        guessed_ss = aead.hkdf_sha256(ss_m, salt=ct_m[:32], info=b"CS27-MLKEM768-ONLY", length=32)

    else:  # SUITE_HYBRID_2027
        eph_pk = base64.b64decode(kem["x25519_epk"])
        ct_m = base64.b64decode(kem["mlkem768_ct"])
        ss_x = (
            x25519.derive_shared_secret(bundle.x25519_sk, eph_pk)
            if broken_classical
            else secrets.token_bytes(32)
        )
        ss_m = mlkem.decaps(bundle.mlkem_dk, ct_m) if broken_mlkem else secrets.token_bytes(32)
        guessed_ss = hybrid.hybrid_combiner(ss_m, ss_x, eph_pk, bundle.x25519_pk)

    aead_key = aead.hkdf_sha256(
        guessed_ss, salt=nonce, info=f"CS27-AEAD-{suite}".encode("ascii"), length=32
    )
    try:
        recovered = aead.aead_decrypt(aead_key, nonce, ct, tag, aad=aad)
        return {
            "compromised": True,
            "status": "COMPROMISED",
            "recovered_plaintext_preview": recovered.decode("utf-8", errors="replace"),
            "detail": "Adversary derived exact AEAD session key and decrypted payload.",
        }
    except ValueError:
        return {
            "compromised": False,
            "status": "SURVIVED",
            "recovered_plaintext_preview": None,
            "detail": "AEAD Poly1305 authentication rejected adversary key; payload remains confidential.",
        }


def simulate_ai_break(
    scenario: str = "frontier_ai_breaks_classical",
    sample_secret: str = "CONFIDENTIAL: Q4-2027 Treasury Settlement Wire Keys & Clinical Trial Cohort",
) -> Dict[str, Any]:
    """Run an end-to-end live cryptographic break simulation across all 3 suites."""
    scenarios = {
        "none": (False, False, "No active cryptanalytic break (baseline)."),
        "frontier_ai_breaks_classical": (
            True,
            False,
            "Frontier AI discovers a fast algebraic attack against classical ECC/X25519 (Microsoft Dec 2026 threat scenario).",
        ),
        "frontier_ai_breaks_mlkem": (
            False,
            True,
            "Novel cryptanalysis weakens Module-LWE / ML-KEM-768, testing why Hybrid outperforms PQC-only.",
        ),
        "both_broken": (
            True,
            True,
            "Simultaneous break of both classical ECC and Module-LWE (requires immediate crypto-agile swap to hash/code-based KEM).",
        ),
    }
    if scenario not in scenarios:
        raise ValueError(f"Unknown scenario: {scenario}. Choose from {list(scenarios)}")

    broken_classical, broken_mlkem, description = scenarios[scenario]
    bundle = hybrid.generate_agile_bundle(key_id="sim-2027-key")
    payload = sample_secret.encode("utf-8")

    results: List[Dict[str, Any]] = []
    for policy_id in ("classical-legacy", "hybrid-pqc-2027", "pqc-strict-cnsa2"):
        pol = POLICIES[policy_id]
        env = hybrid.seal_envelope(payload, bundle, suite=pol.kem_suite, aad_context="ai-break-sim")
        attack = _adversary_attempt_decrypt(env, bundle, broken_classical, broken_mlkem)
        results.append(
            {
                "policy_id": pol.policy_id,
                "policy_name": pol.name,
                "suite": pol.kem_suite,
                "envelope_bytes": env["metrics"]["envelope_bytes"],
                "seal_ms": env["metrics"]["seal_ms"],
                **attack,
            }
        )

    # Also demonstrate live legacy -> hybrid re-wrap migration
    legacy_env = hybrid.seal_envelope(payload, bundle, suite=hybrid.SUITE_CLASSICAL, aad_context="vault-record-42")
    upgraded_env = hybrid.rewrap_envelope(legacy_env, bundle, bundle, target_suite=hybrid.SUITE_HYBRID_2027)
    verified_pt = hybrid.open_envelope(upgraded_env, bundle).decode("utf-8")

    return {
        "scenario": scenario,
        "description": description,
        "broken_classical": broken_classical,
        "broken_mlkem": broken_mlkem,
        "suite_outcomes": results,
        "live_rewrap_demo": {
            "from_suite": legacy_env["suite"],
            "to_suite": upgraded_env["suite"],
            "plaintext_preserved": verified_pt == sample_secret,
            "sha256_integrity": hashlib.sha256(verified_pt.encode("utf-8")).hexdigest()[:16],
        },
        "policies": [asdict(p) for p in POLICIES.values()],
    }
