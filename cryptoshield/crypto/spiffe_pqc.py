"""SPIFFE-PQC Zero-Trust Workload Identity (MTC-Bound SVIDs + X25519MLKEM768 Mutual Auth).

Issues short-lived SPIFFE Verifiable Identity Documents (SVIDs) as compact IETF PLANTS
Merkle Tree Certificates anchored to a FIPS 204 ML-DSA-44 SignedTreeHead (<1 KB per SVID),
and performs 1-RTT mutual challenge-response authentication + hybrid PQC session key binding.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
from dataclasses import dataclass
from typing import Any, Dict, Set

from cryptoshield.crypto import aead, hybrid, mlkem, mtc_pki, signatures, x25519

TRUST_DOMAIN = "cryptoshield-2027.internal"


@dataclass
class WorkloadIdentity:
    spiffe_id: str
    ed_sk: bytes
    ed_pk: bytes
    svid_mtc: mtc_pki.MTCProofCertificate


def bootstrap_spiffe_pqc_mesh(
    workloads: tuple[str, ...] = ("payments-api", "treasury-ledger", "audit-collector", "ml-inference"),
) -> Dict[str, Any]:
    """Bootstrap an MTC-backed SPIFFE-PQC Trust Domain and issue compact SVIDs for all workloads."""
    ca = mtc_pki.MerkleTreeCA()
    keypairs = {w: signatures.ed25519_keygen() for w in workloads}
    specs = [
        {
            "subject": f"spiffe://{TRUST_DOMAIN}/ns/prod/sa/{w}",
            "san_dns": [f"spiffe://{TRUST_DOMAIN}/ns/prod/sa/{w}", f"{w}.{TRUST_DOMAIN}"],
            "leaf_pubkey_b64": base64.b64encode(keypairs[w][1]).decode("ascii"),
        }
        for w in workloads
    ]
    sth, certs = ca.issue_batch(specs, validity_hours=24)
    identities = {
        w: WorkloadIdentity(
            spiffe_id=f"spiffe://{TRUST_DOMAIN}/ns/prod/sa/{w}",
            ed_sk=keypairs[w][0],
            ed_pk=keypairs[w][1],
            svid_mtc=certs[idx],
        )
        for idx, w in enumerate(workloads)
    }
    return {"ca": ca, "sth": sth, "identities": identities}


def spiffe_mutual_handshake(
    client: WorkloadIdentity,
    server: WorkloadIdentity,
    ca_pk: Any,
    sth: mtc_pki.SignedTreeHead,
    allowed_client_spiffe_ids: Set[str],
    seen_nonces: Set[bytes],
    replay_nonce: bytes | None = None,
) -> Dict[str, Any]:
    """Execute a 1-RTT SPIFFE-PQC mutual authentication & X25519MLKEM768 session key exchange."""
    c_nonce = replay_nonce if replay_nonce is not None else secrets.token_bytes(32)
    if c_nonce in seen_nonces:
        raise ValueError("REPLAY_BLOCKED: Client challenge nonce already consumed")
    seen_nonces.add(c_nonce)

    # 1. Client initiates with ephemeral X25519 + ML-KEM-768 key share & MTC SVID
    c_x_sk, c_x_pk = x25519.generate_keypair()
    c_m_ek, c_m_dk = mlkem.keygen()

    # 2. Server verifies Client MTC SVID & authorization policy
    if client.spiffe_id not in allowed_client_spiffe_ids:
        raise ValueError(f"AUTHZ_DENIED: SPIFFE ID {client.spiffe_id} not in allowlist")
    c_ver = mtc_pki.verify_mtc_certificate(client.svid_mtc, sth, ca_pk, expected_dns=client.spiffe_id)
    if not c_ver["valid"]:
        raise ValueError(f"CLIENT_SVID_INVALID: {c_ver.get('error')}")

    # 3. Server encapsulates hybrid X25519 + ML-KEM-768 and signs mutual transcript
    s_nonce = secrets.token_bytes(32)
    s_x_sk, s_x_pk = x25519.generate_keypair()
    ss_x_srv = x25519.derive_shared_secret(s_x_sk, c_x_pk)
    ss_m_srv, ct_m = mlkem.encaps(c_m_ek)
    shared_srv = hybrid.hybrid_combiner(ss_m_srv, ss_x_srv, s_x_pk, c_x_pk)

    transcript = hashlib.sha3_256(
        client.spiffe_id.encode()
        + server.spiffe_id.encode()
        + c_nonce
        + s_nonce
        + c_x_pk
        + s_x_pk
        + ct_m
    ).digest()
    s_pop = signatures.ed25519_sign(server.ed_sk, b"SPIFFE-PQC-SRV|" + transcript)

    # 4. Client verifies Server MTC SVID, Server PoP, and signs Client PoP
    s_ver = mtc_pki.verify_mtc_certificate(server.svid_mtc, sth, ca_pk, expected_dns=server.spiffe_id)
    if not s_ver["valid"]:
        raise ValueError(f"SERVER_SVID_INVALID: {s_ver.get('error')}")
    if not signatures.ed25519_verify(server.ed_pk, b"SPIFFE-PQC-SRV|" + transcript, s_pop):
        raise ValueError("SERVER_POP_INVALID")

    c_pop = signatures.ed25519_sign(client.ed_sk, b"SPIFFE-PQC-CLI|" + transcript)
    if not signatures.ed25519_verify(client.ed_pk, b"SPIFFE-PQC-CLI|" + transcript, c_pop):
        raise ValueError("CLIENT_POP_INVALID")

    ss_x_cli = x25519.derive_shared_secret(c_x_sk, s_x_pk)
    ss_m_cli = mlkem.decaps(c_m_dk, ct_m)
    shared_cli = hybrid.hybrid_combiner(ss_m_cli, ss_x_cli, s_x_pk, c_x_pk)

    key_srv = aead.hkdf_sha256(shared_srv, salt=transcript, info=b"SPIFFE-PQC-SESSION", length=32)
    key_cli = aead.hkdf_sha256(shared_cli, salt=transcript, info=b"SPIFFE-PQC-SESSION", length=32)
    keys_match = hmac.compare_digest(key_srv, key_cli)

    return {
        "mutual_auth_ok": True,
        "client_spiffe_id": client.spiffe_id,
        "server_spiffe_id": server.spiffe_id,
        "client_svid_bytes": len(client.svid_mtc.to_json_bytes()),
        "server_svid_bytes": len(server.svid_mtc.to_json_bytes()),
        "session_keys_match": keys_match,
        "session_key_fingerprint": hashlib.sha256(key_cli).hexdigest()[:16],
        "nonce_used": c_nonce,
    }


def run_spiffe_pqc_demo() -> Dict[str, Any]:
    """Run live SPIFFE-PQC mutual auth, unauthorized workload rejection, and nonce replay blocking."""
    mesh = bootstrap_spiffe_pqc_mesh()
    ca = mesh["ca"]
    sth = mesh["sth"]
    ids = mesh["identities"]
    seen: Set[bytes] = set()
    allowlist = {ids["payments-api"].spiffe_id}

    # 1. Authorized mutual handshake: payments-api <-> treasury-ledger
    ok = spiffe_mutual_handshake(
        ids["payments-api"], ids["treasury-ledger"], ca.mldsa_pk, sth, allowlist, seen
    )

    # 2. Replay attack with same nonce -> BLOCKED
    try:
        spiffe_mutual_handshake(
            ids["payments-api"],
            ids["treasury-ledger"],
            ca.mldsa_pk,
            sth,
            allowlist,
            seen,
            replay_nonce=ok["nonce_used"],
        )
        replay_blocked = False
    except ValueError as exc:
        replay_blocked = "REPLAY_BLOCKED" in str(exc)

    # 3. Unauthorized workload (ml-inference) attempting to access treasury-ledger -> BLOCKED
    try:
        spiffe_mutual_handshake(
            ids["ml-inference"], ids["treasury-ledger"], ca.mldsa_pk, sth, allowlist, seen
        )
        unauth_blocked = False
    except ValueError as exc:
        unauth_blocked = "AUTHZ_DENIED" in str(exc)

    return {
        "protocol": "SPIFFE-PQC-v1 (MTC SVIDs + FIPS 204 ML-DSA-44 CA + X25519MLKEM768)",
        "trust_domain": TRUST_DOMAIN,
        "mutual_auth_ok": ok["mutual_auth_ok"],
        "session_keys_match": ok["session_keys_match"],
        "client_spiffe_id": ok["client_spiffe_id"],
        "server_spiffe_id": ok["server_spiffe_id"],
        "svid_size_bytes": ok["client_svid_bytes"],
        "replay_blocked": replay_blocked,
        "unauthorized_workload_blocked": unauth_blocked,
    }
