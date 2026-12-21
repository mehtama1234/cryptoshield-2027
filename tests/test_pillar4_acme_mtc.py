"""Tests for Pillar 4: Drop-In Internal ACME Paired-Fingerprint Tree Certificate Server."""

from __future__ import annotations

import copy
import pytest

from cryptoshield.crypto import mtc_pki
from cryptoshield.crypto.acme_mtc_server import (
    AcmeMtcClient,
    AcmeMtcError,
    AcmeMtcServer,
    deserialize_mldsa_public_key,
    verify_enrolled_mtc,
)


def test_acme_directory_and_nonce_endpoints() -> None:
    with AcmeMtcServer(host="127.0.0.1", port=0, seed=b"Pillar4-ACME-DirTest-Seed-000001") as srv:
        client = AcmeMtcClient(srv.directory_url)
        directory = client.get_directory()

        assert directory["newNonce"].endswith("/new-nonce")
        assert directory["newAccount"].endswith("/new-account")
        assert directory["newOrder"].endswith("/new-order")
        assert directory["treeHead"].endswith("/tree-head")

        # HEAD /new-nonce issues unique nonces
        n1 = client.get_nonce(directory["newNonce"])
        n2 = client.get_nonce(directory["newNonce"])
        assert n1 and n2 and n1 != n2

        # GET /new-nonce also returns Replay-Nonce header and JSON nonce
        status, body, headers = client._request("GET", directory["newNonce"])
        assert status == 200
        assert body["nonce"] == headers["replay-nonce"]
        assert body["nonce"] not in (n1, n2)


def test_acme_mtc_full_enrollment_and_wire_savings() -> None:
    with AcmeMtcServer(host="127.0.0.1", port=0, seed=b"Pillar4-ACME-Enroll-Seed-0000002") as srv:
        client = AcmeMtcClient(srv.directory_url)
        result = client.enroll(["payments.internal", "vault.internal"])

        assert result["status"] == "enrolled"
        assert result["cert_id"].startswith("mtc-")
        assert result["dns_names"] == ["payments.internal", "vault.internal"]
        assert result["verification"]["valid"] is True
        assert result["verification"]["all_dns_verified"] is True
        assert result["verification"]["sth_signature_valid"] is True
        assert result["verification"]["merkle_proof_valid"] is True
        assert len(result["mtc_certificate"]["inclusion_proof"]) >= 3

        # Independently verify against GET /tree-head using mtc_pki directly
        th_resp = client.get_tree_head()
        ca_pk = deserialize_mldsa_public_key(th_resp["ca_public_key"])
        for dns in ("payments.internal", "vault.internal"):
            ver = mtc_pki.verify_mtc_certificate(
                cert=result["mtc_certificate"],
                signed_tree_head=th_resp["signed_tree_head"],
                ca_mldsa_pk=ca_pk,
                expected_dns=dns,
            )
            assert ver["valid"] is True
            assert ver["sth_signature_valid"] is True
            assert ver["merkle_proof_valid"] is True
            assert ver["dns_valid"] is True

        # Verify >70% wire-size savings vs. 3-tier ML-DSA X.509 chain (~14,000+ B)
        size = result["size_comparison"]
        assert size["x509_3tier_mldsa_bytes"] >= 14000
        assert size["wire_reduction_pct"] >= 70.0
        assert size["mtc_fits_tcp_iw10"] is True


def test_acme_single_use_replay_nonce_rejection() -> None:
    with AcmeMtcServer(host="127.0.0.1", port=0, seed=b"Pillar4-ACME-Nonce-Seed-00000003") as srv:
        client = AcmeMtcClient(srv.directory_url)
        directory = client.get_directory()

        nonce = client.get_nonce(directory["newNonce"])

        # First use succeeds
        status, acct, fresh_nonce = client.post_with_nonce(
            directory["newAccount"],
            {"contact": ["mailto:ops@payments.internal"], "termsOfServiceAgreed": True},
            nonce=nonce,
        )
        assert status == 201
        assert acct["status"] == "valid"
        assert fresh_nonce and fresh_nonce != nonce

        # Reusing the exact same nonce MUST be rejected with 400 badNonce
        with pytest.raises(AcmeMtcError) as exc_info:
            client.post_with_nonce(
                directory["newAccount"],
                {"contact": ["mailto:attacker@payments.internal"]},
                nonce=nonce,
            )
        assert exc_info.value.status == 400
        assert exc_info.value.body["type"] == "urn:ietf:params:acme:error:badNonce"
        assert exc_info.value.replay_nonce  # RFC 8555 returns fresh nonce on badNonce

        # Unknown/forged nonce is also rejected
        with pytest.raises(AcmeMtcError) as forged_exc:
            client.post_with_nonce(
                directory["newAccount"],
                {"contact": ["mailto:forged@payments.internal"]},
                nonce="forged-invalid-nonce-value",
            )
        assert forged_exc.value.status == 400
        assert forged_exc.value.body["type"] == "urn:ietf:params:acme:error:badNonce"


def test_acme_mtc_tampered_proof_and_sth_fail_verification() -> None:
    with AcmeMtcServer(host="127.0.0.1", port=0, seed=b"Pillar4-ACME-Tamper-Seed-0000004") as srv:
        client = AcmeMtcClient(srv.directory_url)
        result = client.enroll(["payments.internal", "vault.internal"], challenge_type="dns-01")
        assert result["challenge_type"] == "dns-01"

        cert = result["mtc_certificate"]
        sth = result["signed_tree_head"]
        ca_pk = result["ca_public_key"]

        # Sanity: unmodified proof passes
        assert verify_enrolled_mtc(cert, sth, ca_pk, expected_dns="payments.internal")["valid"] is True

        # 1) Tamper with a Merkle inclusion proof sibling hash
        tampered_proof_cert = copy.deepcopy(cert)
        orig_hash = tampered_proof_cert["inclusion_proof"][0]["hash"]
        flipped_first = "0" if orig_hash[0] != "0" else "1"
        tampered_proof_cert["inclusion_proof"][0]["hash"] = flipped_first + orig_hash[1:]
        ver_proof = verify_enrolled_mtc(
            tampered_proof_cert, sth, ca_pk, expected_dns="payments.internal"
        )
        assert ver_proof["valid"] is False
        assert ver_proof["merkle_proof_valid"] is False

        # 2) Tamper with SAN DNS list in leaf certificate
        tampered_san_cert = copy.deepcopy(cert)
        tampered_san_cert["san_dns"].append("evil.internal")
        ver_san = verify_enrolled_mtc(
            tampered_san_cert, sth, ca_pk, expected_dns="evil.internal"
        )
        assert ver_san["valid"] is False
        assert ver_san["merkle_proof_valid"] is False

        # 3) Tamper with Signed Tree Head merkle_root (invalidates ML-DSA-44 signature)
        tampered_sth = copy.deepcopy(sth)
        root_hex = tampered_sth["merkle_root"]
        tampered_sth["merkle_root"] = ("a" if root_hex[0] != "a" else "b") + root_hex[1:]
        ver_sth = verify_enrolled_mtc(cert, tampered_sth, ca_pk, expected_dns="payments.internal")
        assert ver_sth["valid"] is False
        assert ver_sth["sth_signature_valid"] is False


def test_acme_mtc_multiple_enrollments_share_signed_tree_head() -> None:
    with AcmeMtcServer(host="127.0.0.1", port=0, seed=b"Pillar4-ACME-Batch-Seed-00000005") as srv:
        client = AcmeMtcClient(srv.directory_url)
        first = client.enroll(["payments.internal", "vault.internal"])
        second = client.enroll(["ledger.internal"])

        assert second["signed_tree_head"]["batch_epoch"] > first["signed_tree_head"]["batch_epoch"]
        assert second["signed_tree_head"]["tree_size"] == first["signed_tree_head"]["tree_size"] + 1

        # Re-fetch first cert from /cert/<cert_id> and verify against latest /tree-head
        _, refreshed_first, _ = client._request("GET", first["certificate_url"])
        latest_th = client.get_tree_head()

        ver1 = verify_enrolled_mtc(
            refreshed_first["mtc_certificate"],
            latest_th["signed_tree_head"],
            latest_th["ca_public_key"],
            expected_dns="payments.internal",
        )
        ver2 = verify_enrolled_mtc(
            second["mtc_certificate"],
            latest_th["signed_tree_head"],
            latest_th["ca_public_key"],
            expected_dns="ledger.internal",
        )
        assert ver1["valid"] is True
        assert ver2["valid"] is True
