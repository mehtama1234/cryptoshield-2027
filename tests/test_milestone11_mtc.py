"""Milestone 11 Tests: Enterprise Private-PKI Merkle Tree Certificates (IETF PLANTS MTC)."""

from __future__ import annotations

import copy
import datetime as dt

import pytest

from cryptoshield.crypto import mldsa
from cryptoshield.crypto.mtc_pki import (
    MTCProofCertificate,
    MerkleTreeCA,
    SignedTreeHead,
    benchmark_mtc_vs_x509_wire_size,
    verify_mtc_certificate,
)


@pytest.fixture(scope="module")
def mtc_batch_16():
    """Module-scoped 16-service MTC batch signed once with FIPS 204 ML-DSA-44."""
    ca = MerkleTreeCA(seed=b"M11-Test-CA-Seed-16-Services-001")
    sth, certs = ca.issue_demo_batch(num_services=16, deterministic=True)
    return ca, sth, certs


def test_batch_issuance_structure_and_no_per_leaf_signature(mtc_batch_16):
    ca, sth, certs = mtc_batch_16
    assert isinstance(sth, SignedTreeHead)
    assert sth.tree_size == 16
    assert sth.batch_epoch == 1
    assert len(sth.merkle_root) == 64
    assert sth.signature["alg"] == "ML-DSA-44"
    assert sth.signature["fips204_sig_bytes"] == 2420

    assert len(certs) == 16
    for idx, cert in enumerate(certs):
        assert isinstance(cert, MTCProofCertificate)
        assert cert.leaf_index == idx
        assert cert.tree_id == sth.tree_id
        # 16 leaves -> depth log2(16) = 4 sibling hashes
        assert len(cert.inclusion_proof) == 4
        # Confirm NO per-leaf ML-DSA signature exists on MTCProofCertificate
        cert_dict = cert.to_dict()
        assert "signature" not in cert_dict
        assert set(cert_dict.keys()) == {
            "leaf_subject",
            "san_dns",
            "leaf_pubkey_b64",
            "leaf_index",
            "tree_id",
            "inclusion_proof",
        }


def test_verify_all_16_leaves_with_sth_caching(mtc_batch_16):
    ca, sth, certs = mtc_batch_16
    sth_cache: dict[str, bool] = {}

    for idx, cert in enumerate(certs):
        expected_dns = f"svc-{idx:02d}.cryptoshield.internal"
        res = verify_mtc_certificate(
            cert=cert,
            signed_tree_head=sth,
            ca_mldsa_pk=ca.public_key,
            expected_dns=expected_dns,
            sth_cache=sth_cache,
        )
        assert res["valid"] is True, f"Leaf {idx} failed: {res}"
        assert res["sth_signature_valid"] is True
        assert res["merkle_proof_valid"] is True
        assert res["dns_valid"] is True
        assert res["time_valid"] is True
        assert res["proof_steps"] == 4
        # First leaf verifies ML-DSA-44 signature; subsequent leaves hit client STH cache
        if idx == 0:
            assert res["sth_cache_hit"] is False
        else:
            assert res["sth_cache_hit"] is True


def test_verify_accepts_dict_representations_and_case_insensitive_dns(mtc_batch_16):
    ca, sth, certs = mtc_batch_16
    res = verify_mtc_certificate(
        cert=certs[3].to_dict(),
        signed_tree_head=sth.to_dict(),
        ca_mldsa_pk=ca.public_key,
        expected_dns="SVC-03.CRYPTOSHIELD.INTERNAL",
    )
    assert res["valid"] is True
    assert res["merkle_proof_valid"] is True
    assert res["dns_valid"] is True


def test_batch_32_and_non_power_of_two_tree_sizes():
    ca = MerkleTreeCA(seed=b"M11-Test-CA-Seed-NonPow2-Batch02")

    # 32 services (power of 2, depth 5)
    sth32, certs32 = ca.issue_demo_batch(num_services=32, deterministic=True)
    assert sth32.tree_size == 32
    assert len(certs32[0].inclusion_proof) == 5
    cache32: dict[str, bool] = {}
    for idx in (0, 15, 16, 31):
        res = verify_mtc_certificate(
            certs32[idx],
            sth32,
            ca.public_key,
            expected_dns=f"svc-{idx:02d}.cryptoshield.internal",
            sth_cache=cache32,
        )
        assert res["valid"] is True

    # Non-power-of-two (7 services) and single-leaf (1 service)
    for size in (1, 7):
        sth_n, certs_n = ca.issue_demo_batch(num_services=size, deterministic=True)
        cache_n: dict[str, bool] = {}
        for idx, cert in enumerate(certs_n):
            res = verify_mtc_certificate(
                cert,
                sth_n,
                ca.public_key,
                expected_dns=f"svc-{idx:02d}.cryptoshield.internal",
                sth_cache=cache_n,
            )
            assert res["valid"] is True


def test_reject_tampered_leaf_fields(mtc_batch_16):
    ca, sth, certs = mtc_batch_16
    base = certs[5].to_dict()

    # 1. Tampered leaf_subject
    tampered_subject = copy.deepcopy(base)
    tampered_subject["leaf_subject"] = "CN=evil.cryptoshield.internal"
    res = verify_mtc_certificate(tampered_subject, sth, ca.public_key)
    assert res["valid"] is False
    assert res["merkle_proof_valid"] is False

    # 2. Tampered san_dns
    tampered_san = copy.deepcopy(base)
    tampered_san["san_dns"] = ["admin.cryptoshield.internal"]
    res = verify_mtc_certificate(tampered_san, sth, ca.public_key, expected_dns="admin.cryptoshield.internal")
    assert res["valid"] is False
    assert res["merkle_proof_valid"] is False

    # 3. Tampered leaf_pubkey_b64
    tampered_pk = copy.deepcopy(base)
    tampered_pk["leaf_pubkey_b64"] = "A" * 43 + "="
    res = verify_mtc_certificate(tampered_pk, sth, ca.public_key)
    assert res["valid"] is False
    assert res["merkle_proof_valid"] is False

    # 4. Tampered leaf_index
    tampered_idx = copy.deepcopy(base)
    tampered_idx["leaf_index"] = 6
    res = verify_mtc_certificate(tampered_idx, sth, ca.public_key)
    assert res["valid"] is False
    assert res["merkle_proof_valid"] is False

    # 5. Tampered tree_id
    tampered_tree = copy.deepcopy(base)
    tampered_tree["tree_id"] = "mtc-epoch-9999"
    res = verify_mtc_certificate(tampered_tree, sth, ca.public_key)
    assert res["valid"] is False


def test_reject_tampered_inclusion_proof(mtc_batch_16):
    ca, sth, certs = mtc_batch_16
    base = certs[2].to_dict()

    # 1. Corrupt a byte in a sibling hash
    bad_hash = copy.deepcopy(base)
    orig_hex = bad_hash["inclusion_proof"][0]["hash"]
    flipped_first_char = "0" if orig_hex[0] != "0" else "1"
    bad_hash["inclusion_proof"][0]["hash"] = flipped_first_char + orig_hex[1:]
    res = verify_mtc_certificate(bad_hash, sth, ca.public_key)
    assert res["valid"] is False
    assert res["merkle_proof_valid"] is False

    # 2. Flip sibling side L <-> R
    bad_side = copy.deepcopy(base)
    bad_side["inclusion_proof"][0]["side"] = (
        "L" if bad_side["inclusion_proof"][0]["side"] == "R" else "R"
    )
    res = verify_mtc_certificate(bad_side, sth, ca.public_key)
    assert res["valid"] is False
    assert res["merkle_proof_valid"] is False

    # 3. Truncated inclusion proof
    truncated = copy.deepcopy(base)
    truncated["inclusion_proof"] = truncated["inclusion_proof"][:-1]
    res = verify_mtc_certificate(truncated, sth, ca.public_key)
    assert res["valid"] is False
    assert res["merkle_proof_valid"] is False


def test_reject_tampered_sth_and_wrong_ca_key(mtc_batch_16):
    ca, sth, certs = mtc_batch_16

    # Tamper STH merkle_root after signing
    tampered_sth = sth.to_dict()
    tampered_sth["merkle_root"] = "f" * 64
    res = verify_mtc_certificate(certs[0], tampered_sth, ca.public_key)
    assert res["valid"] is False
    assert res["sth_signature_valid"] is False

    # Tamper STH not_after after signing
    tampered_exp = sth.to_dict()
    tampered_exp["not_after"] = "2099-01-01T00:00:00+00:00"
    res = verify_mtc_certificate(certs[0], tampered_exp, ca.public_key)
    assert res["valid"] is False
    assert res["sth_signature_valid"] is False

    # Verify against a completely different CA's ML-DSA-44 public key
    other_pk, _ = mldsa.keygen(seed=b"Untrusted-Rogue-CA-Seed-00000001")
    res = verify_mtc_certificate(certs[0], sth, other_pk)
    assert res["valid"] is False
    assert res["sth_signature_valid"] is False


def test_reject_dns_san_mismatch(mtc_batch_16):
    ca, sth, certs = mtc_batch_16
    res = verify_mtc_certificate(
        cert=certs[0],
        signed_tree_head=sth,
        ca_mldsa_pk=ca.public_key,
        expected_dns="svc-01.cryptoshield.internal",
    )
    assert res["valid"] is False
    assert res["sth_signature_valid"] is True
    assert res["merkle_proof_valid"] is True
    assert res["dns_valid"] is False


def test_validity_window_enforcement(mtc_batch_16):
    ca, sth, certs = mtc_batch_16
    nb = dt.datetime.fromisoformat(sth.not_before)
    na = dt.datetime.fromisoformat(sth.not_after)

    # Before not_before -> rejected
    res_early = verify_mtc_certificate(
        cert=certs[0],
        signed_tree_head=sth,
        ca_mldsa_pk=ca.public_key,
        expected_dns="svc-00.cryptoshield.internal",
        now=nb - dt.timedelta(seconds=1),
    )
    assert res_early["valid"] is False
    assert res_early["time_valid"] is False

    # After not_after -> rejected
    res_expired = verify_mtc_certificate(
        cert=certs[0],
        signed_tree_head=sth,
        ca_mldsa_pk=ca.public_key,
        expected_dns="svc-00.cryptoshield.internal",
        now=na + dt.timedelta(seconds=1),
    )
    assert res_expired["valid"] is False
    assert res_expired["time_valid"] is False

    # Mid-window -> accepted
    res_ok = verify_mtc_certificate(
        cert=certs[0],
        signed_tree_head=sth,
        ca_mldsa_pk=ca.public_key,
        expected_dns="svc-00.cryptoshield.internal",
        now=nb + dt.timedelta(hours=1),
    )
    assert res_ok["valid"] is True
    assert res_ok["time_valid"] is True


def test_benchmark_mtc_vs_x509_wire_size_over_10x_reduction():
    bench16 = benchmark_mtc_vs_x509_wire_size(num_services=16)

    assert bench16["num_services"] == 16
    assert bench16["proof_depth"] == 4
    assert 10_000 <= bench16["x509_mldsa44_3tier_bytes"] <= 14_000
    assert bench16["mtc_proof_cert_json_bytes"] < 1_000
    assert bench16["mtc_proof_cert_binary_bytes"] < 1_000
    assert bench16["wire_size_reduction_factor"] > 10.0
    assert bench16["binary_wire_size_reduction_factor"] > 10.0
    assert bench16["ca_mldsa_signatures_per_batch"] == 1
    assert bench16["x509_mldsa_signatures_per_batch"] == 16
    assert bench16["mtc_fits_tcp_iw10"] is True
    assert bench16["x509_fits_tcp_iw10"] is False

    bench32 = benchmark_mtc_vs_x509_wire_size(num_services=32)
    assert bench32["proof_depth"] == 5
    assert bench32["mtc_proof_cert_json_bytes"] < 1_000
    assert bench32["wire_size_reduction_factor"] > 10.0
    assert bench32["mtc_fits_tcp_iw10"] is True
