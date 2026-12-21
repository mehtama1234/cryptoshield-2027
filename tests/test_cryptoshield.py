"""End-to-end verification suite for CryptoShield 2027."""

from __future__ import annotations

import json
import threading
import urllib.request

import pytest

from cryptoshield.agility.policy import AgilePolicyEngine, simulate_ai_break
from cryptoshield.audit.adversarial import run_adversarial_gauntlet
from cryptoshield.audit.wargame import render_certification_markdown, run_2027_zeroday_wargame
from cryptoshield.bench.slo import run_pqc_slo_benchmarks
from cryptoshield.cbom.pem_audit import (
    audit_pem_certificate,
    der_decode_oid,
    der_encode_oid,
    generate_sample_classical_pem,
)
from cryptoshield.cbom.portfolio import render_executive_markdown, scan_portfolio
from cryptoshield.cbom.sarif import evaluate_ci_gate, to_sarif
from cryptoshield.cbom.scanner import scan_directory
from cryptoshield.crypto import aead, file_vault, hybrid, hybrid_jwt, mldsa, mlkem, mlkem1024, pki, pq_ratchet, signatures, tls13_hybrid, trifamily, x25519
from cryptoshield.deploy.iac_gen import generate_iac_templates, write_iac_pack
from cryptoshield.kms.threshold import reconstruct_secret, run_pqc_threshold_ceremony, split_secret
from cryptoshield.kms.vault import CryptoAgileKMSVault
from cryptoshield.proxy.sidecar import run_live_sidecar_tunnel_demo
from cryptoshield.remediate.codemod import generate_remediation_plan
from cryptoshield.server import PROJECT_ROOT, SAMPLE_REPO, create_server
from cryptoshield.supplychain.attest import (
    MerkleTransparencyLog,
    create_slsa_attestation,
    verify_slsa_attestation,
)


def test_x25519_rfc7748_vector():
    """RFC 7748 Section 6.1 official Diffie-Hellman test vector."""
    alice_sk = bytes.fromhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
    alice_pk_expected = bytes.fromhex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
    bob_sk = bytes.fromhex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
    bob_pk_expected = bytes.fromhex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
    shared_expected = bytes.fromhex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742")

    alice_pk = x25519.x25519(alice_sk, x25519.BASEPOINT)
    bob_pk = x25519.x25519(bob_sk, x25519.BASEPOINT)
    assert alice_pk == alice_pk_expected
    assert bob_pk == bob_pk_expected
    assert x25519.derive_shared_secret(alice_sk, bob_pk) == shared_expected
    assert x25519.derive_shared_secret(bob_sk, alice_pk) == shared_expected


def test_chacha20_poly1305_rfc8439_vector():
    """RFC 8439 Section 2.8.2 official AEAD test vector."""
    key = bytes.fromhex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
    nonce = bytes.fromhex("070000004041424344454647")
    aad = bytes.fromhex("50515253c0c1c2c3c4c5c6c7")
    pt = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it."
    expected_ct = bytes.fromhex(
        "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6"
        "3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36"
        "92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc"
        "3ff4def08e4b7a9de576d26586cec64b6116"
    )
    expected_tag = bytes.fromhex("1ae10b594f09e26a7e902ecbd0600691")

    ct, tag = aead.aead_encrypt(key, nonce, pt, aad=aad)
    assert ct == expected_ct
    assert tag == expected_tag
    assert aead.aead_decrypt(key, nonce, ct, tag, aad=aad) == pt

    # Tamper detection
    bad_ct = bytearray(ct)
    bad_ct[0] ^= 0x01
    with pytest.raises(ValueError):
        aead.aead_decrypt(key, nonce, bytes(bad_ct), tag, aad=aad)


def test_mlkem768_fips203_roundtrip_and_implicit_rejection():
    """Verify FIPS 203 ML-KEM-768 sizes, NTT identity, encaps/decaps, and FO implicit rejection."""
    poly = [i % mlkem.Q for i in range(mlkem.N)]
    assert mlkem.intt(mlkem.ntt(poly)) == poly

    ek, dk = mlkem.keygen()
    assert len(ek) == 1184
    assert len(dk) == 2400

    for _ in range(3):
        ss_enc, ct = mlkem.encaps(ek)
        assert len(ss_enc) == 32
        assert len(ct) == 1088
        ss_dec = mlkem.decaps(dk, ct)
        assert ss_dec == ss_enc

        # Fujisaki-Okamoto implicit rejection on tampered ciphertext
        tampered = bytearray(ct)
        tampered[42] ^= 0x80
        ss_bad = mlkem.decaps(dk, bytes(tampered))
        assert len(ss_bad) == 32
        assert ss_bad != ss_enc


def test_ed25519_rfc8032_and_hybrid_signatures():
    """Verify RFC 8032 Ed25519 test vector 1 and Hybrid Ed25519+WOTS+-Merkle dual signatures."""
    sk = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
    pk_expected = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
    sig_expected = bytes.fromhex(
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
    )
    _, pk = signatures.ed25519_keygen(sk)
    assert pk == pk_expected
    sig = signatures.ed25519_sign(sk, b"")
    assert sig == sig_expected
    assert signatures.ed25519_verify(pk, b"", sig)

    # Hybrid dual signature
    hkp = signatures.generate_hybrid_signing_keypair()
    msg = b"Microsoft SFI Dec 2027 Hybrid Code-Signing Attestation"
    hsig = signatures.hybrid_sign(hkp, msg)
    ver = signatures.hybrid_verify(hkp.ed_pk, hkp.pqc_kp.pub_seed, hkp.pqc_kp.merkle_root, msg, hsig)
    assert ver["valid"] is True
    assert ver["ed25519_valid"] is True
    assert ver["pqc_valid"] is True

    # Simulate classical Ed25519 signature corruption under emergency kill-switch
    bad_ed_sig = dict(hsig)
    bad_ed_sig["ed25519_sig"] = "A" * 86 + "=="
    strict_hybrid = signatures.hybrid_verify(
        hkp.ed_pk, hkp.pqc_kp.pub_seed, hkp.pqc_kp.merkle_root, msg, bad_ed_sig,
        require_classical=True, require_pqc=True,
    )
    assert strict_hybrid["valid"] is False

    killswitch = signatures.hybrid_verify(
        hkp.ed_pk, hkp.pqc_kp.pub_seed, hkp.pqc_kp.merkle_root, msg, bad_ed_sig,
        require_classical=False, require_pqc=True,
    )
    assert killswitch["valid"] is True


def test_hybrid_envelope_and_rewrap():
    bundle = hybrid.generate_agile_bundle("test-bundle")
    secret = b"Highly sensitive financial & clinical record"

    for suite in hybrid.VALID_SUITES:
        env = hybrid.seal_envelope(secret, bundle, suite=suite, aad_context="unit-test")
        assert hybrid.open_envelope(env, bundle) == secret

    # Re-wrap legacy classical envelope to hybrid-2027
    legacy_env = hybrid.seal_envelope(secret, bundle, suite=hybrid.SUITE_CLASSICAL, aad_context="migrate-me")
    migrated = hybrid.rewrap_envelope(legacy_env, bundle, bundle, target_suite=hybrid.SUITE_HYBRID_2027)
    assert migrated["suite"] == hybrid.SUITE_HYBRID_2027
    assert migrated["migrated_from"] == hybrid.SUITE_CLASSICAL
    assert hybrid.open_envelope(migrated, bundle) == secret


def test_cbom_scanner_on_sample_repo():
    report = scan_directory(SAMPLE_REPO)
    assert report["files_scanned"] >= 3
    assert report["total_findings"] >= 6
    assert report["severity_counts"]["CRITICAL"] >= 2
    assert report["quantum_safe_count"] >= 2
    assert report["hndl_exposed_count"] >= 2
    cbom = report["cyclonedx_cbom"]
    assert cbom["bomFormat"] == "CycloneDX"
    assert cbom["specVersion"] == "1.6"
    assert len(cbom["components"]) == report["total_findings"]


def test_ai_break_simulator_and_policy_engine():
    # 1. Frontier AI breaks classical ECC/X25519 -> classical compromised, hybrid survives!
    res_classical = simulate_ai_break("frontier_ai_breaks_classical")
    by_id = {r["policy_id"]: r for r in res_classical["suite_outcomes"]}
    assert by_id["classical-legacy"]["compromised"] is True
    assert by_id["hybrid-pqc-2027"]["compromised"] is False
    assert by_id["pqc-strict-cnsa2"]["compromised"] is False
    assert res_classical["live_rewrap_demo"]["plaintext_preserved"] is True

    # 2. Novel cryptanalysis breaks ML-KEM-768 -> PQC-only compromised, hybrid STILL survives!
    res_mlkem = simulate_ai_break("frontier_ai_breaks_mlkem")
    by_id2 = {r["policy_id"]: r for r in res_mlkem["suite_outcomes"]}
    assert by_id2["classical-legacy"]["compromised"] is False
    assert by_id2["hybrid-pqc-2027"]["compromised"] is False
    assert by_id2["pqc-strict-cnsa2"]["compromised"] is True

    # 3. Policy hot-swap
    engine = AgilePolicyEngine("hybrid-pqc-2027")
    engine.set_policy("ai-emergency-killswitch", reason="zero-day-ecc-break")
    assert engine.active_policy.policy_id == "ai-emergency-killswitch"
    assert len(engine.audit_log()) == 2


def test_http_api_end_to_end():
    srv = create_server("127.0.0.1", 0)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        base = f"http://127.0.0.1:{port}"
        with opener.open(f"{base}/") as resp:
            assert resp.status == 200
            assert b"CryptoShield 2027" in resp.read()

        with opener.open(f"{base}/api/health") as resp:
            health = json.loads(resp.read().decode("utf-8"))
            assert health["status"] == "ok"

        req = urllib.request.Request(
            f"{base}/api/scan",
            data=json.dumps({}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with opener.open(req) as resp:
            scan = json.loads(resp.read().decode("utf-8"))
            assert scan["cyclonedx_cbom"]["specVersion"] == "1.6"

        req_lab = urllib.request.Request(
            f"{base}/api/crypto/lab",
            data=json.dumps({"message": "API live test", "tamper_test": True}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with opener.open(req_lab) as resp:
            lab = json.loads(resp.read().decode("utf-8"))
            assert lab["roundtrip_ok"] is True
            assert lab["tamper_rejected"] is True
            assert lab["signature_verification"]["valid"] is True

        req_sim = urllib.request.Request(
            f"{base}/api/simulate-break",
            data=json.dumps({"scenario": "frontier_ai_breaks_classical"}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with opener.open(req_sim) as resp:
            sim = json.loads(resp.read().decode("utf-8"))
            assert len(sim["suite_outcomes"]) == 3

        req_tls = urllib.request.Request(
            f"{base}/api/tls13/handshake",
            data=json.dumps({"group": "X25519MLKEM768"}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with opener.open(req_tls) as resp:
            tls = json.loads(resp.read().decode("utf-8"))
            assert tls["handshake_ok"] is True
            assert tls["hndl_wiretap_attack"]["status"] == "HNDL_IMMUNE"

        req_rem = urllib.request.Request(
            f"{base}/api/remediate",
            data=json.dumps({"apply": False}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with opener.open(req_rem) as resp:
            rem = json.loads(resp.read().decode("utf-8"))
            assert rem["after"]["readiness_score"] == 100
            assert rem["after"]["critical"] == 0

        req_gate = urllib.request.Request(
            f"{base}/api/gate",
            data=json.dumps({"min_score": 80}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with opener.open(req_gate) as resp:
            gate = json.loads(resp.read().decode("utf-8"))
            assert gate["gate"]["passed"] is False
            assert gate["sarif"]["version"] == "2.1.0"

        with opener.open(f"{base}/api/jwks.json") as resp:
            jwks = json.loads(resp.read().decode("utf-8"))
            assert jwks["keys"][0]["alg"] == hybrid_jwt.ALG_HYBRID_2027

        req_jwt = urllib.request.Request(
            f"{base}/api/jwt/forgery-test",
            data=json.dumps({}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with opener.open(req_jwt) as resp:
            jres = json.loads(resp.read().decode("utf-8"))
            assert jres["classical_verifier"]["status"] == "FORGERY_ACCEPTED"
            assert jres["hybrid_2027_verifier"]["status"] == "FORGERY_BLOCKED"

        req_kms = urllib.request.Request(
            f"{base}/api/kms/rotate",
            data=json.dumps({"target_suite": hybrid.SUITE_HYBRID_2027}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with opener.open(req_kms) as resp:
            kres = json.loads(resp.read().decode("utf-8"))
            assert kres["vault_status"]["pqc_coverage_pct"] == 100.0
            assert kres["vault_status"]["audit_ledger"]["valid"] is True

        req_att = urllib.request.Request(
            f"{base}/api/supplychain/attest",
            data=json.dumps({"release_version": "2027.1.0"}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with opener.open(req_att) as resp:
            ares = json.loads(resp.read().decode("utf-8"))
            assert ares["verification"]["verified"] is True
            assert ares["verification"]["transparency_log_ok"] is True

        req_bench = urllib.request.Request(
            f"{base}/api/benchmarks/slo",
            data=json.dumps({"iterations": 1}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with opener.open(req_bench) as resp:
            bres = json.loads(resp.read().decode("utf-8"))
            assert bres["slo_assessment"]["client_key_share_fits_single_1500b_mtu"] is True
            assert bres["slo_assessment"]["hybrid_hndl_immune"] is True

        req_rat = urllib.request.Request(
            f"{base}/api/ratchet/simulate",
            data=b"{}",
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with opener.open(req_rat) as resp:
            rres = json.loads(resp.read().decode("utf-8"))
            assert rres["forward_secrecy_msg1"]["status"] == "FORWARD_SECRET_PROTECTED"
            assert rres["post_compromise_healing_msg4"]["status"] == "SELF_HEALED_PQ_RATCHET"

        req_thr = urllib.request.Request(
            f"{base}/api/threshold/ceremony",
            data=json.dumps({"threshold_k": 3, "total_n": 5}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with opener.open(req_thr) as resp:
            tres = json.loads(resp.read().decode("utf-8"))
            assert tres["insufficient_quorum_test"]["blocked"] is True
            assert tres["valid_quorum_recovery"]["exact_match"] is True

        req_mldsa = urllib.request.Request(
            f"{base}/api/mldsa/lab",
            data=json.dumps({"message": "API FIPS 204 ML-DSA-44 test"}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with opener.open(req_mldsa) as resp:
            mres = json.loads(resp.read().decode("utf-8"))
            assert mres["verification"]["valid"] is True
            assert mres["verification"]["families_passed"] == 3
            assert mres["tamper_rejected"] is True

        req_sc = urllib.request.Request(
            f"{base}/api/sidecar/demo",
            data=b"{}",
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with opener.open(req_sc) as resp:
            sres = json.loads(resp.read().decode("utf-8"))
            assert sres["tunnel_ok"] is True
            assert sres["tunnel_protocol"] == "X25519MLKEM768+ML-DSA-44"

        req_g = urllib.request.Request(
            f"{base}/api/audit/gauntlet",
            data=b"{}",
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with opener.open(req_g) as resp:
            gres = json.loads(resp.read().decode("utf-8"))
            assert gres["all_passed"] is True
            assert gres["passed_count"] == 5

        req_pem = urllib.request.Request(
            f"{base}/api/pem/audit",
            data=b"{}",
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with opener.open(req_pem) as resp:
            pres = json.loads(resp.read().decode("utf-8"))
            assert pres["verdict"] == "CLASSICAL_VULNERABLE_2027"
            assert pres["upgraded_hybrid_certificate"] is not None

        req_iac = urllib.request.Request(
            f"{base}/api/deploy/iac",
            data=json.dumps({"service_name": "payments-api"}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with opener.open(req_iac) as resp:
            ires = json.loads(resp.read().decode("utf-8"))
            assert len(ires["templates"]) == 3

        req_cnsa = urllib.request.Request(
            f"{base}/api/cnsa2/lab",
            data=json.dumps({"payload_kb": 32}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with opener.open(req_cnsa) as resp:
            cres = json.loads(resp.read().decode("utf-8"))
            assert cres["roundtrip_ok"] is True
            assert cres["chunk_reorder_blocked"] is True
            assert cres["chunk_truncation_blocked"] is True

        req_wg = urllib.request.Request(
            f"{base}/api/wargame/run",
            data=b"{}",
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with opener.open(req_wg) as resp:
            wres = json.loads(resp.read().decode("utf-8"))
            assert wres["certificate"]["overall_verdict"] == "CERTIFIED_2027_READY"
            assert wres["mldsa44_signature_verified"] is True

        for ep in ("/api/mtc/benchmark", "/api/lms/demo", "/api/trikem/lab", "/api/ast/codemod"):
            req_p = urllib.request.Request(
                f"{base}{ep}",
                data=b"{}",
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with opener.open(req_p) as resp:
                assert resp.status == 200
                payload = json.loads(resp.read().decode("utf-8"))
                assert "error" not in payload
    finally:
        srv.shutdown()
        srv.server_close()


def test_hybrid_pki_chain_revocation_and_killswitch():
    bundle = pki.create_demo_pki_chain(leaf_dns="vault.acme.internal")
    chain = bundle["chain"]
    root = bundle["root"].cert

    ok = pki.verify_certificate_chain(chain, trust_anchor_root=root, expected_dns="vault.acme.internal")
    assert ok["valid"] is True
    assert ok["chain_length"] == 3

    # DNS SAN mismatch rejected
    bad_dns = pki.verify_certificate_chain(chain, trust_anchor_root=root, expected_dns="evil.example.com")
    assert bad_dns["valid"] is False

    # Revocation rejected
    rev = pki.verify_certificate_chain(
        chain, trust_anchor_root=root, revoked_serials={chain[0].tbs["serial"]}
    )
    assert rev["valid"] is False

    # Classical Ed25519 broken -> strict hybrid rejects, PQC kill-switch survives
    corrupted_leaf = pki.HybridCertificate(
        tbs=chain[0].tbs,
        signature={**chain[0].signature, "ed25519_sig": "A" * 86 + "=="},
    )
    corrupted_chain = [corrupted_leaf, chain[1], chain[2]]
    assert pki.verify_certificate_chain(corrupted_chain, trust_anchor_root=root)["valid"] is False
    assert (
        pki.verify_certificate_chain(
            corrupted_chain, trust_anchor_root=root, require_classical=False, require_pqc=True
        )["valid"]
        is True
    )


def test_live_tcp_tls13_hybrid_vs_classical_hndl_wiretap():
    secret_wire = "POST /v1/wire | AMOUNT=$42,500,000 | DEST=CH93-2027"

    # Hybrid X25519MLKEM768 over live TCP loopback -> HNDL wiretap IMMUNE
    hyb = tls13_hybrid.run_live_tls13_session(
        group=tls13_hybrid.GROUP_X25519_MLKEM768,
        app_request=secret_wire,
    )
    assert hyb["handshake_ok"] is True
    assert hyb["server_received_request"] == secret_wire
    assert hyb["hndl_wiretap_attack"]["wire_compromised"] is False
    assert hyb["hndl_wiretap_attack"]["status"] == "HNDL_IMMUNE"

    # Classical X25519 over live TCP loopback -> HNDL wiretap DECRYPTS exact payload!
    cls = tls13_hybrid.run_live_tls13_session(
        group=tls13_hybrid.GROUP_X25519_CLASSICAL,
        app_request=secret_wire,
    )
    assert cls["handshake_ok"] is True
    assert cls["hndl_wiretap_attack"]["wire_compromised"] is True
    assert cls["hndl_wiretap_attack"]["status"] == "WIRETAP_DECRYPTED"
    assert cls["hndl_wiretap_attack"]["recovered_app_data"] == secret_wire


def test_codemod_remediation_and_sarif_ci_gate():
    plan = generate_remediation_plan(SAMPLE_REPO, apply_in_place=False)
    assert plan["files_modified"] >= 2
    assert plan["before"]["readiness_score"] < 50
    assert plan["after"]["readiness_score"] == 100
    assert plan["after"]["critical"] == 0
    assert plan["after"]["hndl_exposed"] == 0
    assert "X25519MLKEM768" in plan["combined_patch"]
    assert "sha3_256" in plan["combined_patch"]

    before_report = scan_directory(SAMPLE_REPO)
    gate_before = evaluate_ci_gate(before_report, min_score=80)
    assert gate_before["passed"] is False
    sarif = to_sarif(before_report)
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) >= 6


def test_hybrid_jwt_and_ai_forgery_defense():
    auth = hybrid_jwt.HybridJWTAuthority()
    jwks = auth.jwks()
    assert len(jwks["keys"]) == 1
    assert jwks["keys"][0]["pqc_alg"] == "WOTS+-Merkle-SHA256"

    tok = auth.issue_token(subject="alice@acme.internal", roles=["engineer"])
    ver = auth.verify_token(tok)
    assert ver["valid"] is True
    assert ver["claims"]["sub"] == "alice@acme.internal"

    # Expired token rejected
    expired = auth.verify_token(tok, now_ts=ver["claims"]["exp"] + 10)
    assert expired["valid"] is False

    # Frontier-AI Ed25519 key theft forgery proof
    sim = auth.simulate_ai_jwt_forgery("superadmin@acme.internal")
    assert sim["classical_verifier"]["status"] == "FORGERY_ACCEPTED"
    assert sim["hybrid_2027_verifier"]["status"] == "FORGERY_BLOCKED"
    assert sim["legitimate_hybrid_token_valid"] is True


def test_kms_vault_fleet_rotation_and_tamper_evident_ledger():
    vault = CryptoAgileKMSVault(":memory:")
    try:
        before = vault.seed_enterprise_vault()
        assert before["total_records"] == 6
        assert before["pqc_protected_records"] == 1
        assert before["audit_ledger"]["valid"] is True

        # Rotate fleet to Hybrid X25519MLKEM768
        rot = vault.rotate_fleet(target_suite=hybrid.SUITE_HYBRID_2027)
        assert rot["records_migrated"] == 6
        assert rot["vault_status"]["pqc_coverage_pct"] == 100.0
        assert rot["vault_status"]["audit_ledger"]["valid"] is True

        # Verify plaintext intact after re-wrap
        assert "SWIFT BIC=ACMEUS33" in vault.get_secret("rec-treasury-01")
        assert "Genomic Biomarker Map" in vault.get_secret("rec-hipaa-02")

        # Tamper with 1 historical audit ledger row directly in SQLite -> MUST be detected!
        vault._conn.execute("UPDATE audit_ledger SET event_type = 'TAMPERED' WHERE seq_id = 2")
        vault._conn.commit()
        tampered_check = vault.verify_audit_ledger()
        assert tampered_check["valid"] is False
        assert "Tampered payload" in tampered_check["error"]
    finally:
        vault.close()


def test_portfolio_scanner_and_executive_markdown():
    port = scan_portfolio(PROJECT_ROOT, repo_names=["sample_enterprise_repo", "web"])
    assert port["repos_scanned"] == 2
    assert port["repos"][0]["repo_name"] == "sample_enterprise_repo"  # Highest urgency ranked #1
    md = render_executive_markdown(port)
    assert "# Executive 2027 Post-Quantum Cryptography Readiness Briefing" in md
    assert "sample_enterprise_repo" in md


def test_supplychain_slsa_attestation_and_tamper_detection():
    tlog = MerkleTransparencyLog()
    # Append a prior log entry so Merkle inclusion proof has depth >= 1
    tlog.append(b"prior-release-entry")
    bundle = create_slsa_attestation(SAMPLE_REPO, release_version="2027.1.0", tlog=tlog)

    ver = verify_slsa_attestation(bundle, target_path=SAMPLE_REPO)
    assert ver["verified"] is True
    assert ver["artifact_digest_ok"] is True
    assert ver["pki_chain_ok"] is True
    assert ver["hybrid_signature_ok"] is True
    assert ver["transparency_log_ok"] is True
    assert len(bundle["transparency_log"]["inclusion_proof"]) >= 1

    # Tamper with SLSA provenance statement -> MUST fail signature & transparency log
    tampered = json.loads(json.dumps(bundle))
    tampered["statement"]["predicate"]["buildDefinition"]["externalParameters"]["release_version"] = "9.9.9-evil"
    bad = verify_slsa_attestation(tampered, target_path=SAMPLE_REPO)
    assert bad["verified"] is False
    assert bad["hybrid_signature_ok"] is False
    assert bad["transparency_log_ok"] is False


def test_pqc_slo_benchmarks():
    res = run_pqc_slo_benchmarks(iterations=1)
    assert res["wire_and_size_budgets_bytes"]["x25519mlkem768_client_key_share"] == 1216
    assert res["wire_and_size_budgets_bytes"]["x25519mlkem768_server_key_share"] == 1120
    assert res["slo_assessment"]["client_key_share_fits_single_1500b_mtu"] is True
    assert res["slo_assessment"]["hybrid_hndl_immune"] is True
    assert res["slo_assessment"]["classical_hndl_vulnerable"] is True


def test_pqxdh_and_hybrid_pq_ratchet_forward_secrecy_and_self_healing():
    res = pq_ratchet.simulate_pq_ratchet_compromise()
    assert res["forward_secrecy_msg1"]["compromised"] is False
    assert res["forward_secrecy_msg1"]["status"] == "FORWARD_SECRET_PROTECTED"
    assert res["active_compromise_msg2"]["compromised"] is True
    assert res["post_compromise_healing_msg4"]["compromised"] is False
    assert res["post_compromise_healing_msg4"]["status"] == "SELF_HEALED_PQ_RATCHET"
    assert res["final_epoch"] >= 2


def test_shamir_gf256_and_hybrid_pqc_threshold_ceremony():
    secret = b"CryptoShield-2027-Root-CA-Master-Seed-9941!"
    shares = split_secret(secret, threshold_k=3, total_n=5)
    assert len(shares) == 5

    # Any 3 of 5 shares reconstruct exact secret
    assert reconstruct_secret([shares[0], shares[1], shares[2]]) == secret
    assert reconstruct_secret([shares[1], shares[3], shares[4]]) == secret
    assert reconstruct_secret([shares[0], shares[2], shares[4]]) == secret

    # Any 2 of 5 shares do NOT reconstruct secret
    assert reconstruct_secret([shares[0], shares[1]]) != secret

    # Full Hybrid PQC 3-of-5 Custodian Ceremony
    cer = run_pqc_threshold_ceremony(master_secret=secret, threshold_k=3, total_n=5)
    assert cer["insufficient_quorum_test"]["blocked"] is True
    assert cer["valid_quorum_recovery"]["exact_match"] is True
    assert len(cer["custodian_envelopes"]) == 5


def test_fips204_mldsa44_ntt_sign_verify_and_tamper():
    # Verify NTT/INTT identity over Z_8380417
    poly = [(i * 12345) % mldsa.Q for i in range(mldsa.N)]
    assert mldsa.intt(mldsa.ntt(poly)) == poly

    pk, sk = mldsa.keygen()
    msg = b"Microsoft Dec 2027 FIPS 204 ML-DSA-44 Code Signing Payload"
    sig = mldsa.sign(sk, msg)
    assert mldsa.verify(pk, msg, sig) is True
    assert mldsa.verify(pk, msg + b"tampered", sig) is False

    # Tamper with z vector -> rejected
    bad_sig = json.loads(json.dumps(sig))
    bad_sig["z"][0][0] += 1
    assert mldsa.verify(pk, msg, bad_sig) is False


def test_trifamily_signature_and_dual_break_survival():
    res = trifamily.run_trifamily_lab("Tri-Family Root Signing Test")
    assert res["verification"]["valid"] is True
    assert res["verification"]["families_passed"] == 3
    assert res["tamper_rejected"] is True

    # Simulate simultaneous ECC + Lattice break -> strict 3-of-3 rejects, hash-only kill-switch survives!
    kp = trifamily.generate_trifamily_keypair()
    msg = b"Critical Root Firmware Update"
    sig = trifamily.trifamily_sign(kp, msg)
    corrupted = dict(sig)
    corrupted["ed25519_sig"] = "A" * 86 + "=="
    corrupted["mldsa44_sig"] = {**sig["mldsa44_sig"], "c_tilde": "00" * 32}

    strict = trifamily.trifamily_verify(kp, msg, corrupted, require_ecc=True, require_lattice=True, require_hash=True)
    assert strict["valid"] is False
    assert strict["families_passed"] == 1

    hash_killswitch = trifamily.trifamily_verify(
        kp, msg, corrupted, require_ecc=False, require_lattice=False, require_hash=True
    )
    assert hash_killswitch["valid"] is True


def test_live_three_socket_hybrid_pqc_sidecar_tunnel():
    res = run_live_sidecar_tunnel_demo("/v1/legacy-ledger/balance?acct=TEST-2027")
    assert res["tunnel_ok"] is True
    assert res["tunnel_protocol"] == "X25519MLKEM768+ML-DSA-44"
    assert res["legacy_backend_response"]["requested_path"] == "/v1/legacy-ledger/balance?acct=TEST-2027"
    assert res["legacy_backend_response"]["balance_usd"] == 128500000.00
    assert res["wire_bytes"]["req_wire_bytes"] > 1000
    assert res["wire_bytes"]["resp_wire_bytes"] > 1000


def test_adversarial_security_gauntlet():
    res = run_adversarial_gauntlet()
    assert res["all_passed"] is True
    assert res["passed_count"] == 5
    assert res["total_vectors"] == 5


def test_asn1_der_pem_x509_auditor_and_hybrid_upgrade():
    # Exact ASN.1 OID round-trip for NIST FIPS 204 ML-DSA-44 and RSA
    for oid in ("1.2.840.113549.1.1.11", "2.16.840.1.101.3.4.3.17", "2.16.840.1.101.3.4.4.2"):
        tlv = der_encode_oid(oid)
        assert der_decode_oid(tlv[2:]) == oid

    pem = generate_sample_classical_pem("legacy-api.acme.internal")
    res = audit_pem_certificate(pem, upgrade_to_hybrid=True)
    assert res["verdict"] == "CLASSICAL_VULNERABLE_2027"
    assert res["ms_2027_compliant"] is False
    oids = {o["oid"] for o in res["detected_oids"]}
    assert "1.2.840.113549.1.1.1" in oids
    assert "1.2.840.113549.1.1.11" in oids
    assert res["upgraded_hybrid_certificate"]["chain_length"] == 3


def test_production_iac_pack_generator(tmp_path):
    templates = generate_iac_templates(service_name="billing-core", min_readiness_score=85)
    assert len(templates) == 3
    assert any("X25519MLKEM768" in v for v in templates.values())
    assert any("ML-DSA-44" in v for v in templates.values())
    assert any("upload-sarif" in v for v in templates.values())

    pack = write_iac_pack(tmp_path / "iac", service_name="billing-core", min_readiness_score=85)
    assert len(pack["files_written"]) == 3


def test_fips203_mlkem1024_and_cnsa2_negotiator():
    ek, dk = mlkem1024.keygen()
    assert len(ek) == 1568
    assert len(dk) == 3168

    ss, ct = mlkem1024.encaps(ek)
    assert len(ct) == 1568
    assert mlkem1024.decaps(dk, ct) == ss

    # Implicit rejection on tampered ciphertext
    bad_ct = bytearray(ct)
    bad_ct[100] ^= 0x40
    assert mlkem1024.decaps(dk, bytes(bad_ct)) != ss

    # Downgrade-resistant negotiator
    ok = mlkem1024.negotiate_cnsa2_suite(
        ["X25519-ChaCha20Poly1305", "X25519MLKEM1024-ChaCha20Poly1305"], require_cnsa2_level5=True
    )
    assert ok["negotiated"] is True
    assert ok["selected_suite"] == "X25519MLKEM1024-ChaCha20Poly1305"

    blocked = mlkem1024.negotiate_cnsa2_suite(["X25519-ChaCha20Poly1305"], require_cnsa2_level5=False)
    assert blocked["negotiated"] is False


def test_cnsa2_chunked_file_vault_and_reorder_truncation_defense():
    res = file_vault.run_cnsa2_vault_lab(payload_kb=48)
    assert res["roundtrip_ok"] is True
    assert res["chunk_reorder_blocked"] is True
    assert res["chunk_truncation_blocked"] is True
    assert res["classical_downgrade_rejected"] is True
    assert res["metrics"]["total_chunks"] == 3


def test_2027_zeroday_wargame_and_board_certification():
    res = run_2027_zeroday_wargame(SAMPLE_REPO)
    cert = res["certificate"]
    assert cert["overall_verdict"] == "CERTIFIED_2027_READY"
    assert cert["stages_passed"] == 6
    assert cert["total_stages"] == 6
    assert res["mldsa44_signature_verified"] is True

    md = render_certification_markdown(res)
    assert "CERTIFIED_2027_READY" in md
    assert "FIPS 204 ML-DSA-44" in md


def test_readme_documents_all_milestones():
    readme = (PROJECT_ROOT / "README.md").read_text(encoding="utf-8")
    for token in (
        "Three Independent Math Families",
        "Paired-fingerprint tree certificates",
        "Automatic Code Repair",
        "Zero-Code Network Wrapper",
        "Emergency Switch",
        "WHITEPAPER-FIRST-PRINCIPLES-2027.md",
    ):
        assert token in readme
