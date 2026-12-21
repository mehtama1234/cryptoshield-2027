"""Command-Line Interface for CryptoShield 2027."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from cryptoshield.agility.policy import simulate_ai_break
from cryptoshield.audit.adversarial import run_adversarial_gauntlet
from cryptoshield.audit.continuous_assurance import ContinuousAssuranceEngine, verify_assurance_bundle
from cryptoshield.audit.doctor import run_doctor
from cryptoshield.audit.html_report import generate_executive_html_dossier
from cryptoshield.audit.wargame import render_certification_markdown, run_2027_zeroday_wargame
from cryptoshield.bench.slo import run_pqc_slo_benchmarks
from cryptoshield.cbom.pem_audit import audit_pem_certificate, generate_sample_classical_pem
from cryptoshield.cbom.portfolio import render_executive_markdown, scan_portfolio
from cryptoshield.cbom.sarif import evaluate_ci_gate, to_sarif
from cryptoshield.cbom.scanner import scan_directory
from cryptoshield.crypto import acme_mtc_server, backend, file_vault, hpke_pqc, hybrid, hybrid_jwt, mtc_pki, native_bridge, pq_ratchet, pq_treekem, signatures, slh_dsa, spiffe_pqc, tls13_hybrid, tls13_mtc, trifamily
from cryptoshield.deploy.iac_gen import write_iac_pack
from cryptoshield.kms.quorum_sign import run_quorum_governance_demo
from cryptoshield.kms.threshold import run_pqc_threshold_ceremony
from cryptoshield.kms.vault import CryptoAgileKMSVault
from cryptoshield.proxy.pqc_rpc import run_pqc_rpc_gateway_demo
from cryptoshield.proxy.sidecar import run_live_sidecar_tunnel_demo
from cryptoshield.proxy.traffic_sniffer import build_sample_tls_client_hello, parse_tls_client_hello
from cryptoshield.remediate import ast_codemod, multilang, pr_bot, pr_orchestrator
from cryptoshield.remediate.codemod import generate_remediation_plan
from cryptoshield.server import PROJECT_ROOT, SAMPLE_REPO, run_server
from cryptoshield.supplychain import stateful_lms
from cryptoshield.supplychain.attest import create_slsa_attestation, verify_slsa_attestation


def _cmd_scan(args: argparse.Namespace) -> None:
    target = Path(args.path) if args.path else SAMPLE_REPO
    report = scan_directory(
        target,
        data_shelf_life_years=args.shelf_life,
        migration_months=args.migration_months,
    )
    if args.out:
        Path(args.out).write_text(json.dumps(report["cyclonedx_cbom"], indent=2), encoding="utf-8")
    print(f"=== CryptoShield 2027 CBOM Scan: {report['target']} ===")
    print(f"Files Scanned        : {report['files_scanned']}")
    print(f"Total Findings       : {report['total_findings']}")
    print(f"2027 Readiness Score : {report['readiness_score']}/100")
    print(f"Months to Dec 2027   : {report['months_to_ms_2027_deadline']}")
    print(f"Severity Breakdown   : {report['severity_counts']}")
    print(f"HNDL Exposed Assets  : {report['hndl_exposed_count']}")
    if args.out:
        print(f"CycloneDX 1.6 CBOM   : written to {args.out}")


def _cmd_demo(_: argparse.Namespace) -> None:
    print("=== CryptoShield 2027 End-to-End Hybrid PQC Demo ===")
    bundle = hybrid.generate_agile_bundle("demo-2027")
    secret = b"Zero-Trust Hybrid PQC Payload protected for Microsoft Dec 2027 SFI target."
    env = hybrid.seal_envelope(secret, bundle, suite=hybrid.SUITE_HYBRID_2027, aad_context="cli-demo")
    opened = hybrid.open_envelope(env, bundle)
    assert opened == secret

    sig_kp = signatures.generate_hybrid_signing_keypair()
    sig = signatures.hybrid_sign(sig_kp, secret)
    ver = signatures.hybrid_verify(
        sig_kp.ed_pk, sig_kp.pqc_kp.pub_seed, sig_kp.pqc_kp.merkle_root, secret, sig
    )
    assert ver["valid"]

    print(f"Hybrid KEM Suite     : {env['suite']}")
    print(f"Seal Latency         : {env['metrics']['seal_ms']} ms")
    print(f"Envelope Size        : {env['metrics']['envelope_bytes']} bytes")
    print(f"Decrypt Integrity    : OK ({len(opened)} bytes verified)")
    print(f"Hybrid Signature     : {sig['scheme']} -> valid={ver['valid']}")


def _cmd_simulate(args: argparse.Namespace) -> None:
    res = simulate_ai_break(scenario=args.scenario)
    print(f"=== AI-Break Resilience Simulation: {res['scenario']} ===")
    print(res["description"])
    for item in res["suite_outcomes"]:
        print(f"  - {item['policy_name']:40s} | {item['status']:11s} | {item['detail']}")
    rewrap = res["live_rewrap_demo"]
    print(
        f"Live Re-Wrap Migration: {rewrap['from_suite']} -> {rewrap['to_suite']} "
        f"(integrity={rewrap['plaintext_preserved']})"
    )


def _cmd_tls13(args: argparse.Namespace) -> None:
    res = tls13_hybrid.run_live_tls13_session(group=args.group)
    print(f"=== Live TCP Loopback TLS 1.3 Session ({res['selected_group']}) ===")
    print(f"Handshake + App Data : OK={res['handshake_ok']} ({res['latency_ms']} ms)")
    print(f"Hybrid PKI Chain     : {res['pki_chain_verification']['chain_length']} certs verified ({res['pki_chain_verification']['leaf_subject']})")
    print(f"Total Wire Bytes     : {res['total_wire_bytes']} B across {len(res['wire_summary'])} records")
    hndl = res["hndl_wiretap_attack"]
    print(f"HNDL Wiretap Proof   : {hndl['status']} | {hndl['detail']}")


def _cmd_remediate(args: argparse.Namespace) -> None:
    target = Path(args.path) if args.path else SAMPLE_REPO
    plan = generate_remediation_plan(target, apply_in_place=args.apply)
    if args.patch_out:
        Path(args.patch_out).write_text(plan["combined_patch"], encoding="utf-8")
    print(f"=== CryptoShield 2027 Auto-Remediation Codemod: {plan['target']} ===")
    print(f"Files Modified       : {plan['files_modified']} (applied_in_place={plan['applied_in_place']})")
    print(f"2027 Readiness Score : {plan['before']['readiness_score']}/100 -> {plan['after']['readiness_score']}/100 (+{plan['score_delta']})")
    print(f"CRITICAL Findings    : {plan['before']['critical']} -> {plan['after']['critical']}")
    print(f"HNDL Exposed Assets  : {plan['before']['hndl_exposed']} -> {plan['after']['hndl_exposed']}")
    if args.patch_out:
        print(f"Unified Patch        : written to {args.patch_out}")


def _cmd_gate(args: argparse.Namespace) -> None:
    target = Path(args.path) if args.path else SAMPLE_REPO
    report = scan_directory(target)
    gate = evaluate_ci_gate(report, min_score=args.min_score, fail_on_critical=not args.allow_critical)
    if args.sarif_out:
        Path(args.sarif_out).write_text(json.dumps(to_sarif(report), indent=2), encoding="utf-8")
    status = "PASS" if gate["passed"] else "FAIL"
    print(f"=== CryptoShield 2027 CI/CD Policy Gate: {status} ===")
    print(f"Readiness Score      : {gate['readiness_score']}/100 (min {args.min_score})")
    print(f"CRITICAL / HNDL      : {gate['critical_count']} / {gate['hndl_exposed_count']}")
    for r in gate["failure_reasons"]:
        print(f"  [BLOCK] {r}")
    if args.sarif_out:
        print(f"SARIF 2.1.0 Report   : written to {args.sarif_out}")
    if not gate["passed"] and not args.no_exit_code:
        sys.exit(2)


def _cmd_kms_rotate(args: argparse.Namespace) -> None:
    vault = CryptoAgileKMSVault(":memory:")
    before = vault.seed_enterprise_vault()
    res = vault.rotate_fleet(target_suite=args.suite)
    ledger = res["vault_status"]["audit_ledger"]
    print("=== CryptoShield 2027 KMS Zero-Downtime Fleet Rotation ===")
    print(f"Before PQC Coverage  : {before['pqc_coverage_pct']}% ({before['pqc_protected_records']}/{before['total_records']})")
    print(f"After PQC Coverage   : {res['vault_status']['pqc_coverage_pct']}% ({res['vault_status']['pqc_protected_records']}/{res['vault_status']['total_records']})")
    print(f"Rotated Key Version  : {res['new_key_id']} ({res['target_suite']})")
    print(f"Migrated Records     : {res['records_migrated']} in {res['elapsed_ms']} ms ({res['throughput_rec_per_sec']} rec/s)")
    print(f"Signed Audit Ledger  : valid={ledger['valid']} ({ledger['total_entries']} hash-chained Hybrid-signed entries)")
    vault.close()


def _cmd_jwt_forgery(_: argparse.Namespace) -> None:
    auth = hybrid_jwt.HybridJWTAuthority()
    res = auth.simulate_ai_jwt_forgery()
    print("=== CryptoShield 2027 Hybrid JWT & Frontier-AI Forgery Defense ===")
    print(f"Scenario             : {res['oracle']}")
    print(f"Classical Verifier   : {res['classical_verifier']['status']} (forged_sub={res['classical_verifier']['forged_subject']})")
    print(f"Hybrid-2027 Verifier : {res['hybrid_2027_verifier']['status']} (ed25519={res['hybrid_2027_verifier']['ed25519_valid']}, pqc={res['hybrid_2027_verifier']['pqc_valid']})")
    print(f"Legit Hybrid Token   : valid={res['legitimate_hybrid_token_valid']} ({res['token_sizes_bytes']['hybrid_2027_jwt']} B)")


def _cmd_portfolio(args: argparse.Namespace) -> None:
    parent = Path(args.path) if args.path else PROJECT_ROOT.parent
    port = scan_portfolio(parent, max_repos=args.max_repos)
    md = render_executive_markdown(port)
    if args.out:
        Path(args.out).write_text(md, encoding="utf-8")
    print(f"=== CryptoShield 2027 Portfolio Scan: {port['portfolio_root']} ===")
    print(f"Repos Scanned        : {port['repos_scanned']}")
    print(f"Org Readiness Score  : {port['org_readiness_score']}/100")
    print(f"Total CRITICAL/HNDL  : {port['total_critical']} / {port['total_hndl_exposed']}")
    if args.out:
        print(f"Executive Briefing   : written to {args.out}")


def _cmd_attest(args: argparse.Namespace) -> None:
    target = Path(args.path) if args.path else PROJECT_ROOT
    bundle = create_slsa_attestation(target, release_version=args.version)
    ver = verify_slsa_attestation(bundle, target_path=target)
    if args.out:
        Path(args.out).write_text(json.dumps(bundle, indent=2), encoding="utf-8")
    subj = bundle["statement"]["subject"][0]
    tlog = bundle["transparency_log"]
    print(f"=== CryptoShield 2027 Hybrid SLSA v1.0 Attestation: {subj['name']} ===")
    print(f"SHA3-256 Digest      : {subj['digest']['sha3_256'][:32]}...")
    print(f"Hybrid PKI + Sig     : verified={ver['verified']} (ed25519={ver['ed25519_valid']}, pqc={ver['pqc_valid']})")
    print(f"Transparency Log     : index={tlog['log_index']}, root={tlog['merkle_root'][:24]}..., ok={ver['transparency_log_ok']}")
    if args.out:
        print(f"SLSA Bundle          : written to {args.out}")


def _cmd_benchmark(args: argparse.Namespace) -> None:
    res = run_pqc_slo_benchmarks(iterations=args.iterations)
    m = res["microbenchmarks_ms"]
    w = res["wire_and_size_budgets_bytes"]
    s = res["slo_assessment"]
    print("=== CryptoShield 2027 PQC Performance & SLO Benchmarks ===")
    print(f"X25519 DH            : {m['x25519_full_dh_ms']} ms | KeyShare: {w['x25519_key_share']} B")
    print(f"ML-KEM-768 Full      : {m['mlkem768_keygen_encaps_decaps_ms']} ms | Hybrid Client KeyShare: {w['x25519mlkem768_client_key_share']} B (Fits 1500B MTU: {s['client_key_share_fits_single_1500b_mtu']})")
    print(f"1KB Envelope Seal+Op : Classical {m['classical_envelope_1kb_ms']} ms ({w['classical_envelope_1kb_bytes']} B) vs Hybrid {m['hybrid_2027_envelope_1kb_ms']} ms ({w['hybrid_2027_envelope_1kb_bytes']} B)")
    print(f"Live TCP TLS 1.3     : Classical {res['tls13_live_tcp_ms']['classical_x25519_ms']} ms vs Hybrid {res['tls13_live_tcp_ms']['hybrid_x25519mlkem768_ms']} ms (Wire Delta: +{w['tls13_hybrid_wire_overhead_bytes']} B)")
    print(f"HNDL Security Proof  : Hybrid Immune={s['hybrid_hndl_immune']} | Classical Vulnerable={s['classical_hndl_vulnerable']}")


def _cmd_ratchet_sim(_: argparse.Namespace) -> None:
    res = pq_ratchet.simulate_pq_ratchet_compromise()
    print(f"=== CryptoShield 2027 {res['protocol']} ===")
    print(f"MSG-1 (Pre-Compromise)  : {res['forward_secrecy_msg1']['status']} | {res['forward_secrecy_msg1']['detail']}")
    print(f"MSG-2 (At RAM Theft)    : {res['active_compromise_msg2']['status']} | {res['active_compromise_msg2']['detail']}")
    print(f"MSG-4 (After PQ-Ratchet): {res['post_compromise_healing_msg4']['status']} | {res['post_compromise_healing_msg4']['detail']}")


def _cmd_threshold(args: argparse.Namespace) -> None:
    res = run_pqc_threshold_ceremony(threshold_k=args.k, total_n=args.n)
    print(f"=== CryptoShield 2027 {res['scheme']} ===")
    print(f"Master Key SHA-256      : {res['master_secret_sha256']}...")
    print(f"Under-Quorum ({args.k - 1}/{args.n})      : {res['insufficient_quorum_test']['status']}")
    print(f"Valid Quorum ({args.k}/{args.n})      : {res['valid_quorum_recovery']['status']} via {res['valid_quorum_recovery']['custodians_used']}")


def _cmd_mldsa_demo(_: argparse.Namespace) -> None:
    res = trifamily.run_trifamily_lab()
    print(f"=== CryptoShield 2027 FIPS 204 ML-DSA-44 & Tri-Family Lab ===")
    print(f"Scheme               : {res['scheme']}")
    print(f"KeyGen Latency       : {res['keygen_ms']} ms")
    print(f"ML-DSA-44 Sign/Ver   : {res['sign_timings_ms']['mldsa44_sign_ms']} ms / {res['verify_timings_ms']['mldsa44_verify_ms']} ms (attempts={res['mldsa44_rejection_attempts']}, hints={res['mldsa44_hint_count']})")
    print(f"Tri-Family Verified  : {res['verification']['valid']} ({res['verification']['families_passed']}/3 families: {res['verification']['families']})")
    print(f"Tamper Rejection     : {res['tamper_rejected']}")


def _cmd_sidecar_demo(_: argparse.Namespace) -> None:
    res = run_live_sidecar_tunnel_demo()
    print("=== CryptoShield 2027 Live Hybrid PQC Sidecar Tunnel ===")
    print(f"Tunnel Status        : OK={res['tunnel_ok']} ({res['tunnel_protocol']})")
    print(f"End-to-End Latency   : {res['end_to_end_ms']} ms across 3 live TCP sockets {res['ports']}")
    print(f"Encrypted Wire Bytes : req={res['wire_bytes']['req_wire_bytes']} B, resp={res['wire_bytes']['resp_wire_bytes']} B")
    print(f"Legacy Backend Reply : {res['legacy_backend_response']['legacy_service']} -> balance=${res['legacy_backend_response']['balance_usd']:,.2f}")


def _cmd_gauntlet(_: argparse.Namespace) -> None:
    res = run_adversarial_gauntlet()
    print(f"=== CryptoShield 2027 Adversarial Security Gauntlet: {res['passed_count']}/{res['total_vectors']} PASSED ===")
    for c in res["checks"]:
        print(f"  [{'PASS' if c['passed'] else 'FAIL'}] {c['vector']:46s} | {c['status']}")


def _cmd_pem_audit(args: argparse.Namespace) -> None:
    pem_text = Path(args.file).read_text(encoding="utf-8") if args.file else generate_sample_classical_pem()
    res = audit_pem_certificate(pem_text, upgrade_to_hybrid=True)
    print("=== CryptoShield 2027 ASN.1 DER / PEM X.509 Audit ===")
    print(f"PEM Blocks           : {res['pem_blocks']}")
    print(f"Detected OIDs        : {[(o['oid'], o['algorithm']) for o in res['detected_oids']]}")
    print(f"Verdict              : {res['verdict']} (2027 compliant={res['ms_2027_compliant']})")
    if res["upgraded_hybrid_certificate"]:
        u = res["upgraded_hybrid_certificate"]
        print(f"Auto-Upgraded Hybrid : {u['upgraded_leaf_subject']} ({u['pqc_alg']}, chain={u['chain_length']})")


def _cmd_deploy_pack(args: argparse.Namespace) -> None:
    out_dir = Path(args.out_dir)
    res = write_iac_pack(out_dir, service_name=args.service, min_readiness_score=args.min_score)
    print(f"=== CryptoShield 2027 Production IaC Pack Generated: {res['output_dir']} ===")
    for f in res["files_written"]:
        print(f"  + {f}")


def _cmd_cnsa2_demo(args: argparse.Namespace) -> None:
    res = file_vault.run_cnsa2_vault_lab(payload_kb=args.kb)
    print("=== CryptoShield 2027 CNSA 2.0 (ML-KEM-1024 + ML-DSA-44) Chunked File Vault ===")
    print(f"Suite                : {res['suite']} + {res['signature_alg']}")
    print(f"ML-KEM-1024 Sizes    : ek={res['mlkem1024_sizes']['ek_bytes']} B, dk={res['mlkem1024_sizes']['dk_bytes']} B, ct={res['mlkem1024_sizes']['ct_bytes']} B")
    print(f"Chunked Vault ({args.kb}KB)  : {res['metrics']['total_chunks']} chunks in {res['metrics']['encrypt_ms']} ms | roundtrip_ok={res['roundtrip_ok']}")
    print(f"Reorder / Truncation : reorder_blocked={res['chunk_reorder_blocked']} | truncation_blocked={res['chunk_truncation_blocked']}")
    print(f"CNSA 2.0 Negotiator  : selected={res['cnsa2_negotiation']['selected_suite']} | classical_downgrade_rejected={res['classical_downgrade_rejected']}")


def _cmd_wargame(args: argparse.Namespace) -> None:
    target = Path(args.path) if args.path else SAMPLE_REPO
    res = run_2027_zeroday_wargame(target)
    c = res["certificate"]
    print(f"=== CryptoShield 2027 Zero-Day War-Game: {c['overall_verdict']} ({c['stages_passed']}/{c['total_stages']} in {c['elapsed_ms']} ms) ===")
    for st in c["stages"]:
        print(f"  [{'PASS' if st['passed'] else 'FAIL'}] {st['stage']}")
    print(f"FIPS 204 ML-DSA-44 Sig : verified={res['mldsa44_signature_verified']} | SHA3={res['certificate_sha3_256'][:24]}...")
    if args.out:
        Path(args.out).write_text(render_certification_markdown(res), encoding="utf-8")
        print(f"Board Certification    : written to {args.out}")


def _cmd_mtc_bench(args: argparse.Namespace) -> None:
    res = mtc_pki.benchmark_mtc_vs_x509_wire_size(num_services=args.services)
    print(f"=== CryptoShield 2027 Enterprise Private-PKI MTC Benchmark ({args.services} services) ===")
    print(json.dumps(res, indent=2))


def _cmd_lms_demo(_: argparse.Namespace) -> None:
    res = stateful_lms.run_stateful_lms_demo()
    print("=== CryptoShield 2027 CNSA 2.0 Crash-Safe Stateful LMS Firmware Signer ===")
    print(f"All 4 Safety Guarantees Passed : {res.get('all_guarantees_passed')}")
    print(json.dumps(res, indent=2))


def _cmd_trikem_demo(_: argparse.Namespace) -> None:
    res = backend.run_tri_kem_lab()
    print("=== CryptoShield 2027 Pluggable Backend & Tri-KEM (X25519 + ML-KEM-768 + HQC) ===")
    print(json.dumps(res, indent=2))


def _cmd_ast_codemod(_: argparse.Namespace) -> None:
    res = ast_codemod.run_ast_codemod_demo()
    print("=== CryptoShield 2027 Python AST Structural PQC Codemod ===")
    print(f"Changes Applied   : {res['changes_count']} | syntax_valid={res['syntax_valid']} | sandbox_exec_ok={res['sandbox_exec_ok']}")
    print(res["unified_diff"])


def _cmd_mtc_tls13(_: argparse.Namespace) -> None:
    res = tls13_mtc.compare_live_x509_vs_mtc_tls13()
    print("=== CryptoShield 2027 Live TCP Hybrid TLS 1.3: 3-Tier X.509 vs IETF PLANTS MTC ===")
    print(f"X.509 Hybrid TLS 1.3 : {res['x509_hybrid_tls13']['total_wire_bytes']} B (fits IW10: {res['x509_hybrid_tls13']['fits_iw10']})")
    print(f"MTC   Hybrid TLS 1.3 : {res['mtc_hybrid_tls13']['total_wire_bytes']} B (fits IW10: {res['mtc_hybrid_tls13']['fits_iw10']}, HNDL={res['mtc_hybrid_tls13']['hndl_status']})")
    print(f"Live Wire Reduction  : -{res['wire_bytes_saved']} B (-{res['wire_reduction_pct']}%)")


def _cmd_pr_pipeline(args: argparse.Namespace) -> None:
    target = Path(args.path) if args.path else SAMPLE_REPO
    res = pr_orchestrator.run_automated_pr_pipeline(target, min_gate_score=args.min_score)
    print(f"=== {res['pr_title']} ===")
    print(f"CI Gate Transition   : {res['before_gate_passed']} -> {res['after_gate_passed']} (score {res['before_score']} -> {res['after_score']}/100)")
    print(f"ML-DSA-44 PR Attest  : verified={res['mldsa44_attestation_verified']} | SHA3={res['patch_sha3_256'][:24]}...")
    if args.out:
        Path(args.out).write_text(res["pr_body_markdown"], encoding="utf-8")
        print(f"PR Description MD    : written to {args.out}")


def _cmd_hpke_demo(_: argparse.Namespace) -> None:
    res = hpke_pqc.run_hpke_ech_and_multi_recipient_lab()
    print(f"=== CryptoShield 2027 {res['standard']} ===")
    ech = res["ech_sni_privacy"]
    mr = res["multi_recipient_envelope"]
    print(f"X-Wing Encap Size    : {res['xwing_enc_bytes']} B")
    print(f"TLS ECH SNI Privacy  : outer={ech['outer_visible_sni']} | inner={ech['inner_decrypted_sni']} | hidden_on_wire={ech['sensitive_sni_hidden_on_wire']}")
    print(f"Multi-Recipient ({mr['recipient_count']}x) : all_authorized_decrypted={mr['all_authorized_decrypted']} | unauthorized_blocked={mr['unauthorized_blocked']}")


def _cmd_treekem_demo(args: argparse.Namespace) -> None:
    res = pq_treekem.run_pq_treekem_demo(group_size=args.size)
    print(f"=== CryptoShield 2027 {res['protocol']} (N={args.size}) ===")
    print(f"Epoch 1 O(log N) Ops : {res['epoch1_ologn_refresh']['xwing_hpke_ciphertexts_sent']} X-Wing HPKE cts | active_ok={res['epoch1_broadcast']['all_active_ok']}")
    print(f"Epoch 2 Eviction     : evicted={res['epoch2_eviction_commit']['evicted']} | active_ok={res['epoch2_broadcast']['all_active_ok']} | evicted_blocked={res['epoch2_broadcast']['all_evicted_blocked']}")


def _cmd_dossier(args: argparse.Namespace) -> None:
    target = Path(args.path) if args.path else SAMPLE_REPO
    res = generate_executive_html_dossier(target, output_path=args.out)
    print(f"=== CryptoShield 2027 Executive HTML Audit Dossier: {res['overall_verdict']} ===")
    print(f"Certificate ID       : {res['certificate_id']} ({res['html_bytes']} B HTML)")
    if res["output_path"]:
        print(f"Saved Dossier        : {res['output_path']}")


def _cmd_multilang(_: argparse.Namespace) -> None:
    res = multilang.run_multilang_codemod_demo()
    print(f"=== CryptoShield 2027 Multi-Language PQC Codemod ({', '.join(res['languages_covered'])}) ===")
    print(f"Files Refactored     : {res['files_refactored']} | Total Transforms: {res['total_transforms']}")
    for f in res["files"]:
        print(f"  - {f['filename']:24s} ({f['engine']}) -> {f['transforms']}")


def _cmd_spiffe_demo(_: argparse.Namespace) -> None:
    res = spiffe_pqc.run_spiffe_pqc_demo()
    print(f"=== CryptoShield 2027 {res['protocol']} ===")
    print(f"Mutual Auth & Keys   : auth_ok={res['mutual_auth_ok']} | keys_match={res['session_keys_match']} | SVID={res['svid_size_bytes']} B")
    print(f"Security Defenses    : replay_blocked={res['replay_blocked']} | unauthorized_workload_blocked={res['unauthorized_workload_blocked']}")


def _cmd_slhdsa_demo(_: argparse.Namespace) -> None:
    pk, sk = slh_dsa.keygen()
    msg = b"FIPS 205 Stateless SLH-DSA Serverless Attestation"
    s1 = slh_dsa.sign(sk, msg)
    s2 = slh_dsa.sign(sk, msg)
    print(f"=== CryptoShield 2027 {s1['alg']} (FIPS 205 Architecture) ===")
    print(f"Stateless Randomized : {s1['r_b64'] != s2['r_b64']} (zero state DB required)")
    print(f"Dual Verify / Tamper : sig1={slh_dsa.verify(pk, msg, s1)} | sig2={slh_dsa.verify(pk, msg, s2)} | tamper_rejected={not slh_dsa.verify(pk, msg + b'!', s1)}")


def _cmd_rpc_demo(_: argparse.Namespace) -> None:
    res = run_pqc_rpc_gateway_demo()
    print(f"=== CryptoShield 2027 {res['protocol']} ===")
    print(f"Authorized Tool Call : ok={res['authorized_call_ok']} | mldsa44_resp_verified={res['mldsa44_response_verified']}")
    print(f"Agentic Defenses     : replay_blocked={res['replay_blocked']} | prompt_injection_scope_blocked={res['prompt_injection_scope_blocked']}")
    print(f"Hash-Chained Audit   : {res['audit_chain_entries']} entries (valid={res['audit_chain_valid']})")


def _cmd_quorum_demo(_: argparse.Namespace) -> None:
    res = run_quorum_governance_demo()
    print(f"=== CryptoShield 2027 {res['scheme']} ===")
    print(f"2-of-3 Approval      : {res['valid_2_of_3']['status']} ({res['valid_2_of_3']['valid_signers']})")
    print(f"Defenses             : 1-of-3_blocked={res['insufficient_1_of_3_blocked']} | dup_signer_blocked={res['duplicate_signer_blocked']} | tamper_blocked={res['payload_tamper_blocked']}")


def _cmd_native_bench(args: argparse.Namespace) -> None:
    res = native_bridge.run_backend_benchmark(iterations=args.iterations)
    print(f"=== CryptoShield 2027 Verified Speed Bridge ({res['active_backend']}) ===")
    print(f"Equivalence Verified : {res['equivalence_verified']} | Constant-Time: {res['constant_time_report']['diagnostic_status']}")
    print(json.dumps(res["timings_ms"], indent=2))


def _cmd_sniff_demo(_: argparse.Namespace) -> None:
    classical = parse_tls_client_hello(build_sample_tls_client_hello("legacy-bank.internal", hybrid_pqc=False))
    dual = parse_tls_client_hello(build_sample_tls_client_hello("modern-bank.internal", hybrid_pqc=True))
    print("=== CryptoShield 2027 Passive Live-Traffic Handshake Sniffer ===")
    print(f"Legacy Endpoint : {classical['sni']} -> {classical['classification']} ({classical['recommendation']})")
    print(f"Upgraded Server : {dual['sni']} -> {dual['classification']} ({dual['recommendation']})")


def _cmd_pr_bot_demo(args: argparse.Namespace) -> None:
    target = Path(args.path) if args.path else SAMPLE_REPO
    engine = pr_bot.PRBotEngine()
    payload = json.dumps({"repository": {"full_name": "acme/sample-enterprise"}, "ref": "refs/heads/main"}).encode("utf-8")
    sig = pr_bot.sign_github_webhook(payload, "demo-secret")
    res = engine.process_webhook("github", "push", payload, "demo-secret", sig, target)
    pr = res["pull_request_draft"]
    print(f"=== CryptoShield 2027 Self-Serve PR Bot: {pr['title']} ===")
    print(f"Readiness Delta : {pr['before_score']}/100 -> {pr['after_score']}/100 | Check Run: {res['check_run']['conclusion']}")


def _cmd_acme_mtc_demo(_: argparse.Namespace) -> None:
    with acme_mtc_server.AcmeMtcServer() as srv:
        client = acme_mtc_server.AcmeMtcClient(f"{srv.base_url}/directory")
        res = client.enroll(["payments.internal", "vault.internal"])
    sc = res["size_comparison"]
    print("=== CryptoShield 2027 Internal ACME Paired-Fingerprint Tree Cert Server ===")
    print(f"Verified : {res['verification']['all_dns_verified']} | Compact Cert: {sc['mtc_cert_json_bytes']} B vs 3-Tier Chain: {sc['x509_3tier_mldsa_bytes']} B (-{sc['wire_reduction_pct']}%)")


def _cmd_assurance_run(args: argparse.Namespace) -> None:
    with ContinuousAssuranceEngine(args.db) as engine:
        run = engine.run_scheduled_check(args.org, target_repo=SAMPLE_REPO)
        bundle = engine.export_insurer_bundle(run["run_id"])
        verified = verify_assurance_bundle(bundle)
    print(f"=== CryptoShield 2027 Continuous Assurance: {run['status']} ({run['run_id']}) ===")
    print(f"Offline Bundle Verified : {verified['valid']} | Regression Detected: {run['regression_detected']}")


def _cmd_doctor(_: argparse.Namespace) -> None:
    res = run_doctor(PROJECT_ROOT)
    print(f"=== CryptoShield 2027 Doctor: {'HEALTHY' if res['healthy'] else 'DEGRADED'} ({res['passed_count']}/{res['total_checks']} in {res['elapsed_ms']} ms) ===")
    for c in res["checks"]:
        print(f"  [{'PASS' if c['passed'] else 'FAIL'}] {c['check']:38s} | {c['detail']}")
    if not res["healthy"]:
        sys.exit(1)


def main() -> None:
    parser = argparse.ArgumentParser(prog="cryptoshield", description="CryptoShield 2027 PQC Workbench")
    sub = parser.add_subparsers(dest="command", required=True)

    p_scan = sub.add_parser("scan", help="Scan a repo and emit CycloneDX 1.6 CBOM")
    p_scan.add_argument("path", nargs="?", default=None, help="Directory to scan (default: sample_enterprise_repo)")
    p_scan.add_argument("--shelf-life", type=float, default=5.0, help="Data shelf life in years")
    p_scan.add_argument("--migration-months", type=float, default=6.0, help="Estimated migration lead time in months")
    p_scan.add_argument("--out", default=None, help="Output path for CycloneDX 1.6 CBOM JSON")
    p_scan.set_defaults(func=_cmd_scan)

    p_demo = sub.add_parser("demo", help="Run live Hybrid X25519+ML-KEM-768 and Hybrid Signature demo")
    p_demo.set_defaults(func=_cmd_demo)

    p_sim = sub.add_parser("simulate-break", help="Simulate frontier-AI cryptanalysis break across suites")
    p_sim.add_argument(
        "--scenario",
        default="frontier_ai_breaks_classical",
        choices=["none", "frontier_ai_breaks_classical", "frontier_ai_breaks_mlkem", "both_broken"],
    )
    p_sim.set_defaults(func=_cmd_simulate)

    p_tls = sub.add_parser("tls13", help="Run live TCP loopback Hybrid TLS 1.3 handshake & HNDL wiretap proof")
    p_tls.add_argument("--group", default="X25519MLKEM768", choices=["X25519MLKEM768", "X25519"])
    p_tls.set_defaults(func=_cmd_tls13)

    p_rem = sub.add_parser("remediate", help="Run automated 2027 PQC codemod & Before/After CBOM delta")
    p_rem.add_argument("path", nargs="?", default=None)
    p_rem.add_argument("--apply", action="store_true", help="Apply patches in-place (default: dry-run staging check)")
    p_rem.add_argument("--patch-out", default=None, help="Write unified diff .patch file")
    p_rem.set_defaults(func=_cmd_remediate)

    p_gate = sub.add_parser("gate", help="Evaluate 2027 CI/CD release gate and emit SARIF 2.1.0")
    p_gate.add_argument("path", nargs="?", default=None)
    p_gate.add_argument("--min-score", type=int, default=80)
    p_gate.add_argument("--allow-critical", action="store_true")
    p_gate.add_argument("--sarif-out", default=None)
    p_gate.add_argument("--no-exit-code", action="store_true", help="Always exit 0 even when gate fails")
    p_gate.set_defaults(func=_cmd_gate)

    p_kms = sub.add_parser("kms-rotate", help="Run SQLite KMS zero-downtime PQC fleet rotation & audit ledger proof")
    p_kms.add_argument("--suite", default=hybrid.SUITE_HYBRID_2027, choices=list(hybrid.VALID_SUITES))
    p_kms.set_defaults(func=_cmd_kms_rotate)

    p_jwt = sub.add_parser("jwt-forgery", help="Run Hybrid JWT Frontier-AI Ed25519 key-theft forgery defense proof")
    p_jwt.set_defaults(func=_cmd_jwt_forgery)

    p_port = sub.add_parser("portfolio", help="Scan a multi-repo directory & generate Executive 2027 Markdown briefing")
    p_port.add_argument("path", nargs="?", default=None)
    p_port.add_argument("--max-repos", type=int, default=10)
    p_port.add_argument("--out", default=None)
    p_port.set_defaults(func=_cmd_portfolio)

    p_att = sub.add_parser("attest", help="Generate & verify Hybrid PQC SLSA v1.0 Provenance + Transparency Log proof")
    p_att.add_argument("path", nargs="?", default=None)
    p_att.add_argument("--version", default="2027.1.0")
    p_att.add_argument("--out", default=None)
    p_att.set_defaults(func=_cmd_attest)

    p_bench = sub.add_parser("benchmark", help="Run 2027 PQC performance, MTU wire-budget & SLO benchmarks")
    p_bench.add_argument("--iterations", type=int, default=3)
    p_bench.set_defaults(func=_cmd_benchmark)

    p_rat = sub.add_parser("ratchet-sim", help="Run PQXDH + Hybrid PQ-Ratchet Forward Secrecy & Self-Healing proof")
    p_rat.set_defaults(func=_cmd_ratchet_sim)

    p_thr = sub.add_parser("threshold-ceremony", help="Run M-of-N Shamir GF(256) + Hybrid PQC Custodian Ceremony")
    p_thr.add_argument("--k", type=int, default=3)
    p_thr.add_argument("--n", type=int, default=5)
    p_thr.set_defaults(func=_cmd_threshold)

    p_mldsa = sub.add_parser("mldsa-demo", help="Run FIPS 204 ML-DSA-44 Lattice + Tri-Family Signature Lab")
    p_mldsa.set_defaults(func=_cmd_mldsa_demo)

    p_sc = sub.add_parser("sidecar-demo", help="Run live 3-socket Hybrid PQC Sidecar Reverse-Proxy Tunnel demo")
    p_sc.set_defaults(func=_cmd_sidecar_demo)

    p_g = sub.add_parser("gauntlet", help="Run 5-vector Adversarial Downgrade, Replay, CCA2 & ML-DSA Fuzzing Gauntlet")
    p_g.set_defaults(func=_cmd_gauntlet)

    p_pem = sub.add_parser("pem-audit", help="Parse ASN.1 DER/PEM X.509 certificate OIDs & auto-upgrade to Hybrid PQC")
    p_pem.add_argument("file", nargs="?", default=None, help="Path to PEM file (default: built-in RSA-2048 DER fixture)")
    p_pem.set_defaults(func=_cmd_pem_audit)

    p_iac = sub.add_parser("deploy-pack", help="Generate production GitHub Actions, K8s Sidecar & Nginx 2027 PQC IaC pack")
    p_iac.add_argument("--service", default="core-treasury-api")
    p_iac.add_argument("--min-score", type=int, default=80)
    p_iac.add_argument("--out-dir", default="deploy-pack-2027")
    p_iac.set_defaults(func=_cmd_deploy_pack)

    p_cnsa = sub.add_parser("cnsa2-demo", help="Run CNSA 2.0 FIPS 203 ML-KEM-1024 + Chunked File Vault & Suite Negotiator")
    p_cnsa.add_argument("--kb", type=int, default=48)
    p_cnsa.set_defaults(func=_cmd_cnsa2_demo)

    p_wg = sub.add_parser("wargame", help="Run 6-stage 2027 Zero-Day Incident War-Game & issue ML-DSA-44 Certificate")
    p_wg.add_argument("path", nargs="?", default=None)
    p_wg.add_argument("--out", default=None, help="Output Markdown certification file")
    p_wg.set_defaults(func=_cmd_wargame)

    p_mtc = sub.add_parser("mtc-bench", help="Benchmark Enterprise Private-PKI Merkle Tree Certs vs ML-DSA X.509")
    p_mtc.add_argument("--services", type=int, default=16)
    p_mtc.set_defaults(func=_cmd_mtc_bench)

    p_lms = sub.add_parser("lms-demo", help="Run CNSA 2.0 Crash-Safe Stateful LMS Firmware Signing guarantees demo")
    p_lms.set_defaults(func=_cmd_lms_demo)

    p_tri = sub.add_parser("trikem-demo", help="Run Pluggable Backend & Tri-KEM (X25519 + ML-KEM-768 + HQC) Lab")
    p_tri.set_defaults(func=_cmd_trikem_demo)

    p_ast = sub.add_parser("ast-codemod", help="Run Python AST Structural PQC Codemod & Sandbox Verification demo")
    p_ast.set_defaults(func=_cmd_ast_codemod)

    p_mtctls = sub.add_parser("mtc-tls13", help="Compare live TCP Hybrid TLS 1.3 with X.509 vs IETF PLANTS MTC")
    p_mtctls.set_defaults(func=_cmd_mtc_tls13)

    p_pr = sub.add_parser("pr-pipeline", help="Run full AST+Config PR Remediation Pipeline with CI Gate & ML-DSA-44 attestation")
    p_pr.add_argument("path", nargs="?", default=None)
    p_pr.add_argument("--min-score", type=int, default=80)
    p_pr.add_argument("--out", default=None)
    p_pr.set_defaults(func=_cmd_pr_pipeline)

    p_hpke = sub.add_parser("hpke-demo", help="Run RFC 9180 X-Wing HPKE, TLS ECH SNI Privacy & Multi-Recipient Envelope Lab")
    p_hpke.set_defaults(func=_cmd_hpke_demo)

    p_tk = sub.add_parser("treekem-demo", help="Run RFC 9420 PQ-TreeKEM O(log N) Group E2EE & Member Eviction demo")
    p_tk.add_argument("--size", type=int, default=8)
    p_tk.set_defaults(func=_cmd_treekem_demo)

    p_dos = sub.add_parser("dossier", help="Generate standalone print-to-PDF HTML Executive 2027 Audit Dossier")
    p_dos.add_argument("path", nargs="?", default=None)
    p_dos.add_argument("--out", default="CRYPTOSHIELD-2027-EXECUTIVE-DOSSIER.html")
    p_dos.set_defaults(func=_cmd_dossier)

    p_ml = sub.add_parser("multilang-codemod", help="Run Multi-Language (Go, Java, Node.js, Python) PQC Codemod demo")
    p_ml.set_defaults(func=_cmd_multilang)

    p_sp = sub.add_parser("spiffe-demo", help="Run SPIFFE-PQC Zero-Trust Workload Identity (MTC SVIDs + Mutual Auth) demo")
    p_sp.set_defaults(func=_cmd_spiffe_demo)

    p_slh = sub.add_parser("slhdsa-demo", help="Run Stateless Hash-Based SLH-DSA (FORS + WOTS+ Merkle) demo")
    p_slh.set_defaults(func=_cmd_slhdsa_demo)

    p_rpc = sub.add_parser("rpc-demo", help="Run Post-Quantum Encrypted & Signed Agentic MCP/JSON-RPC Gateway demo")
    p_rpc.set_defaults(func=_cmd_rpc_demo)

    p_q = sub.add_parser("quorum-demo", help="Run 2-of-3 Dual-PQC (ML-DSA-44 + SLH-DSA) Quorum Governance demo")
    p_q.set_defaults(func=_cmd_quorum_demo)

    p_nb = sub.add_parser("native-bench", help="Run Verified Native Speed Bridge probe, constant-time check & benchmark")
    p_nb.add_argument("--iterations", type=int, default=3)
    p_nb.set_defaults(func=_cmd_native_bench)

    p_sn = sub.add_parser("sniff-demo", help="Inspect live TLS ClientHello greetings with Passive Traffic Sniffer")
    p_sn.set_defaults(func=_cmd_sniff_demo)

    p_pb = sub.add_parser("pr-bot-demo", help="Run Self-Serve GitHub/Azure DevOps PR Bot webhook pipeline")
    p_pb.add_argument("path", nargs="?", default=None)
    p_pb.set_defaults(func=_cmd_pr_bot_demo)

    p_ac = sub.add_parser("acme-mtc-demo", help="Run Internal ACME Paired-Fingerprint Tree Certificate issuance demo")
    p_ac.set_defaults(func=_cmd_acme_mtc_demo)

    p_as = sub.add_parser("assurance-run", help="Run Scheduled Continuous Assurance drill & signed insurer bundle")
    p_as.add_argument("--org", default="Acme Financial")
    p_as.add_argument("--db", default=":memory:")
    p_as.set_defaults(func=_cmd_assurance_run)

    p_doc = sub.add_parser("doctor", help="Run 10-point live cryptographic & production self-diagnostic")
    p_doc.set_defaults(func=_cmd_doctor)

    p_srv = sub.add_parser("serve", help="Start the CryptoShield 2027 interactive web workbench")
    p_srv.add_argument("--host", default="127.0.0.1")
    p_srv.add_argument("--port", type=int, default=8727)
    p_srv.set_defaults(func=lambda a: run_server(a.host, a.port))

    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
