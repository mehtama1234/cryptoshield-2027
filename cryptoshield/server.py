"""Zero-dependency HTTP REST API & Static Web Server for CryptoShield 2027."""

from __future__ import annotations

import base64
import json
import tempfile
import time
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict

from cryptoshield.agility.policy import POLICIES, AgilePolicyEngine, simulate_ai_break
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
from cryptoshield.crypto import acme_mtc_server, backend, file_vault, hpke_pqc, hybrid, hybrid_jwt, mlkem, mtc_pki, native_bridge, pq_ratchet, pq_treekem, signatures, slh_dsa, spiffe_pqc, tls13_hybrid, tls13_mtc, trifamily, x25519
from cryptoshield.deploy.iac_gen import generate_iac_templates
from cryptoshield.kms.quorum_sign import run_quorum_governance_demo
from cryptoshield.kms.threshold import run_pqc_threshold_ceremony
from cryptoshield.kms.vault import CryptoAgileKMSVault
from cryptoshield.observability.metrics import MetricsRegistry
from cryptoshield.openapi import get_openapi_spec
from cryptoshield.proxy.pqc_rpc import run_pqc_rpc_gateway_demo
from cryptoshield.proxy.sidecar import run_live_sidecar_tunnel_demo
from cryptoshield.proxy.traffic_sniffer import build_sample_tls_client_hello, parse_tls_client_hello
from cryptoshield.remediate import ast_codemod, multilang, pr_bot, pr_orchestrator
from cryptoshield.remediate.codemod import generate_remediation_plan
from cryptoshield.supplychain import stateful_lms
from cryptoshield.supplychain.attest import (
    MerkleTransparencyLog,
    create_slsa_attestation,
    verify_slsa_attestation,
)

PROJECT_ROOT = Path(__file__).resolve().parent.parent
WEB_DIR = PROJECT_ROOT / "web"
ACADEMY_DIR = PROJECT_ROOT / "academy"
SAMPLE_REPO = PROJECT_ROOT / "sample_enterprise_repo"

ENGINE = AgilePolicyEngine("hybrid-pqc-2027")
SERVER_BUNDLE = hybrid.generate_agile_bundle(key_id="cs27-live-workbench")
SERVER_SIGN_KP = signatures.generate_hybrid_signing_keypair()
JWT_AUTH = hybrid_jwt.HybridJWTAuthority()
KMS_VAULT = CryptoAgileKMSVault(":memory:")
_INIT_KMS = KMS_VAULT.seed_enterprise_vault()
TLOG = MerkleTransparencyLog()
METRICS = MetricsRegistry()
METRICS.update_state(
    kms_coverage_pct=_INIT_KMS["pqc_coverage_pct"],
    policy_compliant=ENGINE.active_policy.ms_2027_compliant,
)


def _run_live_crypto_lab(payload: Dict[str, Any]) -> Dict[str, Any]:
    message = str(payload.get("message", "Microsoft Dec 2027 Hybrid PQC Verification Payload"))
    suite = str(payload.get("suite", ENGINE.active_policy.kem_suite))
    tamper = bool(payload.get("tamper_test", False))
    msg_bytes = message.encode("utf-8")

    t0 = time.perf_counter()
    envelope = hybrid.seal_envelope(msg_bytes, SERVER_BUNDLE, suite=suite, aad_context="workbench-lab")
    seal_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    t1 = time.perf_counter()
    decrypted = hybrid.open_envelope(envelope, SERVER_BUNDLE).decode("utf-8")
    open_ms = round((time.perf_counter() - t1) * 1000.0, 2)

    tamper_rejected = False
    if tamper:
        bad_env = json.loads(json.dumps(envelope))
        raw_ct = bytearray(base64.b64decode(bad_env["ciphertext"]))
        if raw_ct:
            raw_ct[0] ^= 0xFF
        bad_env["ciphertext"] = base64.b64encode(bytes(raw_ct)).decode("ascii")
        try:
            hybrid.open_envelope(bad_env, SERVER_BUNDLE)
            tamper_rejected = False
        except ValueError:
            tamper_rejected = True

    t2 = time.perf_counter()
    sig = signatures.hybrid_sign(SERVER_SIGN_KP, msg_bytes)
    sign_ms = round((time.perf_counter() - t2) * 1000.0, 2)

    t3 = time.perf_counter()
    verify = signatures.hybrid_verify(
        SERVER_SIGN_KP.ed_pk,
        SERVER_SIGN_KP.pqc_kp.pub_seed,
        SERVER_SIGN_KP.pqc_kp.merkle_root,
        msg_bytes,
        sig,
        require_classical=ENGINE.active_policy.require_classical_sig,
        require_pqc=ENGINE.active_policy.require_pqc_sig,
    )
    verify_ms = round((time.perf_counter() - t3) * 1000.0, 2)

    return {
        "suite": suite,
        "key_id": SERVER_BUNDLE.key_id,
        "roundtrip_ok": decrypted == message,
        "decrypted_message": decrypted,
        "tamper_tested": tamper,
        "tamper_rejected": tamper_rejected,
        "timings_ms": {
            "seal_ms": seal_ms,
            "open_ms": open_ms,
            "hybrid_sign_ms": sign_ms,
            "hybrid_verify_ms": verify_ms,
        },
        "sizes_bytes": {
            "x25519_pk": len(SERVER_BUNDLE.x25519_pk),
            "mlkem768_ek": mlkem.EK_BYTES,
            "mlkem768_ct": mlkem.CT_BYTES,
            "envelope_bytes": envelope["metrics"]["envelope_bytes"],
            "ed25519_sig": 64,
            "pqc_wots_chains": 67 * 32,
        },
        "signature_verification": verify,
        "envelope_preview": {
            "format": envelope["format"],
            "suite": envelope["suite"],
            "nonce": envelope["nonce"],
            "tag": envelope["tag"],
            "kem_keys": list(envelope["kem"].keys()),
        },
    }


class CryptoShieldHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: Any) -> None:
        return  # Keep console clean

    def _send_json(self, data: Dict[str, Any], status: int = HTTPStatus.OK) -> None:
        body = json.dumps(data, indent=2).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_json(self) -> Dict[str, Any]:
        length = int(self.headers.get("Content-Length", "0"))
        if length == 0:
            return {}
        raw = self.rfile.read(length)
        return json.loads(raw.decode("utf-8"))

    def do_GET(self) -> None:
        METRICS.inc_request()
        if self.path == "/metrics":
            body = METRICS.render_prometheus_text().encode("utf-8")
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        if self.path == "/api/alerts":
            self._send_json(METRICS.evaluate_alerts())
            return

        if self.path == "/academy" or self.path == "/academy/":
            self.send_response(HTTPStatus.FOUND)
            self.send_header("Location", "/academy/index.html")
            self.end_headers()
            return

        if self.path.startswith("/academy/"):
            rel = self.path[len("/academy/"):].split("?", 1)[0]
            target = (ACADEMY_DIR / rel).resolve()
            if not str(target).startswith(str(ACADEMY_DIR.resolve())) or not target.is_file():
                self._send_json({"error": "Academy asset not found"}, HTTPStatus.NOT_FOUND)
                return
            mime_map = {
                ".html": "text/html; charset=utf-8",
                ".css": "text/css; charset=utf-8",
                ".jpg": "image/jpeg",
                ".jpeg": "image/jpeg",
                ".png": "image/png",
                ".md": "text/markdown; charset=utf-8",
                ".js": "text/javascript; charset=utf-8",
                ".svg": "image/svg+xml",
                ".woff2": "font/woff2",
                ".txt": "text/plain; charset=utf-8",
            }
            data = target.read_bytes()
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", mime_map.get(target.suffix.lower(), "application/octet-stream"))
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return

        if self.path in ("/", "/index.html"):
            index_file = WEB_DIR / "index.html"
            if not index_file.exists():
                self._send_json({"error": "index.html not found"}, HTTPStatus.NOT_FOUND)
                return
            html = index_file.read_bytes()
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(html)))
            self.end_headers()
            self.wfile.write(html)
            return

        if self.path == "/api/health":
            self._send_json(
                {
                    "status": "ok",
                    "service": "CryptoShield-2027",
                    "active_policy": ENGINE.active_policy.policy_id,
                    "sample_repo": str(SAMPLE_REPO),
                }
            )
            return

        if self.path == "/api/policies":
            self._send_json(
                {
                    "active_policy": ENGINE.active_policy.policy_id,
                    "audit_log": ENGINE.audit_log(),
                    "policies": [
                        {
                            "policy_id": p.policy_id,
                            "name": p.name,
                            "kem_suite": p.kem_suite,
                            "ms_2027_compliant": p.ms_2027_compliant,
                            "description": p.description,
                        }
                        for p in POLICIES.values()
                    ],
                }
            )
            return

        if self.path == "/api/jwks.json":
            self._send_json(JWT_AUTH.jwks())
            return

        if self.path == "/api/kms/status":
            self._send_json(KMS_VAULT.status())
            return

        if self.path == "/api/openapi.json":
            self._send_json(get_openapi_spec())
            return

        if self.path == "/api/doctor":
            self._send_json(run_doctor(PROJECT_ROOT))
            return

        if self.path == "/api/dossier.html":
            res = generate_executive_html_dossier(SAMPLE_REPO)
            body = res["html"].encode("utf-8")
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        self._send_json({"error": f"Unknown endpoint: {self.path}"}, HTTPStatus.NOT_FOUND)

    def do_POST(self) -> None:
        METRICS.inc_request()
        try:
            body = self._read_json()
        except Exception as exc:
            self._send_json({"error": f"Invalid JSON: {exc}"}, HTTPStatus.BAD_REQUEST)
            return

        try:
            if self.path == "/api/scan":
                target = body.get("path") or str(SAMPLE_REPO)
                shelf_life = float(body.get("data_shelf_life_years", 5.0))
                mig_months = float(body.get("migration_months", 6.0))
                result = scan_directory(target, data_shelf_life_years=shelf_life, migration_months=mig_months)
                self._send_json(result)
                return

            if self.path == "/api/crypto/lab":
                self._send_json(_run_live_crypto_lab(body))
                return

            if self.path == "/api/simulate-break":
                scenario = str(body.get("scenario", "frontier_ai_breaks_classical"))
                secret = str(
                    body.get(
                        "sample_secret",
                        "CONFIDENTIAL: Q4-2027 Treasury Settlement Wire Keys & Clinical Trial Cohort",
                    )
                )
                self._send_json(simulate_ai_break(scenario=scenario, sample_secret=secret))
                return

            if self.path == "/api/policy/swap":
                policy_id = str(body.get("policy_id", "hybrid-pqc-2027"))
                reason = str(body.get("reason", "workbench-hot-swap"))
                pol = ENGINE.set_policy(policy_id, reason=reason)
                self._send_json(
                    {
                        "active_policy": pol.policy_id,
                        "kem_suite": pol.kem_suite,
                        "ms_2027_compliant": pol.ms_2027_compliant,
                        "audit_log": ENGINE.audit_log(),
                    }
                )
                return

            if self.path == "/api/tls13/handshake":
                group = str(body.get("group", tls13_hybrid.GROUP_X25519_MLKEM768))
                app_req = str(
                    body.get(
                        "app_request",
                        "POST /v1/settlements HTTP/1.1 | WIRE_AMOUNT=$42,500,000 | ACCT=9918-2027",
                    )
                )
                res = tls13_hybrid.run_live_tls13_session(
                    group=group,
                    app_request=app_req,
                    require_classical_cert=ENGINE.active_policy.require_classical_sig,
                    require_pqc_cert=ENGINE.active_policy.require_pqc_sig,
                )
                self._send_json(res)
                return

            if self.path == "/api/remediate":
                target = body.get("path") or str(SAMPLE_REPO)
                apply_in_place = bool(body.get("apply", False))
                self._send_json(generate_remediation_plan(target, apply_in_place=apply_in_place))
                return

            if self.path == "/api/gate":
                target = body.get("path") or str(SAMPLE_REPO)
                min_score = int(body.get("min_score", 80))
                report = scan_directory(target)
                gate = evaluate_ci_gate(report, min_score=min_score)
                self._send_json({"gate": gate, "sarif": to_sarif(report)})
                return

            if self.path == "/api/kms/rotate":
                target_suite = str(body.get("target_suite", hybrid.SUITE_HYBRID_2027))
                self._send_json(KMS_VAULT.rotate_fleet(target_suite=target_suite))
                return

            if self.path == "/api/jwt/forgery-test":
                target_sub = str(body.get("target_subject", "superadmin@corp.internal"))
                self._send_json(JWT_AUTH.simulate_ai_jwt_forgery(target_subject=target_sub))
                return

            if self.path == "/api/portfolio/scan":
                parent_dir = body.get("path") or str(PROJECT_ROOT)
                max_repos = int(body.get("max_repos", 8))
                port = scan_portfolio(parent_dir, max_repos=max_repos)
                port["executive_markdown"] = render_executive_markdown(port)
                self._send_json(port)
                return

            if self.path == "/api/supplychain/attest":
                target = body.get("path") or str(SAMPLE_REPO)
                version = str(body.get("release_version", "2027.1.0"))
                bundle = create_slsa_attestation(target, release_version=version, tlog=TLOG)
                verification = verify_slsa_attestation(
                    bundle,
                    target_path=target,
                    require_classical=ENGINE.active_policy.require_classical_sig,
                    require_pqc=ENGINE.active_policy.require_pqc_sig,
                )
                self._send_json({"bundle": bundle, "verification": verification})
                return

            if self.path == "/api/benchmarks/slo":
                iters = max(1, min(10, int(body.get("iterations", 2))))
                self._send_json(run_pqc_slo_benchmarks(iterations=iters))
                return

            if self.path == "/api/ratchet/simulate":
                self._send_json(pq_ratchet.simulate_pq_ratchet_compromise())
                return

            if self.path == "/api/threshold/ceremony":
                k = int(body.get("threshold_k", 3))
                n = int(body.get("total_n", 5))
                self._send_json(run_pqc_threshold_ceremony(threshold_k=k, total_n=n))
                return

            if self.path == "/api/mldsa/lab":
                msg = str(
                    body.get(
                        "message",
                        "FIPS 204 ML-DSA-44 + Ed25519 + Hash-Based Tri-Family Root Attestation",
                    )
                )
                self._send_json(trifamily.run_trifamily_lab(message=msg))
                return

            if self.path == "/api/sidecar/demo":
                req_path = str(body.get("path", "/v1/legacy-ledger/balance?acct=2027-TREASURY"))
                self._send_json(run_live_sidecar_tunnel_demo(request_path=req_path))
                return

            if self.path == "/api/audit/gauntlet":
                self._send_json(run_adversarial_gauntlet())
                return

            if self.path == "/api/pem/audit":
                pem_text = body.get("pem") or generate_sample_classical_pem()
                upgrade = bool(body.get("upgrade_to_hybrid", True))
                self._send_json(audit_pem_certificate(pem_text, upgrade_to_hybrid=upgrade))
                return

            if self.path == "/api/deploy/iac":
                svc = str(body.get("service_name", "core-treasury-api"))
                min_score = int(body.get("min_readiness_score", 80))
                self._send_json({"service_name": svc, "templates": generate_iac_templates(svc, min_score)})
                return

            if self.path == "/api/cnsa2/lab":
                kb = max(16, min(256, int(body.get("payload_kb", 48))))
                self._send_json(file_vault.run_cnsa2_vault_lab(payload_kb=kb))
                return

            if self.path == "/api/wargame/run":
                target = body.get("path") or str(SAMPLE_REPO)
                res = run_2027_zeroday_wargame(target)
                res["certification_markdown"] = render_certification_markdown(res)
                self._send_json(res)
                return

            if self.path == "/api/mtc/benchmark":
                num_svcs = max(2, min(64, int(body.get("num_services", 16))))
                self._send_json(mtc_pki.benchmark_mtc_vs_x509_wire_size(num_services=num_svcs))
                return

            if self.path == "/api/lms/demo":
                self._send_json(stateful_lms.run_stateful_lms_demo())
                return

            if self.path == "/api/trikem/lab":
                self._send_json(backend.run_tri_kem_lab())
                return

            if self.path == "/api/ast/codemod":
                self._send_json(ast_codemod.run_ast_codemod_demo())
                return

            if self.path == "/api/tls13/mtc-compare":
                self._send_json(tls13_mtc.compare_live_x509_vs_mtc_tls13())
                return

            if self.path == "/api/remediate/pr-pipeline":
                target = body.get("path") or str(SAMPLE_REPO)
                min_score = int(body.get("min_score", 80))
                self._send_json(pr_orchestrator.run_automated_pr_pipeline(target, min_gate_score=min_score))
                return

            if self.path == "/api/hpke/lab":
                self._send_json(hpke_pqc.run_hpke_ech_and_multi_recipient_lab())
                return

            if self.path == "/api/treekem/demo":
                size = int(body.get("group_size", 8))
                self._send_json(pq_treekem.run_pq_treekem_demo(group_size=size))
                return

            if self.path == "/api/remediate/multilang":
                self._send_json(multilang.run_multilang_codemod_demo())
                return

            if self.path == "/api/spiffe/demo":
                self._send_json(spiffe_pqc.run_spiffe_pqc_demo())
                return

            if self.path == "/api/slhdsa/demo":
                pk, sk = slh_dsa.keygen()
                msg = b"FIPS 205 Stateless SLH-DSA Serverless Code Signing Payload"
                s1 = slh_dsa.sign(sk, msg)
                s2 = slh_dsa.sign(sk, msg)
                self._send_json(
                    {
                        "alg": s1["alg"],
                        "stateless_randomized": s1["r_b64"] != s2["r_b64"],
                        "sig1_valid": slh_dsa.verify(pk, msg, s1),
                        "sig2_valid": slh_dsa.verify(pk, msg, s2),
                        "tamper_rejected": not slh_dsa.verify(pk, msg + b"!", s1),
                    }
                )
                return

            if self.path == "/api/rpc/demo":
                self._send_json(run_pqc_rpc_gateway_demo())
                return

            if self.path == "/api/quorum/demo":
                self._send_json(run_quorum_governance_demo())
                return

            if self.path == "/api/native/benchmark":
                iters = max(1, min(10, int(body.get("iterations", 2))))
                self._send_json(native_bridge.run_backend_benchmark(iterations=iters))
                return

            if self.path == "/api/sniffer/inspect":
                if body.get("raw_hex"):
                    raw_bytes = bytes.fromhex(str(body["raw_hex"]))
                else:
                    sni = str(body.get("sni", "payments.example.com"))
                    hybrid_pqc = bool(body.get("hybrid_pqc", False))
                    raw_bytes = build_sample_tls_client_hello(sni, hybrid_pqc=hybrid_pqc)
                self._send_json(parse_tls_client_hello(raw_bytes))
                return

            if self.path == "/api/pr-bot/webhook":
                provider = str(body.get("provider", "github"))
                event = str(body.get("event", "push"))
                secret = str(body.get("secret", "demo-webhook-secret"))
                payload_bytes = json.dumps(body.get("payload", {"repository": {"full_name": "acme/demo"}})).encode("utf-8")
                sig = str(body.get("signature") or (pr_bot.sign_github_webhook(payload_bytes, secret) if provider == "github" else f"Bearer {secret}"))
                target = body.get("path") or str(SAMPLE_REPO)
                engine = pr_bot.PRBotEngine()
                self._send_json(engine.process_webhook(provider, event, payload_bytes, secret, sig, target))
                return

            if self.path == "/api/acme/enroll":
                dns_names = body.get("dns_names") or ["payments.internal", "vault.internal"]
                with acme_mtc_server.AcmeMtcServer() as srv:
                    client = acme_mtc_server.AcmeMtcClient(f"{srv.base_url}/directory")
                    self._send_json(client.enroll([str(d) for d in dns_names]))
                return

            if self.path == "/api/assurance/run":
                org_name = str(body.get("org_name", "Acme Financial"))
                with ContinuousAssuranceEngine(":memory:") as engine:
                    run = engine.run_scheduled_check(org_name, target_repo=SAMPLE_REPO)
                    ledger = engine.verify_ledger_integrity()
                    bundle = engine.export_insurer_bundle(run["run_id"])
                    badge_svg = engine.render_trust_badge_svg(org_name, run["status"], run["run_id"])
                    self._send_json(
                        {
                            "run": run,
                            "ledger": ledger,
                            "bundle_verified": verify_assurance_bundle(bundle)["valid"],
                            "badge_svg": badge_svg,
                        }
                    )
                return

            if self.path == "/api/academy/check-snippet":
                snippet = str(body.get("snippet", ""))
                filename = str(body.get("filename", "sample_config.py"))
                safe_name = Path(filename).name or "sample_config.py"
                with tempfile.TemporaryDirectory() as tmp:
                    (Path(tmp) / safe_name).write_text(snippet, encoding="utf-8")
                    rep = scan_directory(tmp)
                self._send_json(
                    {
                        "filename": safe_name,
                        "readiness_score": rep["readiness_score"],
                        "total_findings": rep["total_findings"],
                        "severity_counts": rep["severity_counts"],
                        "findings": rep["findings"],
                    }
                )
                return

            self._send_json({"error": f"Unknown endpoint: {self.path}"}, HTTPStatus.NOT_FOUND)
        except Exception as exc:
            self._send_json({"error": str(exc)}, HTTPStatus.BAD_REQUEST)


def create_server(host: str = "127.0.0.1", port: int = 8727) -> ThreadingHTTPServer:
    return ThreadingHTTPServer((host, port), CryptoShieldHandler)


def run_server(host: str = "127.0.0.1", port: int = 8727) -> None:
    srv = create_server(host, port)
    print(f"CryptoShield 2027 Workbench running at http://{host}:{port}")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
