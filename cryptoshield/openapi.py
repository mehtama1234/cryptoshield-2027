"""OpenAPI 3.1.0 Specification Generator for the CryptoShield 2027 Control Plane API."""

from __future__ import annotations

from typing import Any, Dict


def get_openapi_spec() -> Dict[str, Any]:
    """Return full OpenAPI 3.1.0 JSON schema for all CryptoShield 2027 endpoints."""
    post_endpoints = {
        "/api/scan": "Run CycloneDX 1.6 CBOM & 2027 HNDL Risk Scan",
        "/api/crypto/lab": "Execute live Hybrid X25519+ML-KEM-768 AEAD & Dual Signatures",
        "/api/simulate-break": "Simulate Frontier-AI cryptanalysis break across suites",
        "/api/policy/swap": "Hot-swap active crypto-agility policy",
        "/api/tls13/handshake": "Run live TCP Hybrid TLS 1.3 handshake + HNDL wiretap proof",
        "/api/tls13/mtc-compare": "Compare live TCP 3-tier X.509 vs IETF PLANTS MTC Hybrid TLS 1.3",
        "/api/remediate": "Run automated PQC codemod & unified patch generator",
        "/api/remediate/pr-pipeline": "Run full AST+Config PR pipeline with CI Gate FAIL->PASS & ML-DSA-44 signature",
        "/api/gate": "Evaluate 2027 CI/CD release gate and export SARIF 2.1.0",
        "/api/kms/rotate": "Rotate SQLite KMS key ring and atomically re-wrap fleet to Hybrid PQC",
        "/api/jwt/forgery-test": "Run Frontier-AI Ed25519 key-theft JWT forgery defense proof",
        "/api/portfolio/scan": "Scan multi-repo portfolio and render executive Markdown briefing",
        "/api/supplychain/attest": "Generate & verify Hybrid PQC SLSA v1.0 attestation + Transparency Log",
        "/api/benchmarks/slo": "Run 2027 PQC latency, wire-budget & 1500B MTU SLO benchmarks",
        "/api/ratchet/simulate": "Run PQXDH + Hybrid PQ-Ratchet Forward Secrecy & Self-Healing proof",
        "/api/threshold/ceremony": "Run M-of-N Shamir GF(256) + Hybrid PQC Custodian Ceremony",
        "/api/mldsa/lab": "Run pure-Python FIPS 204 ML-DSA-44 & Tri-Family Signature Lab",
        "/api/sidecar/demo": "Run live 3-socket Zero-Code-Change Hybrid PQC Sidecar Tunnel",
        "/api/audit/gauntlet": "Run 5-vector Adversarial Security Gauntlet",
        "/api/pem/audit": "Parse binary ASN.1 DER/PEM X.509 OIDs & auto-upgrade to Hybrid PQC",
        "/api/deploy/iac": "Generate GitHub Actions, Kubernetes Sidecar & Nginx 2027 IaC pack",
        "/api/cnsa2/lab": "Run CNSA 2.0 FIPS 203 ML-KEM-1024 Chunked File Vault & Negotiator",
        "/api/wargame/run": "Execute 6-stage 2027 Zero-Day War-Game & issue ML-DSA-44 Certificate",
        "/api/mtc/benchmark": "Benchmark Enterprise Private-PKI Merkle Tree Certificates vs X.509",
        "/api/lms/demo": "Run CNSA 2.0 Crash-Safe Stateful LMS Firmware Signing proof",
        "/api/trikem/lab": "Run Pluggable Backend Matrix & X25519+ML-KEM-768+HQC Tri-KEM Lab",
        "/api/ast/codemod": "Run Python AST Structural PQC Codemod & Sandbox Verifier",
        "/api/hpke/lab": "Run RFC 9180 X-Wing HPKE, TLS ECH SNI Privacy & Multi-Recipient Envelope Lab",
        "/api/treekem/demo": "Run RFC 9420 PQ-TreeKEM O(log N) Group E2EE & Member Eviction Proof",
        "/api/remediate/multilang": "Run Multi-Language (Go, Java, TypeScript/Node, Python AST) PQC Codemod",
        "/api/spiffe/demo": "Run SPIFFE-PQC Zero-Trust Workload Identity (MTC SVIDs + X25519MLKEM768) Mutual Auth",
        "/api/slhdsa/demo": "Run Stateless Hash-Based SLH-DSA (FORS + WOTS+ Merkle Hypertree) Sign & Verify",
        "/api/rpc/demo": "Run Post-Quantum Encrypted & ML-DSA-44 Signed Agentic MCP/JSON-RPC Tool Gateway",
        "/api/quorum/demo": "Run 2-of-3 Dual-PQC (ML-DSA-44 + SLH-DSA) Quorum Approval Governance Proof",
        "/api/native/benchmark": "Probe native C/Rust libraries, run constant-time check & side-by-side benchmark",
        "/api/sniffer/inspect": "Inspect binary TLS 1.3 ClientHello greeting for dual-method support & 1500B split risk",
        "/api/pr-bot/webhook": "Process signed GitHub/Azure DevOps webhook, sandbox-repair code & sign PR draft",
        "/api/acme/enroll": "Run live internal ACME server enrollment issuing compact Paired-Fingerprint Tree Certificates",
        "/api/assurance/run": "Run scheduled 6-stage emergency switch drill, hash-chained ledger & Coffee & Cream SVG badge",
        "/api/academy/check-snippet": "Scan a pasted server config or code snippet live for older encryption readiness",
    }

    paths: Dict[str, Any] = {
        "/api/health": {"get": {"summary": "Service health & active policy status", "responses": {"200": {"description": "OK"}}}},
        "/api/doctor": {"get": {"summary": "Run 12-point live cryptographic, 5-pillar & academy self-diagnostic", "responses": {"200": {"description": "OK"}}}},
        "/api/policies": {"get": {"summary": "List crypto-agility policies & audit log", "responses": {"200": {"description": "OK"}}}},
        "/api/jwks.json": {"get": {"summary": "Publish Hybrid Ed25519 + PQC JWKS", "responses": {"200": {"description": "OK"}}}},
        "/api/kms/status": {"get": {"summary": "Inspect KMS vault coverage & signed audit ledger", "responses": {"200": {"description": "OK"}}}},
        "/api/alerts": {"get": {"summary": "Live 2027 PQC SLO & Compliance Alerts", "responses": {"200": {"description": "OK"}}}},
        "/metrics": {"get": {"summary": "Prometheus OpenMetrics text exposition endpoint", "responses": {"200": {"description": "OK"}}}},
        "/api/dossier.html": {"get": {"summary": "Generate print-to-PDF Executive 2027 Audit Dossier HTML", "responses": {"200": {"description": "HTML"}}}},
        "/api/openapi.json": {"get": {"summary": "OpenAPI 3.1.0 specification", "responses": {"200": {"description": "OK"}}}},
    }
    for ep, summary in post_endpoints.items():
        paths[ep] = {
            "post": {
                "summary": summary,
                "requestBody": {"content": {"application/json": {"schema": {"type": "object"}}}},
                "responses": {"200": {"description": "JSON result payload"}},
            }
        }

    return {
        "openapi": "3.1.0",
        "info": {
            "title": "CryptoShield 2027 Control Plane API",
            "version": "3.0.0",
            "description": "Autonomous PAIQ (Post-AI & Quantum) Cryptographic Control Plane aligned with Microsoft Dec 2027 SFI, NIST FIPS 203/204/205, IETF RFC 10024/PLANTS, and NSA CNSA 2.0.",
        },
        "paths": paths,
    }
