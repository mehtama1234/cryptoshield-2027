"""CryptoShield 2027 Production Health & 10-Point Cryptographic Self-Diagnostic (`doctor`)."""

from __future__ import annotations

import hashlib
import sys
import time
from pathlib import Path
from typing import Any, Dict, List

from cryptoshield.crypto import (
    acme_mtc_server,
    hqc_kem,
    mldsa,
    mlkem,
    mlkem1024,
    native_bridge,
    slh_dsa,
    spiffe_pqc,
    tls13_mtc,
)
from cryptoshield.kms.quorum_sign import run_quorum_governance_demo
from cryptoshield.observability.metrics import MetricsRegistry
from cryptoshield.openapi import get_openapi_spec
from cryptoshield.proxy.pqc_rpc import run_pqc_rpc_gateway_demo
from cryptoshield.proxy.traffic_sniffer import build_sample_tls_client_hello, parse_tls_client_hello


def run_doctor(project_root: Path | None = None) -> Dict[str, Any]:
    """Execute 10 fast, live production health & cryptographic self-tests."""
    t0 = time.perf_counter()
    root = project_root or Path(__file__).resolve().parent.parent.parent
    checks: List[Dict[str, Any]] = []

    def _rec(name: str, ok: bool, detail: str) -> None:
        checks.append({"check": name, "passed": bool(ok), "detail": detail})

    # 1. Python 3.11+ & SHA3/SHAKE stdlib
    algos = hashlib.algorithms_guaranteed
    _rec(
        "1. Python Runtime & SHA3/SHAKE",
        sys.version_info >= (3, 11) and {"sha3_256", "shake_128", "shake_256"}.issubset(algos),
        f"Python {sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}",
    )

    # 2. FIPS 203 ML-KEM-768 & ML-KEM-1024
    ek7, dk7 = mlkem.keygen()
    ss7, ct7 = mlkem.encaps(ek7)
    ek10, dk10 = mlkem1024.keygen()
    ss10, ct10 = mlkem1024.encaps(ek10)
    _rec(
        "2. FIPS 203 ML-KEM-768 & ML-KEM-1024",
        mlkem.decaps(dk7, ct7) == ss7 and mlkem1024.decaps(dk10, ct10) == ss10,
        f"ek768={len(ek7)}B, ek1024={len(ek10)}B",
    )

    # 3. FIPS 204 ML-DSA-44
    mpk, msk = mldsa.keygen()
    msig = mldsa.sign(msk, b"doctor-mldsa")
    _rec("3. FIPS 204 ML-DSA-44 Lattice Sig", mldsa.verify(mpk, b"doctor-mldsa", msig), f"hints={msig['hint_count']}")

    # 4. FIPS 205 Stateless SLH-DSA
    spk, ssk = slh_dsa.keygen()
    ssig = slh_dsa.sign(ssk, b"doctor-slhdsa")
    _rec("4. FIPS 205 Stateless SLH-DSA", slh_dsa.verify(spk, b"doctor-slhdsa", ssig), "FORS + WOTS+ Merkle")

    # 5. Code-Based Backup KEM (HQC)
    hek, hdk = hqc_kem.keygen()
    hss, hct = hqc_kem.encaps(hek)
    _rec("5. Code-Based Backup KEM (HQC)", hqc_kem.decaps(hdk, hct) == hss, f"ek={len(hek)}B, ct={len(hct)}B")

    # 6. Live TCP MTC-TLS 1.3 (IW10 Fit)
    mtc = tls13_mtc.run_live_mtc_tls13_session()
    _rec(
        "6. Live TCP MTC-TLS 1.3 (IW10)",
        mtc["handshake_ok"] and mtc["fits_tcp_iw10_14600b"] and mtc["hndl_wiretap_status"] == "HNDL_IMMUNE",
        f"{mtc['total_wire_bytes']}B, {mtc['hndl_wiretap_status']}",
    )

    # 7. SPIFFE-PQC & Agentic PQC-MCP Gateway
    sp = spiffe_pqc.run_spiffe_pqc_demo()
    rpc = run_pqc_rpc_gateway_demo()
    _rec(
        "7. SPIFFE-PQC & Agentic MCP Gateway",
        sp["mutual_auth_ok"] and rpc["authorized_call_ok"] and rpc["prompt_injection_scope_blocked"],
        f"SVID={sp['svid_size_bytes']}B, scope_blocked={rpc['prompt_injection_scope_blocked']}",
    )

    # 8. 2-of-3 Dual-PQC Quorum Governance
    q = run_quorum_governance_demo()
    _rec(
        "8. Dual-PQC 2-of-3 Quorum Governance",
        q["valid_2_of_3"]["approved"] and q["duplicate_signer_blocked"] and q["payload_tamper_blocked"],
        "ML-DSA-44 + SLH-DSA quorum",
    )

    # 9. OpenAPI 3.1.0 & Prometheus /metrics
    spec = get_openapi_spec()
    prom = MetricsRegistry().render_prometheus_text()
    _rec(
        "9. OpenAPI 3.1 & Prometheus /metrics",
        spec["openapi"] == "3.1.0" and "cryptoshield_api_requests_total" in prom,
        f"{len(spec['paths'])} API paths documented",
    )

    # 10. Hardened Container Packaging
    df = root / "Dockerfile"
    dc = root / "docker-compose.yml"
    _rec(
        "10. Production Container Packaging",
        df.exists() and dc.exists() and "USER cs27" in df.read_text(encoding="utf-8"),
        "Dockerfile + docker-compose.yml",
    )

    # 11. 5-Pillar Commercial Suite (Speed Bridge + Sniffer + ACME Tree Cert)
    eq = native_bridge.VerifiedSpeedBridge().verify_backend_equivalence()
    sniff_old = parse_tls_client_hello(build_sample_tls_client_hello("legacy.internal", hybrid_pqc=False))
    sniff_new = parse_tls_client_hello(build_sample_tls_client_hello("modern.internal", hybrid_pqc=True))
    with acme_mtc_server.AcmeMtcServer() as acme_srv:
        acme_res = acme_mtc_server.AcmeMtcClient(f"{acme_srv.base_url}/directory").enroll(["doctor.internal"])
    _rec(
        "11. 5-Pillar Commercial Suite Live",
        all(eq["checks"].values())
        and sniff_old["classification"] == "CLASSICAL_ONLY_EXPOSED"
        and sniff_new["classification"] == "DUAL_METHOD_SAFE"
        and acme_res["verification"]["all_dns_verified"]
        and acme_res["size_comparison"]["wire_reduction_pct"] >= 70.0,
        f"ACME cert -{acme_res['size_comparison']['wire_reduction_pct']}% wire size",
    )

    # 12. Coffee & Cream Academy & 6 Bespoke 2.5D Plates
    acad = root / "academy"
    acad_pages = all((acad / p).is_file() for p in ("index.html", "course.html", "whitepaper.html", "deck.html", "coffee-cream.css"))
    acad_plates = len(list((acad / "assets").glob("*.jpg"))) >= 6 if (acad / "assets").is_dir() else False
    _rec(
        "12. Coffee & Cream Academy & 2.5D Art",
        acad_pages and acad_plates,
        "4 HTML pages + 6 bespoke 2.5D illustrations",
    )

    passed = sum(1 for c in checks if c["passed"])
    return {
        "healthy": passed == len(checks),
        "passed_count": passed,
        "total_checks": len(checks),
        "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        "checks": checks,
    }
