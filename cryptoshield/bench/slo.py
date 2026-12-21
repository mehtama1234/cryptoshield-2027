"""Quantitative 2027 PQC Performance, Wire-Overhead & SLO Budget Benchmarks."""

from __future__ import annotations

import time
from typing import Any, Dict

from cryptoshield.crypto import hybrid, mlkem, signatures, tls13_hybrid, x25519


def run_pqc_slo_benchmarks(iterations: int = 3) -> Dict[str, Any]:
    """Run live micro- and macro-benchmarks comparing Classical vs. Hybrid PQC 2027."""
    # 1. X25519 KeyGen + DH
    t0 = time.perf_counter()
    for _ in range(iterations):
        sk1, pk1 = x25519.generate_keypair()
        sk2, pk2 = x25519.generate_keypair()
        x25519.derive_shared_secret(sk1, pk2)
    x25519_ms = round(((time.perf_counter() - t0) / iterations) * 1000.0, 2)

    # 2. ML-KEM-768 KeyGen + Encaps + Decaps
    t0 = time.perf_counter()
    for _ in range(iterations):
        ek, dk = mlkem.keygen()
        ss, ct = mlkem.encaps(ek)
        mlkem.decaps(dk, ct)
    mlkem_ms = round(((time.perf_counter() - t0) / iterations) * 1000.0, 2)

    # 3. Envelope Seal + Open (1 KB payload): Classical vs. Hybrid 2027
    bundle = hybrid.generate_agile_bundle("bench-2027")
    payload = b"X" * 1024

    t0 = time.perf_counter()
    cls_env = hybrid.seal_envelope(payload, bundle, suite=hybrid.SUITE_CLASSICAL)
    hybrid.open_envelope(cls_env, bundle)
    cls_env_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    t0 = time.perf_counter()
    hyb_env = hybrid.seal_envelope(payload, bundle, suite=hybrid.SUITE_HYBRID_2027)
    hybrid.open_envelope(hyb_env, bundle)
    hyb_env_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    # 4. Hybrid Signatures (Ed25519 + WOTS+-Merkle)
    sig_kp = signatures.generate_hybrid_signing_keypair()
    t0 = time.perf_counter()
    sig = signatures.hybrid_sign(sig_kp, payload)
    ver = signatures.hybrid_verify(
        sig_kp.ed_pk, sig_kp.pqc_kp.pub_seed, sig_kp.pqc_kp.merkle_root, payload, sig
    )
    assert ver["valid"]
    hyb_sig_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    # 5. Live TCP Loopback TLS 1.3: Classical X25519 vs. Hybrid X25519MLKEM768
    tls_cls = tls13_hybrid.run_live_tls13_session(group=tls13_hybrid.GROUP_X25519_CLASSICAL)
    tls_hyb = tls13_hybrid.run_live_tls13_session(group=tls13_hybrid.GROUP_X25519_MLKEM768)

    wire_delta = tls_hyb["total_wire_bytes"] - tls_cls["total_wire_bytes"]
    return {
        "runtime": "Pure Python 3.12 (reference implementation; native C/SymCrypt is ~100x faster)",
        "iterations": iterations,
        "microbenchmarks_ms": {
            "x25519_full_dh_ms": x25519_ms,
            "mlkem768_keygen_encaps_decaps_ms": mlkem_ms,
            "classical_envelope_1kb_ms": cls_env_ms,
            "hybrid_2027_envelope_1kb_ms": hyb_env_ms,
            "hybrid_signature_sign_verify_ms": hyb_sig_ms,
        },
        "wire_and_size_budgets_bytes": {
            "x25519_key_share": 32,
            "x25519mlkem768_client_key_share": 32 + mlkem.EK_BYTES,  # 1216 B (< 1500 B Ethernet MTU!)
            "x25519mlkem768_server_key_share": 32 + mlkem.CT_BYTES,  # 1120 B (< 1500 B Ethernet MTU!)
            "classical_envelope_1kb_bytes": cls_env["metrics"]["envelope_bytes"],
            "hybrid_2027_envelope_1kb_bytes": hyb_env["metrics"]["envelope_bytes"],
            "tls13_classical_wire_bytes": tls_cls["total_wire_bytes"],
            "tls13_hybrid_wire_bytes": tls_hyb["total_wire_bytes"],
            "tls13_hybrid_wire_overhead_bytes": wire_delta,
        },
        "tls13_live_tcp_ms": {
            "classical_x25519_ms": tls_cls["latency_ms"],
            "hybrid_x25519mlkem768_ms": tls_hyb["latency_ms"],
        },
        "slo_assessment": {
            "client_key_share_fits_single_1500b_mtu": (32 + mlkem.EK_BYTES) < 1500,
            "server_key_share_fits_single_1500b_mtu": (32 + mlkem.CT_BYTES) < 1500,
            "hybrid_hndl_immune": not tls_hyb["hndl_wiretap_attack"]["wire_compromised"],
            "classical_hndl_vulnerable": tls_cls["hndl_wiretap_attack"]["wire_compromised"],
        },
    }
