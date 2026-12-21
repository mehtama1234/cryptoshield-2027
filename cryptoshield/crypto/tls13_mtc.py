"""Live TCP Loopback Hybrid TLS 1.3 Powered by IETF PLANTS Merkle Tree Certificates (MTC-TLS 1.3).

Combines RFC 8446 / RFC 10024 Hybrid TLS 1.3 (X25519MLKEM768) with Milestone 11's
Merkle Tree Certificates (MTCs) on a real TCP socket, comparing live wire bytes
directly against 3-tier Hybrid X.509 TLS 1.3 to prove IW10 fit and HNDL immunity.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import socket
import threading
import time
from typing import Any, Dict, List

from cryptoshield.crypto import (
    aead,
    hybrid,
    mlkem,
    mtc_pki,
    signatures,
    tls13_hybrid,
    x25519,
)


def run_live_mtc_tls13_session(
    server_dns: str = "payments.corp.internal",
    app_request: str = "POST /v2/mtc-settlement HTTP/1.1 | WIRE=$85,000,000",
    app_response: str = "HTTP/1.1 200 OK | MTC_VERIFIED=TRUE | STATUS=CLEARED",
) -> Dict[str, Any]:
    """Execute a live TCP Hybrid TLS 1.3 handshake using a compact Merkle Tree Certificate."""
    # Bootstrap Enterprise MTC CA & batch-issue 16 service certs (only 1 ML-DSA-44 SignedTreeHead!)
    ca = mtc_pki.MerkleTreeCA()
    leaf_ed_sk, leaf_ed_pk = signatures.ed25519_keygen()
    specs = [
        {"subject": f"CN=svc-{i}.corp.internal", "san_dns": [f"svc-{i}.corp.internal"], "leaf_pubkey_b64": base64.b64encode(secrets.token_bytes(32)).decode("ascii")}
        for i in range(15)
    ]
    specs.append(
        {
            "subject": f"CN={server_dns}",
            "san_dns": [server_dns, "localhost"],
            "leaf_pubkey_b64": base64.b64encode(leaf_ed_pk).decode("ascii"),
        }
    )
    sth, certs = ca.issue_batch(specs)
    leaf_mtc = certs[15]
    # Client pre-caches the SignedTreeHead (standard IETF PLANTS model: 1 STH covers all 16 services)
    sth_cache: Dict[str, bool] = {}

    wire_log: List[Dict[str, Any]] = []
    server_state: Dict[str, Any] = {}
    client_state: Dict[str, Any] = {}

    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    port = listener.getsockname()[1]

    def _server_thread() -> None:
        conn, _ = listener.accept()
        try:
            transcript = hashlib.sha256()
            _, ch_bytes = tls13_hybrid._recv_record(conn)
            transcript.update(ch_bytes)
            ch = json.loads(ch_bytes[4:].decode("utf-8"))["body"]

            c_x25519_pk = base64.b64decode(ch["key_share"]["x25519_pk"])
            c_mlkem_ek = base64.b64decode(ch["key_share"]["mlkem768_ek"])
            s_x25519_sk, s_x25519_pk = x25519.generate_keypair()
            ss_x = x25519.derive_shared_secret(s_x25519_sk, c_x25519_pk)
            ss_m, ct_m = mlkem.encaps(c_mlkem_ek)
            shared_secret = hybrid.hybrid_combiner(ss_m, ss_x, s_x25519_pk, c_x25519_pk)

            sh_bytes = tls13_hybrid._encode_msg(
                "ServerHello",
                {
                    "version": "TLS 1.3",
                    "cipher_suite": "TLS_CHACHA20_POLY1305_SHA256",
                    "selected_group": tls13_hybrid.GROUP_X25519_MLKEM768,
                    "cert_mode": "IETF-PLANTS-MTC",
                    "random": secrets.token_hex(32),
                    "key_share": {
                        "x25519_pk": base64.b64encode(s_x25519_pk).decode("ascii"),
                        "mlkem768_ct": base64.b64encode(ct_m).decode("ascii"),
                    },
                },
            )
            transcript.update(sh_bytes)
            tls13_hybrid._send_record(conn, "handshake", sh_bytes, wire_log, "S->C")

            ks = tls13_hybrid._compute_tls13_key_schedule(shared_secret, transcript.digest())
            s_hs_key, s_hs_iv = tls13_hybrid._derive_traffic_key_iv(ks["s_hs_traffic"])
            c_hs_key, c_hs_iv = tls13_hybrid._derive_traffic_key_iv(ks["c_hs_traffic"])

            # EncryptedExtensions
            ee_bytes = tls13_hybrid._encode_msg("EncryptedExtensions", {"alpn": "h2", "cert_type": "MTC"})
            transcript.update(ee_bytes)
            tls13_hybrid._send_record(conn, "handshake", ee_bytes, wire_log, "S->C", s_hs_key, s_hs_iv, 0)

            # Compact Merkle Tree Certificate (NO per-leaf ML-DSA signature on the wire!)
            cert_bytes = tls13_hybrid._encode_msg("MTCCertificate", leaf_mtc.to_dict())
            transcript.update(cert_bytes)
            tls13_hybrid._send_record(conn, "handshake", cert_bytes, wire_log, "S->C", s_hs_key, s_hs_iv, 1)

            # CertificateVerify (compact Ed25519 proof of possession over transcript)
            cv_sig = signatures.ed25519_sign(leaf_ed_sk, tls13_hybrid.CERT_VERIFY_CONTEXT + transcript.digest())
            cv_bytes = tls13_hybrid._encode_msg("CertificateVerify", {"ed25519_sig": base64.b64encode(cv_sig).decode("ascii")})
            transcript.update(cv_bytes)
            tls13_hybrid._send_record(conn, "handshake", cv_bytes, wire_log, "S->C", s_hs_key, s_hs_iv, 2)

            # Server Finished
            s_fin_key = tls13_hybrid.hkdf_expand_label(ks["s_hs_traffic"], "finished", b"", 32)
            s_verify = hmac.new(s_fin_key, transcript.digest(), hashlib.sha256).digest()
            sf_bytes = tls13_hybrid._encode_msg("Finished", {"verify_data": base64.b64encode(s_verify).decode("ascii")})
            transcript.update(sf_bytes)
            tls13_hybrid._send_record(conn, "handshake", sf_bytes, wire_log, "S->C", s_hs_key, s_hs_iv, 3)

            sf_hash = transcript.digest()
            c_ap_key, c_ap_iv = tls13_hybrid._derive_traffic_key_iv(tls13_hybrid.derive_secret(ks["master_secret"], "c ap traffic", sf_hash))
            s_ap_key, s_ap_iv = tls13_hybrid._derive_traffic_key_iv(tls13_hybrid.derive_secret(ks["master_secret"], "s ap traffic", sf_hash))

            _, cf_bytes = tls13_hybrid._recv_record(conn, c_hs_key, c_hs_iv, 0)
            cf = json.loads(cf_bytes[4:].decode("utf-8"))["body"]
            c_fin_key = tls13_hybrid.hkdf_expand_label(ks["c_hs_traffic"], "finished", b"", 32)
            if not hmac.compare_digest(base64.b64decode(cf["verify_data"]), hmac.new(c_fin_key, sf_hash, hashlib.sha256).digest()):
                raise ValueError("Client Finished mismatch")

            _, req_pt = tls13_hybrid._recv_record(conn, c_ap_key, c_ap_iv, 0)
            server_state["received_app_request"] = req_pt.decode("utf-8")
            tls13_hybrid._send_record(conn, "application_data", app_response.encode("utf-8"), wire_log, "S->C", s_ap_key, s_ap_iv, 0)
            server_state["ok"] = True
        except Exception as exc:
            server_state["error"] = str(exc)
        finally:
            conn.close()
            listener.close()

    t_srv = threading.Thread(target=_server_thread, daemon=True)
    t_srv.start()

    t0 = time.perf_counter()
    sock = socket.create_connection(("127.0.0.1", port), timeout=5.0)
    try:
        transcript = hashlib.sha256()
        c_x25519_sk, c_x25519_pk = x25519.generate_keypair()
        c_mlkem_ek, c_mlkem_dk = mlkem.keygen()

        ch_bytes = tls13_hybrid._encode_msg(
            "ClientHello",
            {
                "version": "TLS 1.3",
                "sni": server_dns,
                "supported_groups": [tls13_hybrid.GROUP_X25519_MLKEM768],
                "cert_mode": "IETF-PLANTS-MTC",
                "random": secrets.token_hex(32),
                "key_share": {
                    "x25519_pk": base64.b64encode(c_x25519_pk).decode("ascii"),
                    "mlkem768_ek": base64.b64encode(c_mlkem_ek).decode("ascii"),
                },
            },
        )
        transcript.update(ch_bytes)
        tls13_hybrid._send_record(sock, "handshake", ch_bytes, wire_log, "C->S")

        _, sh_bytes = tls13_hybrid._recv_record(sock)
        transcript.update(sh_bytes)
        sh = json.loads(sh_bytes[4:].decode("utf-8"))["body"]
        s_x25519_pk = base64.b64decode(sh["key_share"]["x25519_pk"])
        ct_m = base64.b64decode(sh["key_share"]["mlkem768_ct"])
        ss_x = x25519.derive_shared_secret(c_x25519_sk, s_x25519_pk)
        ss_m = mlkem.decaps(c_mlkem_dk, ct_m)
        shared_secret = hybrid.hybrid_combiner(ss_m, ss_x, s_x25519_pk, c_x25519_pk)

        ks = tls13_hybrid._compute_tls13_key_schedule(shared_secret, transcript.digest())
        s_hs_key, s_hs_iv = tls13_hybrid._derive_traffic_key_iv(ks["s_hs_traffic"])
        c_hs_key, c_hs_iv = tls13_hybrid._derive_traffic_key_iv(ks["c_hs_traffic"])

        _, ee_bytes = tls13_hybrid._recv_record(sock, s_hs_key, s_hs_iv, 0)
        transcript.update(ee_bytes)

        _, cert_bytes = tls13_hybrid._recv_record(sock, s_hs_key, s_hs_iv, 1)
        transcript.update(cert_bytes)
        mtc_dict = json.loads(cert_bytes[4:].decode("utf-8"))["body"]
        mtc_ver = mtc_pki.verify_mtc_certificate(
            mtc_dict, sth, ca.mldsa_pk, expected_dns=server_dns, sth_cache=sth_cache
        )
        if not mtc_ver["valid"]:
            raise ValueError(f"MTC verification failed: {mtc_ver.get('error')}")

        cv_expected = tls13_hybrid.CERT_VERIFY_CONTEXT + transcript.digest()
        _, cv_bytes = tls13_hybrid._recv_record(sock, s_hs_key, s_hs_iv, 2)
        transcript.update(cv_bytes)
        cv_sig = base64.b64decode(json.loads(cv_bytes[4:].decode("utf-8"))["body"]["ed25519_sig"])
        if not signatures.ed25519_verify(base64.b64decode(mtc_dict["leaf_pubkey_b64"]), cv_expected, cv_sig):
            raise ValueError("CertificateVerify failed")

        pre_sf_hash = transcript.digest()
        _, sf_bytes = tls13_hybrid._recv_record(sock, s_hs_key, s_hs_iv, 3)
        transcript.update(sf_bytes)
        s_fin_key = tls13_hybrid.hkdf_expand_label(ks["s_hs_traffic"], "finished", b"", 32)
        if not hmac.compare_digest(
            base64.b64decode(json.loads(sf_bytes[4:].decode("utf-8"))["body"]["verify_data"]),
            hmac.new(s_fin_key, pre_sf_hash, hashlib.sha256).digest(),
        ):
            raise ValueError("Server Finished mismatch")

        sf_hash = transcript.digest()
        c_fin_key = tls13_hybrid.hkdf_expand_label(ks["c_hs_traffic"], "finished", b"", 32)
        cf_bytes = tls13_hybrid._encode_msg("Finished", {"verify_data": base64.b64encode(hmac.new(c_fin_key, sf_hash, hashlib.sha256).digest()).decode("ascii")})
        tls13_hybrid._send_record(sock, "handshake", cf_bytes, wire_log, "C->S", c_hs_key, c_hs_iv, 0)

        c_ap_key, c_ap_iv = tls13_hybrid._derive_traffic_key_iv(tls13_hybrid.derive_secret(ks["master_secret"], "c ap traffic", sf_hash))
        s_ap_key, s_ap_iv = tls13_hybrid._derive_traffic_key_iv(tls13_hybrid.derive_secret(ks["master_secret"], "s ap traffic", sf_hash))

        tls13_hybrid._send_record(sock, "application_data", app_request.encode("utf-8"), wire_log, "C->S", c_ap_key, c_ap_iv, 0)
        _, resp_pt = tls13_hybrid._recv_record(sock, s_ap_key, s_ap_iv, 0)
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        client_state = {"received_app_response": resp_pt.decode("utf-8"), "mtc_verification": mtc_ver, "latency_ms": elapsed_ms}
    finally:
        sock.close()
        t_srv.join(timeout=5.0)

    hndl = tls13_hybrid._attempt_hndl_wire_decrypt(wire_log, tls13_hybrid.GROUP_X25519_MLKEM768, c_x25519_sk, c_x25519_pk)
    mtc_wire_bytes = sum(r["wire_bytes"] for r in wire_log)
    cert_record_bytes = wire_log[3]["wire_bytes"]

    return {
        "protocol": "MTC-TLS 1.3 (RFC 10024 X25519MLKEM768 + IETF PLANTS MTC)",
        "handshake_ok": bool(server_state.get("ok")) and client_state.get("received_app_response") == app_response,
        "latency_ms": client_state["latency_ms"],
        "mtc_cert_record_bytes": cert_record_bytes,
        "total_wire_bytes": mtc_wire_bytes,
        "fits_tcp_iw10_14600b": mtc_wire_bytes < 14600,
        "hndl_wiretap_status": hndl["status"],
        "mtc_verification": client_state["mtc_verification"],
    }


def compare_live_x509_vs_mtc_tls13() -> Dict[str, Any]:
    """Run live TCP Hybrid TLS 1.3 with 3-tier X.509 vs. IETF PLANTS MTC side-by-side."""
    x509_res = tls13_hybrid.run_live_tls13_session(group=tls13_hybrid.GROUP_X25519_MLKEM768)
    mtc_res = run_live_mtc_tls13_session()
    saved_bytes = x509_res["total_wire_bytes"] - mtc_res["total_wire_bytes"]
    pct_reduction = round((saved_bytes / x509_res["total_wire_bytes"]) * 100.0, 1)
    return {
        "x509_hybrid_tls13": {
            "handshake_ok": x509_res["handshake_ok"],
            "total_wire_bytes": x509_res["total_wire_bytes"],
            "latency_ms": x509_res["latency_ms"],
            "fits_iw10": x509_res["total_wire_bytes"] < 14600,
        },
        "mtc_hybrid_tls13": {
            "handshake_ok": mtc_res["handshake_ok"],
            "total_wire_bytes": mtc_res["total_wire_bytes"],
            "mtc_cert_record_bytes": mtc_res["mtc_cert_record_bytes"],
            "latency_ms": mtc_res["latency_ms"],
            "fits_iw10": mtc_res["fits_tcp_iw10_14600b"],
            "hndl_status": mtc_res["hndl_wiretap_status"],
        },
        "wire_bytes_saved": saved_bytes,
        "wire_reduction_pct": pct_reduction,
    }
