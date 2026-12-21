"""Wire-Level Hybrid TLS 1.3 (RFC 8446 + X25519MLKEM768) Handshake & TCP Record Layer.

Implements:
- RFC 8446 HKDF-Expand-Label & TLS 1.3 Key Schedule (Early -> Handshake -> Master -> Traffic Keys)
- ClientHello / ServerHello with X25519MLKEM768 (1216 B client key share, 1120 B server key share)
  or classical X25519-only for side-by-side HNDL wiretap comparison
- EncryptedExtensions, Hybrid PKI Certificate chain, Hybrid CertificateVerify, and HMAC Finished
- Bidirectional ChaCha20-Poly1305 record layer with RFC 8446 sequence-number XOR nonces over TCP
- Passive Wire-Capture HNDL Adversary Proof (Frontier-AI breaks X25519 on recorded TCP traffic)
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import socket
import struct
import threading
import time
from typing import Any, Dict, List, Tuple

from cryptoshield.crypto import aead, hybrid, mlkem, pki, signatures, x25519

GROUP_X25519_MLKEM768 = "X25519MLKEM768"
GROUP_X25519_CLASSICAL = "X25519"
CERT_VERIFY_CONTEXT = b"\x20" * 64 + b"TLS 1.3, server CertificateVerify" + b"\x00"


def hkdf_expand_label(secret: bytes, label: str, context: bytes, length: int) -> bytes:
    """RFC 8446 Section 7.1 HKDF-Expand-Label."""
    full_label = ("tls13 " + label).encode("ascii")
    hkdf_label = (
        struct.pack("!H", length)
        + bytes([len(full_label)])
        + full_label
        + bytes([len(context)])
        + context
    )
    return aead.hkdf_expand(secret, hkdf_label, length)


def derive_secret(secret: bytes, label: str, transcript_hash: bytes) -> bytes:
    """RFC 8446 Section 7.1 Derive-Secret."""
    return hkdf_expand_label(secret, label, transcript_hash, 32)


def _derive_traffic_key_iv(traffic_secret: bytes) -> Tuple[bytes, bytes]:
    key = hkdf_expand_label(traffic_secret, "key", b"", 32)
    iv = hkdf_expand_label(traffic_secret, "iv", b"", 12)
    return key, iv


def _record_nonce(iv: bytes, seq: int) -> bytes:
    seq_bytes = seq.to_bytes(12, "big")
    return bytes(a ^ b for a, b in zip(iv, seq_bytes))


def _encode_msg(msg_type: str, body: Dict[str, Any]) -> bytes:
    payload = json.dumps({"type": msg_type, "body": body}, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return struct.pack("!I", len(payload)) + payload


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("Unexpected EOF on TLS socket")
        buf.extend(chunk)
    return bytes(buf)


def _send_record(
    sock: socket.socket,
    record_type: str,
    payload: bytes,
    wire_log: List[Dict[str, Any]],
    direction: str,
    key: bytes | None = None,
    iv: bytes | None = None,
    seq: int = 0,
) -> None:
    if key is not None and iv is not None:
        nonce = _record_nonce(iv, seq)
        aad = f"TLS13-REC|{record_type}|{seq}".encode("ascii")
        ct, tag = aead.aead_encrypt(key, nonce, payload, aad=aad)
        wire_payload = ct + tag
        encrypted = True
    else:
        wire_payload = payload
        encrypted = False

    frame = json.dumps(
        {
            "record_type": record_type,
            "encrypted": encrypted,
            "seq": seq,
            "data": base64.b64encode(wire_payload).decode("ascii"),
        },
        separators=(",", ":"),
    ).encode("utf-8")
    sock.sendall(struct.pack("!I", len(frame)) + frame)
    wire_log.append(
        {
            "direction": direction,
            "record_type": record_type,
            "encrypted": encrypted,
            "seq": seq,
            "wire_bytes": len(wire_payload),
            "raw_b64": base64.b64encode(wire_payload).decode("ascii"),
        }
    )


def _recv_record(
    sock: socket.socket,
    key: bytes | None = None,
    iv: bytes | None = None,
    seq: int = 0,
) -> Tuple[str, bytes]:
    (frame_len,) = struct.unpack("!I", _recv_exact(sock, 4))
    frame = json.loads(_recv_exact(sock, frame_len).decode("utf-8"))
    wire_payload = base64.b64decode(frame["data"])
    rec_type = frame["record_type"]
    if frame["encrypted"]:
        if key is None or iv is None:
            raise ValueError("Received encrypted record without traffic keys")
        nonce = _record_nonce(iv, seq)
        aad = f"TLS13-REC|{rec_type}|{seq}".encode("ascii")
        pt = aead.aead_decrypt(key, nonce, wire_payload[:-16], wire_payload[-16:], aad=aad)
        return rec_type, pt
    return rec_type, wire_payload


def _compute_tls13_key_schedule(
    shared_secret: bytes,
    ch_sh_hash: bytes,
) -> Dict[str, bytes]:
    empty_hash = hashlib.sha256(b"").digest()
    early_secret = aead.hkdf_extract(b"\x00" * 32, b"\x00" * 32)
    derived_1 = derive_secret(early_secret, "derived", empty_hash)
    handshake_secret = aead.hkdf_extract(derived_1, shared_secret)
    c_hs_traffic = derive_secret(handshake_secret, "c hs traffic", ch_sh_hash)
    s_hs_traffic = derive_secret(handshake_secret, "s hs traffic", ch_sh_hash)
    derived_2 = derive_secret(handshake_secret, "derived", empty_hash)
    master_secret = aead.hkdf_extract(derived_2, b"\x00" * 32)
    return {
        "handshake_secret": handshake_secret,
        "c_hs_traffic": c_hs_traffic,
        "s_hs_traffic": s_hs_traffic,
        "master_secret": master_secret,
    }


def run_live_tls13_session(
    group: str = GROUP_X25519_MLKEM768,
    app_request: str = "POST /v1/settlements HTTP/1.1 | WIRE_AMOUNT=$42,500,000 | ACCT=9918-2027",
    app_response: str = "HTTP/1.1 200 OK | SETTLEMENT_ID=CS27-9941 | STATUS=CLEARED",
    server_dns: str = "api.cryptoshield-2027.internal",
    require_classical_cert: bool = True,
    require_pqc_cert: bool = True,
) -> Dict[str, Any]:
    """Execute a full live TCP loopback Hybrid TLS 1.3 handshake + encrypted app data + HNDL wiretap proof."""
    if group not in (GROUP_X25519_MLKEM768, GROUP_X25519_CLASSICAL):
        raise ValueError(f"Unsupported TLS 1.3 group: {group}")

    pki_bundle = pki.create_demo_pki_chain(leaf_dns=server_dns)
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
            _, ch_bytes = _recv_record(conn)
            transcript.update(ch_bytes)
            ch = json.loads(ch_bytes[4:].decode("utf-8"))["body"]

            c_x25519_pk = base64.b64decode(ch["key_share"]["x25519_pk"])
            s_x25519_sk, s_x25519_pk = x25519.generate_keypair()
            ss_x = x25519.derive_shared_secret(s_x25519_sk, c_x25519_pk)

            server_ks: Dict[str, str] = {
                "x25519_pk": base64.b64encode(s_x25519_pk).decode("ascii")
            }
            if group == GROUP_X25519_MLKEM768:
                c_mlkem_ek = base64.b64decode(ch["key_share"]["mlkem768_ek"])
                ss_m, ct_m = mlkem.encaps(c_mlkem_ek)
                server_ks["mlkem768_ct"] = base64.b64encode(ct_m).decode("ascii")
                shared_secret = hybrid.hybrid_combiner(ss_m, ss_x, s_x25519_pk, c_x25519_pk)
            else:
                shared_secret = ss_x

            sh_bytes = _encode_msg(
                "ServerHello",
                {
                    "version": "TLS 1.3",
                    "cipher_suite": "TLS_CHACHA20_POLY1305_SHA256",
                    "selected_group": group,
                    "random": secrets.token_hex(32),
                    "key_share": server_ks,
                },
            )
            transcript.update(sh_bytes)
            _send_record(conn, "handshake", sh_bytes, wire_log, "S->C")

            ch_sh_hash = transcript.digest()
            ks = _compute_tls13_key_schedule(shared_secret, ch_sh_hash)
            s_hs_key, s_hs_iv = _derive_traffic_key_iv(ks["s_hs_traffic"])
            c_hs_key, c_hs_iv = _derive_traffic_key_iv(ks["c_hs_traffic"])
            s_hs_seq = 0

            # EncryptedExtensions
            ee_bytes = _encode_msg("EncryptedExtensions", {"alpn": "h2", "server_name": server_dns})
            transcript.update(ee_bytes)
            _send_record(conn, "handshake", ee_bytes, wire_log, "S->C", s_hs_key, s_hs_iv, s_hs_seq)
            s_hs_seq += 1

            # Certificate (Hybrid PKI chain)
            cert_bytes = _encode_msg(
                "Certificate",
                {"chain": [c.to_dict() for c in pki_bundle["chain"]]},
            )
            transcript.update(cert_bytes)
            _send_record(conn, "handshake", cert_bytes, wire_log, "S->C", s_hs_key, s_hs_iv, s_hs_seq)
            s_hs_seq += 1

            # CertificateVerify (Hybrid signature over transcript)
            cv_input = CERT_VERIFY_CONTEXT + transcript.digest()
            cv_sig = signatures.hybrid_sign(pki_bundle["leaf"].keypair, cv_input)
            cv_bytes = _encode_msg("CertificateVerify", {"signature": cv_sig})
            transcript.update(cv_bytes)
            _send_record(conn, "handshake", cv_bytes, wire_log, "S->C", s_hs_key, s_hs_iv, s_hs_seq)
            s_hs_seq += 1

            # Server Finished
            s_fin_key = hkdf_expand_label(ks["s_hs_traffic"], "finished", b"", 32)
            s_verify_data = hmac.new(s_fin_key, transcript.digest(), hashlib.sha256).digest()
            sf_bytes = _encode_msg("Finished", {"verify_data": base64.b64encode(s_verify_data).decode("ascii")})
            transcript.update(sf_bytes)
            _send_record(conn, "handshake", sf_bytes, wire_log, "S->C", s_hs_key, s_hs_iv, s_hs_seq)

            # Derive application traffic keys at ServerFinished transcript hash
            sf_hash = transcript.digest()
            c_ap_traffic = derive_secret(ks["master_secret"], "c ap traffic", sf_hash)
            s_ap_traffic = derive_secret(ks["master_secret"], "s ap traffic", sf_hash)
            c_ap_key, c_ap_iv = _derive_traffic_key_iv(c_ap_traffic)
            s_ap_key, s_ap_iv = _derive_traffic_key_iv(s_ap_traffic)

            # Receive Client Finished
            _, cf_bytes = _recv_record(conn, c_hs_key, c_hs_iv, 0)
            cf = json.loads(cf_bytes[4:].decode("utf-8"))["body"]
            c_fin_key = hkdf_expand_label(ks["c_hs_traffic"], "finished", b"", 32)
            expected_c_fin = hmac.new(c_fin_key, sf_hash, hashlib.sha256).digest()
            if not hmac.compare_digest(base64.b64decode(cf["verify_data"]), expected_c_fin):
                raise ValueError("Client Finished HMAC mismatch")

            # Receive encrypted Application Data request & send encrypted response
            _, req_pt = _recv_record(conn, c_ap_key, c_ap_iv, 0)
            server_state["received_app_request"] = req_pt.decode("utf-8")
            _send_record(conn, "application_data", app_response.encode("utf-8"), wire_log, "S->C", s_ap_key, s_ap_iv, 0)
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
        client_ks: Dict[str, str] = {"x25519_pk": base64.b64encode(c_x25519_pk).decode("ascii")}
        c_mlkem_dk: bytes | None = None
        if group == GROUP_X25519_MLKEM768:
            c_mlkem_ek, c_mlkem_dk = mlkem.keygen()
            client_ks["mlkem768_ek"] = base64.b64encode(c_mlkem_ek).decode("ascii")

        ch_bytes = _encode_msg(
            "ClientHello",
            {
                "version": "TLS 1.3",
                "sni": server_dns,
                "supported_groups": [group],
                "cipher_suites": ["TLS_CHACHA20_POLY1305_SHA256"],
                "random": secrets.token_hex(32),
                "key_share": client_ks,
            },
        )
        transcript.update(ch_bytes)
        _send_record(sock, "handshake", ch_bytes, wire_log, "C->S")

        # ServerHello
        _, sh_bytes = _recv_record(sock)
        transcript.update(sh_bytes)
        sh = json.loads(sh_bytes[4:].decode("utf-8"))["body"]
        s_x25519_pk = base64.b64decode(sh["key_share"]["x25519_pk"])
        ss_x = x25519.derive_shared_secret(c_x25519_sk, s_x25519_pk)

        if group == GROUP_X25519_MLKEM768:
            assert c_mlkem_dk is not None
            ct_m = base64.b64decode(sh["key_share"]["mlkem768_ct"])
            ss_m = mlkem.decaps(c_mlkem_dk, ct_m)
            shared_secret = hybrid.hybrid_combiner(ss_m, ss_x, s_x25519_pk, c_x25519_pk)
        else:
            shared_secret = ss_x

        ch_sh_hash = transcript.digest()
        ks = _compute_tls13_key_schedule(shared_secret, ch_sh_hash)
        s_hs_key, s_hs_iv = _derive_traffic_key_iv(ks["s_hs_traffic"])
        c_hs_key, c_hs_iv = _derive_traffic_key_iv(ks["c_hs_traffic"])

        # Receive EncryptedExtensions, Certificate, CertificateVerify, Finished
        _, ee_bytes = _recv_record(sock, s_hs_key, s_hs_iv, 0)
        transcript.update(ee_bytes)

        _, cert_bytes = _recv_record(sock, s_hs_key, s_hs_iv, 1)
        transcript.update(cert_bytes)
        cert_msg = json.loads(cert_bytes[4:].decode("utf-8"))["body"]
        chain = [pki.HybridCertificate.from_dict(c) for c in cert_msg["chain"]]
        pki_ver = pki.verify_certificate_chain(
            chain,
            trust_anchor_root=pki_bundle["root"].cert,
            expected_dns=server_dns,
            require_classical=require_classical_cert,
            require_pqc=require_pqc_cert,
        )
        if not pki_ver["valid"]:
            raise ValueError(f"PKI verification failed: {pki_ver.get('error')}")

        cv_expected_input = CERT_VERIFY_CONTEXT + transcript.digest()
        _, cv_bytes = _recv_record(sock, s_hs_key, s_hs_iv, 2)
        transcript.update(cv_bytes)
        cv_sig = json.loads(cv_bytes[4:].decode("utf-8"))["body"]["signature"]
        leaf_pks = chain[0].tbs["subject_public_keys"]
        cv_ver = signatures.hybrid_verify(
            base64.b64decode(leaf_pks["ed25519_pk"]),
            base64.b64decode(leaf_pks["pqc_pub_seed"]),
            base64.b64decode(leaf_pks["pqc_merkle_root"]),
            cv_expected_input,
            cv_sig,
            require_classical=require_classical_cert,
            require_pqc=require_pqc_cert,
        )
        if not cv_ver["valid"]:
            raise ValueError("TLS 1.3 CertificateVerify signature invalid")

        pre_sf_hash = transcript.digest()
        _, sf_bytes = _recv_record(sock, s_hs_key, s_hs_iv, 3)
        transcript.update(sf_bytes)
        sf_msg = json.loads(sf_bytes[4:].decode("utf-8"))["body"]
        s_fin_key = hkdf_expand_label(ks["s_hs_traffic"], "finished", b"", 32)
        expected_s_fin = hmac.new(s_fin_key, pre_sf_hash, hashlib.sha256).digest()
        if not hmac.compare_digest(base64.b64decode(sf_msg["verify_data"]), expected_s_fin):
            raise ValueError("Server Finished HMAC mismatch")

        # Send Client Finished
        sf_hash = transcript.digest()
        c_fin_key = hkdf_expand_label(ks["c_hs_traffic"], "finished", b"", 32)
        c_verify_data = hmac.new(c_fin_key, sf_hash, hashlib.sha256).digest()
        cf_bytes = _encode_msg("Finished", {"verify_data": base64.b64encode(c_verify_data).decode("ascii")})
        _send_record(sock, "handshake", cf_bytes, wire_log, "C->S", c_hs_key, c_hs_iv, 0)

        # Exchange encrypted Application Data
        c_ap_traffic = derive_secret(ks["master_secret"], "c ap traffic", sf_hash)
        s_ap_traffic = derive_secret(ks["master_secret"], "s ap traffic", sf_hash)
        c_ap_key, c_ap_iv = _derive_traffic_key_iv(c_ap_traffic)
        s_ap_key, s_ap_iv = _derive_traffic_key_iv(s_ap_traffic)

        _send_record(sock, "application_data", app_request.encode("utf-8"), wire_log, "C->S", c_ap_key, c_ap_iv, 0)
        _, resp_pt = _recv_record(sock, s_ap_key, s_ap_iv, 0)
        handshake_and_app_ms = round((time.perf_counter() - t0) * 1000.0, 2)

        client_state = {
            "received_app_response": resp_pt.decode("utf-8"),
            "pki_verification": pki_ver,
            "cert_verify": cv_ver,
            "handshake_and_app_ms": handshake_and_app_ms,
        }
    finally:
        sock.close()
        t_srv.join(timeout=5.0)

    # --- Passive Wiretap HNDL Attack Proof ---
    # Adversary recorded all wire packets and later uses Frontier-AI to recover c_x25519_sk from ClientHello!
    hndl_proof = _attempt_hndl_wire_decrypt(
        wire_log=wire_log,
        group=group,
        recovered_c_x25519_sk=c_x25519_sk,
        c_x25519_pk=c_x25519_pk,
    )

    return {
        "protocol": "TLS 1.3 (RFC 8446)",
        "selected_group": group,
        "cipher_suite": "TLS_CHACHA20_POLY1305_SHA256",
        "handshake_ok": bool(server_state.get("ok")) and client_state.get("received_app_response") == app_response,
        "latency_ms": client_state["handshake_and_app_ms"],
        "server_received_request": server_state.get("received_app_request"),
        "client_received_response": client_state.get("received_app_response"),
        "pki_chain_verification": client_state["pki_verification"],
        "certificate_verify": client_state["cert_verify"],
        "wire_summary": [
            {
                "step": i + 1,
                "direction": r["direction"],
                "record_type": r["record_type"],
                "encrypted": r["encrypted"],
                "wire_bytes": r["wire_bytes"],
            }
            for i, r in enumerate(wire_log)
        ],
        "total_wire_bytes": sum(r["wire_bytes"] for r in wire_log),
        "hndl_wiretap_attack": hndl_proof,
    }


def _attempt_hndl_wire_decrypt(
    wire_log: List[Dict[str, Any]],
    group: str,
    recovered_c_x25519_sk: bytes,
    c_x25519_pk: bytes,
) -> Dict[str, Any]:
    """Simulate a Harvest-Now-Decrypt-Later wiretapper with a Frontier-AI X25519 break oracle."""
    ch_rec = next(r for r in wire_log if r["direction"] == "C->S" and not r["encrypted"])
    sh_rec = next(r for r in wire_log if r["direction"] == "S->C" and not r["encrypted"])
    ch_bytes = base64.b64decode(ch_rec["raw_b64"])
    sh_bytes = base64.b64decode(sh_rec["raw_b64"])
    sh = json.loads(sh_bytes[4:].decode("utf-8"))["body"]
    s_x25519_pk = base64.b64decode(sh["key_share"]["x25519_pk"])
    ss_x = x25519.derive_shared_secret(recovered_c_x25519_sk, s_x25519_pk)

    if group == GROUP_X25519_MLKEM768:
        # Adversary broke X25519, but does NOT have c_mlkem_dk so must guess ss_mlkem
        guessed_ss_m = secrets.token_bytes(32)
        guessed_shared = hybrid.hybrid_combiner(guessed_ss_m, ss_x, s_x25519_pk, c_x25519_pk)
    else:
        guessed_shared = ss_x

    transcript = hashlib.sha256()
    transcript.update(ch_bytes)
    transcript.update(sh_bytes)
    ks = _compute_tls13_key_schedule(guessed_shared, transcript.digest())
    s_hs_key, s_hs_iv = _derive_traffic_key_iv(ks["s_hs_traffic"])

    try:
        # Try to decrypt Server EncryptedExtensions, Certificate, CertificateVerify, Finished
        for seq_idx, rec in enumerate(wire_log[2:6]):
            raw = base64.b64decode(rec["raw_b64"])
            aad = f"TLS13-REC|handshake|{seq_idx}".encode("ascii")
            pt = aead.aead_decrypt(s_hs_key, _record_nonce(s_hs_iv, seq_idx), raw[:-16], raw[-16:], aad=aad)
            transcript.update(pt)

        # Now derive Application Data traffic keys and decrypt the captured client request!
        c_ap_traffic = derive_secret(ks["master_secret"], "c ap traffic", transcript.digest())
        c_ap_key, c_ap_iv = _derive_traffic_key_iv(c_ap_traffic)
        app_rec = next(r for r in wire_log if r["record_type"] == "application_data" and r["direction"] == "C->S")
        raw_app = base64.b64decode(app_rec["raw_b64"])
        recovered_app = aead.aead_decrypt(
            c_ap_key,
            _record_nonce(c_ap_iv, 0),
            raw_app[:-16],
            raw_app[-16:],
            aad=b"TLS13-REC|application_data|0",
        )
        return {
            "oracle": "Frontier AI breaks X25519 from recorded ClientHello",
            "wire_compromised": True,
            "status": "WIRETAP_DECRYPTED",
            "recovered_app_data": recovered_app.decode("utf-8", errors="replace"),
            "detail": "HNDL adversary recovered full TLS 1.3 handshake transcript & decrypted captured TCP application data!",
        }
    except ValueError:
        return {
            "oracle": "Frontier AI breaks X25519 from recorded ClientHello",
            "wire_compromised": False,
            "status": "HNDL_IMMUNE",
            "recovered_app_data": None,
            "detail": "Even with X25519 completely broken on the wire, ML-KEM-768 prevented derivation of TLS 1.3 Handshake & App Traffic keys.",
        }
