"""Live Zero-Trust Hybrid PQC Sidecar Reverse-Proxy Tunnel (X25519MLKEM768 + FIPS 204 ML-DSA-44).

Enables legacy HTTP services to achieve 2027 Post-Quantum & HNDL immunity with ZERO code changes:
  Legacy Client --(HTTP)--> Ingress Sidecar --(X25519MLKEM768 + ML-DSA-44 mTLS-like TCP)--> Egress Sidecar --(HTTP)--> Legacy Backend
Includes strict nonce replay cache and downgrade rejection.
"""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
import socket
import struct
import threading
import time
import urllib.request
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, Set, Tuple

from cryptoshield.crypto import aead, hybrid, mldsa


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("Unexpected EOF on sidecar tunnel")
        buf.extend(chunk)
    return bytes(buf)


def _send_json_frame(sock: socket.socket, obj: Dict[str, Any]) -> int:
    raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
    sock.sendall(struct.pack("!I", len(raw)) + raw)
    return len(raw)


def _recv_json_frame(sock: socket.socket) -> Dict[str, Any]:
    (length,) = struct.unpack("!I", _recv_exact(sock, 4))
    return json.loads(_recv_exact(sock, length).decode("utf-8"))


class ReplayGuard:
    """Tracks seen tunnel request nonces to block replay attacks."""

    def __init__(self) -> None:
        self._seen: Set[str] = set()
        self._lock = threading.Lock()

    def check_and_record(self, frame_id: str) -> bool:
        with self._lock:
            if frame_id in self._seen:
                return False
            self._seen.add(frame_id)
            return True


def seal_tunnel_frame(
    payload: bytes,
    recipient_bundle: hybrid.AgileKeyBundle,
    sender_mldsa_sk: mldsa.MLDSA44SecretKey,
    suite: str = hybrid.SUITE_HYBRID_2027,
    frame_id: str | None = None,
) -> Dict[str, Any]:
    """Wrap a payload in a mutually authenticated Hybrid X25519MLKEM768 + ML-DSA-44 tunnel frame."""
    fid = frame_id or secrets.token_hex(16)
    env = hybrid.seal_envelope(payload, recipient_bundle, suite=suite, aad_context=f"sidecar:{fid}")
    env_hash = hashlib.sha3_256(json.dumps(env, sort_keys=True, separators=(",", ":")).encode("utf-8")).digest()
    auth_sig = mldsa.sign(sender_mldsa_sk, env_hash)
    return {
        "frame_id": fid,
        "suite": suite,
        "envelope": env,
        "mldsa44_auth_sig": auth_sig,
    }


def open_tunnel_frame(
    frame: Dict[str, Any],
    recipient_bundle: hybrid.AgileKeyBundle,
    expected_sender_mldsa_pk: mldsa.MLDSA44PublicKey,
    replay_guard: ReplayGuard | None = None,
    min_suite: str = hybrid.SUITE_HYBRID_2027,
) -> bytes:
    """Verify suite policy (anti-downgrade), replay guard, ML-DSA-44 auth, and decrypt Hybrid envelope."""
    suite = frame.get("suite", "")
    if min_suite == hybrid.SUITE_HYBRID_2027 and suite == hybrid.SUITE_CLASSICAL:
        raise ValueError("DOWNGRADE_BLOCKED: Classical-only suite rejected by 2027 sidecar policy")

    fid = frame["frame_id"]
    if replay_guard is not None and not replay_guard.check_and_record(fid):
        raise ValueError(f"REPLAY_BLOCKED: Duplicate frame_id {fid}")

    env = frame["envelope"]
    env_hash = hashlib.sha3_256(json.dumps(env, sort_keys=True, separators=(",", ":")).encode("utf-8")).digest()
    if not mldsa.verify(expected_sender_mldsa_pk, env_hash, frame["mldsa44_auth_sig"]):
        raise ValueError("AUTH_FAILED: FIPS 204 ML-DSA-44 mutual authentication signature invalid")

    return hybrid.open_envelope(env, recipient_bundle)


def run_live_sidecar_tunnel_demo(
    request_path: str = "/v1/legacy-ledger/balance?acct=2027-TREASURY",
) -> Dict[str, Any]:
    """Spin up 3 real local TCP servers (Legacy Backend + Egress Sidecar + Ingress Sidecar) and tunnel HTTP end-to-end."""
    t0 = time.perf_counter()

    # Shared identity material for mutual Hybrid PQC authentication
    ingress_kem = hybrid.generate_agile_bundle("ingress-sidecar")
    egress_kem = hybrid.generate_agile_bundle("egress-sidecar")
    ingress_mldsa_pk, ingress_mldsa_sk = mldsa.keygen()
    egress_mldsa_pk, egress_mldsa_sk = mldsa.keygen()
    egress_replay = ReplayGuard()
    ingress_replay = ReplayGuard()
    wire_metrics: Dict[str, int] = {"req_wire_bytes": 0, "resp_wire_bytes": 0}

    # 1. Legacy Upstream HTTP Backend (knows NOTHING about PQC!)
    class LegacyBackendHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def do_GET(self) -> None:
            body = json.dumps(
                {
                    "legacy_service": "core-treasury-v1",
                    "requested_path": self.path,
                    "balance_usd": 128500000.00,
                    "note": "Zero PQC code in this legacy backend; protected transparently by CryptoShield 2027 Sidecars",
                }
            ).encode("utf-8")
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    backend_srv = ThreadingHTTPServer(("127.0.0.1", 0), LegacyBackendHandler)
    backend_port = backend_srv.server_address[1]
    threading.Thread(target=backend_srv.serve_forever, daemon=True).start()

    # 2. Egress PQC Sidecar (TCP listener -> verifies ML-DSA-44 & decrypts ML-KEM-768 -> calls Legacy Backend)
    egress_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    egress_sock.bind(("127.0.0.1", 0))
    egress_sock.listen(4)
    egress_port = egress_sock.getsockname()[1]
    egress_stop = threading.Event()
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def _egress_loop() -> None:
        egress_sock.settimeout(0.5)
        while not egress_stop.is_set():
            try:
                conn, _ = egress_sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                frame = _recv_json_frame(conn)
                plain_req = json.loads(
                    open_tunnel_frame(frame, egress_kem, ingress_mldsa_pk, replay_guard=egress_replay).decode("utf-8")
                )
                with opener.open(f"http://127.0.0.1:{backend_port}{plain_req['path']}") as resp:
                    resp_body = resp.read()
                    resp_status = resp.status
                resp_payload = json.dumps(
                    {"status": resp_status, "body_b64": base64.b64encode(resp_body).decode("ascii")}
                ).encode("utf-8")
                resp_frame = seal_tunnel_frame(resp_payload, ingress_kem, egress_mldsa_sk)
                wire_metrics["resp_wire_bytes"] = _send_json_frame(conn, resp_frame)
            finally:
                conn.close()

    threading.Thread(target=_egress_loop, daemon=True).start()

    # 3. Ingress PQC Sidecar (HTTP listener -> wraps in X25519MLKEM768 + ML-DSA-44 -> Egress Sidecar)
    class IngressHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def do_GET(self) -> None:
            req_payload = json.dumps({"method": "GET", "path": self.path}).encode("utf-8")
            req_frame = seal_tunnel_frame(req_payload, egress_kem, ingress_mldsa_sk)
            with socket.create_connection(("127.0.0.1", egress_port), timeout=5.0) as tsock:
                wire_metrics["req_wire_bytes"] = _send_json_frame(tsock, req_frame)
                resp_frame = _recv_json_frame(tsock)
            plain_resp = json.loads(
                open_tunnel_frame(resp_frame, ingress_kem, egress_mldsa_pk, replay_guard=ingress_replay).decode("utf-8")
            )
            body = base64.b64decode(plain_resp["body_b64"])
            self.send_response(plain_resp["status"])
            self.send_header("Content-Type", "application/json")
            self.send_header("X-CryptoShield-Tunnel", "X25519MLKEM768+ML-DSA-44")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    ingress_srv = ThreadingHTTPServer(("127.0.0.1", 0), IngressHandler)
    ingress_port = ingress_srv.server_address[1]
    threading.Thread(target=ingress_srv.serve_forever, daemon=True).start()

    try:
        # 4. Legacy Client makes a plain HTTP GET to Ingress Sidecar!
        with opener.open(f"http://127.0.0.1:{ingress_port}{request_path}") as resp:
            tunnel_header = resp.headers.get("X-CryptoShield-Tunnel")
            backend_json = json.loads(resp.read().decode("utf-8"))
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        return {
            "tunnel_ok": True,
            "tunnel_protocol": tunnel_header,
            "ports": {"ingress_http": ingress_port, "egress_pqc_tcp": egress_port, "legacy_backend_http": backend_port},
            "end_to_end_ms": elapsed_ms,
            "wire_bytes": wire_metrics,
            "legacy_backend_response": backend_json,
        }
    finally:
        egress_stop.set()
        ingress_srv.shutdown()
        ingress_srv.server_close()
        backend_srv.shutdown()
        backend_srv.server_close()
        egress_sock.close()
