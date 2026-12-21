"""Drop-In Internal ACME Paired-Fingerprint Tree Certificate Server (Pillar 4).

Implements an embedded, pure-Python stdlib RFC 8555-style Automated Certificate
Management Environment (ACME) server that issues compact IETF PLANTS Merkle Tree
Certificates (MTCs) backed by CryptoShield 2027's FIPS 204 ML-DSA-44 Signed Tree
Head (`cryptoshield.crypto.mtc_pki`).

Endpoints:
    GET  /directory                - ACME directory discovery
    HEAD /new-nonce                - Issue single-use anti-replay Replay-Nonce
    GET  /new-nonce                - Issue single-use anti-replay Replay-Nonce
    POST /new-account              - Register ACME account (nonce-protected)
    POST /new-order                - Create pending order + http-01/dns-01 challenge
    POST /challenge/<order_id>     - Validate challenge and mark order ready
    POST /order/<order_id>/finalize - Batch leaf into MTC tree & sign Tree Head
    GET  /cert/<cert_id>           - Fetch compact MTC bundle + Signed Tree Head
    GET  /tree-head                - Fetch current ML-DSA-44 Signed Tree Head
"""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import hmac
import json
import secrets
import threading
import urllib.error
import urllib.request
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, List, Mapping, Optional, Tuple
from urllib.parse import urlparse

from cryptoshield.crypto import mldsa, mtc_pki

# Standard 3-tier ML-DSA X.509v3 certificate chain wire baseline (bytes):
# Leaf + Intermediate + Root ML-DSA-44 DER certs (12,276 B from mtc_pki) plus
# typical enterprise X.509v3 extensions, SCT list, and OCSP staple (~2,160 B).
X509_3TIER_MLDSA_BARE_BYTES = (
    (380 + mtc_pki.MLDSA44_PK_BYTES + mtc_pki.MLDSA44_SIG_BYTES)
    + (360 + mtc_pki.MLDSA44_PK_BYTES + mtc_pki.MLDSA44_SIG_BYTES)
    + (340 + mtc_pki.MLDSA44_PK_BYTES + mtc_pki.MLDSA44_SIG_BYTES)
)  # 12,276 B
X509_3TIER_MLDSA_EXTENSIONS_OVERHEAD_BYTES = 2160
X509_3TIER_MLDSA_CHAIN_BYTES = (
    X509_3TIER_MLDSA_BARE_BYTES + X509_3TIER_MLDSA_EXTENSIONS_OVERHEAD_BYTES
)  # 14,436 B


def serialize_mldsa_public_key(pk: mldsa.MLDSA44PublicKey) -> Dict[str, Any]:
    """Serialize an MLDSA44PublicKey to a JSON-safe dictionary."""
    return {
        "algorithm": "FIPS-204-ML-DSA-44",
        "rho_b64": base64.b64encode(pk.rho).decode("ascii"),
        "t1": [list(poly) for poly in pk.t1],
        "fingerprint_hex": pk.fingerprint().hex(),
    }


def deserialize_mldsa_public_key(
    data: mldsa.MLDSA44PublicKey | Mapping[str, Any],
) -> mldsa.MLDSA44PublicKey:
    """Reconstruct an MLDSA44PublicKey from a serialized dict or pass-through."""
    if isinstance(data, mldsa.MLDSA44PublicKey):
        return data
    rho = base64.b64decode(str(data["rho_b64"]))
    t1 = [[int(c) for c in poly] for poly in data["t1"]]
    return mldsa.MLDSA44PublicKey(rho=rho, t1=t1)


def compute_key_authorization(
    token: str,
    account_thumbprint: str,
    challenge_type: str = "http-01",
) -> str:
    """Compute RFC 8555 key authorization (raw for http-01, SHA-256 b64url for dns-01)."""
    key_auth = f"{token}.{account_thumbprint}"
    if challenge_type == "dns-01":
        digest = hashlib.sha256(key_auth.encode("utf-8")).digest()
        return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return key_auth


def compute_mtc_size_comparison(
    cert: mtc_pki.MTCProofCertificate | Mapping[str, Any],
) -> Dict[str, Any]:
    """Compare issued compact MTC payload bytes vs. a 3-tier ML-DSA X.509 chain."""
    cert_obj = (
        cert
        if isinstance(cert, mtc_pki.MTCProofCertificate)
        else mtc_pki.MTCProofCertificate.from_dict(cert)
    )
    mtc_json_bytes = len(cert_obj.to_json_bytes())
    mtc_binary_bytes = cert_obj.binary_wire_size_bytes()
    x509_bytes = X509_3TIER_MLDSA_CHAIN_BYTES

    wire_bytes_saved = x509_bytes - mtc_json_bytes
    wire_reduction_pct = round((wire_bytes_saved / x509_bytes) * 100.0, 2)
    binary_bytes_saved = x509_bytes - mtc_binary_bytes
    binary_wire_reduction_pct = round((binary_bytes_saved / x509_bytes) * 100.0, 2)

    mtc_tls_flight = mtc_json_bytes + mtc_pki.TLS13_PQ_HANDSHAKE_OVERHEAD_BYTES
    x509_tls_flight = x509_bytes + mtc_pki.TLS13_PQ_HANDSHAKE_OVERHEAD_BYTES

    return {
        "mtc_cert_json_bytes": mtc_json_bytes,
        "mtc_cert_binary_bytes": mtc_binary_bytes,
        "proof_steps": len(cert_obj.inclusion_proof),
        "x509_3tier_mldsa_bytes": x509_bytes,
        "x509_3tier_mldsa_bare_bytes": X509_3TIER_MLDSA_BARE_BYTES,
        "wire_bytes_saved": wire_bytes_saved,
        "wire_reduction_pct": wire_reduction_pct,
        "binary_bytes_saved": binary_bytes_saved,
        "binary_wire_reduction_pct": binary_wire_reduction_pct,
        "reduction_factor": round(x509_bytes / max(mtc_json_bytes, 1), 2),
        "tcp_iw10_bytes": mtc_pki.TCP_IW10_BYTES,
        "mtc_tls13_flight_bytes": mtc_tls_flight,
        "x509_tls13_flight_bytes": x509_tls_flight,
        "mtc_fits_tcp_iw10": mtc_tls_flight <= mtc_pki.TCP_IW10_BYTES,
        "x509_fits_tcp_iw10": x509_tls_flight <= mtc_pki.TCP_IW10_BYTES,
    }


def verify_enrolled_mtc(
    mtc_certificate: mtc_pki.MTCProofCertificate | Mapping[str, Any],
    signed_tree_head: mtc_pki.SignedTreeHead | Mapping[str, Any],
    ca_public_key: mldsa.MLDSA44PublicKey | Mapping[str, Any],
    expected_dns: str | None = None,
    now: dt.datetime | None = None,
    sth_cache: Dict[str, bool] | None = None,
) -> Dict[str, Any]:
    """Verify an enrolled MTC proof certificate against a SignedTreeHead and CA key."""
    pk = deserialize_mldsa_public_key(ca_public_key)
    return mtc_pki.verify_mtc_certificate(
        cert=mtc_certificate,
        signed_tree_head=signed_tree_head,
        ca_mldsa_pk=pk,
        expected_dns=expected_dns,
        now=now,
        sth_cache=sth_cache,
    )


class _AcmeMtcState:
    """Thread-safe ACME + Paired-Fingerprint Merkle Tree CA state."""

    def __init__(
        self,
        ca_subject: str = "CN=CryptoShield-2027 Internal ACME MTC CA",
        seed: bytes | None = None,
        baseline_leaves: int = 7,
        validity_hours: int = 168,
    ) -> None:
        self.lock = threading.RLock()
        self.ca = mtc_pki.MerkleTreeCA(ca_subject=ca_subject, seed=seed)
        self.validity_hours = validity_hours
        self.ca_pubkey_dict = serialize_mldsa_public_key(self.ca.public_key)

        # Single-use anti-replay nonces
        self._active_nonces: set[str] = set()
        self._consumed_nonces: set[str] = set()

        # ACME resources
        self._accounts: Dict[str, Dict[str, Any]] = {}
        self._orders: Dict[str, Dict[str, Any]] = {}
        self._certs: Dict[str, Dict[str, Any]] = {}

        # Merkle tree leaf registry (seeded with baseline internal fleet leaves
        # so every issued MTC has a non-trivial multi-step inclusion proof).
        self._leaves: List[Dict[str, Any]] = []
        for i in range(max(0, baseline_leaves)):
            dns = f"fleet-node-{i:02d}.cryptoshield.internal"
            self._leaves.append(
                {
                    "leaf_subject": f"CN={dns}",
                    "san_dns": [dns],
                    "leaf_pubkey_b64": base64.b64encode(
                        hashlib.sha256(f"acme-mtc-baseline-{i}".encode("utf-8")).digest()
                    ).decode("ascii"),
                }
            )

        self._current_sth: Optional[mtc_pki.SignedTreeHead] = None
        self._current_certs: List[mtc_pki.MTCProofCertificate] = []
        if self._leaves:
            self._rebuild_tree()

    def _rebuild_tree(self) -> Tuple[mtc_pki.SignedTreeHead, List[mtc_pki.MTCProofCertificate]]:
        sth, certs = self.ca.issue_batch(
            services=self._leaves,
            validity_hours=self.validity_hours,
        )
        self._current_sth = sth
        self._current_certs = certs
        # Refresh stored cert records so all issued cert_ids stay synchronized with
        # the latest SignedTreeHead while preserving their leaf_index.
        for cert_record in self._certs.values():
            idx = cert_record["leaf_index"]
            if 0 <= idx < len(certs):
                updated_cert = certs[idx]
                cert_record["mtc_certificate"] = updated_cert.to_dict()
                cert_record["signed_tree_head"] = sth.to_dict()
                cert_record["size_comparison"] = compute_mtc_size_comparison(updated_cert)
        return sth, certs

    def issue_nonce(self) -> str:
        with self.lock:
            nonce = secrets.token_urlsafe(24)
            self._active_nonces.add(nonce)
            return nonce

    def consume_nonce(self, nonce: Optional[str]) -> Tuple[bool, str]:
        with self.lock:
            if not nonce:
                return False, "Missing Replay-Nonce"
            if nonce in self._consumed_nonces:
                return False, "Replay-Nonce already used (anti-replay rejection)"
            if nonce not in self._active_nonces:
                return False, "Unknown or invalid Replay-Nonce"
            self._active_nonces.remove(nonce)
            self._consumed_nonces.add(nonce)
            return True, ""

    def create_account(self, payload: Mapping[str, Any]) -> Dict[str, Any]:
        with self.lock:
            account_id = f"acct-{secrets.token_hex(8)}"
            contact = list(payload.get("contact") or [])
            jwk = payload.get("jwk") or {"kty": "OKP", "crv": "Ed25519", "x": secrets.token_urlsafe(32)}
            thumbprint = base64.urlsafe_b64encode(
                hashlib.sha256(
                    json.dumps(jwk, sort_keys=True, separators=(",", ":")).encode("utf-8")
                ).digest()
            ).rstrip(b"=").decode("ascii")
            record = {
                "account_id": account_id,
                "status": "valid",
                "contact": contact,
                "termsOfServiceAgreed": bool(payload.get("termsOfServiceAgreed", True)),
                "key_thumbprint": thumbprint,
                "created_at": dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat(),
            }
            self._accounts[account_id] = record
            return dict(record)

    def create_order(self, payload: Mapping[str, Any], base_url: str) -> Tuple[int, Dict[str, Any]]:
        with self.lock:
            raw_ids = payload.get("identifiers")
            if not isinstance(raw_ids, list) or not raw_ids:
                return HTTPStatus.BAD_REQUEST, {
                    "type": "urn:ietf:params:acme:error:malformed",
                    "detail": "identifiers must be a non-empty list of {type, value} objects",
                }
            identifiers: List[Dict[str, str]] = []
            for item in raw_ids:
                if not isinstance(item, Mapping):
                    return HTTPStatus.BAD_REQUEST, {
                        "type": "urn:ietf:params:acme:error:malformed",
                        "detail": "each identifier must be an object",
                    }
                id_type = str(item.get("type", "")).lower()
                id_val = str(item.get("value", "")).strip().lower()
                if id_type != "dns" or not id_val:
                    return HTTPStatus.BAD_REQUEST, {
                        "type": "urn:ietf:params:acme:error:unsupportedIdentifier",
                        "detail": f"Unsupported identifier: {item}",
                    }
                identifiers.append({"type": "dns", "value": id_val})

            account_id = payload.get("account_id")
            account = self._accounts.get(str(account_id)) if account_id else None
            if account_id and account is None:
                return HTTPStatus.BAD_REQUEST, {
                    "type": "urn:ietf:params:acme:error:accountDoesNotExist",
                    "detail": f"Unknown account_id: {account_id}",
                }

            challenge_type = str(payload.get("challenge_type", "http-01")).lower()
            if challenge_type not in ("http-01", "dns-01"):
                return HTTPStatus.BAD_REQUEST, {
                    "type": "urn:ietf:params:acme:error:malformed",
                    "detail": f"Unsupported challenge_type '{challenge_type}' (use http-01 or dns-01)",
                }

            order_id = f"ord-{secrets.token_hex(8)}"
            token = secrets.token_urlsafe(24)
            thumbprint = account["key_thumbprint"] if account else ""
            expected_auth = (
                compute_key_authorization(token, thumbprint, challenge_type)
                if thumbprint
                else ""
            )

            order = {
                "order_id": order_id,
                "account_id": account_id,
                "status": "pending",
                "identifiers": identifiers,
                "challenge": {
                    "type": challenge_type,
                    "status": "pending",
                    "token": token,
                    "url": f"{base_url}/challenge/{order_id}",
                },
                "_expected_key_authorization": expected_auth,
                "finalize": f"{base_url}/order/{order_id}/finalize",
                "certificate": None,
                "cert_id": None,
                "created_at": dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat(),
            }
            self._orders[order_id] = order
            return HTTPStatus.CREATED, self._public_order(order)

    @staticmethod
    def _public_order(order: Mapping[str, Any]) -> Dict[str, Any]:
        return {k: v for k, v in order.items() if not k.startswith("_")}

    def validate_challenge(self, order_id: str, payload: Mapping[str, Any]) -> Tuple[int, Dict[str, Any]]:
        with self.lock:
            order = self._orders.get(order_id)
            if order is None:
                return HTTPStatus.NOT_FOUND, {
                    "type": "urn:ietf:params:acme:error:malformed",
                    "detail": f"Order '{order_id}' not found",
                }
            if order["status"] not in ("pending", "ready"):
                return HTTPStatus.BAD_REQUEST, {
                    "type": "urn:ietf:params:acme:error:orderNotReady",
                    "detail": f"Order '{order_id}' is in status '{order['status']}'",
                }

            challenge = order["challenge"]
            provided_token = str(payload.get("token", ""))
            provided_auth = str(payload.get("key_authorization", ""))
            expected_token = challenge["token"]
            expected_auth = order["_expected_key_authorization"]

            if not hmac.compare_digest(provided_token, expected_token):
                return HTTPStatus.BAD_REQUEST, {
                    "type": "urn:ietf:params:acme:error:incorrectResponse",
                    "detail": "Challenge token mismatch",
                }

            if expected_auth and not hmac.compare_digest(provided_auth, expected_auth):
                return HTTPStatus.BAD_REQUEST, {
                    "type": "urn:ietf:params:acme:error:incorrectResponse",
                    "detail": "Challenge key_authorization verification failed",
                }

            challenge["status"] = "valid"
            challenge["validated_at"] = (
                dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat()
            )
            order["status"] = "ready"
            return HTTPStatus.OK, self._public_order(order)

    def finalize_order(
        self,
        order_id: str,
        payload: Mapping[str, Any],
        base_url: str,
    ) -> Tuple[int, Dict[str, Any]]:
        with self.lock:
            order = self._orders.get(order_id)
            if order is None:
                return HTTPStatus.NOT_FOUND, {
                    "type": "urn:ietf:params:acme:error:malformed",
                    "detail": f"Order '{order_id}' not found",
                }
            if order["status"] != "ready":
                return HTTPStatus.FORBIDDEN, {
                    "type": "urn:ietf:params:acme:error:orderNotReady",
                    "detail": f"Order '{order_id}' must be 'ready' before finalize (current: '{order['status']}')",
                }

            dns_names = [item["value"] for item in order["identifiers"]]
            primary_dns = dns_names[0]
            leaf_pubkey_b64 = payload.get("leaf_pubkey_b64")
            if not leaf_pubkey_b64:
                leaf_pubkey_b64 = base64.b64encode(secrets.token_bytes(32)).decode("ascii")
            else:
                leaf_pubkey_b64 = str(leaf_pubkey_b64)

            leaf_index = len(self._leaves)
            self._leaves.append(
                {
                    "leaf_subject": f"CN={primary_dns}",
                    "san_dns": dns_names,
                    "leaf_pubkey_b64": leaf_pubkey_b64,
                }
            )
            sth, certs = self._rebuild_tree()
            issued_cert = certs[leaf_index]
            size_comparison = compute_mtc_size_comparison(issued_cert)

            cert_id = f"mtc-{secrets.token_hex(8)}"
            cert_url = f"{base_url}/cert/{cert_id}"
            cert_bundle = {
                "cert_id": cert_id,
                "order_id": order_id,
                "leaf_index": leaf_index,
                "mtc_certificate": issued_cert.to_dict(),
                "signed_tree_head": sth.to_dict(),
                "ca_public_key": self.ca_pubkey_dict,
                "ca_subject": self.ca.ca_subject,
                "size_comparison": size_comparison,
            }
            self._certs[cert_id] = cert_bundle

            order["status"] = "valid"
            order["cert_id"] = cert_id
            order["certificate"] = cert_url

            return HTTPStatus.OK, {
                "order_id": order_id,
                "status": "valid",
                "cert_id": cert_id,
                "certificate": cert_url,
                "tree_head": f"{base_url}/tree-head",
                "tree_id": sth.tree_id,
                "batch_epoch": sth.batch_epoch,
                "leaf_index": leaf_index,
                "size_comparison": size_comparison,
            }

    def get_certificate(self, cert_id: str) -> Optional[Dict[str, Any]]:
        with self.lock:
            record = self._certs.get(cert_id)
            return dict(record) if record is not None else None

    def get_tree_head(self) -> Dict[str, Any]:
        with self.lock:
            if self._current_sth is None:
                self._rebuild_tree()
            assert self._current_sth is not None
            return {
                "ca_subject": self.ca.ca_subject,
                "signed_tree_head": self._current_sth.to_dict(),
                "ca_public_key": self.ca_pubkey_dict,
                "tree_size": self._current_sth.tree_size,
            }


def _make_handler(state: _AcmeMtcState, quiet: bool) -> type[BaseHTTPRequestHandler]:
    class _AcmeMtcRequestHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            if not quiet:
                super().log_message(format, *args)

        def _base_url(self) -> str:
            host = self.headers.get("Host")
            if host:
                return f"http://{host}"
            addr, port = self.server.server_address[:2]
            return f"http://{addr}:{port}"

        def _send_json(
            self,
            status: int,
            body: Optional[Mapping[str, Any]],
            extra_headers: Optional[Mapping[str, str]] = None,
            include_nonce: bool = False,
        ) -> None:
            raw = (
                json.dumps(body, separators=(",", ":")).encode("utf-8")
                if body is not None
                else b""
            )
            self.send_response(int(status))
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            if include_nonce:
                self.send_header("Replay-Nonce", state.issue_nonce())
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            self.end_headers()
            if raw and self.command != "HEAD":
                self.wfile.write(raw)

        def _read_json_body(self) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
            length_hdr = self.headers.get("Content-Length", "0")
            try:
                length = int(length_hdr)
            except ValueError:
                return None, "Invalid Content-Length header"
            if length == 0:
                return {}, None
            raw = self.rfile.read(length)
            try:
                parsed = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                return None, f"Invalid JSON body: {exc}"
            if not isinstance(parsed, dict):
                return None, "JSON request body must be an object"
            return parsed, None

        def _require_nonce(self, payload: Mapping[str, Any]) -> bool:
            nonce = self.headers.get("Replay-Nonce") or payload.get("nonce")
            ok, reason = state.consume_nonce(str(nonce) if nonce else None)
            if not ok:
                self._send_json(
                    HTTPStatus.BAD_REQUEST,
                    {
                        "type": "urn:ietf:params:acme:error:badNonce",
                        "detail": reason,
                    },
                    include_nonce=True,
                )
                return False
            return True

        def do_HEAD(self) -> None:  # noqa: N802
            path = urlparse(self.path).path
            if path == "/new-nonce":
                self._send_json(HTTPStatus.OK, None, include_nonce=True)
                return
            self._send_json(HTTPStatus.NOT_FOUND, None)

        def do_GET(self) -> None:  # noqa: N802
            path = urlparse(self.path).path
            base = self._base_url()

            if path == "/directory":
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "newNonce": f"{base}/new-nonce",
                        "newAccount": f"{base}/new-account",
                        "newOrder": f"{base}/new-order",
                        "treeHead": f"{base}/tree-head",
                        "meta": {
                            "protocol": "RFC8555-ACME-MTC",
                            "ca_subject": state.ca.ca_subject,
                            "signature_algorithm": "FIPS-204-ML-DSA-44",
                            "certificate_format": "IETF-PLANTS-MTC",
                        },
                    },
                )
                return

            if path == "/new-nonce":
                nonce = state.issue_nonce()
                self._send_json(
                    HTTPStatus.OK,
                    {"nonce": nonce},
                    extra_headers={"Replay-Nonce": nonce},
                )
                return

            if path == "/tree-head":
                self._send_json(HTTPStatus.OK, state.get_tree_head())
                return

            if path.startswith("/cert/"):
                cert_id = path[len("/cert/"):].strip("/")
                bundle = state.get_certificate(cert_id)
                if bundle is None:
                    self._send_json(
                        HTTPStatus.NOT_FOUND,
                        {
                            "type": "urn:ietf:params:acme:error:malformed",
                            "detail": f"Certificate '{cert_id}' not found",
                        },
                    )
                    return
                self._send_json(HTTPStatus.OK, bundle)
                return

            self._send_json(
                HTTPStatus.NOT_FOUND,
                {
                    "type": "urn:ietf:params:acme:error:malformed",
                    "detail": f"Unknown endpoint: {path}",
                },
            )

        def do_POST(self) -> None:  # noqa: N802
            path = urlparse(self.path).path
            base = self._base_url()

            payload, err = self._read_json_body()
            if err is not None or payload is None:
                self._send_json(
                    HTTPStatus.BAD_REQUEST,
                    {
                        "type": "urn:ietf:params:acme:error:malformed",
                        "detail": err or "Malformed JSON",
                    },
                    include_nonce=True,
                )
                return

            if not self._require_nonce(payload):
                return

            if path == "/new-account":
                acct = state.create_account(payload)
                self._send_json(
                    HTTPStatus.CREATED,
                    acct,
                    extra_headers={"Location": f"{base}/account/{acct['account_id']}"},
                    include_nonce=True,
                )
                return

            if path == "/new-order":
                status, body = state.create_order(payload, base)
                extra = (
                    {"Location": f"{base}/order/{body['order_id']}"}
                    if status == HTTPStatus.CREATED
                    else None
                )
                self._send_json(status, body, extra_headers=extra, include_nonce=True)
                return

            if path.startswith("/challenge/"):
                order_id = path[len("/challenge/"):].strip("/")
                status, body = state.validate_challenge(order_id, payload)
                self._send_json(status, body, include_nonce=True)
                return

            if path.startswith("/order/") and path.endswith("/finalize"):
                order_id = path[len("/order/"):-len("/finalize")].strip("/")
                status, body = state.finalize_order(order_id, payload, base)
                self._send_json(status, body, include_nonce=True)
                return

            self._send_json(
                HTTPStatus.NOT_FOUND,
                {
                    "type": "urn:ietf:params:acme:error:malformed",
                    "detail": f"Unknown POST endpoint: {path}",
                },
                include_nonce=True,
            )

    return _AcmeMtcRequestHandler


class _QuietThreadingHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


class AcmeMtcServer:
    """Embedded RFC 8555-style ACME Paired-Fingerprint Tree Certificate Server."""

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 0,
        ca_subject: str = "CN=CryptoShield-2027 Internal ACME MTC CA",
        seed: bytes | None = None,
        baseline_leaves: int = 7,
        validity_hours: int = 168,
        quiet: bool = True,
    ) -> None:
        self.host = host
        self.state = _AcmeMtcState(
            ca_subject=ca_subject,
            seed=seed,
            baseline_leaves=baseline_leaves,
            validity_hours=validity_hours,
        )
        handler_cls = _make_handler(self.state, quiet=quiet)
        self._httpd = _QuietThreadingHTTPServer((host, port), handler_cls)
        self._thread: Optional[threading.Thread] = None

    @property
    def port(self) -> int:
        return int(self._httpd.server_address[1])

    @property
    def base_url(self) -> str:
        return f"http://{self.host}:{self.port}"

    @property
    def directory_url(self) -> str:
        return f"{self.base_url}/directory"

    @property
    def ca_public_key(self) -> mldsa.MLDSA44PublicKey:
        return self.state.ca.public_key

    def start(self) -> "AcmeMtcServer":
        if self._thread is not None and self._thread.is_alive():
            return self
        self._thread = threading.Thread(
            target=self._httpd.serve_forever,
            kwargs={"poll_interval": 0.05},
            daemon=True,
            name=f"AcmeMtcServer-{self.port}",
        )
        self._thread.start()
        return self

    def stop(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()
        if self._thread is not None:
            self._thread.join(timeout=5.0)
            self._thread = None

    def __enter__(self) -> "AcmeMtcServer":
        return self.start()

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.stop()


class AcmeMtcError(RuntimeError):
    """Raised when an ACME MTC server request returns an HTTP or verification error."""

    def __init__(self, status: int, body: Dict[str, Any], replay_nonce: Optional[str] = None) -> None:
        self.status = status
        self.body = body
        self.replay_nonce = replay_nonce
        detail = body.get("detail") or str(body)
        super().__init__(f"ACME error {status}: {detail}")


class AcmeMtcClient:
    """Automated RFC 8555 ACME client with cryptographic MTC Tree Head verification."""

    def __init__(self, directory_url: str, timeout: float = 10.0) -> None:
        self.directory_url = directory_url.rstrip("/")
        self.timeout = timeout
        # Disable system proxies (critical for localhost loopback on Windows)
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def _request(
        self,
        method: str,
        url: str,
        payload: Optional[Mapping[str, Any]] = None,
        nonce: Optional[str] = None,
    ) -> Tuple[int, Dict[str, Any], Dict[str, str]]:
        headers: Dict[str, str] = {"Accept": "application/json"}
        data: Optional[bytes] = None
        if nonce is not None:
            headers["Replay-Nonce"] = nonce
        if payload is not None:
            data = json.dumps(payload, separators=(",", ":")).encode("utf-8")
            headers["Content-Type"] = "application/json"

        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with self._opener.open(req, timeout=self.timeout) as resp:
                status = resp.status
                resp_headers = {k.lower(): v for k, v in resp.headers.items()}
                raw = resp.read()
                body = json.loads(raw.decode("utf-8")) if raw else {}
                return status, body, resp_headers
        except urllib.error.HTTPError as exc:
            resp_headers = {k.lower(): v for k, v in exc.headers.items()} if exc.headers else {}
            raw = exc.read()
            try:
                body = json.loads(raw.decode("utf-8")) if raw else {}
            except json.JSONDecodeError:
                body = {"detail": raw.decode("utf-8", errors="replace")}
            raise AcmeMtcError(
                status=exc.code,
                body=body,
                replay_nonce=resp_headers.get("replay-nonce"),
            ) from exc

    def get_directory(self) -> Dict[str, Any]:
        _, body, _ = self._request("GET", self.directory_url)
        return body

    def get_nonce(self, new_nonce_url: Optional[str] = None) -> str:
        url = new_nonce_url or self.get_directory()["newNonce"]
        _, _, headers = self._request("HEAD", url)
        nonce = headers.get("replay-nonce")
        if not nonce:
            raise RuntimeError("Server did not return a Replay-Nonce header")
        return nonce

    def get_tree_head(self, tree_head_url: Optional[str] = None) -> Dict[str, Any]:
        url = tree_head_url or self.get_directory()["treeHead"]
        _, body, _ = self._request("GET", url)
        return body

    def post_with_nonce(
        self,
        url: str,
        payload: Mapping[str, Any],
        nonce: str,
    ) -> Tuple[int, Dict[str, Any], Optional[str]]:
        status, body, headers = self._request("POST", url, payload=payload, nonce=nonce)
        return status, body, headers.get("replay-nonce")

    def enroll(
        self,
        dns_names: List[str],
        challenge_type: str = "http-01",
        contact: str = "mailto:secops@cryptoshield.internal",
        leaf_pubkey_b64: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Run full automated ACME flow and verify the issued MTC against the Signed Tree Head."""
        if not dns_names:
            raise ValueError("dns_names must contain at least one DNS name")

        # 1. Discover ACME directory
        directory = self.get_directory()

        # 2. Fetch fresh anti-replay nonce
        nonce = self.get_nonce(directory["newNonce"])

        # 3. Register ACME account
        _, acct, next_nonce = self.post_with_nonce(
            directory["newAccount"],
            {
                "contact": [contact],
                "termsOfServiceAgreed": True,
                "jwk": {
                    "kty": "OKP",
                    "crv": "Ed25519",
                    "x": secrets.token_urlsafe(32),
                },
            },
            nonce=nonce,
        )
        nonce = next_nonce or self.get_nonce(directory["newNonce"])

        # 4. Create new order for requested DNS identifiers
        _, order, next_nonce = self.post_with_nonce(
            directory["newOrder"],
            {
                "account_id": acct["account_id"],
                "challenge_type": challenge_type,
                "identifiers": [{"type": "dns", "value": name} for name in dns_names],
            },
            nonce=nonce,
        )
        nonce = next_nonce or self.get_nonce(directory["newNonce"])

        # 5. Respond to challenge (http-01 or dns-01)
        challenge = order["challenge"]
        key_auth = compute_key_authorization(
            token=challenge["token"],
            account_thumbprint=acct["key_thumbprint"],
            challenge_type=challenge["type"],
        )
        _, validated_order, next_nonce = self.post_with_nonce(
            challenge["url"],
            {
                "token": challenge["token"],
                "key_authorization": key_auth,
            },
            nonce=nonce,
        )
        nonce = next_nonce or self.get_nonce(directory["newNonce"])

        # 6. Finalize order -> issues compact MTC proof batched into Signed Tree Head
        pubkey = leaf_pubkey_b64 or base64.b64encode(secrets.token_bytes(32)).decode("ascii")
        _, finalized, _ = self.post_with_nonce(
            validated_order["finalize"],
            {"leaf_pubkey_b64": pubkey},
            nonce=nonce,
        )

        # 7. Download compact MTC bundle
        _, cert_bundle, _ = self._request("GET", finalized["certificate"])

        # 8. Fetch authoritative ML-DSA-44 Signed Tree Head from /tree-head
        tree_head_resp = self.get_tree_head(directory["treeHead"])
        signed_tree_head = tree_head_resp["signed_tree_head"]
        ca_public_key = tree_head_resp["ca_public_key"]

        # 9. Cryptographically verify the MTC inclusion proof against the Signed Tree Head
        sth_cache: Dict[str, bool] = {}
        per_dns_results: Dict[str, Dict[str, Any]] = {}
        for dns in dns_names:
            ver = verify_enrolled_mtc(
                mtc_certificate=cert_bundle["mtc_certificate"],
                signed_tree_head=signed_tree_head,
                ca_public_key=ca_public_key,
                expected_dns=dns,
                sth_cache=sth_cache,
            )
            per_dns_results[dns] = ver
            if not ver["valid"]:
                raise ValueError(
                    f"Cryptographic MTC verification failed for '{dns}': {ver.get('error')}"
                )

        primary_ver = per_dns_results[dns_names[0]]
        return {
            "status": "enrolled",
            "account_id": acct["account_id"],
            "order_id": order["order_id"],
            "cert_id": finalized["cert_id"],
            "certificate_url": finalized["certificate"],
            "dns_names": list(dns_names),
            "challenge_type": challenge["type"],
            "mtc_certificate": cert_bundle["mtc_certificate"],
            "signed_tree_head": signed_tree_head,
            "ca_public_key": ca_public_key,
            "verification": {
                **primary_ver,
                "all_dns_verified": all(r["valid"] for r in per_dns_results.values()),
                "per_dns_results": per_dns_results,
            },
            "size_comparison": cert_bundle["size_comparison"],
        }
