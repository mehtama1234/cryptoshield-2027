"""Enterprise Private-PKI Merkle Tree Certificates (IETF PLANTS MTC Pattern).

Eliminates per-leaf post-quantum signature bloat on the TLS 1.3 wire by
batch-issuing N internal service leaf certificates into a single domain-separated
SHA-256 Merkle tree and signing ONLY the single SignedTreeHead (STH) with
FIPS 204 ML-DSA-44.

Clients cache the compact SignedTreeHead once per batch epoch and verify each
service's compact MTCProofCertificate (carrying only a logarithmic SHA-256
inclusion proof — zero per-leaf ML-DSA signatures), reducing wire certificate
size by >10x and keeping the full post-quantum TLS 1.3 handshake comfortably
inside TCP Initial Window 10 (IW10 = 14,600 bytes).
"""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import hmac
import json
import secrets
from dataclasses import dataclass
from typing import Any, Dict, List, Mapping, Tuple

from cryptoshield.crypto import mldsa

# Domain separation prefixes (RFC 6962 / IETF PLANTS MTC pattern)
# Prevents second-preimage attacks between leaf nodes and internal nodes.
LEAF_DOMAIN_PREFIX = b"\x00"
NODE_DOMAIN_PREFIX = b"\x01"

# FIPS 204 ML-DSA-44 standard wire sizes (bytes)
MLDSA44_PK_BYTES = 1312
MLDSA44_SIG_BYTES = 2420

# TCP IW10 (RFC 6928: 10 * 1460-byte MSS) and PQ TLS 1.3 ServerHello flight overhead
TCP_IW10_BYTES = 14600
TLS13_PQ_HANDSHAKE_OVERHEAD_BYTES = 4040  # ML-KEM-768 ct (1088) + X25519 (32) + ML-DSA-44 CertVerify (2420) + framing (~500)


def _canonical_json_bytes(obj: Mapping[str, Any]) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def hash_leaf(canonical_leaf: bytes) -> bytes:
    """Domain-separated SHA-256 hash for a Merkle leaf (0x00 || leaf_bytes)."""
    return hashlib.sha256(LEAF_DOMAIN_PREFIX + canonical_leaf).digest()


def hash_node(left: bytes, right: bytes) -> bytes:
    """Domain-separated SHA-256 hash for an internal Merkle node (0x01 || L || R)."""
    return hashlib.sha256(NODE_DOMAIN_PREFIX + left + right).digest()


def canonical_leaf_bytes(
    leaf_subject: str,
    san_dns: List[str],
    leaf_pubkey_b64: str,
    leaf_index: int,
    tree_id: str,
) -> bytes:
    """Deterministic canonical encoding of an MTC leaf entry."""
    payload = {
        "tree_id": tree_id,
        "leaf_index": leaf_index,
        "leaf_subject": leaf_subject,
        "san_dns": list(san_dns),
        "leaf_pubkey_b64": leaf_pubkey_b64,
    }
    return _canonical_json_bytes(payload)


def build_merkle_levels(leaf_hashes: List[bytes]) -> List[List[bytes]]:
    """Build all levels of a SHA-256 Merkle tree from leaf hashes up to the root.

    Unpaired rightmost nodes (when a level has odd length) are promoted upward
    without duplication, avoiding Bitcoin-style odd-leaf duplication malleability.
    """
    if not leaf_hashes:
        raise ValueError("Cannot build a Merkle tree with zero leaves")
    levels: List[List[bytes]] = [list(leaf_hashes)]
    while len(levels[-1]) > 1:
        curr = levels[-1]
        nxt: List[bytes] = []
        for i in range(0, len(curr), 2):
            if i + 1 < len(curr):
                nxt.append(hash_node(curr[i], curr[i + 1]))
            else:
                nxt.append(curr[i])
        levels.append(nxt)
    return levels


def generate_inclusion_proof(
    levels: List[List[bytes]],
    leaf_index: int,
) -> List[Dict[str, str]]:
    """Generate a Merkle inclusion proof for `leaf_index` from precomputed levels."""
    if not levels or not (0 <= leaf_index < len(levels[0])):
        raise ValueError(f"leaf_index {leaf_index} out of range")
    proof: List[Dict[str, str]] = []
    idx = leaf_index
    for level in levels[:-1]:
        if idx % 2 == 0:
            if idx + 1 < len(level):
                proof.append({"side": "R", "hash": level[idx + 1].hex()})
        else:
            proof.append({"side": "L", "hash": level[idx - 1].hex()})
        idx //= 2
    return proof


def _expected_proof_sides(leaf_index: int, tree_size: int) -> List[str]:
    """Compute the exact sequence of sibling sides ('L'/'R') for (leaf_index, tree_size)."""
    sides: List[str] = []
    idx = leaf_index
    width = tree_size
    while width > 1:
        if idx % 2 == 0:
            if idx + 1 < width:
                sides.append("R")
        else:
            sides.append("L")
        idx //= 2
        width = (width + 1) // 2
    return sides


def verify_inclusion_proof(
    leaf_hash: bytes,
    leaf_index: int,
    tree_size: int,
    inclusion_proof: List[Dict[str, str]],
    expected_root_hex: str,
) -> bool:
    """Verify a SHA-256 Merkle inclusion proof against `expected_root_hex`."""
    if tree_size < 1 or not (0 <= leaf_index < tree_size):
        return False
    expected_sides = _expected_proof_sides(leaf_index, tree_size)
    if len(inclusion_proof) != len(expected_sides):
        return False

    current = leaf_hash
    for step, expected_side in zip(inclusion_proof, expected_sides):
        if not isinstance(step, Mapping):
            return False
        if step.get("side") != expected_side:
            return False
        hash_hex = step.get("hash")
        if not isinstance(hash_hex, str):
            return False
        try:
            sibling = bytes.fromhex(hash_hex)
        except ValueError:
            return False
        if len(sibling) != 32:
            return False
        if expected_side == "L":
            current = hash_node(sibling, current)
        else:
            current = hash_node(current, sibling)

    return hmac.compare_digest(current.hex(), expected_root_hex.lower())


@dataclass
class SignedTreeHead:
    """Single FIPS 204 ML-DSA-44 signed tree head covering an entire MTC batch."""

    tree_id: str
    batch_epoch: int
    merkle_root: str
    tree_size: int
    not_before: str
    not_after: str
    signature: Dict[str, Any]

    def tbs_dict(self) -> Dict[str, Any]:
        return {
            "tree_id": self.tree_id,
            "batch_epoch": self.batch_epoch,
            "merkle_root": self.merkle_root,
            "tree_size": self.tree_size,
            "not_before": self.not_before,
            "not_after": self.not_after,
        }

    def tbs_bytes(self) -> bytes:
        return _canonical_json_bytes(self.tbs_dict())

    def to_dict(self) -> Dict[str, Any]:
        d = self.tbs_dict()
        d["signature"] = self.signature
        return d

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "SignedTreeHead":
        return cls(
            tree_id=str(data["tree_id"]),
            batch_epoch=int(data["batch_epoch"]),
            merkle_root=str(data["merkle_root"]),
            tree_size=int(data["tree_size"]),
            not_before=str(data["not_before"]),
            not_after=str(data["not_after"]),
            signature=dict(data["signature"]),
        )

    def __getitem__(self, key: str) -> Any:
        return self.to_dict()[key]

    def get(self, key: str, default: Any = None) -> Any:
        return self.to_dict().get(key, default)


@dataclass
class MTCProofCertificate:
    """Compact Merkle Tree Certificate leaf proof (NO per-leaf ML-DSA signature)."""

    leaf_subject: str
    san_dns: List[str]
    leaf_pubkey_b64: str
    leaf_index: int
    tree_id: str
    inclusion_proof: List[Dict[str, str]]

    def canonical_leaf_bytes(self) -> bytes:
        return canonical_leaf_bytes(
            leaf_subject=self.leaf_subject,
            san_dns=self.san_dns,
            leaf_pubkey_b64=self.leaf_pubkey_b64,
            leaf_index=self.leaf_index,
            tree_id=self.tree_id,
        )

    def leaf_hash(self) -> bytes:
        return hash_leaf(self.canonical_leaf_bytes())

    def to_dict(self) -> Dict[str, Any]:
        return {
            "leaf_subject": self.leaf_subject,
            "san_dns": list(self.san_dns),
            "leaf_pubkey_b64": self.leaf_pubkey_b64,
            "leaf_index": self.leaf_index,
            "tree_id": self.tree_id,
            "inclusion_proof": [dict(step) for step in self.inclusion_proof],
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "MTCProofCertificate":
        return cls(
            leaf_subject=str(data["leaf_subject"]),
            san_dns=list(data["san_dns"]),
            leaf_pubkey_b64=str(data["leaf_pubkey_b64"]),
            leaf_index=int(data["leaf_index"]),
            tree_id=str(data["tree_id"]),
            inclusion_proof=[dict(step) for step in data["inclusion_proof"]],
        )

    def to_json_bytes(self) -> bytes:
        """Compact UTF-8 JSON wire representation."""
        return json.dumps(self.to_dict(), separators=(",", ":")).encode("utf-8")

    def binary_wire_size_bytes(self) -> int:
        """Compact binary wire size (IETF PLANTS TLS CertificateEntry style).

        Layout: tree_id (len+bytes) + leaf_index (4 B) + subject (len+bytes)
                + san_dns (count + len+bytes each) + raw pubkey bytes
                + proof_count (1 B) + 32 B * len(inclusion_proof).
        """
        raw_pk = base64.b64decode(self.leaf_pubkey_b64)
        size = 2 + len(self.tree_id.encode("utf-8"))
        size += 4  # uint32 leaf_index
        size += 2 + len(self.leaf_subject.encode("utf-8"))
        size += 1 + sum(2 + len(d.encode("utf-8")) for d in self.san_dns)
        size += 2 + len(raw_pk)
        size += 1 + 32 * len(self.inclusion_proof)
        return size

    def __getitem__(self, key: str) -> Any:
        return self.to_dict()[key]


class MerkleTreeCA:
    """Enterprise Private-PKI Merkle Tree Certificate Authority (IETF PLANTS MTC).

    Batch-issues N internal service leaf certificates into a single SHA-256
    Merkle tree and signs ONLY the single SignedTreeHead with FIPS 204 ML-DSA-44.
    """

    def __init__(
        self,
        ca_subject: str = "CN=CryptoShield-2027 Enterprise MTC CA",
        seed: bytes | None = None,
    ) -> None:
        self.ca_subject = ca_subject
        self.mldsa_pk, self.mldsa_sk = mldsa.keygen(seed=seed)
        self._batch_counter = 0
        self._batches: Dict[str, Tuple[SignedTreeHead, List[MTCProofCertificate]]] = {}

    @property
    def public_key(self) -> mldsa.MLDSA44PublicKey:
        return self.mldsa_pk

    def issue_batch(
        self,
        services: List[Mapping[str, Any]],
        tree_id: str | None = None,
        batch_epoch: int | None = None,
        validity_hours: int = 168,
        not_before: dt.datetime | None = None,
        deterministic: bool = False,
    ) -> Tuple[SignedTreeHead, List[MTCProofCertificate]]:
        """Batch-issue N service leaf certificates under a single ML-DSA-44 SignedTreeHead."""
        if not services:
            raise ValueError("services list must contain at least one service entry")

        self._batch_counter += 1
        epoch = self._batch_counter if batch_epoch is None else batch_epoch
        tid = tree_id or f"mtc-epoch-{epoch:04d}"

        nb = (not_before or dt.datetime.now(dt.timezone.utc)).replace(microsecond=0)
        if nb.tzinfo is None:
            nb = nb.replace(tzinfo=dt.timezone.utc)
        na = nb + dt.timedelta(hours=validity_hours)

        normalized_leaves: List[Tuple[str, List[str], str]] = []
        leaf_hashes: List[bytes] = []

        for idx, svc in enumerate(services):
            subject = str(svc.get("leaf_subject") or svc.get("subject") or f"CN=svc-{idx:02d}.internal")
            raw_sans = svc.get("san_dns")
            if raw_sans is None:
                default_dns = subject[3:] if subject.startswith("CN=") else subject
                san_dns = [default_dns]
            else:
                san_dns = [str(d) for d in raw_sans]

            pk_b64 = svc.get("leaf_pubkey_b64") or svc.get("pubkey_b64")
            if not pk_b64:
                pk_b64 = base64.b64encode(secrets.token_bytes(32)).decode("ascii")
            else:
                pk_b64 = str(pk_b64)

            normalized_leaves.append((subject, san_dns, pk_b64))
            leaf_bytes = canonical_leaf_bytes(
                leaf_subject=subject,
                san_dns=san_dns,
                leaf_pubkey_b64=pk_b64,
                leaf_index=idx,
                tree_id=tid,
            )
            leaf_hashes.append(hash_leaf(leaf_bytes))

        levels = build_merkle_levels(leaf_hashes)
        merkle_root_hex = levels[-1][0].hex()

        sth_tbs = {
            "tree_id": tid,
            "batch_epoch": epoch,
            "merkle_root": merkle_root_hex,
            "tree_size": len(services),
            "not_before": nb.isoformat(),
            "not_after": na.isoformat(),
        }
        sth_sig = mldsa.sign(
            self.mldsa_sk,
            _canonical_json_bytes(sth_tbs),
            deterministic=deterministic,
        )

        sth = SignedTreeHead(
            tree_id=tid,
            batch_epoch=epoch,
            merkle_root=merkle_root_hex,
            tree_size=len(services),
            not_before=nb.isoformat(),
            not_after=na.isoformat(),
            signature=sth_sig,
        )

        certs: List[MTCProofCertificate] = []
        for idx, (subject, san_dns, pk_b64) in enumerate(normalized_leaves):
            proof = generate_inclusion_proof(levels, idx)
            certs.append(
                MTCProofCertificate(
                    leaf_subject=subject,
                    san_dns=san_dns,
                    leaf_pubkey_b64=pk_b64,
                    leaf_index=idx,
                    tree_id=tid,
                    inclusion_proof=proof,
                )
            )

        self._batches[tid] = (sth, certs)
        return sth, certs

    def issue_demo_batch(
        self,
        num_services: int = 16,
        domain: str = "cryptoshield.internal",
        validity_hours: int = 168,
        deterministic: bool = False,
    ) -> Tuple[SignedTreeHead, List[MTCProofCertificate]]:
        """Convenience helper to batch-issue `num_services` internal microservice certs."""
        services = [
            {
                "leaf_subject": f"CN=svc-{i:02d}.{domain}",
                "san_dns": [f"svc-{i:02d}.{domain}"],
                "leaf_pubkey_b64": base64.b64encode(
                    hashlib.sha256(f"mtc-demo-leaf-key-{i}".encode("utf-8")).digest()
                ).decode("ascii"),
            }
            for i in range(num_services)
        ]
        return self.issue_batch(
            services=services,
            validity_hours=validity_hours,
            deterministic=deterministic,
        )

    def get_batch(self, tree_id: str) -> Tuple[SignedTreeHead, List[MTCProofCertificate]]:
        return self._batches[tree_id]


def _extract_sth_fields(
    signed_tree_head: SignedTreeHead | Mapping[str, Any],
) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    if isinstance(signed_tree_head, SignedTreeHead):
        return signed_tree_head.tbs_dict(), signed_tree_head.signature
    tbs = {
        "tree_id": str(signed_tree_head["tree_id"]),
        "batch_epoch": int(signed_tree_head["batch_epoch"]),
        "merkle_root": str(signed_tree_head["merkle_root"]),
        "tree_size": int(signed_tree_head["tree_size"]),
        "not_before": str(signed_tree_head["not_before"]),
        "not_after": str(signed_tree_head["not_after"]),
    }
    return tbs, dict(signed_tree_head["signature"])


def verify_mtc_certificate(
    cert: MTCProofCertificate | Mapping[str, Any],
    signed_tree_head: SignedTreeHead | Mapping[str, Any],
    ca_mldsa_pk: mldsa.MLDSA44PublicKey,
    expected_dns: str | None = None,
    now: dt.datetime | None = None,
    sth_cache: Dict[str, bool] | None = None,
) -> Dict[str, Any]:
    """Verify an MTCProofCertificate against a SignedTreeHead and CA ML-DSA-44 public key.

    Checks performed:
      1) SignedTreeHead FIPS 204 ML-DSA-44 signature (supports client STH caching),
      2) Tree ID consistency and Merkle inclusion proof from canonical leaf hash
         up to `signed_tree_head["merkle_root"]`,
      3) Validity window (`not_before <= now <= not_after`) and DNS SAN match.
    """
    cert_obj = cert if isinstance(cert, MTCProofCertificate) else MTCProofCertificate.from_dict(cert)

    try:
        sth_tbs, sth_sig = _extract_sth_fields(signed_tree_head)
    except (KeyError, TypeError, ValueError) as exc:
        return {
            "valid": False,
            "error": f"Malformed SignedTreeHead: {exc}",
            "sth_signature_valid": False,
            "merkle_proof_valid": False,
            "dns_valid": False,
            "time_valid": False,
        }

    # 1) Verify SignedTreeHead FIPS 204 ML-DSA-44 signature (or hit client cache)
    sth_tbs_bytes = _canonical_json_bytes(sth_tbs)
    cache_key = hashlib.sha256(ca_mldsa_pk.fingerprint() + sth_tbs_bytes).hexdigest()
    sth_cache_hit = False

    if sth_cache is not None and cache_key in sth_cache:
        sth_sig_valid = sth_cache[cache_key]
        sth_cache_hit = True
    else:
        sth_sig_valid = mldsa.verify(ca_mldsa_pk, sth_tbs_bytes, sth_sig)
        if sth_cache is not None and sth_sig_valid:
            sth_cache[cache_key] = True

    if not sth_sig_valid:
        return {
            "valid": False,
            "error": "SignedTreeHead FIPS 204 ML-DSA-44 signature verification failed",
            "sth_signature_valid": False,
            "sth_cache_hit": sth_cache_hit,
            "merkle_proof_valid": False,
            "dns_valid": False,
            "time_valid": False,
        }

    # Ensure certificate references the exact tree_id of this SignedTreeHead
    if cert_obj.tree_id != sth_tbs["tree_id"]:
        return {
            "valid": False,
            "error": f"Tree ID mismatch: cert={cert_obj.tree_id} vs sth={sth_tbs['tree_id']}",
            "sth_signature_valid": True,
            "sth_cache_hit": sth_cache_hit,
            "merkle_proof_valid": False,
            "dns_valid": False,
            "time_valid": False,
        }

    # 2) Verify Merkle inclusion proof from canonical leaf hash up to merkle_root
    leaf_hash = cert_obj.leaf_hash()
    merkle_ok = verify_inclusion_proof(
        leaf_hash=leaf_hash,
        leaf_index=cert_obj.leaf_index,
        tree_size=sth_tbs["tree_size"],
        inclusion_proof=cert_obj.inclusion_proof,
        expected_root_hex=sth_tbs["merkle_root"],
    )
    if not merkle_ok:
        return {
            "valid": False,
            "error": "Merkle inclusion proof verification failed",
            "sth_signature_valid": True,
            "sth_cache_hit": sth_cache_hit,
            "merkle_proof_valid": False,
            "dns_valid": False,
            "time_valid": False,
        }

    # 3a) Verify validity window
    check_time = now if now is not None else dt.datetime.now(dt.timezone.utc)
    if check_time.tzinfo is None:
        check_time = check_time.replace(tzinfo=dt.timezone.utc)
    try:
        not_before = dt.datetime.fromisoformat(sth_tbs["not_before"])
        not_after = dt.datetime.fromisoformat(sth_tbs["not_after"])
        if not_before.tzinfo is None:
            not_before = not_before.replace(tzinfo=dt.timezone.utc)
        if not_after.tzinfo is None:
            not_after = not_after.replace(tzinfo=dt.timezone.utc)
    except ValueError as exc:
        return {
            "valid": False,
            "error": f"Invalid validity timestamps in SignedTreeHead: {exc}",
            "sth_signature_valid": True,
            "sth_cache_hit": sth_cache_hit,
            "merkle_proof_valid": True,
            "dns_valid": False,
            "time_valid": False,
        }

    if not (not_before <= check_time <= not_after):
        return {
            "valid": False,
            "error": (
                f"SignedTreeHead outside validity window "
                f"({not_before.isoformat()} .. {not_after.isoformat()})"
            ),
            "sth_signature_valid": True,
            "sth_cache_hit": sth_cache_hit,
            "merkle_proof_valid": True,
            "dns_valid": False,
            "time_valid": False,
        }

    # 3b) Verify DNS SAN match
    if expected_dns is not None:
        normalized_sans = {d.lower() for d in cert_obj.san_dns}
        if expected_dns.lower() not in normalized_sans:
            return {
                "valid": False,
                "error": f"DNS SAN mismatch: expected '{expected_dns}', got {cert_obj.san_dns}",
                "sth_signature_valid": True,
                "sth_cache_hit": sth_cache_hit,
                "merkle_proof_valid": True,
                "dns_valid": False,
                "time_valid": True,
            }

    return {
        "valid": True,
        "error": None,
        "tree_id": sth_tbs["tree_id"],
        "batch_epoch": sth_tbs["batch_epoch"],
        "leaf_subject": cert_obj.leaf_subject,
        "leaf_index": cert_obj.leaf_index,
        "tree_size": sth_tbs["tree_size"],
        "merkle_root": sth_tbs["merkle_root"],
        "sth_signature_valid": True,
        "sth_cache_hit": sth_cache_hit,
        "merkle_proof_valid": True,
        "dns_valid": True,
        "time_valid": True,
        "proof_steps": len(cert_obj.inclusion_proof),
    }


def benchmark_mtc_vs_x509_wire_size(num_services: int = 16) -> Dict[str, Any]:
    """Compare raw FIPS 204 ML-DSA-44 3-tier X.509 chain vs compact MTCProofCertificate.

    Demonstrates >10x TLS wire-size reduction and proves the post-quantum TLS 1.3
    ServerHello flight with an MTC proof certificate fits inside TCP IW10 (14,600 B).
    """
    ca = MerkleTreeCA(seed=b"CryptoShield2027-MTC-BenchSeed01")
    sth, certs = ca.issue_demo_batch(num_services=num_services, deterministic=True)
    sample_cert = certs[0]

    # Actual measured MTCProofCertificate wire sizes
    mtc_json_bytes = len(sample_cert.to_json_bytes())
    mtc_binary_bytes = sample_cert.binary_wire_size_bytes()

    # Standard 3-tier FIPS 204 ML-DSA-44 X.509 certificate chain breakdown:
    # Each X.509v3 cert carries an ML-DSA-44 subject public key (1,312 B),
    # an ML-DSA-44 issuer signature (2,420 B), and X.509v3 DER TBS metadata/extensions.
    leaf_x509_bytes = 380 + MLDSA44_PK_BYTES + MLDSA44_SIG_BYTES          # 4,112 B
    intermediate_x509_bytes = 360 + MLDSA44_PK_BYTES + MLDSA44_SIG_BYTES  # 4,092 B
    root_x509_bytes = 340 + MLDSA44_PK_BYTES + MLDSA44_SIG_BYTES          # 4,072 B
    x509_chain_bytes = leaf_x509_bytes + intermediate_x509_bytes + root_x509_bytes  # 12,276 B

    json_reduction_factor = round(x509_chain_bytes / mtc_json_bytes, 2)
    binary_reduction_factor = round(x509_chain_bytes / mtc_binary_bytes, 2)

    x509_tls_flight_bytes = x509_chain_bytes + TLS13_PQ_HANDSHAKE_OVERHEAD_BYTES
    mtc_tls_flight_bytes = mtc_json_bytes + TLS13_PQ_HANDSHAKE_OVERHEAD_BYTES

    return {
        "num_services": num_services,
        "tree_id": sth.tree_id,
        "merkle_root": sth.merkle_root,
        "proof_depth": len(sample_cert.inclusion_proof),
        "x509_mldsa44_3tier_bytes": x509_chain_bytes,
        "x509_breakdown": {
            "leaf_cert_bytes": leaf_x509_bytes,
            "intermediate_cert_bytes": intermediate_x509_bytes,
            "root_cert_bytes": root_x509_bytes,
        },
        "mtc_proof_cert_json_bytes": mtc_json_bytes,
        "mtc_proof_cert_binary_bytes": mtc_binary_bytes,
        "wire_size_reduction_factor": json_reduction_factor,
        "binary_wire_size_reduction_factor": binary_reduction_factor,
        "ca_mldsa_signatures_per_batch": 1,
        "x509_mldsa_signatures_per_batch": num_services,
        "tcp_iw10_bytes": TCP_IW10_BYTES,
        "x509_tls13_flight_bytes": x509_tls_flight_bytes,
        "mtc_tls13_flight_bytes": mtc_tls_flight_bytes,
        "x509_fits_tcp_iw10": x509_tls_flight_bytes <= TCP_IW10_BYTES,
        "mtc_fits_tcp_iw10": mtc_tls_flight_bytes <= TCP_IW10_BYTES,
    }
