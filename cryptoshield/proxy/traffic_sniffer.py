"""Pillar 2: Passive Live-Traffic Handshake Sniffer (RFC 8446 Binary TLS + CryptoShield Loopback).

Pure Python 3.12 stdlib implementation providing:
- RFC 8446 binary TLS Record (0x16) + ClientHello (0x01) parser extracting SNI (0x0000),
  supported_groups (0x000a), key_share (0x0033) size, supported_versions (0x002b),
  and MTU split risk (>1,460B TCP MSS / >1,500B Ethernet MTU).
- Seamless parsing of CryptoShield's JSON/length-prefixed loopback `tls13_hybrid`
  ClientHello frames.
- `build_sample_tls_client_hello(sni, hybrid_pqc=False)` to craft realistic RFC 8446
  binary ClientHello packets (classical X25519 or dual-method X25519MLKEM768 with
  1,216-byte key_share).
- `PassiveTrafficSniffer`: non-intrusive transparent TCP tap that forwards all bytes
  untouched between client and upstream while passively classifying every observed
  endpoint (`DUAL_METHOD_SAFE`, `CLASSICAL_ONLY_EXPOSED`, `MTU_SPLIT_RISK`) and
  recommending remediation (`DEPLOY_ZERO_CODE_WRAPPER`, `AUTO_PATCH_CODE`,
  `NO_ACTION_NEEDED`).
"""

from __future__ import annotations

import base64
import json
import secrets
import socket
import struct
import threading
import time
from typing import Any, Dict, List, Optional, Tuple

# --- Constants ---

TLS_CONTENT_TYPE_HANDSHAKE = 0x16
TLS_HANDSHAKE_CLIENT_HELLO = 0x01

EXT_SERVER_NAME = 0x0000
EXT_SUPPORTED_GROUPS = 0x000A
EXT_SIGNATURE_ALGORITHMS = 0x000D
EXT_PADDING = 0x0015
EXT_SUPPORTED_VERSIONS = 0x002B
EXT_KEY_SHARE = 0x0033

# Standard IANA NamedGroup IDs + legacy Kyber draft
NAMED_GROUPS: Dict[int, str] = {
    0x11EC: "X25519MLKEM768",
    0x6399: "X25519Kyber768Draft00",
    0x11EB: "SecP256r1MLKEM768",
    0x11ED: "SecP384r1MLKEM1024",
    0x001D: "X25519",
    0x001E: "X448",
    0x0017: "secp256r1",
    0x0018: "secp384r1",
    0x0019: "secp521r1",
}

HYBRID_PQC_GROUP_IDS = {0x11EC, 0x6399, 0x11EB, 0x11ED}
HYBRID_PQC_GROUP_NAMES = {
    "X25519MLKEM768",
    "X25519Kyber768Draft00",
    "SecP256r1MLKEM768",
    "SecP384r1MLKEM1024",
}

TLS_VERSIONS: Dict[int, str] = {
    0x0304: "TLS 1.3",
    0x0303: "TLS 1.2",
    0x0302: "TLS 1.1",
    0x0301: "TLS 1.0",
}

CIPHER_SUITES: Dict[int, str] = {
    0x1301: "TLS_AES_128_GCM_SHA256",
    0x1302: "TLS_AES_256_GCM_SHA384",
    0x1303: "TLS_CHACHA20_POLY1305_SHA256",
    0xC02F: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
    0xC030: "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
    0xCCA8: "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
}

# MTU thresholds
TCP_MSS_IPV4_BYTES = 1460
ETHERNET_MTU_BYTES = 1500

# Classifications
CLASS_DUAL_METHOD_SAFE = "DUAL_METHOD_SAFE"
CLASS_CLASSICAL_ONLY_EXPOSED = "CLASSICAL_ONLY_EXPOSED"
CLASS_MTU_SPLIT_RISK = "MTU_SPLIT_RISK"
CLASS_UNKNOWN = "UNKNOWN"

# Remediation recommendations
REC_NO_ACTION_NEEDED = "NO_ACTION_NEEDED"
REC_AUTO_PATCH_CODE = "AUTO_PATCH_CODE"
REC_DEPLOY_ZERO_CODE_WRAPPER = "DEPLOY_ZERO_CODE_WRAPPER"

_LEGACY_SNI_HINTS = ("legacy", "vendor", "thirdparty", "third-party", "partner", "mainframe", "appliance")


def _classify_and_recommend(
    *,
    hybrid_pqc: bool,
    mtu_split_risk: bool,
    tls_version: str,
    sni: Optional[str],
    wire_format: str,
    legacy_sni_patterns: Tuple[str, ...] = _LEGACY_SNI_HINTS,
) -> Tuple[str, str, str]:
    """Determine endpoint classification and remediation recommendation."""
    if hybrid_pqc and not mtu_split_risk:
        return (
            CLASS_DUAL_METHOD_SAFE,
            REC_NO_ACTION_NEEDED,
            "Dual-method hybrid PQC key exchange active within single-segment MTU budget.",
        )

    if hybrid_pqc and mtu_split_risk:
        return (
            CLASS_MTU_SPLIT_RISK,
            REC_DEPLOY_ZERO_CODE_WRAPPER,
            "Hybrid PQC ClientHello exceeds single TCP segment (1,460B MSS / 1,500B MTU); "
            "deploy CryptoShield zero-code wrapper to normalize/shield against middlebox fragmentation drops.",
        )

    # Classical-only exposed endpoint
    sni_lower = (sni or "").lower()
    is_legacy_hint = any(hint in sni_lower for hint in legacy_sni_patterns)
    is_modern_tls13 = tls_version == "TLS 1.3" or wire_format == "cryptoshield_tls13_json"

    if is_modern_tls13 and not is_legacy_hint:
        return (
            CLASS_CLASSICAL_ONLY_EXPOSED,
            REC_AUTO_PATCH_CODE,
            "Modern TLS 1.3 endpoint negotiating classical-only key exchange; "
            "auto-patch TLS config/code to enable X25519MLKEM768 (0x11ec).",
        )

    return (
        CLASS_CLASSICAL_ONLY_EXPOSED,
        REC_DEPLOY_ZERO_CODE_WRAPPER,
        "Legacy or unmanaged endpoint exposed to Harvest-Now-Decrypt-Later (classical-only key exchange); "
        "deploy CryptoShield zero-code sidecar wrapper for immediate X25519MLKEM768 protection.",
    )


def _try_parse_cryptoshield_json_client_hello(raw: bytes) -> Optional[Dict[str, Any]]:
    """Parse CryptoShield's JSON/framed loopback `tls13_hybrid` ClientHello if present."""
    if not raw:
        return None

    outer_obj: Optional[Dict[str, Any]] = None
    inner_obj: Optional[Dict[str, Any]] = None

    # Case 1: 4-byte length-prefixed JSON frame
    if len(raw) >= 5:
        (frame_len,) = struct.unpack("!I", raw[:4])
        if 2 <= frame_len <= len(raw) - 4 and raw[4:5] == b"{":
            try:
                candidate = json.loads(raw[4 : 4 + frame_len].decode("utf-8"))
                if isinstance(candidate, dict):
                    outer_obj = candidate
            except (UnicodeDecodeError, json.JSONDecodeError):
                outer_obj = None

    # Case 2: Raw unframed JSON object
    if outer_obj is None and raw[:1] == b"{":
        try:
            candidate = json.loads(raw.decode("utf-8"))
            if isinstance(candidate, dict):
                outer_obj = candidate
        except (UnicodeDecodeError, json.JSONDecodeError):
            return None

    if outer_obj is None:
        return None

    # Unwrap `_send_record` envelope if present: {"record_type": "handshake", "data": b64(len+json)}
    if outer_obj.get("record_type") == "handshake" and isinstance(outer_obj.get("data"), str):
        if outer_obj.get("encrypted"):
            return None
        try:
            decoded = base64.b64decode(outer_obj["data"])
            if len(decoded) >= 5:
                (inner_len,) = struct.unpack("!I", decoded[:4])
                if 2 <= inner_len <= len(decoded) - 4:
                    inner_obj = json.loads(decoded[4 : 4 + inner_len].decode("utf-8"))
        except Exception:
            return None
    elif outer_obj.get("type") == "ClientHello":
        inner_obj = outer_obj

    if not isinstance(inner_obj, dict) or inner_obj.get("type") != "ClientHello":
        return None

    body = inner_obj.get("body")
    if not isinstance(body, dict):
        return None

    sni = body.get("sni")
    groups = [str(g) for g in body.get("supported_groups", [])]
    cipher_suites = [str(c) for c in body.get("cipher_suites", [])]
    tls_version = str(body.get("version", "TLS 1.3"))

    key_share_raw = body.get("key_share", {})
    key_share_entries: List[Dict[str, Any]] = []
    key_share_bytes = 0
    if isinstance(key_share_raw, dict):
        for field_name, b64_val in key_share_raw.items():
            if isinstance(b64_val, str):
                try:
                    raw_len = len(base64.b64decode(b64_val))
                except Exception:
                    raw_len = 0
                key_share_bytes += raw_len
                key_share_entries.append(
                    {
                        "field": field_name,
                        "key_exchange_bytes": raw_len,
                    }
                )

    hybrid_groups_found = [g for g in groups if g in HYBRID_PQC_GROUP_NAMES]
    hybrid_pqc = bool(hybrid_groups_found) or (
        isinstance(key_share_raw, dict) and "mlkem768_ek" in key_share_raw
    )

    greeting_bytes = len(raw)
    # For JSON loopback frames, base64/JSON overhead inflates the frame; we still measure
    # exact wire bytes against MTU thresholds consistently.
    exceeds_tcp_mss = greeting_bytes > TCP_MSS_IPV4_BYTES
    exceeds_ethernet_mtu = greeting_bytes > ETHERNET_MTU_BYTES
    mtu_split_risk = exceeds_tcp_mss

    classification, recommendation, rec_reason = _classify_and_recommend(
        hybrid_pqc=hybrid_pqc,
        mtu_split_risk=mtu_split_risk,
        tls_version=tls_version,
        sni=sni,
        wire_format="cryptoshield_tls13_json",
    )

    return {
        "parsed": True,
        "is_tls_client_hello": True,
        "wire_format": "cryptoshield_tls13_json",
        "sni": sni,
        "tls_version": tls_version,
        "supported_versions": [tls_version],
        "cipher_suites": cipher_suites,
        "supported_groups": groups,
        "supported_group_ids": [],
        "hybrid_pqc": hybrid_pqc,
        "hybrid_groups": hybrid_groups_found,
        "legacy_draft_pqc": "X25519Kyber768Draft00" in groups,
        "key_share_bytes": key_share_bytes,
        "key_share_extension_bytes": key_share_bytes,
        "key_share_entries": key_share_entries,
        "greeting_bytes": greeting_bytes,
        "exceeds_tcp_mss": exceeds_tcp_mss,
        "exceeds_ethernet_mtu": exceeds_ethernet_mtu,
        "mtu_split_risk": mtu_split_risk,
        "classification": classification,
        "recommendation": recommendation,
        "recommendation_reason": rec_reason,
    }


def parse_tls_client_hello(raw: bytes) -> Dict[str, Any]:
    """Parse an RFC 8446 binary TLS ClientHello record or CryptoShield JSON loopback frame.

    Extracts:
    - SNI (`0x0000`)
    - `supported_groups` (`0x000a`) including `0x11ec` (`X25519MLKEM768`), `0x6399` (legacy draft),
      `0x001d` (`X25519`), `0x0017` (`secp256r1`), `0x0018` (`secp384r1`)
    - `key_share` (`0x0033`) total key_exchange bytes and per-group entries
    - `supported_versions` (`0x002b`)
    - `mtu_split_risk` (greeting > 1,460B TCP MSS / 1,500B Ethernet MTU)
    - `classification` (`DUAL_METHOD_SAFE`, `CLASSICAL_ONLY_EXPOSED`, `MTU_SPLIT_RISK`)
    - `recommendation` (`NO_ACTION_NEEDED`, `AUTO_PATCH_CODE`, `DEPLOY_ZERO_CODE_WRAPPER`)
    """
    if not raw:
        return {
            "parsed": False,
            "is_tls_client_hello": False,
            "wire_format": "unknown",
            "classification": CLASS_UNKNOWN,
            "error": "Empty payload",
        }

    # Check if this is a CryptoShield JSON/framed tls13_hybrid ClientHello first if not 0x16
    if raw[0] != TLS_CONTENT_TYPE_HANDSHAKE:
        cs_parsed = _try_parse_cryptoshield_json_client_hello(raw)
        if cs_parsed is not None:
            return cs_parsed
        return {
            "parsed": False,
            "is_tls_client_hello": False,
            "wire_format": "unknown",
            "classification": CLASS_UNKNOWN,
            "greeting_bytes": len(raw),
            "error": f"Not a TLS handshake record (first byte 0x{raw[0]:02x})",
        }

    # --- RFC 8446 Binary TLS Record Parsing ---
    if len(raw) < 5:
        return {
            "parsed": False,
            "is_tls_client_hello": False,
            "wire_format": "rfc8446_binary",
            "classification": CLASS_UNKNOWN,
            "greeting_bytes": len(raw),
            "error": "Truncated TLS record header (< 5 bytes)",
        }

    # Reassemble one or more consecutive 0x16 handshake records if fragmented at record layer
    handshake_buf = bytearray()
    offset = 0
    record_version = struct.unpack("!H", raw[1:3])[0]
    total_record_wire_bytes = 0
    while offset + 5 <= len(raw) and raw[offset] == TLS_CONTENT_TYPE_HANDSHAKE:
        rec_len = struct.unpack("!H", raw[offset + 3 : offset + 5])[0]
        rec_end = offset + 5 + rec_len
        if rec_end > len(raw):
            return {
                "parsed": False,
                "is_tls_client_hello": False,
                "wire_format": "rfc8446_binary",
                "classification": CLASS_UNKNOWN,
                "greeting_bytes": len(raw),
                "error": f"Truncated TLS record body (expected {rec_len}B, have {len(raw) - offset - 5}B)",
            }
        handshake_buf.extend(raw[offset + 5 : rec_end])
        total_record_wire_bytes += 5 + rec_len
        offset = rec_end
        # Stop once we have the full first handshake message
        if len(handshake_buf) >= 4:
            hs_len = (handshake_buf[1] << 16) | (handshake_buf[2] << 8) | handshake_buf[3]
            if len(handshake_buf) >= 4 + hs_len:
                break

    if len(handshake_buf) < 4:
        return {
            "parsed": False,
            "is_tls_client_hello": False,
            "wire_format": "rfc8446_binary",
            "classification": CLASS_UNKNOWN,
            "greeting_bytes": total_record_wire_bytes or len(raw),
            "error": "Truncated TLS handshake header (< 4 bytes)",
        }

    hs_type = handshake_buf[0]
    hs_len = (handshake_buf[1] << 16) | (handshake_buf[2] << 8) | handshake_buf[3]
    if hs_type != TLS_HANDSHAKE_CLIENT_HELLO:
        return {
            "parsed": False,
            "is_tls_client_hello": False,
            "wire_format": "rfc8446_binary",
            "classification": CLASS_UNKNOWN,
            "greeting_bytes": total_record_wire_bytes,
            "error": f"Not a ClientHello handshake message (msg_type=0x{hs_type:02x})",
        }

    if len(handshake_buf) < 4 + hs_len:
        return {
            "parsed": False,
            "is_tls_client_hello": False,
            "wire_format": "rfc8446_binary",
            "classification": CLASS_UNKNOWN,
            "greeting_bytes": total_record_wire_bytes,
            "error": f"Truncated ClientHello body (expected {hs_len}B, have {len(handshake_buf) - 4}B)",
        }

    body = bytes(handshake_buf[4 : 4 + hs_len])
    pos = 0

    # legacy_version (2) + random (32) + session_id_len (1)
    if len(body) < 35:
        return {
            "parsed": False,
            "is_tls_client_hello": False,
            "wire_format": "rfc8446_binary",
            "classification": CLASS_UNKNOWN,
            "greeting_bytes": total_record_wire_bytes,
            "error": "Truncated ClientHello fixed fields",
        }

    legacy_version = struct.unpack("!H", body[pos : pos + 2])[0]
    pos += 2 + 32  # skip legacy_version + 32-byte random

    session_id_len = body[pos]
    pos += 1
    if pos + session_id_len > len(body):
        return {
            "parsed": False,
            "is_tls_client_hello": False,
            "wire_format": "rfc8446_binary",
            "classification": CLASS_UNKNOWN,
            "greeting_bytes": total_record_wire_bytes,
            "error": "Truncated ClientHello session_id",
        }
    pos += session_id_len

    # cipher_suites
    if pos + 2 > len(body):
        return {
            "parsed": False,
            "is_tls_client_hello": False,
            "wire_format": "rfc8446_binary",
            "classification": CLASS_UNKNOWN,
            "greeting_bytes": total_record_wire_bytes,
            "error": "Truncated ClientHello cipher_suites length",
        }
    cs_len = struct.unpack("!H", body[pos : pos + 2])[0]
    pos += 2
    if pos + cs_len > len(body) or cs_len % 2 != 0:
        return {
            "parsed": False,
            "is_tls_client_hello": False,
            "wire_format": "rfc8446_binary",
            "classification": CLASS_UNKNOWN,
            "greeting_bytes": total_record_wire_bytes,
            "error": "Invalid ClientHello cipher_suites block",
        }
    cipher_suites: List[str] = []
    for i in range(0, cs_len, 2):
        cs_id = struct.unpack("!H", body[pos + i : pos + i + 2])[0]
        cipher_suites.append(CIPHER_SUITES.get(cs_id, f"0x{cs_id:04x}"))
    pos += cs_len

    # compression_methods
    if pos + 1 > len(body):
        return {
            "parsed": False,
            "is_tls_client_hello": False,
            "wire_format": "rfc8446_binary",
            "classification": CLASS_UNKNOWN,
            "greeting_bytes": total_record_wire_bytes,
            "error": "Truncated ClientHello compression_methods length",
        }
    comp_len = body[pos]
    pos += 1
    if pos + comp_len > len(body):
        return {
            "parsed": False,
            "is_tls_client_hello": False,
            "wire_format": "rfc8446_binary",
            "classification": CLASS_UNKNOWN,
            "greeting_bytes": total_record_wire_bytes,
            "error": "Truncated ClientHello compression_methods",
        }
    pos += comp_len

    # Extensions (optional per RFC, required in TLS 1.3)
    sni: Optional[str] = None
    supported_groups: List[str] = []
    supported_group_ids: List[int] = []
    supported_versions: List[str] = []
    key_share_entries: List[Dict[str, Any]] = []
    key_share_bytes = 0
    key_share_extension_bytes = 0
    extensions_present: List[int] = []

    if pos + 2 <= len(body):
        exts_len = struct.unpack("!H", body[pos : pos + 2])[0]
        pos += 2
        exts_end = min(pos + exts_len, len(body))

        while pos + 4 <= exts_end:
            ext_type, ext_len = struct.unpack("!HH", body[pos : pos + 4])
            pos += 4
            if pos + ext_len > exts_end:
                break
            ext_data = body[pos : pos + ext_len]
            pos += ext_len
            extensions_present.append(ext_type)

            if ext_type == EXT_SERVER_NAME and len(ext_data) >= 2:
                list_len = struct.unpack("!H", ext_data[:2])[0]
                epos = 2
                end = min(2 + list_len, len(ext_data))
                while epos + 3 <= end:
                    name_type = ext_data[epos]
                    name_len = struct.unpack("!H", ext_data[epos + 1 : epos + 3])[0]
                    epos += 3
                    if epos + name_len > end:
                        break
                    if name_type == 0x00 and sni is None:
                        sni = ext_data[epos : epos + name_len].decode("ascii", errors="replace")
                    epos += name_len

            elif ext_type == EXT_SUPPORTED_GROUPS and len(ext_data) >= 2:
                list_len = struct.unpack("!H", ext_data[:2])[0]
                end = min(2 + list_len, len(ext_data))
                for epos in range(2, end - 1, 2):
                    gid = struct.unpack("!H", ext_data[epos : epos + 2])[0]
                    supported_group_ids.append(gid)
                    supported_groups.append(NAMED_GROUPS.get(gid, f"0x{gid:04x}"))

            elif ext_type == EXT_SUPPORTED_VERSIONS and len(ext_data) >= 1:
                vlen = ext_data[0]
                end = min(1 + vlen, len(ext_data))
                for epos in range(1, end - 1, 2):
                    vid = struct.unpack("!H", ext_data[epos : epos + 2])[0]
                    supported_versions.append(TLS_VERSIONS.get(vid, f"0x{vid:04x}"))

            elif ext_type == EXT_KEY_SHARE and len(ext_data) >= 2:
                key_share_extension_bytes = len(ext_data)
                shares_len = struct.unpack("!H", ext_data[:2])[0]
                epos = 2
                end = min(2 + shares_len, len(ext_data))
                while epos + 4 <= end:
                    gid, klen = struct.unpack("!HH", ext_data[epos : epos + 4])
                    epos += 4
                    if epos + klen > end:
                        break
                    key_share_bytes += klen
                    key_share_entries.append(
                        {
                            "group_id": f"0x{gid:04x}",
                            "group_name": NAMED_GROUPS.get(gid, f"0x{gid:04x}"),
                            "key_exchange_bytes": klen,
                        }
                    )
                    epos += klen

    if supported_versions:
        tls_version = "TLS 1.3" if "TLS 1.3" in supported_versions else supported_versions[0]
    else:
        tls_version = TLS_VERSIONS.get(legacy_version, f"0x{legacy_version:04x}")

    ks_group_ids = {int(e["group_id"], 16) for e in key_share_entries}
    all_group_ids = set(supported_group_ids) | ks_group_ids
    hybrid_group_ids_found = sorted(all_group_ids & HYBRID_PQC_GROUP_IDS)
    hybrid_groups_found = [NAMED_GROUPS.get(gid, f"0x{gid:04x}") for gid in hybrid_group_ids_found]
    hybrid_pqc = bool(hybrid_group_ids_found)
    legacy_draft_pqc = 0x6399 in all_group_ids

    greeting_bytes = total_record_wire_bytes
    exceeds_tcp_mss = greeting_bytes > TCP_MSS_IPV4_BYTES
    exceeds_ethernet_mtu = greeting_bytes > ETHERNET_MTU_BYTES
    mtu_split_risk = exceeds_tcp_mss

    classification, recommendation, rec_reason = _classify_and_recommend(
        hybrid_pqc=hybrid_pqc,
        mtu_split_risk=mtu_split_risk,
        tls_version=tls_version,
        sni=sni,
        wire_format="rfc8446_binary",
    )

    return {
        "parsed": True,
        "is_tls_client_hello": True,
        "wire_format": "rfc8446_binary",
        "record_version": TLS_VERSIONS.get(record_version, f"0x{record_version:04x}"),
        "sni": sni,
        "tls_version": tls_version,
        "supported_versions": supported_versions or [tls_version],
        "cipher_suites": cipher_suites,
        "supported_groups": supported_groups,
        "supported_group_ids": [f"0x{gid:04x}" for gid in supported_group_ids],
        "hybrid_pqc": hybrid_pqc,
        "hybrid_groups": hybrid_groups_found,
        "legacy_draft_pqc": legacy_draft_pqc,
        "key_share_bytes": key_share_bytes,
        "key_share_extension_bytes": key_share_extension_bytes,
        "key_share_entries": key_share_entries,
        "greeting_bytes": greeting_bytes,
        "exceeds_tcp_mss": exceeds_tcp_mss,
        "exceeds_ethernet_mtu": exceeds_ethernet_mtu,
        "mtu_split_risk": mtu_split_risk,
        "classification": classification,
        "recommendation": recommendation,
        "recommendation_reason": rec_reason,
    }


def _pack_extension(ext_type: int, payload: bytes) -> bytes:
    return struct.pack("!HH", ext_type, len(payload)) + payload


def build_sample_tls_client_hello(
    sni: str,
    hybrid_pqc: bool = False,
    *,
    extra_padding_bytes: int = 0,
    legacy_tls12: bool = False,
    use_legacy_draft_group: bool = False,
) -> bytes:
    """Build a valid RFC 8446 binary TLS ClientHello record for testing and live demos.

    - `hybrid_pqc=False`: classical X25519 (0x001d) with 32-byte key_share.
    - `hybrid_pqc=True`: dual-method X25519MLKEM768 (0x11ec, or 0x6399 if `use_legacy_draft_group`)
      with realistic 1,216-byte key_share (1,184B ML-KEM-768 ek + 32B X25519 pk).
    - `extra_padding_bytes`: optional RFC 7685 padding extension (0x0015) to simulate
      large greetings that trigger MTU split risk (>1,460B / >1,500B).
    - `legacy_tls12`: omit `supported_versions` TLS 1.3 to emulate a legacy TLS 1.2 client.
    """
    extensions = bytearray()

    # 1. server_name (0x0000)
    if sni:
        host_bytes = sni.encode("ascii")
        sni_entry = struct.pack("!BH", 0x00, len(host_bytes)) + host_bytes
        sni_payload = struct.pack("!H", len(sni_entry)) + sni_entry
        extensions.extend(_pack_extension(EXT_SERVER_NAME, sni_payload))

    # 2. supported_versions (0x002b)
    if not legacy_tls12:
        versions = struct.pack("!HH", 0x0304, 0x0303)
        extensions.extend(_pack_extension(EXT_SUPPORTED_VERSIONS, bytes([len(versions)]) + versions))

    # 3. supported_groups (0x000a)
    if hybrid_pqc:
        pqc_gid = 0x6399 if use_legacy_draft_group else 0x11EC
        groups = [pqc_gid, 0x001D, 0x0017, 0x0018]
    else:
        groups = [0x001D, 0x0017, 0x0018]
    groups_body = b"".join(struct.pack("!H", g) for g in groups)
    extensions.extend(
        _pack_extension(EXT_SUPPORTED_GROUPS, struct.pack("!H", len(groups_body)) + groups_body)
    )

    # 4. signature_algorithms (0x000d)
    sig_algs = struct.pack("!HHH", 0x0403, 0x0804, 0x0807)  # ecdsa_secp256r1, rsa_pss_rsae, ed25519
    extensions.extend(
        _pack_extension(EXT_SIGNATURE_ALGORITHMS, struct.pack("!H", len(sig_algs)) + sig_algs)
    )

    # 5. key_share (0x0033)
    if not legacy_tls12:
        if hybrid_pqc:
            pqc_gid = 0x6399 if use_legacy_draft_group else 0x11EC
            # Realistic 1,216-byte X25519MLKEM768 key_share (1,184B ML-KEM-768 ek + 32B X25519 pk)
            ks_bytes = secrets.token_bytes(1216)
            entry = struct.pack("!HH", pqc_gid, len(ks_bytes)) + ks_bytes
        else:
            ks_bytes = secrets.token_bytes(32)
            entry = struct.pack("!HH", 0x001D, len(ks_bytes)) + ks_bytes
        extensions.extend(_pack_extension(EXT_KEY_SHARE, struct.pack("!H", len(entry)) + entry))

    # 6. Optional RFC 7685 padding (0x0015)
    if extra_padding_bytes > 0:
        extensions.extend(_pack_extension(EXT_PADDING, b"\x00" * extra_padding_bytes))

    # Build ClientHello body
    legacy_version = struct.pack("!H", 0x0303)
    client_random = secrets.token_bytes(32)
    session_id = secrets.token_bytes(32)
    if legacy_tls12:
        ciphers = struct.pack("!HH", 0xC02F, 0xC030)
    else:
        ciphers = struct.pack("!HHH", 0x1302, 0x1303, 0x1301)
    compression = b"\x01\x00"

    ch_body = (
        legacy_version
        + client_random
        + bytes([len(session_id)])
        + session_id
        + struct.pack("!H", len(ciphers))
        + ciphers
        + compression
        + struct.pack("!H", len(extensions))
        + bytes(extensions)
    )

    # Handshake header: type=0x01 + 3-byte big-endian length
    hs_len = len(ch_body)
    hs_header = bytes([TLS_HANDSHAKE_CLIENT_HELLO, (hs_len >> 16) & 0xFF, (hs_len >> 8) & 0xFF, hs_len & 0xFF])
    hs_msg = hs_header + ch_body

    # TLS Record header: content_type=0x16, legacy_record_version=0x0301, uint16 length
    rec_header = struct.pack("!BHH", TLS_CONTENT_TYPE_HANDSHAKE, 0x0301, len(hs_msg))
    return rec_header + hs_msg


class PassiveTrafficSniffer:
    """Non-intrusive transparent TCP tap that passively inspects TLS ClientHello greetings.

    Forwards every byte untouched between client and upstream while classifying
    each observed endpoint (`DUAL_METHOD_SAFE`, `CLASSICAL_ONLY_EXPOSED`, `MTU_SPLIT_RISK`)
    and generating automated remediation recommendations (`DEPLOY_ZERO_CODE_WRAPPER`,
    `AUTO_PATCH_CODE`, `NO_ACTION_NEEDED`).
    """

    def __init__(
        self,
        upstream_host: str,
        upstream_port: int,
        listen_host: str = "127.0.0.1",
        listen_port: int = 0,
        connect_timeout: float = 5.0,
    ) -> None:
        self.upstream_host = upstream_host
        self.upstream_port = upstream_port
        self.listen_host = listen_host
        self.listen_port = listen_port
        self.connect_timeout = connect_timeout

        self._server_sock: Optional[socket.socket] = None
        self._stop_event = threading.Event()
        self._accept_thread: Optional[threading.Thread] = None
        self._worker_threads: List[threading.Thread] = []
        self._lock = threading.Lock()
        self._observations: List[Dict[str, Any]] = []
        self._total_connections = 0

    @property
    def address(self) -> Tuple[str, int]:
        return (self.listen_host, self.listen_port)

    def start(self) -> Tuple[str, int]:
        """Bind listening socket and start accepting transparent proxy connections."""
        if self._server_sock is not None:
            return self.address

        self._stop_event.clear()
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((self.listen_host, self.listen_port))
        srv.listen(64)
        srv.settimeout(0.25)
        self.listen_host, self.listen_port = srv.getsockname()
        self._server_sock = srv

        self._accept_thread = threading.Thread(
            target=self._accept_loop,
            name=f"PassiveTrafficSniffer-{self.listen_port}",
            daemon=True,
        )
        self._accept_thread.start()
        return self.address

    def stop(self) -> None:
        """Stop accepting new connections and cleanly join active worker threads."""
        self._stop_event.set()
        srv = self._server_sock
        self._server_sock = None
        if srv is not None:
            try:
                srv.close()
            except OSError:
                pass

        if self._accept_thread is not None:
            self._accept_thread.join(timeout=2.0)
            self._accept_thread = None

        with self._lock:
            workers = list(self._worker_threads)
            self._worker_threads.clear()
        for t in workers:
            t.join(timeout=2.0)

    def __enter__(self) -> "PassiveTrafficSniffer":
        self.start()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.stop()

    def _accept_loop(self) -> None:
        assert self._server_sock is not None
        srv = self._server_sock
        while not self._stop_event.is_set():
            try:
                client_sock, client_addr = srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break

            with self._lock:
                self._total_connections += 1
                conn_id = self._total_connections

            t = threading.Thread(
                target=self._handle_connection,
                args=(client_sock, client_addr, conn_id),
                name=f"SnifferConn-{conn_id}",
                daemon=True,
            )
            with self._lock:
                self._worker_threads.append(t)
            t.start()

    @staticmethod
    def _expected_greeting_len(buf: bytes) -> Optional[int]:
        """Return expected total greeting length if determinable from header."""
        if not buf:
            return None
        if buf[0] == TLS_CONTENT_TYPE_HANDSHAKE and len(buf) >= 5:
            rec_len = struct.unpack("!H", buf[3:5])[0]
            return 5 + rec_len
        if len(buf) >= 5 and buf[4:5] == b"{":
            frame_len = struct.unpack("!I", buf[:4])[0]
            if 2 <= frame_len <= 65536:
                return 4 + frame_len
        return None

    def _record_observation(
        self,
        conn_id: int,
        client_addr: Tuple[str, int],
        raw_greeting: bytes,
    ) -> None:
        parsed = parse_tls_client_hello(raw_greeting)
        endpoint_key = parsed.get("sni") or f"{self.upstream_host}:{self.upstream_port}"
        obs = {
            "connection_id": conn_id,
            "timestamp": round(time.time(), 3),
            "client_addr": f"{client_addr[0]}:{client_addr[1]}",
            "upstream_addr": f"{self.upstream_host}:{self.upstream_port}",
            "endpoint": endpoint_key,
            **parsed,
        }
        with self._lock:
            self._observations.append(obs)

    def _handle_connection(
        self,
        client_sock: socket.socket,
        client_addr: Tuple[str, int],
        conn_id: int,
    ) -> None:
        upstream_sock: Optional[socket.socket] = None
        try:
            upstream_sock = socket.create_connection(
                (self.upstream_host, self.upstream_port),
                timeout=self.connect_timeout,
            )
            client_sock.settimeout(None)
            upstream_sock.settimeout(None)

            greeting_buf = bytearray()
            inspected = False

            def _c2s_pump() -> None:
                nonlocal inspected
                try:
                    while True:
                        chunk = client_sock.recv(65536)
                        if not chunk:
                            break
                        # Forward bytes untouched immediately (zero mutation)
                        upstream_sock.sendall(chunk)
                        if not inspected:
                            greeting_buf.extend(chunk)
                            expected = self._expected_greeting_len(bytes(greeting_buf))
                            if expected is None or len(greeting_buf) >= expected or len(greeting_buf) >= 32768:
                                self._record_observation(conn_id, client_addr, bytes(greeting_buf))
                                inspected = True
                except OSError:
                    pass
                finally:
                    if not inspected and greeting_buf:
                        self._record_observation(conn_id, client_addr, bytes(greeting_buf))
                        inspected = True
                    try:
                        upstream_sock.shutdown(socket.SHUT_WR)
                    except OSError:
                        pass

            def _s2c_pump() -> None:
                try:
                    while True:
                        chunk = upstream_sock.recv(65536)
                        if not chunk:
                            break
                        client_sock.sendall(chunk)
                except OSError:
                    pass
                finally:
                    try:
                        client_sock.shutdown(socket.SHUT_WR)
                    except OSError:
                        pass

            t_c2s = threading.Thread(target=_c2s_pump, daemon=True)
            t_s2c = threading.Thread(target=_s2c_pump, daemon=True)
            t_c2s.start()
            t_s2c.start()
            t_c2s.join()
            t_s2c.join()
        except OSError:
            pass
        finally:
            try:
                client_sock.close()
            except OSError:
                pass
            if upstream_sock is not None:
                try:
                    upstream_sock.close()
                except OSError:
                    pass

    def summary(self) -> Dict[str, Any]:
        """Return aggregated passive traffic telemetry, endpoint classifications, and recommendations."""
        with self._lock:
            observations = list(self._observations)
            total_conns = self._total_connections

        counts = {
            CLASS_DUAL_METHOD_SAFE: 0,
            CLASS_CLASSICAL_ONLY_EXPOSED: 0,
            CLASS_MTU_SPLIT_RISK: 0,
            CLASS_UNKNOWN: 0,
        }
        rec_counts = {
            REC_NO_ACTION_NEEDED: 0,
            REC_AUTO_PATCH_CODE: 0,
            REC_DEPLOY_ZERO_CODE_WRAPPER: 0,
        }
        endpoints_map: Dict[str, Dict[str, Any]] = {}

        for obs in observations:
            cls = obs.get("classification", CLASS_UNKNOWN)
            counts[cls] = counts.get(cls, 0) + 1

            rec = obs.get("recommendation")
            if rec in rec_counts:
                rec_counts[rec] += 1

            ep_key = obs["endpoint"]
            existing = endpoints_map.get(ep_key)
            if existing is None:
                endpoints_map[ep_key] = {
                    "endpoint": ep_key,
                    "sni": obs.get("sni"),
                    "wire_format": obs.get("wire_format"),
                    "tls_version": obs.get("tls_version"),
                    "classification": cls,
                    "recommendation": rec,
                    "recommendation_reason": obs.get("recommendation_reason"),
                    "hybrid_pqc": bool(obs.get("hybrid_pqc", False)),
                    "mtu_split_risk": bool(obs.get("mtu_split_risk", False)),
                    "supported_groups": obs.get("supported_groups", []),
                    "key_share_bytes": obs.get("key_share_bytes", 0),
                    "greeting_bytes": obs.get("greeting_bytes", 0),
                    "observations_count": 1,
                    "last_seen": obs["timestamp"],
                }
            else:
                existing["observations_count"] += 1
                existing["last_seen"] = obs["timestamp"]
                # Preserve worst-case risk if mixed traffic hits same endpoint
                if cls == CLASS_CLASSICAL_ONLY_EXPOSED or (
                    cls == CLASS_MTU_SPLIT_RISK and existing["classification"] == CLASS_DUAL_METHOD_SAFE
                ):
                    existing["classification"] = cls
                    existing["recommendation"] = rec
                    existing["recommendation_reason"] = obs.get("recommendation_reason")
                    existing["hybrid_pqc"] = bool(obs.get("hybrid_pqc", False))
                    existing["mtu_split_risk"] = bool(obs.get("mtu_split_risk", False))

        inspected_handshakes = sum(1 for o in observations if o.get("is_tls_client_hello"))
        return {
            "listen_address": f"{self.listen_host}:{self.listen_port}",
            "upstream_address": f"{self.upstream_host}:{self.upstream_port}",
            "total_connections": total_conns,
            "inspected_handshakes": inspected_handshakes,
            "counts": counts,
            "recommendation_counts": rec_counts,
            "endpoints": list(endpoints_map.values()),
            "observations": observations,
        }
