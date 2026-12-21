"""Pure-Python RFC 7748 X25519 Elliptic Curve Diffie-Hellman."""

from __future__ import annotations

import secrets
from typing import Tuple

P = (1 << 255) - 19
A24 = 121665
BASEPOINT = bytes([9] + [0] * 31)


def _clamp_scalar(k: bytes) -> int:
    if len(k) != 32:
        raise ValueError("X25519 scalar must be 32 bytes")
    ba = bytearray(k)
    ba[0] &= 248
    ba[31] &= 127
    ba[31] |= 64
    return int.from_bytes(ba, "little")


def _decode_u(u: bytes) -> int:
    if len(u) != 32:
        raise ValueError("X25519 u-coordinate must be 32 bytes")
    ba = bytearray(u)
    ba[31] &= 127
    return int.from_bytes(ba, "little") % P


def _cswap(swap: int, x2: int, x3: int) -> Tuple[int, int]:
    dummy = -swap & (x2 ^ x3)
    return x2 ^ dummy, x3 ^ dummy


def x25519(scalar: bytes, u_coord: bytes) -> bytes:
    """Compute X25519(scalar, u_coord) per RFC 7748 Section 5."""
    k = _clamp_scalar(scalar)
    x_1 = _decode_u(u_coord)
    x_2 = 1
    z_2 = 0
    x_3 = x_1
    z_3 = 1
    swap = 0

    for t in range(254, -1, -1):
        k_t = (k >> t) & 1
        swap ^= k_t
        x_2, x_3 = _cswap(swap, x_2, x_3)
        z_2, z_3 = _cswap(swap, z_2, z_3)
        swap = k_t

        a = (x_2 + z_2) % P
        aa = (a * a) % P
        b = (x_2 - z_2) % P
        bb = (b * b) % P
        e = (aa - bb) % P
        c = (x_3 + z_3) % P
        d = (x_3 - z_3) % P
        da = (d * a) % P
        cb = (c * b) % P

        x_3 = pow(da + cb, 2, P)
        z_3 = (x_1 * pow(da - cb, 2, P)) % P
        x_2 = (aa * bb) % P
        z_2 = (e * (aa + A24 * e)) % P

    x_2, x_3 = _cswap(swap, x_2, x_3)
    z_2, z_3 = _cswap(swap, z_2, z_3)

    res = (x_2 * pow(z_2, P - 2, P)) % P
    return res.to_bytes(32, "little")


def generate_keypair() -> Tuple[bytes, bytes]:
    """Generate an X25519 (private_key, public_key) 32-byte keypair."""
    sk = secrets.token_bytes(32)
    pk = x25519(sk, BASEPOINT)
    return sk, pk


def derive_shared_secret(private_key: bytes, peer_public_key: bytes) -> bytes:
    """Derive 32-byte X25519 shared secret, rejecting all-zero low-order points."""
    ss = x25519(private_key, peer_public_key)
    if ss == b"\x00" * 32:
        raise ValueError("Invalid X25519 shared secret (all-zero low-order point)")
    return ss
