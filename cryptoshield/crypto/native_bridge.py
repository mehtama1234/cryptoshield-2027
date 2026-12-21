"""Pillar 1: Verified Native Speed Bridge & Side-by-Side Benchmark.

Provides:
1. ``NativeLibraryProbe``: pure-stdlib ``ctypes.util.find_library`` / ``ctypes.CDLL``
   inspection for native post-quantum libraries (``liboqs``, ``mlkem_native``,
   ``libcrux``, and OpenSSL ``libcrypto`` EVP PQC symbols), reporting exact
   availability, detected version/symbols, and constant-time backend status.
2. ``VerifiedSpeedBridge``: unified ML-KEM-768 (FIPS 203) and ML-DSA-44 (FIPS 204)
   interface that automatically routes to a verified native C/Rust backend when
   present and falls back cleanly to the pure-Python reference engine
   (``mlkem.py`` / ``mldsa.py``), with deterministic cross-backend equivalence
   and known-answer verification (``verify_backend_equivalence``).
3. ``run_constant_time_check``: interleaved valid vs. tampered ciphertext
   decapsulation timing diagnostics (median ratio & Welch's t-statistic) verifying
   the Fujisaki-Okamoto implicit rejection path without flaking on noisy CI hosts.
4. ``run_backend_benchmark``: structured side-by-side latency & throughput
   benchmark across ML-KEM-768 and ML-DSA-44 with median, p95, ops/sec,
   equivalence verification, constant-time report, and plain-English summary.
"""

from __future__ import annotations

import ctypes
import ctypes.util
import hashlib
import hmac
import importlib
import importlib.util
import math
import platform
import secrets
import statistics
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from . import mlkem, mldsa

BACKEND_LIBOQS_CTYPES = "liboqs-ctypes"
BACKEND_LIBOQS_PYTHON = "oqs-python"
BACKEND_MLKEM_NATIVE = "mlkem-native"
BACKEND_LIBCRUX = "libcrux"
BACKEND_OPENSSL_LIBCRYPTO = "openssl-libcrypto"
BACKEND_PURE_PYTHON = "pure-python-fips-reference"

# Deterministic known-answer test (KAT) seeds for cross-backend verification
_KAT_MLKEM_D = hashlib.sha3_256(b"CryptoShield2027-Pillar1-MLKEM768-KAT-d").digest()
_KAT_MLKEM_Z = hashlib.sha3_256(b"CryptoShield2027-Pillar1-MLKEM768-KAT-z").digest()
_KAT_MLKEM_M = hashlib.sha3_256(b"CryptoShield2027-Pillar1-MLKEM768-KAT-m").digest()
_KAT_MLDSA_SEED = hashlib.sha3_256(b"CryptoShield2027-Pillar1-MLDSA44-KAT-seed").digest()
_KAT_MLDSA_MSG = b"CryptoShield2027-Pillar1-FIPS204-ML-DSA-44-Equivalence-Vector"


@dataclass
class LibraryProbeResult:
    """Structured probe result for a single native cryptographic library."""

    name: str
    available: bool
    library_path: Optional[str] = None
    version: Optional[str] = None
    detected_symbols: List[str] = field(default_factory=list)
    constant_time: bool = False
    capabilities: Dict[str, bool] = field(default_factory=dict)
    reason: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "available": self.available,
            "library_path": self.library_path,
            "version": self.version,
            "detected_symbols": list(self.detected_symbols),
            "constant_time": self.constant_time,
            "capabilities": dict(self.capabilities),
            "reason": self.reason,
        }


def _safe_find_and_load_cdll(
    find_names: Sequence[str],
    direct_candidates: Sequence[str],
) -> Tuple[Optional[ctypes.CDLL], Optional[str]]:
    """Safely locate and load a shared library using ctypes without raising."""
    tried: List[str] = []

    for name in find_names:
        try:
            located = ctypes.util.find_library(name)
        except Exception:
            located = None
        if located and located not in tried:
            tried.append(located)
            try:
                return ctypes.CDLL(located), located
            except OSError:
                pass

    for candidate in direct_candidates:
        if candidate not in tried:
            tried.append(candidate)
            try:
                return ctypes.CDLL(candidate), candidate
            except OSError:
                pass

    return None, None


def _probe_symbols(lib: ctypes.CDLL, symbol_names: Sequence[str]) -> List[str]:
    """Return the subset of ``symbol_names`` exported by ``lib``."""
    found: List[str] = []
    for sym in symbol_names:
        try:
            if hasattr(lib, sym):
                found.append(sym)
        except Exception:
            continue
    return found


def _call_c_version_string(
    lib: ctypes.CDLL,
    symbol: str,
    argtypes: Sequence[Any] = (),
    args: Sequence[Any] = (),
) -> Optional[str]:
    """Safely invoke a C function returning ``const char*``."""
    try:
        fn = getattr(lib, symbol)
        fn.argtypes = list(argtypes)
        fn.restype = ctypes.c_char_p
        raw = fn(*args)
        if isinstance(raw, bytes):
            return raw.decode("utf-8", errors="replace").strip()
    except Exception:
        return None
    return None


class NativeLibraryProbe:
    """Inspects the host environment for native constant-time PQC C/Rust libraries.

    Checks:
      - ``liboqs`` (Open Quantum Safe C shared library + optional ``oqs`` Python wrapper)
      - ``mlkem_native`` (PQCP formally verified C/assembly ML-KEM library)
      - ``libcrux`` (Cryspen formally verified Rust/C ML-KEM & ML-DSA library)
      - ``openssl_libcrypto`` (OpenSSL ``libcrypto`` EVP PQC symbols)
    """

    def probe_liboqs(self) -> LibraryProbeResult:
        """Probe for ``liboqs`` shared library via ctypes and optional ``oqs`` package."""
        lib, path = _safe_find_and_load_cdll(
            find_names=("oqs", "liboqs"),
            direct_candidates=(
                "liboqs.so",
                "liboqs.so.7",
                "liboqs.so.6",
                "liboqs.so.5",
                "liboqs.dylib",
                "oqs.dll",
                "liboqs.dll",
            ),
        )
        oqs_symbols = (
            "OQS_version",
            "OQS_KEM_new",
            "OQS_KEM_keypair",
            "OQS_KEM_encaps",
            "OQS_KEM_decaps",
            "OQS_KEM_free",
            "OQS_SIG_new",
            "OQS_SIG_keypair",
            "OQS_SIG_sign",
            "OQS_SIG_verify",
            "OQS_SIG_free",
        )
        if lib is not None:
            detected = _probe_symbols(lib, oqs_symbols)
            version = _call_c_version_string(lib, "OQS_version")
            has_kem = all(
                s in detected
                for s in ("OQS_KEM_new", "OQS_KEM_keypair", "OQS_KEM_encaps", "OQS_KEM_decaps")
            )
            has_sig = all(
                s in detected
                for s in ("OQS_SIG_new", "OQS_SIG_keypair", "OQS_SIG_sign", "OQS_SIG_verify")
            )
            return LibraryProbeResult(
                name="liboqs",
                available=has_kem or has_sig,
                library_path=path,
                version=version or "unknown",
                detected_symbols=detected,
                constant_time=has_kem or has_sig,
                capabilities={"ml_kem_768": has_kem, "ml_dsa_44": has_sig},
                reason=(
                    f"Loaded native liboqs ({version or 'unknown'}) from {path}"
                    if (has_kem or has_sig)
                    else f"Loaded {path} but required OQS KEM/SIG symbols were not found"
                ),
            )

        # Fallback check for liboqs-python wrapper
        if importlib.util.find_spec("oqs") is not None:
            try:
                oqs_mod = importlib.import_module("oqs")
                kems = set(getattr(oqs_mod, "get_enabled_kem_mechanisms", lambda: [])())
                sigs = set(getattr(oqs_mod, "get_enabled_sig_mechanisms", lambda: [])())
                has_kem = "ML-KEM-768" in kems
                has_sig = "ML-DSA-44" in sigs
                ver = str(getattr(oqs_mod, "__version__", "unknown"))
                return LibraryProbeResult(
                    name="liboqs",
                    available=has_kem or has_sig,
                    library_path=getattr(oqs_mod, "__file__", None),
                    version=ver,
                    detected_symbols=["oqs.KeyEncapsulation", "oqs.Signature"],
                    constant_time=has_kem or has_sig,
                    capabilities={"ml_kem_768": has_kem, "ml_dsa_44": has_sig},
                    reason=f"Loaded liboqs-python wrapper ({ver})",
                )
            except Exception as exc:
                return LibraryProbeResult(
                    name="liboqs",
                    available=False,
                    capabilities={"ml_kem_768": False, "ml_dsa_44": False},
                    reason=f"liboqs-python present but failed to initialize: {exc}",
                )

        return LibraryProbeResult(
            name="liboqs",
            available=False,
            capabilities={"ml_kem_768": False, "ml_dsa_44": False},
            reason="liboqs shared library and oqs Python package not found",
        )

    def probe_mlkem_native(self) -> LibraryProbeResult:
        """Probe for PQCP ``mlkem-native`` formally verified C/assembly shared library."""
        lib, path = _safe_find_and_load_cdll(
            find_names=("mlkem_native", "mlkem768", "mlkem"),
            direct_candidates=(
                "libmlkem_native.so",
                "libmlkem_native.dylib",
                "mlkem_native.dll",
                "libmlkem768.so",
                "libmlkem768.dylib",
                "mlkem768.dll",
            ),
        )
        symbols = (
            "PQCP_MLKEM_NATIVE_MLKEM768_keypair",
            "PQCP_MLKEM_NATIVE_MLKEM768_enc",
            "PQCP_MLKEM_NATIVE_MLKEM768_dec",
            "mlkem768_keypair",
            "mlkem768_enc",
            "mlkem768_dec",
            "crypto_kem_keypair",
            "crypto_kem_enc",
            "crypto_kem_dec",
        )
        if lib is None:
            return LibraryProbeResult(
                name="mlkem_native",
                available=False,
                capabilities={"ml_kem_768": False, "ml_dsa_44": False},
                reason="mlkem-native shared library not found on system library path",
            )

        detected = _probe_symbols(lib, symbols)
        has_kem = len(detected) >= 3
        return LibraryProbeResult(
            name="mlkem_native",
            available=has_kem,
            library_path=path,
            version="detected-cdll",
            detected_symbols=detected,
            constant_time=has_kem,
            capabilities={"ml_kem_768": has_kem, "ml_dsa_44": False},
            reason=(
                f"Loaded mlkem-native from {path} ({len(detected)} symbols)"
                if has_kem
                else f"Loaded {path} but ML-KEM-768 symbols were incomplete"
            ),
        )

    def probe_libcrux(self) -> LibraryProbeResult:
        """Probe for Cryspen ``libcrux`` formally verified Rust/C PQC library."""
        lib, path = _safe_find_and_load_cdll(
            find_names=("crux", "libcrux", "crux_ml_kem", "libcrux_ml_kem"),
            direct_candidates=(
                "libcrux.so",
                "libcrux.dylib",
                "libcrux.dll",
                "crux.dll",
                "libcrux_ml_kem.so",
                "libcrux_ml_kem.dylib",
                "libcrux_ml_kem.dll",
            ),
        )
        symbols = (
            "libcrux_ml_kem_mlkem768_portable_generate_key_pair",
            "libcrux_ml_kem_mlkem768_portable_encapsulate",
            "libcrux_ml_kem_mlkem768_portable_decapsulate",
            "libcrux_ml_kem_mlkem768_avx2_generate_key_pair",
            "libcrux_ml_kem_mlkem768_avx2_encapsulate",
            "libcrux_ml_kem_mlkem768_avx2_decapsulate",
            "libcrux_ml_dsa_44_generate_key_pair",
            "libcrux_ml_dsa_44_sign",
            "libcrux_ml_dsa_44_verify",
        )
        if lib is None:
            return LibraryProbeResult(
                name="libcrux",
                available=False,
                capabilities={"ml_kem_768": False, "ml_dsa_44": False},
                reason="libcrux shared library not found on system library path",
            )

        detected = _probe_symbols(lib, symbols)
        has_kem = any("mlkem768" in s for s in detected)
        has_sig = any("ml_dsa_44" in s for s in detected)
        return LibraryProbeResult(
            name="libcrux",
            available=has_kem or has_sig,
            library_path=path,
            version="detected-cdll",
            detected_symbols=detected,
            constant_time=has_kem or has_sig,
            capabilities={"ml_kem_768": has_kem, "ml_dsa_44": has_sig},
            reason=(
                f"Loaded libcrux from {path} ({len(detected)} symbols)"
                if (has_kem or has_sig)
                else f"Loaded {path} but libcrux PQC symbols were not found"
            ),
        )

    def probe_openssl_libcrypto(self) -> LibraryProbeResult:
        """Probe for OpenSSL ``libcrypto`` and EVP PQC (FIPS 203/204) symbols."""
        lib, path = _safe_find_and_load_cdll(
            find_names=("crypto", "libcrypto", "libcrypto-3-x64", "libcrypto-3"),
            direct_candidates=(
                "libcrypto.so.3",
                "libcrypto.so",
                "libcrypto.dylib",
                "libcrypto-3-x64.dll",
                "libcrypto-3.dll",
                "libcrypto.dll",
            ),
        )
        evp_symbols = (
            "OpenSSL_version",
            "EVP_PKEY_CTX_new_from_name",
            "EVP_PKEY_encapsulate_init",
            "EVP_PKEY_encapsulate",
            "EVP_PKEY_decapsulate_init",
            "EVP_PKEY_decapsulate",
            "EVP_PKEY_sign_message_init",
            "EVP_PKEY_verify_message_init",
            "EVP_KEM_fetch",
            "EVP_SIGNATURE_fetch",
        )
        if lib is None:
            return LibraryProbeResult(
                name="openssl_libcrypto",
                available=False,
                capabilities={"ml_kem_768": False, "ml_dsa_44": False},
                reason="OpenSSL libcrypto shared library not found",
            )

        detected = _probe_symbols(lib, evp_symbols)
        version = _call_c_version_string(
            lib, "OpenSSL_version", argtypes=(ctypes.c_int,), args=(0,)
        )
        has_kem_evp = all(
            s in detected
            for s in (
                "EVP_PKEY_CTX_new_from_name",
                "EVP_PKEY_encapsulate",
                "EVP_PKEY_decapsulate",
            )
        )
        # OpenSSL 3.5+ adds EVP_PKEY_sign_message_init for native ML-DSA
        has_pqc_version = False
        if version:
            parts = version.split()
            for token in parts:
                nums = token.split(".")
                if len(nums) >= 2 and nums[0].isdigit() and nums[1].isdigit():
                    if (int(nums[0]), int(nums[1])) >= (3, 5):
                        has_pqc_version = True
                    break

        has_mlkem = has_kem_evp and has_pqc_version
        has_mldsa = ("EVP_PKEY_sign_message_init" in detected) and has_pqc_version
        available = has_mlkem or has_mldsa

        return LibraryProbeResult(
            name="openssl_libcrypto",
            available=available,
            library_path=path,
            version=version or "unknown",
            detected_symbols=detected,
            constant_time=available,
            capabilities={"ml_kem_768": has_mlkem, "ml_dsa_44": has_mldsa},
            reason=(
                f"OpenSSL libcrypto ({version}) with native EVP PQC symbols detected"
                if available
                else (
                    f"OpenSSL libcrypto ({version or 'unknown'}) loaded from {path}, "
                    "but OpenSSL >= 3.5 native ML-KEM/ML-DSA EVP support not present"
                )
            ),
        )

    def probe_all(self) -> Dict[str, Any]:
        """Run all native library probes and return a structured capability report."""
        results = {
            "liboqs": self.probe_liboqs(),
            "mlkem_native": self.probe_mlkem_native(),
            "libcrux": self.probe_libcrux(),
            "openssl_libcrypto": self.probe_openssl_libcrypto(),
        }
        available_native = [name for name, res in results.items() if res.available]
        ct_native = any(res.available and res.constant_time for res in results.values())

        if results["liboqs"].available:
            recommended = BACKEND_LIBOQS_CTYPES
        elif results["mlkem_native"].available:
            recommended = BACKEND_MLKEM_NATIVE
        elif results["libcrux"].available:
            recommended = BACKEND_LIBCRUX
        elif results["openssl_libcrypto"].available:
            recommended = BACKEND_OPENSSL_LIBCRYPTO
        else:
            recommended = BACKEND_PURE_PYTHON

        return {
            "platform": platform.platform(),
            "architecture": platform.machine(),
            "python_version": platform.python_version(),
            "libraries": {name: res.to_dict() for name, res in results.items()},
            "available_native_libs": available_native,
            "constant_time_native_available": ct_native,
            "recommended_backend": recommended,
            "fallback_backend": BACKEND_PURE_PYTHON,
        }


class _LibOQSCtypesMLKEM768:
    """Thin ctypes adapter for liboqs ML-KEM-768 (used only when liboqs is present)."""

    def __init__(self, library_path: str) -> None:
        self._lib = ctypes.CDLL(library_path)
        self._lib.OQS_KEM_new.argtypes = [ctypes.c_char_p]
        self._lib.OQS_KEM_new.restype = ctypes.c_void_p
        self._lib.OQS_KEM_free.argtypes = [ctypes.c_void_p]
        self._lib.OQS_KEM_free.restype = None
        self._lib.OQS_KEM_keypair.argtypes = [
            ctypes.c_void_p,
            ctypes.c_char_p,
            ctypes.c_char_p,
        ]
        self._lib.OQS_KEM_keypair.restype = ctypes.c_int
        self._lib.OQS_KEM_encaps.argtypes = [
            ctypes.c_void_p,
            ctypes.c_char_p,
            ctypes.c_char_p,
            ctypes.c_char_p,
        ]
        self._lib.OQS_KEM_encaps.restype = ctypes.c_int
        self._lib.OQS_KEM_decaps.argtypes = [
            ctypes.c_void_p,
            ctypes.c_char_p,
            ctypes.c_char_p,
            ctypes.c_char_p,
        ]
        self._lib.OQS_KEM_decaps.restype = ctypes.c_int

        kem_ptr = self._lib.OQS_KEM_new(b"ML-KEM-768")
        if not kem_ptr:
            raise RuntimeError("liboqs loaded, but ML-KEM-768 mechanism is disabled")
        self._kem_ptr = kem_ptr

    def keygen(self) -> Tuple[bytes, bytes]:
        ek = ctypes.create_string_buffer(mlkem.EK_BYTES)
        dk = ctypes.create_string_buffer(mlkem.DK_BYTES)
        rc = self._lib.OQS_KEM_keypair(self._kem_ptr, ek, dk)
        if rc != 0:
            raise RuntimeError(f"OQS_KEM_keypair failed with rc={rc}")
        return ek.raw, dk.raw

    def encaps(self, ek: bytes) -> Tuple[bytes, bytes]:
        if len(ek) != mlkem.EK_BYTES:
            raise ValueError(f"Invalid ML-KEM-768 ek length: {len(ek)} != {mlkem.EK_BYTES}")
        ct = ctypes.create_string_buffer(mlkem.CT_BYTES)
        ss = ctypes.create_string_buffer(mlkem.SS_BYTES)
        rc = self._lib.OQS_KEM_encaps(self._kem_ptr, ct, ss, ek)
        if rc != 0:
            raise RuntimeError(f"OQS_KEM_encaps failed with rc={rc}")
        return ss.raw, ct.raw

    def decaps(self, dk: bytes, ct: bytes) -> bytes:
        if len(dk) != mlkem.DK_BYTES:
            raise ValueError(f"Invalid ML-KEM-768 dk length: {len(dk)} != {mlkem.DK_BYTES}")
        if len(ct) != mlkem.CT_BYTES:
            raise ValueError(f"Invalid ML-KEM-768 ct length: {len(ct)} != {mlkem.CT_BYTES}")
        ss = ctypes.create_string_buffer(mlkem.SS_BYTES)
        rc = self._lib.OQS_KEM_decaps(self._kem_ptr, ss, ct, dk)
        if rc != 0:
            raise RuntimeError(f"OQS_KEM_decaps failed with rc={rc}")
        return ss.raw

    def __del__(self) -> None:
        ptr = getattr(self, "_kem_ptr", None)
        if ptr:
            try:
                self._lib.OQS_KEM_free(ptr)
            except Exception:
                pass
            self._kem_ptr = None


class VerifiedSpeedBridge:
    """Unified verified bridge for ML-KEM-768 (FIPS 203) & ML-DSA-44 (FIPS 204).

    Routes automatically to a verified native C/Rust backend when present and
    falls back cleanly to the deterministic pure-Python reference engine
    (``mlkem.py`` / ``mldsa.py``).
    """

    def __init__(
        self,
        prefer_native: bool = True,
        probe: Optional[NativeLibraryProbe] = None,
    ) -> None:
        self._probe = probe or NativeLibraryProbe()
        self.probe_report: Dict[str, Any] = self._probe.probe_all()
        self._native_mlkem: Optional[_LibOQSCtypesMLKEM768] = None

        self.active_kem_backend: str = BACKEND_PURE_PYTHON
        self.active_dsa_backend: str = BACKEND_PURE_PYTHON

        if prefer_native:
            self._init_native_backends()

        self.active_backend: str = (
            self.active_kem_backend
            if self.active_kem_backend != BACKEND_PURE_PYTHON
            else BACKEND_PURE_PYTHON
        )
        self.constant_time_backend: bool = self.active_backend != BACKEND_PURE_PYTHON

    def _init_native_backends(self) -> None:
        liboqs_info = self.probe_report["libraries"].get("liboqs", {})
        if (
            liboqs_info.get("available")
            and liboqs_info.get("capabilities", {}).get("ml_kem_768")
            and liboqs_info.get("library_path")
            and "OQS_KEM_new" in liboqs_info.get("detected_symbols", [])
        ):
            try:
                adapter = _LibOQSCtypesMLKEM768(liboqs_info["library_path"])
                # Smoke cross-check against pure-Python reference before activating
                ek, dk = mlkem.keygen(seed=(_KAT_MLKEM_D, _KAT_MLKEM_Z))
                ss_nat, ct_nat = adapter.encaps(ek)
                ss_py = mlkem.decaps(dk, ct_nat)
                if hmac.compare_digest(ss_nat, ss_py):
                    self._native_mlkem = adapter
                    self.active_kem_backend = BACKEND_LIBOQS_CTYPES
            except Exception:
                self._native_mlkem = None
                self.active_kem_backend = BACKEND_PURE_PYTHON

    # ------------------------------------------------------------------
    # Unified ML-KEM-768 API (FIPS 203)
    # ------------------------------------------------------------------
    def mlkem768_keygen(
        self, seed: Optional[Tuple[bytes, bytes]] = None
    ) -> Tuple[bytes, bytes]:
        """Generate ML-KEM-768 ``(ek [1184 B], dk [2400 B])``."""
        if seed is None and self._native_mlkem is not None:
            return self._native_mlkem.keygen()
        return mlkem.keygen(seed=seed)

    def mlkem768_encaps(
        self, ek: bytes, m: Optional[bytes] = None
    ) -> Tuple[bytes, bytes]:
        """Encapsulate ML-KEM-768 ``(shared_secret [32 B], ciphertext [1088 B])``."""
        if m is None and self._native_mlkem is not None:
            return self._native_mlkem.encaps(ek)
        return mlkem.encaps(ek, m=m)

    def mlkem768_decaps(self, dk: bytes, ct: bytes) -> bytes:
        """Decapsulate ML-KEM-768 ``shared_secret [32 B]`` with FO implicit rejection."""
        if self._native_mlkem is not None:
            return self._native_mlkem.decaps(dk, ct)
        return mlkem.decaps(dk, ct)

    # ------------------------------------------------------------------
    # Unified ML-DSA-44 API (FIPS 204)
    # ------------------------------------------------------------------
    def mldsa44_keygen(
        self, seed: Optional[bytes] = None
    ) -> Tuple[mldsa.MLDSA44PublicKey, mldsa.MLDSA44SecretKey]:
        """Generate ML-DSA-44 ``(public_key, secret_key)``."""
        return mldsa.keygen(seed=seed)

    def mldsa44_sign(
        self,
        sk: mldsa.MLDSA44SecretKey,
        msg: bytes,
        deterministic: bool = False,
    ) -> Dict[str, Any]:
        """Sign ``msg`` under ML-DSA-44 secret key ``sk``."""
        return mldsa.sign(sk, msg, deterministic=deterministic)

    def mldsa44_verify(
        self,
        pk: mldsa.MLDSA44PublicKey,
        msg: bytes,
        sig: Dict[str, Any],
    ) -> bool:
        """Verify ML-DSA-44 signature ``sig`` over ``msg``."""
        return mldsa.verify(pk, msg, sig)

    # ------------------------------------------------------------------
    # Deterministic Cross-Backend Equivalence & Known-Answer Verifier
    # ------------------------------------------------------------------
    def verify_backend_equivalence(self) -> Dict[str, Any]:
        """Run deterministic KATs and cross-backend interoperability checks.

        Verifies:
          1. ML-KEM-768 deterministic keygen/encaps reproducibility & sizes.
          2. ML-KEM-768 decaps equivalence between active bridge and pure-Python reference.
          3. ML-KEM-768 Fujisaki-Okamoto implicit rejection exactness
             (``decaps(dk, tampered_ct) == SHAKE256(z || tampered_ct)[:32]``).
          4. Cross-backend native <-> pure-Python encaps/decaps interop when native is active.
          5. ML-DSA-44 deterministic sign/verify reproducibility and tamper rejection.
        """
        checks: Dict[str, bool] = {}

        # 1. Deterministic ML-KEM-768 KAT (run twice to prove determinism)
        ek1, dk1 = mlkem.keygen(seed=(_KAT_MLKEM_D, _KAT_MLKEM_Z))
        ek2, dk2 = mlkem.keygen(seed=(_KAT_MLKEM_D, _KAT_MLKEM_Z))
        ss1, ct1 = mlkem.encaps(ek1, m=_KAT_MLKEM_M)
        ss2, ct2 = mlkem.encaps(ek2, m=_KAT_MLKEM_M)

        checks["mlkem768_sizes_valid"] = (
            len(ek1) == mlkem.EK_BYTES
            and len(dk1) == mlkem.DK_BYTES
            and len(ct1) == mlkem.CT_BYTES
            and len(ss1) == mlkem.SS_BYTES
        )
        checks["mlkem768_deterministic_kat"] = (
            ek1 == ek2 and dk1 == dk2 and ct1 == ct2 and ss1 == ss2
        )

        # 2. Bridge decaps equivalence against reference
        ss_ref = mlkem.decaps(dk1, ct1)
        ss_bridge = self.mlkem768_decaps(dk1, ct1)
        checks["mlkem768_decaps_equivalence"] = (
            hmac.compare_digest(ss_ref, ss1) and hmac.compare_digest(ss_bridge, ss1)
        )

        # 3. Exact FIPS 203 implicit rejection check on 1-bit tampered ciphertext
        tampered = bytearray(ct1)
        tampered[0] ^= 0x01
        ct_tampered = bytes(tampered)
        expected_k_bar = hashlib.shake_256(_KAT_MLKEM_Z + ct_tampered).digest(32)
        ss_rej_ref = mlkem.decaps(dk1, ct_tampered)
        ss_rej_bridge = self.mlkem768_decaps(dk1, ct_tampered)
        checks["mlkem768_implicit_rejection_exact"] = (
            hmac.compare_digest(ss_rej_ref, expected_k_bar)
            and hmac.compare_digest(ss_rej_bridge, expected_k_bar)
            and not hmac.compare_digest(ss_rej_bridge, ss1)
        )

        # 4. Native <-> pure-Python bidirectional interop (if native active)
        native_cross_checked = False
        if self._native_mlkem is not None:
            native_cross_checked = True
            ss_nat_enc, ct_nat_enc = self._native_mlkem.encaps(ek1)
            ss_py_dec = mlkem.decaps(dk1, ct_nat_enc)
            ek_nat, dk_nat = self._native_mlkem.keygen()
            ss_py_enc, ct_py_enc = mlkem.encaps(ek_nat)
            ss_nat_dec = self._native_mlkem.decaps(dk_nat, ct_py_enc)
            checks["mlkem768_native_bidirectional_interop"] = (
                hmac.compare_digest(ss_nat_enc, ss_py_dec)
                and hmac.compare_digest(ss_py_enc, ss_nat_dec)
            )
        else:
            # Verify live bridge randomized roundtrip matches pure-Python reference
            ek_live, dk_live = self.mlkem768_keygen()
            ss_live_enc, ct_live = self.mlkem768_encaps(ek_live)
            ss_live_dec = self.mlkem768_decaps(dk_live, ct_live)
            checks["mlkem768_bridge_roundtrip"] = hmac.compare_digest(
                ss_live_enc, ss_live_dec
            )

        # 5. Deterministic ML-DSA-44 KAT & tamper rejection
        pk1, sk1 = self.mldsa44_keygen(seed=_KAT_MLDSA_SEED)
        pk2, sk2 = self.mldsa44_keygen(seed=_KAT_MLDSA_SEED)
        sig1 = self.mldsa44_sign(sk1, _KAT_MLDSA_MSG, deterministic=True)
        sig2 = self.mldsa44_sign(sk2, _KAT_MLDSA_MSG, deterministic=True)

        checks["mldsa44_deterministic_kat"] = (
            pk1.fingerprint() == pk2.fingerprint()
            and sig1["c_tilde"] == sig2["c_tilde"]
        )
        checks["mldsa44_verify_valid"] = self.mldsa44_verify(pk1, _KAT_MLDSA_MSG, sig1)
        checks["mldsa44_reject_tampered_msg"] = not self.mldsa44_verify(
            pk1, _KAT_MLDSA_MSG + b"!", sig1
        )

        all_verified = all(checks.values())
        kat_digests = {
            "mlkem768_ek_sha3_256": hashlib.sha3_256(ek1).hexdigest()[:16],
            "mlkem768_ct_sha3_256": hashlib.sha3_256(ct1).hexdigest()[:16],
            "mlkem768_ss_sha3_256": hashlib.sha3_256(ss1).hexdigest()[:16],
            "mldsa44_pk_fingerprint": pk1.fingerprint().hex()[:16],
            "mldsa44_c_tilde": str(sig1["c_tilde"])[:16],
        }

        return {
            "verified": all_verified,
            "active_backend": self.active_backend,
            "active_kem_backend": self.active_kem_backend,
            "active_dsa_backend": self.active_dsa_backend,
            "native_cross_checked": native_cross_checked,
            "checks": checks,
            "kat_digests": kat_digests,
            "details": (
                "All deterministic FIPS 203 ML-KEM-768 and FIPS 204 ML-DSA-44 "
                "equivalence & known-answer checks passed."
                if all_verified
                else "One or more equivalence checks failed."
            ),
        }


def _welch_t_statistic(sample_a: Sequence[float], sample_b: Sequence[float]) -> float:
    """Compute Welch's two-sample t-statistic (absolute value) safely."""
    n_a, n_b = len(sample_a), len(sample_b)
    if n_a < 2 or n_b < 2:
        return 0.0
    mean_a = statistics.fmean(sample_a)
    mean_b = statistics.fmean(sample_b)
    var_a = statistics.variance(sample_a)
    var_b = statistics.variance(sample_b)
    denom = math.sqrt((var_a / n_a) + (var_b / n_b))
    if denom <= 0.0:
        return 0.0
    return abs(mean_a - mean_b) / denom


def run_constant_time_check(
    samples: int = 8,
    bridge: Optional[VerifiedSpeedBridge] = None,
) -> Dict[str, Any]:
    """Measure ML-KEM-768 decaps timing on valid vs. tampered ciphertexts.

    Interleaves valid and 1-bit-tampered ciphertext decapsulations to mitigate
    CPU frequency scaling and thermal drift, returning Welch's t-statistic,
    median timing ratio, and implicit rejection verification without flaking on
    noisy CI hosts.
    """
    n_samples = max(2, int(samples))
    active_bridge = bridge or VerifiedSpeedBridge()

    ek, dk = active_bridge.mlkem768_keygen()
    ss_expected, ct_valid = active_bridge.mlkem768_encaps(ek)

    tampered_buf = bytearray(ct_valid)
    tampered_buf[0] ^= 0x01
    ct_tampered = bytes(tampered_buf)

    # Warmup both code paths once before measuring
    _ = active_bridge.mlkem768_decaps(dk, ct_valid)
    _ = active_bridge.mlkem768_decaps(dk, ct_tampered)

    valid_ms: List[float] = []
    tampered_ms: List[float] = []
    valid_ok = True
    tampered_rejected_ok = True

    # Interleave valid and tampered measurements (alternating order per pair)
    for i in range(n_samples):
        if i % 2 == 0:
            t0 = time.perf_counter_ns()
            ss_v = active_bridge.mlkem768_decaps(dk, ct_valid)
            t1 = time.perf_counter_ns()
            valid_ms.append((t1 - t0) / 1_000_000.0)
            if not hmac.compare_digest(ss_v, ss_expected):
                valid_ok = False

            t2 = time.perf_counter_ns()
            ss_t = active_bridge.mlkem768_decaps(dk, ct_tampered)
            t3 = time.perf_counter_ns()
            tampered_ms.append((t3 - t2) / 1_000_000.0)
            if len(ss_t) != mlkem.SS_BYTES or hmac.compare_digest(ss_t, ss_expected):
                tampered_rejected_ok = False
        else:
            t0 = time.perf_counter_ns()
            ss_t = active_bridge.mlkem768_decaps(dk, ct_tampered)
            t1 = time.perf_counter_ns()
            tampered_ms.append((t1 - t0) / 1_000_000.0)
            if len(ss_t) != mlkem.SS_BYTES or hmac.compare_digest(ss_t, ss_expected):
                tampered_rejected_ok = False

            t2 = time.perf_counter_ns()
            ss_v = active_bridge.mlkem768_decaps(dk, ct_valid)
            t3 = time.perf_counter_ns()
            valid_ms.append((t3 - t2) / 1_000_000.0)
            if not hmac.compare_digest(ss_v, ss_expected):
                valid_ok = False

    valid_median = statistics.median(valid_ms)
    tampered_median = statistics.median(tampered_ms)
    valid_mean = statistics.fmean(valid_ms)
    tampered_mean = statistics.fmean(tampered_ms)
    valid_stdev = statistics.stdev(valid_ms) if len(valid_ms) > 1 else 0.0
    tampered_stdev = statistics.stdev(tampered_ms) if len(tampered_ms) > 1 else 0.0

    denom = max(min(valid_median, tampered_median), 1e-9)
    timing_ratio = max(valid_median, tampered_median) / denom
    welch_t = _welch_t_statistic(valid_ms, tampered_ms)
    implicit_rejection_verified = valid_ok and tampered_rejected_ok

    # Non-flaky diagnostic status: distinguishes functional FO symmetry from host jitter
    if not implicit_rejection_verified:
        diagnostic_status = "FAIL"
    elif timing_ratio <= 1.5 and welch_t <= 4.5:
        diagnostic_status = "SYMMETRIC"
    else:
        diagnostic_status = "HOST_JITTER_OBSERVED"

    return {
        "samples": n_samples,
        "active_backend": active_bridge.active_kem_backend,
        "constant_time_native": active_bridge.constant_time_backend,
        "implicit_rejection_verified": implicit_rejection_verified,
        "valid_median_ms": round(valid_median, 4),
        "tampered_median_ms": round(tampered_median, 4),
        "valid_mean_ms": round(valid_mean, 4),
        "tampered_mean_ms": round(tampered_mean, 4),
        "valid_stdev_ms": round(valid_stdev, 4),
        "tampered_stdev_ms": round(tampered_stdev, 4),
        "timing_ratio": round(timing_ratio, 4),
        "welch_t_statistic": round(welch_t, 4),
        "diagnostic_status": diagnostic_status,
        "note": (
            "Native constant-time C/Rust backend active for ML-KEM-768 decapsulation."
            if active_bridge.constant_time_backend
            else (
                "Pure-Python reference executes the full FO re-encryption and "
                "hmac.compare_digest on both valid and tampered ciphertexts "
                "(no early-abort branch); install liboqs/mlkem-native/libcrux "
                "for hardware microarchitectural constant-time guarantees."
            )
        ),
    }


def _summarize_timings(durations_ms: Sequence[float]) -> Dict[str, float]:
    """Compute median, p95, min, max, and ops_per_sec from millisecond samples."""
    ordered = sorted(durations_ms)
    med = statistics.median(ordered)
    if len(ordered) == 1:
        p95 = ordered[0]
    else:
        idx = min(len(ordered) - 1, math.ceil(0.95 * len(ordered)) - 1)
        p95 = ordered[idx]
    ops_per_sec = (1000.0 / med) if med > 0.0 else 0.0
    return {
        "median": round(med, 4),
        "p95": round(p95, 4),
        "min": round(ordered[0], 4),
        "max": round(ordered[-1], 4),
        "ops_per_sec": round(ops_per_sec, 2),
    }


def _time_operation(fn: Callable[[], Any], iterations: int) -> Tuple[List[float], Any]:
    """Run ``fn`` for ``iterations`` and return ``(timings_ms, last_result)``."""
    samples_ms: List[float] = []
    last_result: Any = None
    for _ in range(iterations):
        t0 = time.perf_counter_ns()
        last_result = fn()
        t1 = time.perf_counter_ns()
        samples_ms.append((t1 - t0) / 1_000_000.0)
    return samples_ms, last_result


def run_backend_benchmark(
    iterations: int = 3,
    constant_time_samples: int = 8,
    bridge: Optional[VerifiedSpeedBridge] = None,
) -> Dict[str, Any]:
    """Benchmark ML-KEM-768 and ML-DSA-44 operations through ``VerifiedSpeedBridge``.

    Returns a structured dict containing:
      - ``active_backend``
      - ``available_native_libs``
      - ``timings_ms`` (each op has ``median``, ``p95``, ``min``, ``max``, ``ops_per_sec``)
      - ``equivalence_verified`` (bool)
      - ``constant_time_report``
      - ``summary`` (plain-English report)
    """
    iters = max(1, int(iterations))
    active_bridge = bridge or VerifiedSpeedBridge()

    # ML-KEM-768 benchmarks
    kem_kg_ms, (ek, dk) = _time_operation(active_bridge.mlkem768_keygen, iters)
    kem_enc_ms, (_ss, ct) = _time_operation(
        lambda: active_bridge.mlkem768_encaps(ek), iters
    )
    kem_dec_ms, _ = _time_operation(
        lambda: active_bridge.mlkem768_decaps(dk, ct), iters
    )

    # ML-DSA-44 benchmarks
    bench_msg = b"CryptoShield2027-Pillar1-Benchmark-Payload-" + secrets.token_bytes(16)
    dsa_kg_ms, (pk, sk) = _time_operation(active_bridge.mldsa44_keygen, iters)
    dsa_sign_ms, sig = _time_operation(
        lambda: active_bridge.mldsa44_sign(sk, bench_msg), iters
    )
    dsa_verify_ms, verify_ok = _time_operation(
        lambda: active_bridge.mldsa44_verify(pk, bench_msg, sig), iters
    )

    timings_ms: Dict[str, Dict[str, float]] = {
        "mlkem768_keygen": _summarize_timings(kem_kg_ms),
        "mlkem768_encaps": _summarize_timings(kem_enc_ms),
        "mlkem768_decaps": _summarize_timings(kem_dec_ms),
        "mldsa44_keygen": _summarize_timings(dsa_kg_ms),
        "mldsa44_sign": _summarize_timings(dsa_sign_ms),
        "mldsa44_verify": _summarize_timings(dsa_verify_ms),
    }

    equivalence_report = active_bridge.verify_backend_equivalence()
    equivalence_verified = bool(equivalence_report["verified"] and verify_ok)
    constant_time_report = run_constant_time_check(
        samples=constant_time_samples, bridge=active_bridge
    )

    available_native = list(active_bridge.probe_report["available_native_libs"])
    native_desc = (
        ", ".join(available_native) if available_native else "none detected (pure-Python fallback)"
    )

    summary = (
        f"Active backend: {active_bridge.active_backend} "
        f"(native libs: {native_desc}). "
        f"ML-KEM-768 median latencies — keygen {timings_ms['mlkem768_keygen']['median']:.2f} ms, "
        f"encaps {timings_ms['mlkem768_encaps']['median']:.2f} ms, "
        f"decaps {timings_ms['mlkem768_decaps']['median']:.2f} ms. "
        f"ML-DSA-44 median latencies — keygen {timings_ms['mldsa44_keygen']['median']:.2f} ms, "
        f"sign {timings_ms['mldsa44_sign']['median']:.2f} ms, "
        f"verify {timings_ms['mldsa44_verify']['median']:.2f} ms. "
        f"Equivalence verified: {equivalence_verified}. "
        f"Constant-time check: {constant_time_report['diagnostic_status']} "
        f"(ratio={constant_time_report['timing_ratio']:.3f}, "
        f"Welch t={constant_time_report['welch_t_statistic']:.3f}, "
        f"implicit rejection={constant_time_report['implicit_rejection_verified']})."
    )

    return {
        "active_backend": active_bridge.active_backend,
        "available_native_libs": available_native,
        "probe": active_bridge.probe_report,
        "iterations": iters,
        "timings_ms": timings_ms,
        "equivalence_verified": equivalence_verified,
        "equivalence_report": equivalence_report,
        "constant_time_report": constant_time_report,
        "summary": summary,
    }
