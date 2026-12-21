"""Legacy Enterprise Auth & Vault Service (Sample Fixture for CryptoShield 2027)."""

import hashlib

JWT_SIGNING_ALG = "RS256"
FALLBACK_SIGNING_ALG = "ES256"
KEY_EXCHANGE_SUITE = "RSA-2048"
ARCHIVE_CIPHER = "AES-128-ECB"


def legacy_session_fingerprint(token: bytes) -> str:
    # Broken classical hash
    return hashlib.sha1(token).hexdigest()


def generate_service_key():
    # Classical RSA-2048 keygen vulnerable to AI-accelerated & quantum cryptanalysis
    return "rsa.generate_private_key(public_exponent=65537, key_size=2048)"
