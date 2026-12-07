"""SHA-256 helpers used to verify evidence before it is accepted."""

import hashlib
import hmac


def sha256_bytes(data: bytes) -> str:
    """Return the lowercase hexadecimal SHA-256 digest for bytes."""
    return hashlib.sha256(data).hexdigest()


def hashes_match(expected: str, actual: str) -> bool:
    """Validate digest syntax and compare digests in constant time."""
    if len(expected) != 64 or len(actual) != 64:
        return False
    try:
        bytes.fromhex(expected)
        bytes.fromhex(actual)
    except ValueError:
        return False
    return hmac.compare_digest(expected.lower(), actual.lower())
