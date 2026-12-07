"""AES-256-GCM authenticated encryption helpers.

Payload format: 12-byte random nonce followed by AESGCM ciphertext and its
16-byte authentication tag. A fresh nonce is generated for every call.
"""

import json
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

NONCE_SIZE = 12
TAG_SIZE = 16
KEY_SIZE = 32


class EncryptionError(ValueError):
    """Raised when a key or encrypted payload is invalid."""


def encrypt(plaintext: bytes, key: bytes, associated_data: bytes | None = None) -> bytes:
    """Encrypt bytes with AES-256-GCM and return nonce || ciphertext || tag."""
    if len(key) != KEY_SIZE:
        raise EncryptionError("AES-256-GCM requires a 32-byte key")
    nonce = os.urandom(NONCE_SIZE)
    ciphertext_and_tag = AESGCM(key).encrypt(nonce, plaintext, associated_data)
    return nonce + ciphertext_and_tag


def decrypt(payload: bytes, key: bytes, associated_data: bytes | None = None) -> bytes:
    """Authenticate and decrypt a nonce || ciphertext || tag payload."""
    if len(key) != KEY_SIZE:
        raise EncryptionError("AES-256-GCM requires a 32-byte key")
    if len(payload) < NONCE_SIZE + TAG_SIZE:
        raise EncryptionError("Encrypted payload is too short")
    nonce, ciphertext_and_tag = payload[:NONCE_SIZE], payload[NONCE_SIZE:]
    try:
        return AESGCM(key).decrypt(nonce, ciphertext_and_tag, associated_data)
    except InvalidTag as exc:
        raise EncryptionError("Authentication failed: payload was modified or key is incorrect") from exc


def encrypt_json(value: dict, key: bytes, associated_data: bytes | None = None) -> bytes:
    """Serialize a JSON acknowledgment and encrypt it as an AES-GCM payload."""
    return encrypt(json.dumps(value, separators=(",", ":")).encode("utf-8"), key, associated_data)


def decrypt_json(payload: bytes, key: bytes, associated_data: bytes | None = None) -> dict:
    """Authenticate, decrypt and decode a JSON acknowledgment object."""
    try:
        value = json.loads(decrypt(payload, key, associated_data).decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise EncryptionError("Decrypted acknowledgment is not valid JSON") from exc
    if not isinstance(value, dict):
        raise EncryptionError("Decrypted acknowledgment must be a JSON object")
    return value
