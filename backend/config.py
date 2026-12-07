"""Configuration and key loading for the academic shared-key setup."""

import base64
import os
from pathlib import Path


class ConfigurationError(ValueError):
    """Raised when required security configuration is missing or invalid."""


def _load_project_env() -> None:
    """Load simple KEY=VALUE entries from the project .env, without overriding OS env."""
    env_path = Path(__file__).resolve().parent.parent / ".env"
    if not env_path.is_file():
        return
    for raw_line in env_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[7:].lstrip()
        name, separator, value = line.partition("=")
        name = name.strip()
        if not separator or not name or name in os.environ:
            continue
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        os.environ[name] = value


_load_project_env()


def load_encryption_key() -> bytes:
    """Load a Base64-encoded, exactly 32-byte key from EVIDENCE_KEY_B64."""
    encoded = os.environ.get("EVIDENCE_KEY_B64", "").strip()
    if not encoded:
        raise ConfigurationError(
            "EVIDENCE_KEY_B64 is missing. Generate a key with "
            "python -c \"import base64,secrets; print(base64.b64encode(secrets.token_bytes(32)).decode())\""
        )
    try:
        key = base64.b64decode(encoded, validate=True)
    except (ValueError, base64.binascii.Error) as exc:
        raise ConfigurationError("EVIDENCE_KEY_B64 must be valid Base64") from exc
    if len(key) != 32:
        raise ConfigurationError("EVIDENCE_KEY_B64 must decode to exactly 32 bytes (256 bits)")
    return key
