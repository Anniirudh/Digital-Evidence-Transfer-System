"""Safe, atomic storage for evidence accepted after integrity verification."""

import json
import os
import re
import tempfile
import threading
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parent.parent
EVIDENCE_DIR = PROJECT_ROOT / "storage" / "evidence"
METADATA_DIR = PROJECT_ROOT / "storage" / "metadata"
_STORE_LOCK = threading.Lock()


class EvidenceStorageError(OSError):
    """Raised when verified evidence cannot be safely stored."""


def _safe_filename(filename: str) -> str:
    """Discard path components and control characters from an untrusted name."""
    leaf = filename.replace("\\", "/").split("/")[-1]
    leaf = "".join(char for char in leaf if char.isprintable() and char not in '<>:"|?*')
    leaf = leaf.strip().strip(".")
    if not leaf:
        return "evidence.bin"
    return leaf[:180]


def _atomic_write(destination: Path, data: bytes) -> None:
    """Write a file in the target directory and atomically replace its name."""
    destination.parent.mkdir(parents=True, exist_ok=True)
    temp_name = None
    try:
        with tempfile.NamedTemporaryFile(dir=destination.parent, prefix=".incoming-", delete=False) as tmp:
            temp_name = tmp.name
            tmp.write(data)
            tmp.flush()
            os.fsync(tmp.fileno())
        os.replace(temp_name, destination)
    finally:
        if temp_name and os.path.exists(temp_name):
            os.unlink(temp_name)


def store_verified_evidence(data: bytes, metadata: dict[str, Any]) -> tuple[Path, Path]:
    """Persist evidence and metadata, refusing invalid IDs or duplicate IDs."""
    evidence_id = metadata.get("evidence_id")
    if not isinstance(evidence_id, str) or not re.fullmatch(r"EV_[A-Za-z0-9_-]{1,64}", evidence_id):
        raise EvidenceStorageError("Evidence ID contains unsupported characters")
    filename = _safe_filename(str(metadata.get("filename", "evidence.bin")))
    evidence_path = EVIDENCE_DIR / f"{evidence_id}_{filename}"
    metadata_path = METADATA_DIR / f"{evidence_id}.json"
    metadata_bytes = (json.dumps(metadata, indent=2, ensure_ascii=False) + "\n").encode("utf-8")

    with _STORE_LOCK:
        if evidence_path.exists() or metadata_path.exists():
            raise EvidenceStorageError(f"Evidence ID already exists: {evidence_id}")
        _atomic_write(evidence_path, data)
        try:
            _atomic_write(metadata_path, metadata_bytes)
        except OSError:
            evidence_path.unlink(missing_ok=True)
            raise
    return evidence_path, metadata_path
