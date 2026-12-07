"""Append-only JSONL audit log with a SHA-256 hash link per event.

This is an application-level tamper-evidence aid for the assignment, not a
legally certified chain-of-custody service. It assumes one server process.
"""

import argparse
import hashlib
import json
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parent.parent
AUDIT_PATH = PROJECT_ROOT / "logs" / "audit.jsonl"
GENESIS_HASH = "0" * 64
_LOCK = threading.Lock()


class AuditLogError(OSError):
    """Raised when the audit file is corrupt or cannot be appended safely."""


def _canonical(record: dict[str, Any]) -> bytes:
    return json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _record_hash(record: dict[str, Any]) -> str:
    return hashlib.sha256(_canonical(record)).hexdigest()


def _read_and_verify() -> tuple[list[dict[str, Any]], str]:
    if not AUDIT_PATH.exists():
        return [], GENESIS_HASH
    try:
        lines = AUDIT_PATH.read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        raise AuditLogError(f"Cannot read audit log: {exc}") from exc
    records: list[dict[str, Any]] = []
    previous_hash = GENESIS_HASH
    for expected_sequence, line in enumerate(lines, start=1):
        try:
            record = json.loads(line)
        except json.JSONDecodeError as exc:
            raise AuditLogError(f"Invalid JSON on audit line {expected_sequence}") from exc
        if not isinstance(record, dict):
            raise AuditLogError(f"Audit line {expected_sequence} is not an object")
        supplied_hash = record.get("record_hash")
        body = {key: value for key, value in record.items() if key != "record_hash"}
        if body.get("sequence") != expected_sequence or body.get("previous_hash") != previous_hash:
            raise AuditLogError(f"Broken sequence or hash link on audit line {expected_sequence}")
        if not isinstance(supplied_hash, str) or supplied_hash != _record_hash(body):
            raise AuditLogError(f"Record hash mismatch on audit line {expected_sequence}")
        records.append(record)
        previous_hash = supplied_hash
    return records, previous_hash


def append_event(event: str, evidence_id: str | None = None, **details: Any) -> dict[str, Any]:
    """Append one structured event, linking it cryptographically to its predecessor."""
    if not event or len(event) > 80:
        raise ValueError("Audit event name must be between 1 and 80 characters")
    with _LOCK:
        records, previous_hash = _read_and_verify()
        body = {
            "sequence": len(records) + 1,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "event": event,
            "evidence_id": evidence_id,
            "details": details,
            "previous_hash": previous_hash,
        }
        record = {**body, "record_hash": _record_hash(body)}
        try:
            AUDIT_PATH.parent.mkdir(parents=True, exist_ok=True)
            with AUDIT_PATH.open("a", encoding="utf-8", newline="\n") as stream:
                stream.write(json.dumps(record, ensure_ascii=False, separators=(",", ":")) + "\n")
                stream.flush()
                import os
                os.fsync(stream.fileno())
        except OSError as exc:
            raise AuditLogError(f"Cannot append audit event: {exc}") from exc
        return record


def verify_audit_log() -> tuple[bool, int, str]:
    """Return (valid, record_count, final_hash); raise on detected tampering."""
    with _LOCK:
        records, final_hash = _read_and_verify()
    return True, len(records), final_hash


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Verify the hash-linked custody audit log.")
    parser.add_argument("--verify", action="store_true", help="verify logs/audit.jsonl")
    args = parser.parse_args()
    if args.verify:
        try:
            _, count, final_hash = verify_audit_log()
            print(f"Audit log valid: {count} records; head={final_hash}")
        except AuditLogError as exc:
            raise SystemExit(f"Audit log verification FAILED: {exc}") from exc
    else:
        parser.print_help()
