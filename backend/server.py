"""Threaded TCP evidence receiver (Phase 4: framed encrypted file transfer)."""

import argparse
import json
import socket
import threading
from datetime import datetime, timezone
from pathlib import Path

try:  # Support both `python backend/server.py` and package imports from run_system.
    from .audit_logger import AuditLogError, append_event, verify_audit_log
    from .config import ConfigurationError, load_encryption_key
    from .dashboard_state import begin_transfer, connected, disconnect, identify, set_server_online, update_transfer
    from .evidence_manager import EvidenceStorageError, store_verified_evidence
    from .encryption import EncryptionError, decrypt, encrypt_json
    from .integrity import hashes_match, sha256_bytes
    from .protocol import MAX_MESSAGE_SIZE, ProtocolError, recv_frame, recv_json, send_json, send_frame
except ImportError:  # Direct script execution puts backend/ on sys.path.
    from audit_logger import AuditLogError, append_event, verify_audit_log
    from config import ConfigurationError, load_encryption_key
    from dashboard_state import begin_transfer, connected, disconnect, identify, set_server_online, update_transfer
    from evidence_manager import EvidenceStorageError, store_verified_evidence
    from encryption import EncryptionError, decrypt, encrypt_json
    from integrity import hashes_match, sha256_bytes
    from protocol import MAX_MESSAGE_SIZE, ProtocolError, recv_frame, recv_json, send_json, send_frame

MAX_METADATA_SIZE = 64 * 1024
MAX_PLAINTEXT_SIZE = MAX_MESSAGE_SIZE - 28  # nonce (12) + GCM tag (16)
ACK_ASSOCIATED_DATA = b"secure-evidence-ack-v1"
_SEEN_TRANSFER_IDS: set[str] = set()
_TRANSFER_LOCK = threading.Lock()


def send_encrypted_ack(conn: socket.socket, response: dict, key: bytes | None = None) -> None:
    """Send every application response as an authenticated encrypted frame."""
    key = key or load_encryption_key()
    send_frame(conn, encrypt_json(response, key, ACK_ASSOCIATED_DATA))


def load_seen_transfer_ids() -> None:
    """Seed duplicate detection from previously accepted transfer metadata."""
    metadata_dir = Path(__file__).resolve().parent.parent / "storage" / "metadata"
    for record in metadata_dir.glob("*.json"):
        try:
            transfer_id = json.loads(record.read_text(encoding="utf-8")).get("transfer_id")
            if isinstance(transfer_id, str):
                _SEEN_TRANSFER_IDS.add(transfer_id)
        except (OSError, json.JSONDecodeError):
            print(f"[WARN] Skipping unreadable metadata record: {record.name}")


def handle_client(conn: socket.socket, address: tuple[str, int]) -> None:
    """Receive, decrypt, verify and store one evidence transfer."""
    print(f"[CONNECT] {address[0]}:{address[1]}")
    remote = f"{address[0]}:{address[1]}"
    connected(remote)
    evidence_id = None
    try:
        conn.settimeout(30)
        metadata = recv_json(conn, max_size=MAX_METADATA_SIZE)
        required = ("transfer_id", "evidence_id", "filename", "investigator_id", "file_size", "timestamp", "original_sha256")
        if metadata.get("type") != "evidence_transfer" or any(k not in metadata for k in required):
            raise ProtocolError("Invalid transfer metadata")
        transfer_id = metadata["transfer_id"]
        evidence_id = metadata["evidence_id"]
        if not isinstance(transfer_id, str) or not 1 <= len(transfer_id) <= 80:
            raise ProtocolError("Invalid transfer ID")
        if not isinstance(evidence_id, str) or not 1 <= len(evidence_id) <= 80:
            raise ProtocolError("Invalid evidence ID")
        if not isinstance(metadata["filename"], str) or not metadata["filename"] or len(metadata["filename"]) > 255:
            raise ProtocolError("Invalid filename metadata")
        if not isinstance(metadata["investigator_id"], str) or not 1 <= len(metadata["investigator_id"]) <= 80:
            raise ProtocolError("Invalid investigator ID")
        identify(remote, metadata["investigator_id"])
        with _TRANSFER_LOCK:
            if transfer_id in _SEEN_TRANSFER_IDS:
                append_event("evidence_rejected", evidence_id, reason="duplicate_transfer_id", transfer_id=transfer_id)
                send_encrypted_ack(conn, {
                    "status": "FAILED",
                    "evidence_id": evidence_id,
                    "message": "Duplicate transfer ID rejected",
                })
                print(f"[REJECTED] Duplicate transfer ID: {transfer_id}")
                return
            _SEEN_TRANSFER_IDS.add(transfer_id)
        file_size = metadata["file_size"]
        if isinstance(file_size, bool) or not isinstance(file_size, int) or not 0 <= file_size <= MAX_PLAINTEXT_SIZE:
            raise ProtocolError("Invalid or oversized file size")
        original_sha256 = metadata["original_sha256"]
        if not isinstance(original_sha256, str) or len(original_sha256) != 64:
            raise ProtocolError("Invalid original SHA-256 metadata")
        try:
            bytes.fromhex(original_sha256)
        except ValueError as exc:
            raise ProtocolError("Invalid original SHA-256 metadata") from exc

        append_event(
            "transfer_initiated", evidence_id,
            transfer_id=transfer_id,
            filename=metadata["filename"],
            investigator_id=metadata["investigator_id"],
            file_size=file_size,
            original_sha256=original_sha256.lower(),
            remote_address=address[0],
        )
        begin_transfer(remote, evidence_id, transfer_id, metadata["filename"], metadata["investigator_id"], file_size)
        print(f"[RECEIVING] {evidence_id} from {metadata['investigator_id']}: {metadata['filename']} ({file_size} bytes)")
        encrypted_payload = recv_frame(conn)
        if len(encrypted_payload) != file_size + 28:
            raise ProtocolError("Encrypted payload length does not match metadata")
        append_event(
            "evidence_received", evidence_id,
            transfer_id=transfer_id,
            encrypted_bytes=len(encrypted_payload),
            encrypted_sample_hex=encrypted_payload[:32].hex(),
        )
        update_transfer(evidence_id, "DECRYPTING")
        plaintext = decrypt(encrypted_payload, load_encryption_key(), transfer_id.encode("utf-8"))
        if len(plaintext) != file_size:
            raise ProtocolError("Decrypted file size does not match metadata")
        append_event("decryption_completed", evidence_id, transfer_id=transfer_id, plaintext_bytes=len(plaintext))
        received_sha256 = sha256_bytes(plaintext)
        update_transfer(evidence_id, "VERIFYING")
        integrity = "VERIFIED" if hashes_match(original_sha256, received_sha256) else "FAILED"
        print(f"[HASH] original={original_sha256}")
        print(f"[HASH] received={received_sha256}")
        print(f"[INTEGRITY] {integrity}")
        append_event(
            "integrity_verification_completed", evidence_id,
            transfer_id=transfer_id,
            original_sha256=original_sha256.lower(),
            received_sha256=received_sha256,
            integrity=integrity,
        )
        if integrity != "VERIFIED":
            append_event("evidence_rejected", evidence_id, transfer_id=transfer_id, reason="sha256_mismatch")
            send_encrypted_ack(conn, {
                "status": "FAILED",
                "evidence_id": evidence_id,
                "original_sha256": original_sha256,
                "received_sha256": received_sha256,
                "integrity": "FAILED",
                "message": "SHA-256 mismatch; evidence rejected and not stored",
            })
            append_event("acknowledgment_transmitted", evidence_id, transfer_id=transfer_id, status="FAILED")
            return

        stored_metadata = {
            **metadata,
            "received_sha256": received_sha256,
            "integrity": "VERIFIED",
            "transfer_status": "ACCEPTED",
            "received_at": datetime.now(timezone.utc).isoformat(),
        }
        evidence_path, metadata_path = store_verified_evidence(plaintext, stored_metadata)
        append_event(
            "evidence_accepted", evidence_id,
            transfer_id=transfer_id,
            stored_file=evidence_path.name,
            stored_metadata=metadata_path.name,
            file_size=len(plaintext),
            sha256=received_sha256,
        )
        send_encrypted_ack(conn, {
            "status": "SUCCESS",
            "evidence_id": evidence_id,
            "bytes_received": len(plaintext),
            "original_sha256": original_sha256,
            "received_sha256": received_sha256,
            "integrity": "VERIFIED",
            "stored_file": evidence_path.name,
            "stored_metadata": metadata_path.name,
            "message": "Evidence decrypted, SHA-256 verified, and stored",
        })
        append_event("acknowledgment_transmitted", evidence_id, transfer_id=transfer_id, status="SUCCESS")
        print(f"[ACCEPTED] {evidence_id}: {len(plaintext)} bytes stored and verified")
    except (ProtocolError, EncryptionError, ConfigurationError, EvidenceStorageError, socket.timeout, OSError) as exc:
        print(f"[ERROR] {address}: {exc}")
        try:
            append_event("evidence_rejected", evidence_id, reason=str(exc)[:240], remote_address=address[0])
        except AuditLogError as audit_exc:
            print(f"[AUDIT ERROR] {audit_exc}")
        try:
            send_encrypted_ack(conn, {"status": "FAILED", "evidence_id": evidence_id, "message": str(exc)[:240]})
            append_event("acknowledgment_transmitted", evidence_id, status="FAILED")
        except (OSError, ProtocolError, EncryptionError, ConfigurationError):
            pass  # A disconnected client cannot receive the error response.
    finally:
        disconnect(remote)
        conn.close()
        print(f"[DISCONNECT] {address[0]}:{address[1]}")


def serve(host: str = "127.0.0.1", port: int = 5050) -> None:
    """Listen for investigator clients and dispatch each to a worker thread."""
    # Fail fast on missing/invalid key configuration before opening the port.
    load_encryption_key()
    verify_audit_log()  # Refuse to extend a chain that already fails verification.
    load_seen_transfer_ids()
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind((host, port))
        server.listen()
        print(f"Evidence server listening on {host}:{port} (TCP)")
        set_server_online(True)
        try:
            while True:
                conn, address = server.accept()
                threading.Thread(target=handle_client, args=(conn, address), daemon=True).start()
        except KeyboardInterrupt:
            print("\nServer stopping")
        finally:
            set_server_online(False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=5050)
    args = parser.parse_args()
    try:
        serve(args.host, args.port)
    except (ConfigurationError, AuditLogError) as exc:
        raise SystemExit(f"Configuration error: {exc}") from exc
