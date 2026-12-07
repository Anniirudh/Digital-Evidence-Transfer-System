"""Investigator TCP client for framed, AES-GCM encrypted file transfer."""

import argparse
import hashlib
import socket
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

try:
    from .config import ConfigurationError, load_encryption_key
    from .encryption import decrypt_json, encrypt
    from .protocol import MAX_MESSAGE_SIZE, ProtocolError, recv_frame, send_frame, send_json
except ImportError:  # Direct `python backend/client.py` execution.
    from config import ConfigurationError, load_encryption_key
    from encryption import decrypt_json, encrypt
    from protocol import MAX_MESSAGE_SIZE, ProtocolError, recv_frame, send_frame, send_json

MAX_PLAINTEXT_SIZE = MAX_MESSAGE_SIZE - 28
ACK_ASSOCIATED_DATA = b"secure-evidence-ack-v1"


def transfer_file(
    path: Path,
    host: str,
    port: int,
    investigator_id: str,
    status_callback: Callable[[str], None] | None = None,
    display_hold_seconds: float = 0,
) -> dict:
    """Encrypt a file and send its metadata and ciphertext in separate frames."""
    if not path.is_file():
        raise ValueError(f"Not a regular file: {path}")
    if not 1 <= len(investigator_id) <= 80:
        raise ValueError("Investigator ID must be between 1 and 80 characters")
    if not 0 <= display_hold_seconds <= 5:
        raise ValueError("Display hold must be between 0 and 5 seconds")
    file_size = path.stat().st_size
    if file_size > MAX_PLAINTEXT_SIZE:
        raise ValueError(f"File exceeds the {MAX_PLAINTEXT_SIZE}-byte transfer limit")
    plaintext = path.read_bytes()
    original_sha256 = hashlib.sha256(plaintext).hexdigest()
    key = load_encryption_key()
    evidence_id = f"EV_{uuid.uuid4().hex[:12].upper()}"
    transfer_id = str(uuid.uuid4())
    metadata = {
        "type": "evidence_transfer",
        "transfer_id": transfer_id,
        "evidence_id": evidence_id,
        "filename": path.name,
        "file_size": file_size,
        "investigator_id": investigator_id,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "encryption": "AES-256-GCM",
        "original_sha256": original_sha256,
    }
    encrypted_payload = encrypt(plaintext, key, transfer_id.encode("utf-8"))

    print(f"Evidence ID: {evidence_id}")
    print(f"File: {path.name} ({file_size} bytes)")
    print(f"Original SHA-256: {original_sha256}")
    print("Encrypting with AES-256-GCM...")
    if status_callback:
        status_callback("CONNECTING")
    # Retry only the TCP connection step. Never blindly resend a file after
    # sending begins because the server may have stored it before an ACK fails.
    sock = None
    last_error = None
    for attempt in range(3):
        try:
            sock = socket.create_connection((host, port), timeout=5)
            break
        except OSError as exc:
            last_error = exc
            if attempt < 2:
                time.sleep(0.5 * (attempt + 1))
    if sock is None:
        raise ConnectionError(f"Could not connect after 3 attempts: {last_error}") from last_error

    with sock:
        sock.settimeout(30)
        print("Sending framed metadata and encrypted payload over TCP...")
        send_json(sock, metadata)
        if status_callback:
            status_callback("CONNECTED")
        if display_hold_seconds:
            if status_callback:
                status_callback("HOLDING")
            time.sleep(display_hold_seconds)
        if status_callback:
            status_callback("SENDING")
        send_frame(sock, encrypted_payload)
        if status_callback:
            status_callback("WAITING_ACK")
        response = decrypt_json(recv_frame(sock), key, ACK_ASSOCIATED_DATA)
    if status_callback:
        status_callback("ACK_RECEIVED")
    print(f"Server response: {response}")
    if response.get("received_sha256"):
        print(f"Received SHA-256: {response['received_sha256']}")
    if response.get("integrity"):
        print(f"Integrity: {response['integrity']}")
    return response


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("file", type=Path, help="File to transfer")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=5050)
    parser.add_argument("--investigator", default="INV-001")
    args = parser.parse_args()
    try:
        result = transfer_file(args.file, args.host, args.port, args.investigator)
        if result.get("status") != "SUCCESS" or result.get("integrity") != "VERIFIED":
            raise SystemExit(1)
    except (OSError, ProtocolError, ConfigurationError, ValueError) as exc:
        raise SystemExit(f"Transfer failed: {exc}") from exc
