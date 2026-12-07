"""Automated checks for the secure evidence transfer demonstration."""

import base64
import errno
import hashlib
import json
import socket
import struct
import threading
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

import pytest

from backend import audit_logger, client, evidence_manager, server
from backend.encryption import EncryptionError, decrypt, decrypt_json, encrypt, encrypt_json
from backend.integrity import hashes_match, sha256_bytes
from backend.protocol import ProtocolError, recv_frame, recv_json, send_frame, send_json

KEY = b"T" * 32
ACK_AAD = b"secure-evidence-ack-v1"


@pytest.fixture(autouse=True)
def isolated_storage_and_key(monkeypatch, tmp_path):
    """Keep test keys, evidence, and audit events isolated from the workspace."""
    monkeypatch.setenv("EVIDENCE_KEY_B64", base64.b64encode(KEY).decode("ascii"))
    monkeypatch.setattr(evidence_manager, "EVIDENCE_DIR", tmp_path / "evidence")
    monkeypatch.setattr(evidence_manager, "METADATA_DIR", tmp_path / "metadata")
    monkeypatch.setattr(audit_logger, "AUDIT_PATH", tmp_path / "logs" / "audit.jsonl")
    server._SEEN_TRANSFER_IDS.clear()
    yield
    server._SEEN_TRANSFER_IDS.clear()


def _network_error_is_sandboxed(exc: OSError) -> bool:
    return exc.errno in (errno.EACCES, errno.EPERM) or getattr(exc, "winerror", None) == 10013


@contextmanager
def tcp_server(connection_count: int):
    """Run the real TCP handler on an ephemeral loopback port for integration tests."""
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("127.0.0.1", 0))
        listener.listen(connection_count + 1)
        listener.settimeout(3)
        # Preflight loopback TCP once. Some managed test sandboxes prohibit
        # local sockets; those environments skip the integration checks.
        try:
            probe = socket.create_connection(listener.getsockname(), timeout=1)
            accepted, _ = listener.accept()
            accepted.close()
            probe.close()
        except OSError as exc:
            if _network_error_is_sandboxed(exc):
                pytest.skip(f"Environment blocks loopback TCP: {exc}")
            raise
    except OSError as exc:
        listener.close()
        if _network_error_is_sandboxed(exc):
            pytest.skip(f"Environment blocks loopback TCP: {exc}")
        raise

    workers = []

    def accept_connections():
        for _ in range(connection_count):
            try:
                conn, address = listener.accept()
            except OSError:
                return
            worker = threading.Thread(target=server.handle_client, args=(conn, address), daemon=True)
            workers.append(worker)
            worker.start()

    accept_thread = threading.Thread(target=accept_connections, daemon=True)
    accept_thread.start()
    try:
        yield listener.getsockname()[1]
    finally:
        accept_thread.join(timeout=4)
        for worker in workers:
            worker.join(timeout=4)
        listener.close()


def _metadata(transfer_id: str, evidence_id: str, data: bytes, filename: str = "record.txt", digest: str | None = None) -> dict:
    return {
        "type": "evidence_transfer",
        "transfer_id": transfer_id,
        "evidence_id": evidence_id,
        "filename": filename,
        "file_size": len(data),
        "investigator_id": "INV-TEST",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "encryption": "AES-256-GCM",
        "original_sha256": digest or sha256_bytes(data),
    }


def _manual_transfer(host: str, port: int, metadata: dict, encrypted_payload: bytes | None = None) -> dict:
    """Send protocol frames directly and decrypt the server's encrypted ACK."""
    if encrypted_payload is None:
        plaintext = b"sample evidence bytes"
        encrypted_payload = encrypt(plaintext, KEY, metadata["transfer_id"].encode())
    with socket.create_connection((host, port), timeout=3) as sock:
        sock.settimeout(5)
        send_json(sock, metadata)
        send_frame(sock, encrypted_payload)
        return decrypt_json(recv_frame(sock), KEY, ACK_AAD)


def test_aes256_gcm_round_trip_and_unique_nonce():
    plaintext = b"forensic bytes\x00\xff"
    first = encrypt(plaintext, KEY)
    second = encrypt(plaintext, KEY)
    assert first[:12] != second[:12]
    assert decrypt(first, KEY) == plaintext


def test_aes_gcm_rejects_modified_ciphertext():
    payload = bytearray(encrypt(b"evidence", KEY))
    payload[-1] ^= 0x01
    with pytest.raises(EncryptionError):
        decrypt(bytes(payload), KEY)


def test_sha256_integrity_comparison():
    digest = sha256_bytes(b"same content")
    assert hashes_match(digest, hashlib.sha256(b"same content").hexdigest())
    assert not hashes_match(digest, sha256_bytes(b"changed content"))
    assert not hashes_match("not-a-digest", digest)


def test_tcp_file_transfer_and_encrypted_ack(tmp_path):
    path = tmp_path / "evidence.txt"
    content = b"TCP evidence fixture\x00\x10"
    path.write_bytes(content)
    with tcp_server(1) as port:
        response = client.transfer_file(path, "127.0.0.1", port, "INV-TEST")
    assert response["status"] == "SUCCESS"
    assert response["integrity"] == "VERIFIED"
    assert response["original_sha256"] == hashlib.sha256(content).hexdigest()
    assert response["received_sha256"] == response["original_sha256"]
    stored = next(evidence_manager.EVIDENCE_DIR.iterdir())
    assert stored.read_bytes() == content


def test_two_simultaneous_tcp_clients_are_handled(tmp_path):
    paths = []
    for index in range(2):
        path = tmp_path / f"parallel-{index}.txt"
        path.write_bytes(f"parallel evidence {index}".encode())
        paths.append(path)
    with tcp_server(2) as port:
        outcomes: list[dict] = []
        errors: list[Exception] = []

        def send(path):
            try:
                outcomes.append(client.transfer_file(path, "127.0.0.1", port, "INV-PARALLEL"))
            except Exception as exc:  # surfaced below with the original exception
                errors.append(exc)

        workers = [threading.Thread(target=send, args=(path,)) for path in paths]
        for worker in workers:
            worker.start()
        for worker in workers:
            worker.join(timeout=10)
        assert not any(worker.is_alive() for worker in workers)
    assert not errors
    assert len(outcomes) == 2
    assert all(item["status"] == "SUCCESS" for item in outcomes)
    assert len(list(evidence_manager.EVIDENCE_DIR.iterdir())) == 2


def test_interrupted_transfer_is_never_stored():
    transfer_id = "interrupt-001"
    metadata = _metadata(transfer_id, "EV_INTERRUPT1", b"unfinished")
    with tcp_server(1) as port:
        with socket.create_connection(("127.0.0.1", port), timeout=3) as sock:
            send_json(sock, metadata)
            sock.sendall(struct.pack("!I", 50) + b"partial")
            sock.shutdown(socket.SHUT_WR)
            try:
                ack = decrypt_json(recv_frame(sock), KEY, ACK_AAD)
            except (OSError, ProtocolError, EncryptionError):
                ack = None  # The peer may close before a failure ACK can be read.
    assert ack is None or ack["status"] == "FAILED"
    assert not list(evidence_manager.EVIDENCE_DIR.glob("*"))


def test_invalid_metadata_gets_encrypted_failure_ack():
    with tcp_server(1) as port:
        with socket.create_connection(("127.0.0.1", port), timeout=3) as sock:
            send_json(sock, {"type": "not_a_transfer"})
            response = decrypt_json(recv_frame(sock), KEY, ACK_AAD)
    assert response["status"] == "FAILED"
    assert "Invalid transfer metadata" in response["message"]
    assert not list(evidence_manager.EVIDENCE_DIR.glob("*"))


def test_duplicate_transfer_id_is_rejected():
    data = b"same transfer"
    transfer_id = "duplicate-transfer"
    evidence_id = "EV_DUPLICATE1"
    metadata = _metadata(transfer_id, evidence_id, data)
    encrypted_payload = encrypt(data, KEY, transfer_id.encode())
    with tcp_server(2) as port:
        accepted = _manual_transfer("127.0.0.1", port, metadata, encrypted_payload)
        duplicate = _manual_transfer("127.0.0.1", port, metadata, encrypted_payload)
    assert accepted["status"] == "SUCCESS"
    assert duplicate["status"] == "FAILED"
    assert "Duplicate" in duplicate["message"]
    assert len(list(evidence_manager.EVIDENCE_DIR.iterdir())) == 1


def test_server_unavailability_is_reported(monkeypatch, tmp_path):
    path = tmp_path / "unavailable.txt"
    path.write_text("sample", encoding="utf-8")
    probe = socket.socket()
    probe.bind(("127.0.0.1", 0))
    unused_port = probe.getsockname()[1]
    probe.close()
    monkeypatch.setattr(client.time, "sleep", lambda _seconds: None)
    with pytest.raises(ConnectionError, match="Could not connect"):
        client.transfer_file(path, "127.0.0.1", unused_port, "INV-TEST")


def test_corrupted_ciphertext_is_rejected_without_storage():
    data = b"ciphertext tamper check"
    transfer_id = "tampered-payload"
    metadata = _metadata(transfer_id, "EV_TAMPER001", data)
    encrypted_payload = bytearray(encrypt(data, KEY, transfer_id.encode()))
    encrypted_payload[-1] ^= 0x40
    with tcp_server(1) as port:
        response = _manual_transfer("127.0.0.1", port, metadata, bytes(encrypted_payload))
    assert response["status"] == "FAILED"
    assert "Authentication failed" in response["message"]
    assert not list(evidence_manager.EVIDENCE_DIR.glob("*"))


def test_sha_mismatch_is_rejected_without_storage():
    data = b"real decrypted content"
    transfer_id = "sha-mismatch"
    metadata = _metadata(transfer_id, "EV_HASHFAIL01", data, digest="0" * 64)
    encrypted_payload = encrypt(data, KEY, transfer_id.encode())
    with tcp_server(1) as port:
        response = _manual_transfer("127.0.0.1", port, metadata, encrypted_payload)
    assert response["status"] == "FAILED"
    assert response["integrity"] == "FAILED"
    assert response["received_sha256"] == sha256_bytes(data)
    assert not list(evidence_manager.EVIDENCE_DIR.glob("*"))


def test_path_traversal_filename_is_confined_to_storage(tmp_path, monkeypatch):
    monkeypatch.setattr(evidence_manager, "EVIDENCE_DIR", tmp_path / "evidence")
    monkeypatch.setattr(evidence_manager, "METADATA_DIR", tmp_path / "metadata")
    data = b"unchanged bytes"
    evidence_path, metadata_path = evidence_manager.store_verified_evidence(
        data, {"evidence_id": "EV_PATHSAFE1", "filename": "../../outside.txt"}
    )
    assert evidence_path.parent == evidence_manager.EVIDENCE_DIR
    assert evidence_path.name == "EV_PATHSAFE1_outside.txt"
    assert evidence_path.read_bytes() == data
    assert metadata_path.parent == evidence_manager.METADATA_DIR


def test_framing_handles_partial_reads_and_rejects_oversized_frame():
    class FragmentedSocket:
        def __init__(self, data: bytes):
            self.data = bytearray(data)

        def recv(self, requested: int) -> bytes:
            if not self.data:
                return b""
            # Simulate TCP delivering just one byte even when recv asked for more.
            return bytes([self.data.pop(0)])

    assert recv_frame(FragmentedSocket(struct.pack("!I", 5) + b"hello")) == b"hello"
    with pytest.raises(ProtocolError, match="exceeds"):
        recv_frame(FragmentedSocket(struct.pack("!I", 1024)), max_size=16)


def test_encrypted_ack_payload_rejects_tampering():
    encrypted = bytearray(encrypt_json({"status": "SUCCESS"}, KEY, ACK_AAD))
    encrypted[-1] ^= 1
    with pytest.raises(EncryptionError):
        decrypt_json(bytes(encrypted), KEY, ACK_AAD)


def test_hash_linked_audit_log_detects_edit(monkeypatch, tmp_path):
    monkeypatch.setattr(audit_logger, "AUDIT_PATH", tmp_path / "audit.jsonl")
    audit_logger.append_event("transfer_initiated", "EV_AUDIT1", investigator_id="INV-TEST")
    audit_logger.append_event("evidence_accepted", "EV_AUDIT1", integrity="VERIFIED")
    valid, count, head = audit_logger.verify_audit_log()
    assert valid and count == 2 and len(head) == 64

    lines = audit_logger.AUDIT_PATH.read_text(encoding="utf-8").splitlines()
    record = json.loads(lines[0])
    record["details"]["investigator_id"] = "INV-CHANGED"
    lines[0] = json.dumps(record, separators=(",", ":"))
    audit_logger.AUDIT_PATH.write_text("\n".join(lines) + "\n", encoding="utf-8")
    with pytest.raises(audit_logger.AuditLogError):
        audit_logger.verify_audit_log()
