"""TCP framing helpers for the Secure Digital Evidence Transfer System."""

import json
import socket
import struct
from typing import Any

HEADER_SIZE = 4
MAX_MESSAGE_SIZE = 64 * 1024 * 1024


class ProtocolError(Exception):
    """Raised when a peer sends an invalid or incomplete framed message."""


def recv_exact(sock: socket.socket, length: int) -> bytes:
    """Read exactly *length* bytes, handling TCP's arbitrary chunk boundaries."""
    chunks = bytearray()
    while len(chunks) < length:
        try:
            chunk = sock.recv(length - len(chunks))
        except socket.timeout:
            raise
        except OSError as exc:
            raise ProtocolError(f"Socket read failed: {exc}") from exc
        if not chunk:
            raise ProtocolError("Peer disconnected before the message was complete")
        chunks.extend(chunk)
    return bytes(chunks)


def send_frame(sock: socket.socket, payload: bytes) -> None:
    """Send one length-prefixed byte message."""
    if len(payload) > MAX_MESSAGE_SIZE:
        raise ProtocolError(f"Message exceeds {MAX_MESSAGE_SIZE} byte limit")
    sock.sendall(struct.pack("!I", len(payload)) + payload)


def recv_frame(sock: socket.socket, max_size: int = MAX_MESSAGE_SIZE) -> bytes:
    """Receive one frame, rejecting oversized messages before allocating them."""
    (length,) = struct.unpack("!I", recv_exact(sock, HEADER_SIZE))
    if length > max_size:
        raise ProtocolError(f"Message length {length} exceeds {max_size} byte limit")
    return recv_exact(sock, length)


def send_json(sock: socket.socket, value: dict[str, Any]) -> None:
    """Serialize a JSON object and send it as one frame."""
    payload = json.dumps(value, separators=(",", ":")).encode("utf-8")
    send_frame(sock, payload)


def recv_json(sock: socket.socket, max_size: int = MAX_MESSAGE_SIZE) -> dict[str, Any]:
    """Receive a frame and decode a JSON object."""
    try:
        value = json.loads(recv_frame(sock, max_size=max_size).decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ProtocolError("Message is not valid UTF-8 JSON") from exc
    if not isinstance(value, dict):
        raise ProtocolError("Expected a JSON object")
    return value
