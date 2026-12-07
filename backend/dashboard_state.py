"""Small thread-safe runtime state shared by the TCP server and dashboard API."""

import threading
from datetime import datetime, timezone
from typing import Any

_LOCK = threading.RLock()
_SERVER_ONLINE = False
_CONNECTED: dict[str, dict[str, Any]] = {}
_ACTIVE: dict[str, dict[str, Any]] = {}
_JOBS: dict[str, dict[str, Any]] = {}


def set_server_online(online: bool) -> None:
    global _SERVER_ONLINE
    with _LOCK:
        _SERVER_ONLINE = online


def connected(remote: str) -> None:
    with _LOCK:
        _CONNECTED[remote] = {"remote_address": remote, "investigator_id": None, "connected_at": datetime.now(timezone.utc).isoformat()}


def identify(remote: str, investigator_id: str) -> None:
    with _LOCK:
        if remote in _CONNECTED:
            _CONNECTED[remote]["investigator_id"] = investigator_id


def begin_transfer(remote: str, evidence_id: str, transfer_id: str, filename: str, investigator_id: str, file_size: int) -> None:
    with _LOCK:
        _ACTIVE[evidence_id] = {
            "evidence_id": evidence_id,
            "transfer_id": transfer_id,
            "filename": filename,
            "investigator_id": investigator_id,
            "file_size": file_size,
            "remote_address": remote,
            "status": "RECEIVING",
            "started_at": datetime.now(timezone.utc).isoformat(),
        }


def update_transfer(evidence_id: str, status: str) -> None:
    with _LOCK:
        if evidence_id in _ACTIVE:
            _ACTIVE[evidence_id]["status"] = status


def disconnect(remote: str) -> None:
    with _LOCK:
        _CONNECTED.pop(remote, None)
        for evidence_id in [key for key, value in _ACTIVE.items() if value["remote_address"] == remote]:
            _ACTIVE.pop(evidence_id, None)


def snapshot() -> dict[str, Any]:
    with _LOCK:
        return {
            "server_online": _SERVER_ONLINE,
            "connected_investigators": [dict(value) for value in _CONNECTED.values()],
            "active_transfers": [dict(value) for value in _ACTIVE.values()],
        }


def create_job(job_id: str, filename: str, investigator_id: str) -> None:
    with _LOCK:
        _JOBS[job_id] = {
            "job_id": job_id,
            "filename": filename,
            "investigator_id": investigator_id,
            "status": "QUEUED",
            "created_at": datetime.now(timezone.utc).isoformat(),
        }


def update_job(job_id: str, status: str, **details: Any) -> None:
    with _LOCK:
        if job_id in _JOBS:
            _JOBS[job_id].update({"status": status, "updated_at": datetime.now(timezone.utc).isoformat(), **details})


def job_snapshot(job_id: str) -> dict[str, Any] | None:
    with _LOCK:
        job = _JOBS.get(job_id)
        return dict(job) if job else None
