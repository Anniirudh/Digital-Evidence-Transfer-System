"""Dashboard API and WebSocket audit event stream.

Monitoring routes are read-only. A control route can start a local Python
TCP client by filename; evidence bytes are never accepted over HTTP.
"""

import asyncio
import json
import threading
import uuid
from typing import Any
from pathlib import Path

from fastapi import FastAPI, HTTPException, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from .audit_logger import AUDIT_PATH, verify_audit_log
from .dashboard_state import create_job, job_snapshot, snapshot, update_job
from .evidence_manager import METADATA_DIR

app = FastAPI(title="Secure Evidence Transfer Dashboard API", version="1.0.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=["*"],
)
PROJECT_ROOT = Path(__file__).resolve().parent.parent
OUTGOING_DIR = PROJECT_ROOT / "outgoing"
TCP_TARGET_HOST = "127.0.0.1"
TCP_TARGET_PORT = 5050


class TransferRequest(BaseModel):
    filename: str = Field(min_length=1, max_length=255)
    investigator_id: str = Field(min_length=1, max_length=80)
    display_hold_seconds: float = Field(default=3, ge=0, le=5)


def configure_tcp_target(host: str, port: int) -> None:
    """Configure the local TCP endpoint used by dashboard-started transfers."""
    global TCP_TARGET_HOST, TCP_TARGET_PORT
    TCP_TARGET_HOST, TCP_TARGET_PORT = host, port


def _metadata_records() -> list[dict[str, Any]]:
    records = []
    if not METADATA_DIR.exists():
        return records
    for path in METADATA_DIR.glob("*.json"):
        try:
            item = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(item, dict):
                records.append(item)
        except (OSError, json.JSONDecodeError):
            continue
    return sorted(records, key=lambda item: item.get("received_at", item.get("timestamp", "")), reverse=True)


def _audit_records(after_sequence: int = 0) -> list[dict[str, Any]]:
    if not AUDIT_PATH.exists():
        return []
    records = []
    try:
        with AUDIT_PATH.open("r", encoding="utf-8") as stream:
            for line in stream:
                try:
                    record = json.loads(line)
                except json.JSONDecodeError:
                    continue  # A partially written final line is skipped until it is complete.
                if isinstance(record, dict) and record.get("sequence", 0) > after_sequence:
                    records.append(record)
    except OSError:
        return []
    return records


@app.get("/api/health")
def health() -> dict[str, str]:
    return {"status": "ok", "service": "dashboard-api"}


@app.get("/api/overview")
def overview() -> dict[str, Any]:
    state = snapshot()
    evidence = _metadata_records()
    audit = _audit_records()
    failed_integrity_checks = sum(
        1 for event in audit
        if event.get("event") == "integrity_verification_completed"
        and event.get("details", {}).get("integrity") == "FAILED"
    )
    return {
        **state,
        "connected_count": len(state["connected_investigators"]),
        "total_evidence_files": len(evidence),
        "successful_transfers": sum(1 for item in evidence if item.get("integrity") == "VERIFIED"),
        "failed_integrity_checks": failed_integrity_checks,
        "total_data_bytes": sum(int(item.get("file_size", 0)) for item in evidence),
    }


@app.get("/api/evidence")
def evidence_list() -> list[dict[str, Any]]:
    return _metadata_records()


@app.get("/api/outgoing")
def outgoing_files() -> list[dict[str, Any]]:
    """List local files available for TCP transfer from the dedicated folder."""
    OUTGOING_DIR.mkdir(parents=True, exist_ok=True)
    base = OUTGOING_DIR.resolve()
    result = []
    for path in OUTGOING_DIR.iterdir():
        try:
            resolved = path.resolve(strict=True)
            if not path.name.startswith(".") and path.is_file() and resolved.parent == base:
                result.append({"filename": path.name, "file_size": path.stat().st_size})
        except OSError:
            continue
    return sorted(result, key=lambda item: item["filename"].lower())


@app.post("/api/transfers", status_code=202)
def start_transfer(request: TransferRequest) -> dict[str, Any]:
    """Ask the local process to send an outgoing-folder file over TCP.

    The HTTP body carries only a filename and investigator ID. File bytes are
    read locally and sent from the Python TCP client to the evidence listener.
    """
    filename = request.filename.strip()
    if filename in {".", ".."} or filename.startswith(".") or "/" in filename or "\\" in filename:
        raise HTTPException(status_code=400, detail="Choose a filename from the outgoing folder")
    if any(ord(character) < 32 for character in filename):
        raise HTTPException(status_code=400, detail="Filename contains unsupported characters")
    base = OUTGOING_DIR.resolve()
    candidate = OUTGOING_DIR / filename
    try:
        resolved = candidate.resolve(strict=True)
    except OSError as exc:
        raise HTTPException(status_code=404, detail="File not found in outgoing folder") from exc
    if resolved.parent != base or not resolved.is_file():
        raise HTTPException(status_code=404, detail="File not found in outgoing folder")
    if not request.investigator_id.strip():
        raise HTTPException(status_code=400, detail="Investigator ID is required")

    job_id = uuid.uuid4().hex
    create_job(job_id, filename, request.investigator_id.strip())

    def run_tcp_client() -> None:
        update_job(job_id, "CONNECTING")
        try:
            from .client import transfer_file
            response = transfer_file(
                resolved,
                TCP_TARGET_HOST,
                TCP_TARGET_PORT,
                request.investigator_id.strip(),
                status_callback=lambda status: update_job(job_id, status),
                display_hold_seconds=request.display_hold_seconds,
            )
            succeeded = response.get("status") == "SUCCESS" and response.get("integrity") == "VERIFIED"
            update_job(job_id, "COMPLETED" if succeeded else "FAILED", response=response)
        except Exception as exc:  # The failure is returned in this transfer's job status.
            update_job(job_id, "FAILED", error=str(exc)[:240])

    threading.Thread(target=run_tcp_client, name=f"dashboard-transfer-{job_id[:8]}", daemon=True).start()
    return {"job_id": job_id, "status": "QUEUED", "filename": filename}


@app.get("/api/transfers/{job_id}")
def transfer_status(job_id: str) -> dict[str, Any]:
    job = job_snapshot(job_id)
    if not job:
        raise HTTPException(status_code=404, detail="Transfer job not found")
    return job


@app.get("/api/evidence/{evidence_id}/events")
def evidence_timeline(evidence_id: str) -> list[dict[str, Any]]:
    timeline = [item for item in _audit_records() if item.get("evidence_id") == evidence_id]
    if not timeline and not any(item.get("evidence_id") == evidence_id for item in _metadata_records()):
        raise HTTPException(status_code=404, detail="Evidence ID not found")
    return timeline


@app.get("/api/audit")
def audit_logs(limit: int = 100) -> list[dict[str, Any]]:
    if not 1 <= limit <= 1000:
        raise HTTPException(status_code=422, detail="limit must be between 1 and 1000")
    return _audit_records()[-limit:][::-1]


@app.get("/api/audit/verify")
def audit_verify() -> dict[str, Any]:
    try:
        _, count, head = verify_audit_log()
        return {"valid": True, "record_count": count, "chain_head": head}
    except OSError as exc:
        return {"valid": False, "error": str(exc)}


@app.websocket("/ws/events")
async def event_stream(websocket: WebSocket) -> None:
    """Stream only records actually appended to the backend audit log."""
    await websocket.accept()
    try:
        try:
            cursor = int(websocket.query_params.get("after", "0"))
        except ValueError:
            cursor = 0
        if cursor <= 0:
            initial = await asyncio.to_thread(_audit_records)
            for event in initial[-50:]:
                await websocket.send_json(event)
                cursor = max(cursor, int(event.get("sequence", 0)))
        while True:
            # A short receive timeout lets the server notice disconnected
            # browser tabs even when no new audit event arrives.
            try:
                await asyncio.wait_for(websocket.receive_text(), timeout=0.5)
            except TimeoutError:
                pass
            except WebSocketDisconnect:
                return
            events = await asyncio.to_thread(_audit_records, cursor)
            for event in events:
                await websocket.send_json(event)
                cursor = max(cursor, int(event.get("sequence", cursor)))
    except WebSocketDisconnect:
        return
