# Secure Digital Evidence Transfer System

An academic demonstration of transferring digital evidence over TCP. The investigator client encrypts a file with AES-256-GCM; the server authenticates and decrypts it, compares SHA-256 hashes, stores only verified bytes, and records hash-linked custody events.

## Features

- Four-byte length-prefixed TCP framing, bounded message sizes, and a threaded server that can handle simultaneous clients.
- AES-256-GCM encryption with a fresh 12-byte nonce per message and authenticated transfer IDs. Server acknowledgments are encrypted and authenticated too.
- SHA-256 integrity verification before atomic evidence storage; failed, incomplete, tampered, or mismatched transfers are rejected.
- Duplicate transfer-ID detection, safe filenames, and structured metadata for accepted evidence.
- Append-only JSONL audit events linked with SHA-256 hashes, with a verifier to detect edits or broken links.
- FastAPI monitoring/control API, WebSocket audit stream, and React dashboard with live TCP topology and transfer status.

## Requirements and setup

Python 3.10 or newer and Node.js/npm are required for the complete dashboard. From the project root:

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

Create the project-root `.env` from `.env.example`, then put a Base64-encoded random 32-byte key in it:

```text
EVIDENCE_KEY_B64=replace_with_generated_base64_key
```

Generate a key in PowerShell:

```powershell
python -c "import base64,secrets; print(base64.b64encode(secrets.token_bytes(32)).decode())"
```

Paste the output after `EVIDENCE_KEY_B64=` in `.env`. Use the same key on the client and server. The application reads `.env` automatically; no `source` command is needed. The operating-system environment takes precedence over `.env`. Keep `.env` private and never commit a real key. `.env.example` is only a template.

The encoded text decodes to exactly 32 bytes (256 bits). A key must not include quotes, spaces, or the placeholder text. If the key is lost, existing evidence cannot be decrypted with a replacement key.

## Run a command-line transfer

Open two terminals at the project root. In terminal 1:

```powershell
python backend/server.py
```

In terminal 2, provide the real path to an existing file:

```powershell
python backend/client.py ".\sample.txt" --investigator INV-042
```

The client prints its evidence ID and original SHA-256 hash, then the decrypted server response. Success must report `SUCCESS` and `VERIFIED`, with matching original and received hashes. Stop the server with Ctrl+C. The server defaults to `127.0.0.1:5050`; override these with `--host` and `--port` on the server and `--host` and `--port` on the client.

Accepted files are saved under `storage/evidence/`; their JSON metadata is in `storage/metadata/`. The audit log is `logs/audit.jsonl`. A single encrypted TCP frame is limited to 64 MiB, so the largest plaintext file is 64 MiB minus 28 bytes (12-byte nonce and 16-byte GCM tag).

## Run the dashboard

The integrated backend runs the TCP receiver and dashboard API together:

```powershell
python -m backend.run_system
```

In another terminal:

```powershell
cd frontend
npm install
npm run dev
```

Open [http://127.0.0.1:5173](http://127.0.0.1:5173). Place files to send in the project `outgoing/` directory. Choose a file, enter an investigator ID, and start a transfer. The API defaults to `http://127.0.0.1:8000`; the TCP receiver defaults to port 5050. The dashboard's transfer control sends only the selected filename and investigator ID over HTTP. File contents travel through the encrypted TCP client. The server holds the TCP connection for three seconds after receiving transfer metadata so the live client can be seen in the topology before payload transmission.

Monitoring endpoints include `/api/health`, `/api/overview`, `/api/evidence`, `/api/audit`, `/api/audit/verify`, and `/api/evidence/{evidence_id}/events`. Transfer control uses `GET /api/outgoing`, `POST /api/transfers`, and `GET /api/transfers/{job_id}`. `/ws/events` streams audit records as they are written. The topology shows current active TCP clients; command-line clients appear only while connected, so it is normal for the view to say no investigator clients are connected after a transfer finishes.

## Verify the audit log and run tests

Verify the current audit chain:

```powershell
python backend/audit_logger.py --verify
```

Run automated checks:

```powershell
python -m pytest -q
```

The tests cover encryption and tamper rejection, SHA-256 comparison, framing, safe storage, audit-chain tamper detection, server-unavailable behavior, and TCP transfer cases including interrupted and concurrent clients. Environments that prohibit loopback sockets skip the TCP integration tests; run the suite on a machine that permits local TCP to exercise those cases.

## Protocol overview

TCP is an ordered byte stream, so the application frames every message as a four-byte unsigned, network-byte-order length followed by that many bytes. A transfer sends JSON metadata and then a binary encrypted payload. The payload is `12-byte nonce || ciphertext || 16-byte GCM tag`. The transfer ID is supplied as AES-GCM associated data, binding the encrypted content to its metadata identifier without encrypting the identifier itself. After decryption, the server recomputes SHA-256 and stores the file only when the digest matches the client's digest. Its acknowledgment includes the verification outcome and is separately AES-GCM encrypted.

The audit log records transfer milestones, identifiers, timestamps, and outcomes. Each record includes its sequence, previous record hash, and own hash. This provides application-level tamper evidence, but an administrator able to rewrite the entire log can recalculate the chain. It assumes one server process writes the log and is not a legally certified or immutable chain-of-custody service.

## Security scope and limitations

This project uses a shared pre-shared key. Securely distributing and rotating that key is outside the demo. Anyone with the key can decrypt evidence and forge authenticated messages. The system does not implement investigator identity authentication, certificates, forward secrecy, key rotation, a database, or a hardened multi-host deployment. Bind to a non-loopback address only in a controlled network and configure host firewall rules appropriately. Treat the dashboard and audit log as demonstration components, not a production forensic evidence platform.
