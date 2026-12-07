"""Run the TCP evidence server and read-only dashboard API in one process."""

import argparse
import threading
import time

import uvicorn

from backend import server
from backend.api import app, configure_tcp_target
from backend.dashboard_state import snapshot


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tcp-host", default="127.0.0.1")
    parser.add_argument("--tcp-port", type=int, default=5050)
    parser.add_argument("--api-host", default="127.0.0.1")
    parser.add_argument("--api-port", type=int, default=8000)
    args = parser.parse_args()
    configure_tcp_target(args.tcp_host, args.tcp_port)

    tcp_thread = threading.Thread(
        target=server.serve,
        args=(args.tcp_host, args.tcp_port),
        name="evidence-tcp-server",
        daemon=True,
    )
    tcp_thread.start()
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        if snapshot()["server_online"]:
            break
        if not tcp_thread.is_alive():
            raise SystemExit("TCP evidence server failed to start; check its configuration or port")
        time.sleep(0.05)
    else:
        raise SystemExit("Timed out waiting for TCP evidence server to start")

    print(f"Dashboard API listening on http://{args.api_host}:{args.api_port}")
    print("Evidence payloads continue to use the TCP port, not HTTP.")
    uvicorn.run(app, host=args.api_host, port=args.api_port, log_level="info")


if __name__ == "__main__":
    main()
