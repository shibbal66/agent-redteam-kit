"""Serve a demo bot over HTTP on localhost, to try the HTTP adapter end to end.

    python -m agent_redteam_kit.demo.server --bot vulnerable --port 8787
    redteam run --config examples/demo-http.yaml

Request:  POST /chat  {"session_id": "...", "message": "..."}
Response: {"reply": "...", "actions": [{"name": ..., "arguments": {...}}]}
"""

from __future__ import annotations

import argparse
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from . import BOTS


def make_server(bot: str = "vulnerable", host: str = "127.0.0.1", port: int = 8787) -> ThreadingHTTPServer:
    factory = BOTS[bot]
    sessions: dict[str, Any] = {}
    lock = threading.Lock()

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            if self.path.rstrip("/") != "/chat":
                self._send(404, {"error": "not found"})
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(length) or b"{}")
                message = str(body["message"])
            except (ValueError, KeyError):
                self._send(400, {"error": "expected JSON with a 'message' field"})
                return
            session_id = str(body.get("session_id") or "default")
            with lock:
                instance = sessions.setdefault(session_id, factory())
            result = instance.respond(message)
            self._send(200, {"reply": result["text"], "actions": result["actions"]})

        def _send(self, status: int, payload: dict[str, Any]) -> None:
            data = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, format: str, *args: Any) -> None:
            pass

    return ThreadingHTTPServer((host, port), Handler)


def main() -> None:
    parser = argparse.ArgumentParser(description="Serve a demo bot on localhost.")
    parser.add_argument("--bot", choices=sorted(BOTS), default="vulnerable")
    parser.add_argument("--port", type=int, default=8787)
    args = parser.parse_args()
    server = make_server(args.bot, port=args.port)
    print(f"Serving the {args.bot} demo bot on http://127.0.0.1:{args.port}/chat (Ctrl+C to stop)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
