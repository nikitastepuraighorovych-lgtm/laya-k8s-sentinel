"""Localhost HTTP inference sidecar for LAYA Ops and Security decision schemas.

Design note:
    This server binds to 127.0.0.1:8090 inside the sentinel Pod so only the
    co-located controller container can query it—no cluster Service or Ingress
    exposes the model endpoint externally.
"""

from __future__ import annotations

import json
import os
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, Optional, Tuple

from laya_engine.backends import DecisionBackend, create_backend
from laya_engine.schemas import OPS_QUESTIONS, SECURITY_QUESTIONS, sanitize_digest

# Cap incoming HTTP payloads at 32 KiB; digests are <=1200 chars so anything larger is invalid.
MAX_BODY_BYTES = 32 * 1024


class LayaHTTPServer(ThreadingHTTPServer):
    """ThreadingHTTPServer carrying the configured DecisionBackend."""

    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, server_address: Tuple[str, int], backend: DecisionBackend) -> None:
        self.backend = backend
        super().__init__(server_address, LayaRequestHandler)


class LayaRequestHandler(BaseHTTPRequestHandler):
    server: LayaHTTPServer  # type: ignore[assignment]

    def log_message(self, format: str, *args: Any) -> None:
        if os.getenv("LAYA_QUIET_LOGS", "false").lower() != "true":
            super().log_message(format, *args)

    def _send_json(self, status: int, payload: Dict[str, Any]) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/healthz":
            self._send_json(HTTPStatus.OK, {"status": "ok"})
            return
        if self.path == "/readyz":
            self._send_json(
                HTTPStatus.OK,
                {"status": "ready", "backend": self.server.backend.name},
            )
            return
        self._send_json(HTTPStatus.NOT_FOUND, {"error": "not found"})

    def do_POST(self) -> None:  # noqa: N802
        if self.path not in ("/v1/decide/ops", "/v1/decide/security"):
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "not found"})
            return

        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid Content-Length"})
            return

        if length <= 0 or length > MAX_BODY_BYTES:
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {"error": f"payload must be between 1 and {MAX_BODY_BYTES} bytes"},
            )
            return

        raw_body = self.rfile.read(length)
        try:
            data = json.loads(raw_body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "malformed JSON"})
            return

        if not isinstance(data, dict) or not isinstance(data.get("digest"), str) or not data["digest"].strip():
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "missing non-empty 'digest' string"})
            return

        # Sanitize before inference so oversized or control-char inputs cannot overflow context.
        digest = sanitize_digest(data["digest"])
        questions = OPS_QUESTIONS if self.path == "/v1/decide/ops" else SECURITY_QUESTIONS
        try:
            result = self.server.backend.predict(digest, questions)
        except Exception as exc:  # pragma: no cover
            self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": str(exc)})
            return

        if os.getenv("LAYA_QUIET_LOGS", "false").lower() != "true":
            summary = {
                k: (v.get("choice") or v.get("score") or v.get("noul"), v.get("probability"))
                for k, v in (result.get("answers") or {}).items()
            }
            print(
                f"[laya-engine] POST {self.path} backend={result.get('backend')} "
                f"latency_ms={result.get('latency_ms')} answers={summary}",
                flush=True,
            )

        self._send_json(HTTPStatus.OK, result)


def create_server(
    host: str = "127.0.0.1",
    port: int = 8090,
    backend: Optional[DecisionBackend] = None,
) -> LayaHTTPServer:
    resolved_backend = backend or create_backend()
    return LayaHTTPServer((host, port), resolved_backend)


def main() -> None:
    host = os.getenv("LAYA_HOST", "127.0.0.1")
    port = int(os.getenv("LAYA_PORT", "8090"))
    server = create_server(host=host, port=port)
    print(
        f"[laya-engine] listening on http://{host}:{port} (backend={server.backend.name})",
        flush=True,
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
