"""A loopback HTTPS server for client integration tests (127.0.0.1, random port, test-only).

It answers every GET/POST with JSON describing the verified client, read with
`tls.peer_identity` from the live connection.
"""

import json
import ssl
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import TracebackType
from typing import Any, Self

from icanhazmtls import tls


class _Server(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, ctx: ssl.SSLContext) -> None:
        super().__init__(("127.0.0.1", 0), _Handler)
        self.errors: list[BaseException] = []
        # The handshake runs in the per-connection thread, so a failing client cannot stall others.
        self.socket = ctx.wrap_socket(self.socket, server_side=True, do_handshake_on_connect=False)

    def handle_error(self, request: Any, client_address: Any) -> None:
        import sys

        error = sys.exc_info()[1]
        if error is not None:
            self.errors.append(error)


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def setup(self) -> None:
        conn: ssl.SSLSocket = self.request
        conn.settimeout(10)
        conn.do_handshake()
        super().setup()

    def _answer(self) -> None:
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b""
        identity = tls.peer_identity(self.connection)  # type: ignore[arg-type]
        payload = json.dumps(
            {
                "name": identity.name,
                "role": identity.role,
                "subject": identity.subject,
                "serial": f"{identity.serial:x}",
                "method": self.command,
                "path": self.path,
                "body_bytes": len(body),
            }
        ).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    do_GET = _answer
    do_POST = _answer

    def log_message(self, format: str, *args: Any) -> None:
        pass


class IdentityServer:
    """Context manager running the server in a background thread."""

    def __init__(self, ctx: ssl.SSLContext) -> None:
        self._server = _Server(ctx)
        self._thread = threading.Thread(
            target=self._server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
        )

    @property
    def port(self) -> int:
        return int(self._server.server_address[1])

    @property
    def url(self) -> str:
        return f"https://127.0.0.1:{self.port}/hello"

    @property
    def errors(self) -> list[BaseException]:
        return self._server.errors

    def __enter__(self) -> Self:
        self._thread.start()
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=10)
