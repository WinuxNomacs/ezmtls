"""A revoked client must not get back in by resuming a TLS session from before the revocation.

Run against the real CA service in direct mTLS mode (uvicorn), where resumption works; the CRL is
applied to new handshakes by the service's file watch.
"""

import socket
import ssl
import time

from service_harness import RunningService, make_runner

from ezcerts import CertificateAuthority
from ezmtls import tls


def _get(
    port: int, ctx: ssl.SSLContext, session: ssl.SSLSession | None = None
) -> tuple[ssl.SSLSession | None, bool, bytes]:
    """One HTTP request; returns the session, whether it was resumed, and the status line."""
    with socket.create_connection(("127.0.0.1", port), timeout=5) as raw:
        try:
            conn = ctx.wrap_socket(raw, server_hostname="127.0.0.1", session=session)
        except (ssl.SSLError, ConnectionError):
            return None, False, b""
        with conn:
            data = b""
            try:
                conn.sendall(b"GET /whoami HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
                while chunk := conn.recv(4096):
                    data += chunk
            except (ssl.SSLError, ConnectionError):
                pass
            return conn.session, bool(conn.session_reused), data.split(b"\r\n", 1)[0]


def _wait_until_refused(port: int, ctx: ssl.SSLContext) -> None:
    deadline = time.monotonic() + 5
    while _get(port, ctx)[2] and time.monotonic() < deadline:
        time.sleep(0.1)


def test_a_revoked_client_cannot_resume_a_session_from_before_the_revocation(
    ca: CertificateAuthority,
):
    ca.issue_server("ca-service", ["127.0.0.1"])
    alice = ca.issue_client("alice")
    client = tls.client_context(alice.fullchain_path, alice.key_path, ca=ca.root_cert_path)
    with RunningService(make_runner(ca, public_tls_cert="ca-service")) as service:
        port = service.runner.ports["public"]
        session, _, status = _get(port, client)
        assert status == b"HTTP/1.1 200 OK"
        ca.revoke("alice")  # the CLI on the CA host; the service's file watch applies it
        _wait_until_refused(port, client)
        assert _get(port, client)[2] == b"", "a full handshake with the revoked certificate fails"
        _, reused, resumed = _get(port, client, session=session)
        assert (reused, resumed) == (False, b""), "the session from before must not be resumable"
