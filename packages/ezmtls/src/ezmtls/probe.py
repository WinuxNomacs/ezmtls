"""Connect to an mTLS endpoint and report what happened (used by `ezmtls connect`)."""

import socket
import ssl
from dataclasses import dataclass
from urllib.parse import quote, urlsplit

from cryptography import x509

from ezmtls.errors import ProbeError
from ezmtls.tls import PeerIdentity

__all__ = ["ProbeResult", "probe"]

_REJECTED_HINT = (
    "the server rejected the connection after the handshake"
    " (is the client certificate issued by the CA the server trusts, unexpired and unrevoked?)"
)


@dataclass(frozen=True)
class ProbeResult:
    host: str
    port: int
    address: str
    tls_version: str
    cipher: str
    server: PeerIdentity
    http_status: str | None
    """The HTTP status line, for https:// targets."""
    data: bytes
    """The HTTP response body, or the first bytes the server sent for host:port targets."""
    closed_by_server: bool


def _parse_target(target: str) -> tuple[str, int, str | None]:
    """(host, port, path) where path is None for a raw TCP (host:port) target."""
    authority = target.split("://", 1)[-1].split("/", 1)[0]
    if authority.count(":") > 1 and "[" not in authority:
        raise ProbeError(f"write IPv6 addresses in brackets, such as [::1]:443, not {target!r}")
    try:
        return _target_parts(target)
    except ValueError as exc:
        raise ProbeError(f"not a valid target: {target!r} ({exc})") from exc


def _target_parts(target: str) -> tuple[str, int, str | None]:
    if "://" in target:
        parts = urlsplit(target)
        if parts.scheme != "https":
            raise ProbeError(
                f"only https:// URLs or host:port are supported, not {parts.scheme}://"
            )
        path = parts.path or "/"
        if parts.query:
            path += "?" + parts.query
        default_port: int | None = 443
    else:
        parts = urlsplit("//" + target)
        if parts.path:
            raise ProbeError(
                "a host:port target has no path; for HTTP use https://host:port/path,"
                f" not {target!r}"
            )
        path = None
        default_port = None
    try:
        port = parts.port if parts.port is not None else default_port
    except ValueError as exc:
        raise ProbeError(f"invalid port in {target!r}") from exc
    if port == 0:
        raise ProbeError(f"port 0 cannot be connected to: {target!r}")
    if not parts.hostname or port is None:
        raise ProbeError(f"give a URL (https://host[:port]/path) or host:port, not {target!r}")
    return parts.hostname, port, path


def probe(
    target: str,
    ctx: ssl.SSLContext,
    *,
    server_name: str | None = None,
    timeout: float = 10.0,
    read_limit: int = 64 * 1024,
) -> ProbeResult:
    """Connect with `ctx` (normally from `client_context`), make one request, report the result.

    For https:// targets a GET is sent and the response read. For host:port targets nothing is
    sent; whatever the server sends first within a short wait is returned. A server that closes
    the connection without sending anything raises ProbeError: that is how many refuse a client
    certificate after the handshake.
    """
    host, port, path = _parse_target(target)
    try:
        raw = socket.create_connection((host, port), timeout=timeout)
    except OSError as exc:
        raise ProbeError(f"could not connect to {host}:{port}: {exc}") from exc
    try:
        try:
            conn = ctx.wrap_socket(raw, server_hostname=server_name or host)
        except ssl.SSLCertVerificationError as exc:
            raise ProbeError(f"server certificate rejected: {exc.verify_message}") from exc
        except ssl.SSLError as exc:
            raise ProbeError(f"TLS handshake failed: {exc.reason or exc}") from exc
        except OSError as exc:
            raise ProbeError(f"connection lost during the TLS handshake: {exc}") from exc
        with conn:
            der = conn.getpeercert(binary_form=True)
            if not der:
                raise ProbeError("the server presented no certificate")
            cipher = conn.cipher()
            version = conn.version() or "unknown"
            server = PeerIdentity.from_certificate(x509.load_der_x509_certificate(der))
            address = str(conn.getpeername()[0])
            if path is not None:
                status, data, closed = _http_get(conn, host, port, path, read_limit)
            else:
                status, (data, closed) = None, _first_bytes(conn, min(timeout, 2.0), read_limit)
            return ProbeResult(
                host=host,
                port=port,
                address=address,
                tls_version=version,
                cipher=cipher[0] if cipher else "unknown",
                server=server,
                http_status=status,
                data=data,
                closed_by_server=closed,
            )
    finally:
        raw.close()


def _read_until_closed(conn: ssl.SSLSocket, limit: int) -> tuple[bytes, bool]:
    chunks: list[bytes] = []
    size = 0
    while size < limit:
        try:
            chunk = conn.recv(min(16384, limit - size))
        except ssl.SSLError as exc:
            if chunks:
                break
            raise ProbeError(f"{_REJECTED_HINT}: {exc.reason or exc}") from exc
        except ConnectionError as exc:
            if chunks:
                break
            raise ProbeError(f"{_REJECTED_HINT}: {exc}") from exc
        except TimeoutError:
            if chunks:  # a complete response from a server that keeps the connection open
                break
            raise ProbeError(f"no response within {conn.gettimeout():g} s") from None
        if not chunk:
            return b"".join(chunks), True
        chunks.append(chunk)
        size += len(chunk)
    return b"".join(chunks), False


def _http_get(
    conn: ssl.SSLSocket, host: str, port: int, path: str, limit: int
) -> tuple[str, bytes, bool]:
    try:
        ascii_host = host.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ProbeError(f"not a valid host name: {host!r}") from exc
    host_header = f"[{host}]" if ":" in host else ascii_host
    # Request lines are ASCII: percent-encode anything else (and spaces), keeping what is encoded.
    path = quote(path, safe="/?&=%:@!$'()*+,;~-._")
    if port != 443:
        host_header += f":{port}"
    request = (
        f"GET {path} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: ezmtls-connect\r\n"
        "Accept: */*\r\nConnection: close\r\n\r\n"
    )
    try:
        conn.sendall(request.encode("ascii"))
    except (ssl.SSLError, ConnectionError) as exc:
        raise ProbeError(f"{_REJECTED_HINT}: {exc}") from exc
    data, closed = _read_until_closed(conn, limit)
    if not data and closed:
        # Some servers (uvicorn on Windows) refuse a client certificate by closing the
        # connection after the handshake, with no TLS alert and no response.
        raise ProbeError(f"{_REJECTED_HINT}: it closed the connection without a response")
    head, sep, body = data.partition(b"\r\n\r\n")
    if not sep:
        if data.startswith(b"HTTP/") and len(data) >= limit:
            raise ProbeError(f"the response headers are longer than {limit} bytes")
        raise ProbeError("the server did not send an HTTP response")
    status = head.split(b"\r\n", 1)[0].decode("latin-1")
    return status, body, closed


def _first_bytes(conn: ssl.SSLSocket, wait: float, limit: int) -> tuple[bytes, bool]:
    conn.settimeout(wait)
    try:
        chunk = conn.recv(limit)
    except TimeoutError:
        return b"", False
    except ssl.SSLError as exc:
        raise ProbeError(f"{_REJECTED_HINT}: {exc.reason or exc}") from exc
    except ConnectionError as exc:
        raise ProbeError(f"{_REJECTED_HINT}: {exc}") from exc
    if not chunk:
        raise ProbeError(f"{_REJECTED_HINT}: it closed the connection without sending anything")
    return chunk, False
