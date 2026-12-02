"""HTTPS: handler functions per method and path, each getting the request with the client's verified
identity. Handlers may be `async def` or plain functions (run in a worker thread).

```python
server = HTTPSServer("fullchain.pem", "key.pem", ca="ca.crt", crl="crl-bundle.pem")

@server.post("/upload/{name}")
def upload(req: Request) -> dict[str, object]:
    Path("inbox", req.peer.name or "unknown", req.params["name"]).write_bytes(req.body)
    return {"stored": len(req.body)}

server.run("0.0.0.0:8443")
```

HTTP/1.1 only, on h11. HEAD is answered by the GET handler, without the body. The path is
percent-decoded once; a segment that decodes to `.`, `..` or holds a slash, backslash or NUL is
refused, so a `{name}` value is always one plain path segment. Every request is answered:
- 400: malformed, a refused path segment, or Content-Length together with Transfer-Encoding;
- 404, 405: no such path, or not with this method;
- 408: the head or body too slow;
- 413, 431: a body over `max_body`, a head over `max_header_bytes`;
- 501: a transfer coding other than chunked;
- 503: a handler over `handler_timeout`;
- 500: a handler error, or a result that cannot be sent (logged with its traceback).
"""

import asyncio
import contextlib
import dataclasses
import datetime as dt
import http
import inspect
import json
import logging
import re
from collections.abc import Awaitable, Callable, Mapping
from typing import Any, cast
from urllib.parse import parse_qsl, unquote, urlsplit

import h11

from ezmtls.errors import EzmtlsError
from ezmtls.tls import PeerIdentity
from ezmtls_server._base import DEFAULT_LISTEN, Passphrase, ServerBase, StrPath
from ezmtls_server.errors import HTTPError

__all__ = ["DEFAULT_LISTEN", "HTTPSServer", "Request", "Response"]

log = logging.getLogger("ezmtls_server")

_READ_SIZE = 64 * 1024


@dataclasses.dataclass(frozen=True)
class Request:
    """One HTTP request from a verified client."""

    peer: PeerIdentity
    """Who the client is, from its verified certificate."""
    method: str
    path: str
    """The path, percent-decoded once, without the query string."""
    params: Mapping[str, str]
    """Values of the route's `{name}` segments (percent-decoded once)."""
    query: Mapping[str, str]
    """Query string values (the last one when a name repeats)."""
    headers: Mapping[str, str]
    """Header names in lower case; repeated headers joined with ", "."""
    body: bytes
    remote: tuple[str, int]
    """The client's address and port."""

    def text(self) -> str:
        """The body as UTF-8 text (400 if it is not)."""
        try:
            return self.body.decode("utf-8")
        except UnicodeDecodeError:
            raise HTTPError(400, "the body is not UTF-8 text") from None

    def json(self) -> Any:
        """The body parsed as JSON (400 if it is not)."""
        try:
            return json.loads(self.body)
        except ValueError:
            raise HTTPError(400, "the body is not valid JSON") from None


@dataclasses.dataclass
class Response:
    """What a handler may return for full control. Handlers may also return bytes
    (application/octet-stream), str (text/plain), a dict or list (JSON), or None (204)."""

    status: int = 200
    body: bytes | str | dict[str, Any] | list[Any] | None = None
    headers: Mapping[str, str] = dataclasses.field(default_factory=lambda: {})
    content_type: str | None = None


ResponseLike = Response | bytes | str | dict[str, Any] | list[Any] | None
RouteHandler = Callable[[Request], ResponseLike | Awaitable[ResponseLike]]


@dataclasses.dataclass(frozen=True)
class _Route:
    """A registered handler: `method` and `path` (with `{name}` segments)."""

    method: str
    path: str
    handler: RouteHandler
    pattern: re.Pattern[str] = dataclasses.field(repr=False, compare=False)


_REFUSED_IN_SEGMENT = re.compile(r"[/\\\x00]")


def _decode_path(raw: str) -> str | None:
    """The path percent-decoded once, segment by segment; None if a segment decodes to `.`, `..`
    or holds a slash, backslash or NUL (a path traversal through a `{name}` value)."""
    segments = [unquote(s) for s in raw.split("/")]
    for segment in segments[1:]:
        if segment in (".", "..") or _REFUSED_IN_SEGMENT.search(segment):
            return None
    return "/".join(segments)


_SEGMENT = re.compile(r"\{([A-Za-z_][A-Za-z0-9_]*)\}")


def _compile(path: str) -> re.Pattern[str]:
    if not path.startswith("/"):
        raise ValueError(f"a route path starts with '/', not {path!r}")
    out, last, names = "", 0, set[str]()
    for m in _SEGMENT.finditer(path):
        if m.group(1) in names:
            raise ValueError(f"{path!r} names {{{m.group(1)}}} twice")
        names.add(m.group(1))
        out += re.escape(path[last : m.start()]) + f"(?P<{m.group(1)}>[^/]+)"
        last = m.end()
    return re.compile(out + re.escape(path[last:]) + r"\Z")


class _Closed(Exception):
    """The client went away or sent nothing in time: close without a response."""


class _Fail(Exception):
    """A request head that cannot be answered through h11 (it is incomplete or malformed)."""

    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.message = message


class HTTPSServer(ServerBase):
    """An HTTPS server requiring client certificates from your CA. Register handlers with
    `@server.get(path)`, `.post`, `.put`, `.patch`, `.delete` (or `.route(method, path)`), then
    `server.run()` (or `await server.serve()` in your event loop).

    The certificate, CA, CRL, `handshake_timeout`, `max_connections`, `stop_timeout`,
    `reload_interval` and `crl_warning` work as for TLSServer. A request head must arrive within
    `head_timeout` seconds (also between requests on a kept-alive connection) and be at most
    `max_header_bytes`; a body within `body_timeout` and at most `max_body` bytes; every write
    within `idle_timeout`. With `handler_timeout`, a slower handler gets a 503 (an async one is
    cancelled; a plain function's thread runs on).
    """

    def __init__(
        self,
        cert: StrPath,
        key: StrPath | None = None,
        *,
        ca: StrPath,
        crl: StrPath | None = None,
        key_passphrase: Passphrase | None = None,
        handshake_timeout: float = 10.0,
        head_timeout: float = 10.0,
        body_timeout: float = 30.0,
        idle_timeout: float = 60.0,
        max_header_bytes: int = 16 * 1024,
        max_body: int = 1024 * 1024,
        max_connections: int = 256,
        handler_timeout: float | None = None,
        stop_timeout: float = 10.0,
        reload_interval: float = 5.0,
        crl_warning: dt.timedelta = dt.timedelta(days=1),
    ) -> None:
        super().__init__(
            cert,
            key,
            ca=ca,
            crl=crl,
            key_passphrase=key_passphrase,
            handshake_timeout=handshake_timeout,
            idle_timeout=idle_timeout,
            max_connections=max_connections,
            stop_timeout=stop_timeout,
            reload_interval=reload_interval,
            crl_warning=crl_warning,
        )
        for name, value in (
            ("head_timeout", head_timeout),
            ("body_timeout", body_timeout),
            ("max_header_bytes", max_header_bytes),
            ("max_body", max_body),
        ):
            if value <= 0:
                raise ValueError(f"{name} must be positive, not {value}")
        if handler_timeout is not None and handler_timeout <= 0:
            raise ValueError(f"handler_timeout must be positive, not {handler_timeout}")
        self.head_timeout = head_timeout
        self.body_timeout = body_timeout
        self.max_header_bytes = max_header_bytes
        self.max_body = max_body
        self.handler_timeout = handler_timeout
        self._routes: list[_Route] = []  # in registration order: the first match wins

    # ----- registering handlers --------------------------------------------------------------

    def route(self, method: str, path: str) -> Callable[[RouteHandler], RouteHandler]:
        """Decorator: `handler(request)` answers `method` requests to `path`. `{name}` in the
        path matches one segment, passed in `request.params`."""
        method = method.upper()
        pattern = _compile(path)

        def register(handler: RouteHandler) -> RouteHandler:
            if any(r.method == method and r.path == path for r in self._routes):
                raise ValueError(f"{method} {path} already has a handler")
            self._routes.append(_Route(method, path, handler, pattern))
            return handler

        return register

    def get(self, path: str) -> Callable[[RouteHandler], RouteHandler]:
        """Decorator for GET requests to `path`."""
        return self.route("GET", path)

    def post(self, path: str) -> Callable[[RouteHandler], RouteHandler]:
        """Decorator for POST requests to `path`."""
        return self.route("POST", path)

    def put(self, path: str) -> Callable[[RouteHandler], RouteHandler]:
        """Decorator for PUT requests to `path`."""
        return self.route("PUT", path)

    def patch(self, path: str) -> Callable[[RouteHandler], RouteHandler]:
        """Decorator for PATCH requests to `path`."""
        return self.route("PATCH", path)

    def delete(self, path: str) -> Callable[[RouteHandler], RouteHandler]:
        """Decorator for DELETE requests to `path`."""
        return self.route("DELETE", path)

    def _before_serve(self) -> None:
        if not self._routes:
            raise EzmtlsError("no handlers: register one with @server.get(...), .post(...), ...")

    # ----- one connection --------------------------------------------------------------------

    async def _handle(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter, peer: PeerIdentity
    ) -> None:
        conn = h11.Connection(h11.SERVER, max_incomplete_event_size=self.max_header_bytes)
        address = writer.get_extra_info("peername")
        remote = (str(address[0]), int(address[1]))
        try:
            while True:
                head = await self._read_head(conn, reader)
                if head is None:
                    return
                response = await self._answer(conn, reader, writer, head, peer, remote)
                await self._send(conn, writer, response, head=head.method == b"HEAD")
                if conn.our_state is not h11.DONE or conn.their_state is not h11.DONE:
                    return  # MUST_CLOSE (no keep-alive), or the request body was left unread
                conn.start_next_cycle()
        except _Closed:
            return
        except _Fail as exc:
            log.debug("answered %d to %s: %s", exc.status, peer.name or peer.subject, exc.message)
            await self._send_raw_error(writer, exc.status, exc.message)
        except (ConnectionError, TimeoutError, h11.LocalProtocolError) as exc:
            log.debug("connection with %s ended: %s", peer.name or peer.subject, exc)

    async def _read_head(
        self, conn: h11.Connection, reader: asyncio.StreamReader
    ) -> h11.Request | None:
        received = len(conn.trailing_data[0])  # bytes of this head already buffered (pipelining)
        try:
            async with asyncio.timeout(self.head_timeout):
                while True:
                    event = conn.next_event()
                    if isinstance(event, h11.Request):
                        # h11 limits only an incomplete head; one arriving whole is checked here.
                        if received - len(conn.trailing_data[0]) > self.max_header_bytes:
                            raise _Fail(
                                431, f"the request head is over {self.max_header_bytes} bytes"
                            )
                        return event
                    if isinstance(event, h11.ConnectionClosed):
                        return None
                    if event is h11.NEED_DATA:
                        data = await self._read_unless_stopping(conn, reader)
                        if data is None:
                            return None  # stopping, and this connection was between requests
                        received += len(data)
                        conn.receive_data(data)
        except TimeoutError:
            if conn.their_state is h11.IDLE and not conn.trailing_data[0]:
                return None  # nothing started: an idle kept-alive connection, closed quietly
            raise _Fail(408, f"no complete request head within {self.head_timeout:g} s") from None
        except h11.RemoteProtocolError as exc:
            raise _Fail(exc.error_status_hint, str(exc)) from None

    async def _read_unless_stopping(
        self, conn: h11.Connection, reader: asyncio.StreamReader
    ) -> bytes | None:
        """The next bytes of a request head; None if the server is stopping and no request has
        started on this connection (a kept-alive connection closes at once instead of waiting)."""
        stopping = self._stop_event
        idle = conn.their_state is h11.IDLE and not conn.trailing_data[0]
        if stopping is None or not idle:
            return await reader.read(_READ_SIZE)
        if stopping.is_set():
            return None
        read = asyncio.ensure_future(reader.read(_READ_SIZE))
        stop = asyncio.ensure_future(stopping.wait())
        try:
            await asyncio.wait({read, stop}, return_when=asyncio.FIRST_COMPLETED)
        finally:
            stop.cancel()
        if read.done():
            return read.result()
        read.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await read
        return None

    async def _answer(
        self,
        conn: h11.Connection,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        head: h11.Request,
        peer: PeerIdentity,
        remote: tuple[str, int],
    ) -> Response:
        headers: dict[str, str] = {}
        for name, value in head.headers:
            key = name.decode("latin-1")
            text = value.decode("latin-1")
            headers[key] = f"{headers[key]}, {text}" if key in headers else text
        if "transfer-encoding" in headers and "content-length" in headers:
            return _error(400, "Content-Length and Transfer-Encoding together are refused")
        if int(headers.get("content-length", "0")) > self.max_body:
            return _error(413, f"the body is over {self.max_body} bytes")
        method = head.method.decode("ascii", "replace")
        target = head.target.decode("ascii", "replace")
        split = urlsplit(target)
        path = _decode_path(split.path)
        if path is None:
            return _error(400, "a path segment decodes to '.', '..', a slash, backslash or NUL")
        found = [(r, m) for r in self._routes if (m := r.pattern.match(path))]
        if not found:
            return _error(404, f"nothing at {path}")
        wanted = "GET" if method == "HEAD" else method
        matching = [(r, m) for r, m in found if r.method == wanted]
        if not matching:
            methods = {r.method for r, _ in found}
            allowed = ", ".join(sorted(methods | ({"HEAD"} if "GET" in methods else set())))
            response = _error(405, f"{method} is not allowed here (allowed: {allowed})")
            response.headers = {"allow": allowed}
            return response
        try:
            body = await self._read_body(conn, reader, writer)
        except _BodyTooLarge:
            return _error(413, f"the body is over {self.max_body} bytes")
        except TimeoutError:
            return _error(408, f"the body did not arrive within {self.body_timeout:g} s")
        except h11.RemoteProtocolError as exc:
            return _error(exc.error_status_hint, str(exc))
        route, match = matching[0]
        request = Request(
            peer=peer,
            method=method,
            path=path,
            params=match.groupdict(),
            query=dict(parse_qsl(split.query, keep_blank_values=True)),
            headers=headers,
            body=body,
            remote=remote,
        )
        response = await self._call(route, request)
        log.info("%s %s %s -> %d", peer.name or peer.subject, method, path, response.status)
        return response

    async def _read_body(
        self, conn: h11.Connection, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> bytes:
        chunks: list[bytes] = []
        size = 0
        async with asyncio.timeout(self.body_timeout):
            while True:
                event = conn.next_event()
                if isinstance(event, h11.Data):
                    size += len(event.data)
                    if size > self.max_body:
                        raise _BodyTooLarge
                    chunks.append(event.data)
                elif isinstance(event, h11.EndOfMessage):
                    return b"".join(chunks)
                elif isinstance(event, h11.ConnectionClosed):
                    raise _Closed
                elif event is h11.NEED_DATA:
                    if conn.they_are_waiting_for_100_continue:
                        go_on = h11.InformationalResponse(status_code=100, headers=[])
                        writer.write(conn.send(go_on) or b"")
                    conn.receive_data(await reader.read(_READ_SIZE))

    async def _call(self, route: _Route, request: Request) -> Response:
        try:
            async with asyncio.timeout(self.handler_timeout):
                if inspect.iscoroutinefunction(route.handler):
                    result = await route.handler(request)
                else:
                    result = await asyncio.to_thread(route.handler, request)
            return _prepare(_to_response(result))
        except HTTPError as exc:
            return _error(exc.status, exc.message)
        except TimeoutError:
            log.warning(
                "%s %s ran over %g s; answered 503",
                request.method,
                route.path,
                self.handler_timeout,
            )
            return _error(503, "the request took too long; try again")
        except Exception:
            log.exception(
                "error in the handler for %s %s; answered 500", request.method, route.path
            )
            return _error(500, "internal error")

    async def _send(
        self,
        conn: h11.Connection,
        writer: asyncio.StreamWriter,
        response: Response,
        *,
        head: bool = False,
    ) -> None:
        """Send a prepared response (see `_prepare`). HEAD, 204 and 304 answers carry no body
        (h11 refuses one); a HEAD answer keeps the Content-Length the GET answer would have."""
        response = _prepare(response)  # a no-op for prepared ones; error answers are built here
        body = cast(bytes, response.body)
        headers = {k.lower(): v for k, v in response.headers.items()}
        if response.status in (204, 304):
            body = b""
            headers.pop("content-length", None)
            headers.pop("content-type", None)
        else:
            headers["content-length"] = str(len(body))
        if head:
            body = b""
        if conn.their_state is not h11.DONE:
            headers["connection"] = "close"  # the request body was not read: do not reuse
        out = bytearray()
        out += (
            conn.send(
                h11.Response(
                    status_code=response.status,
                    headers=list(headers.items()),
                    reason=_reason(response.status),
                )
            )
            or b""
        )
        if body:
            out += conn.send(h11.Data(data=body)) or b""
        out += conn.send(h11.EndOfMessage()) or b""
        writer.write(bytes(out))
        async with asyncio.timeout(self.idle_timeout):
            await writer.drain()

    async def _send_raw_error(
        self, writer: asyncio.StreamWriter, status: int, message: str
    ) -> None:
        """An error for a request head h11 could not take: written directly, then closed."""
        body = json.dumps({"error": message}).encode()
        head = (
            f"HTTP/1.1 {status} {_reason(status).decode()}\r\ncontent-type: application/json\r\n"
            f"content-length: {len(body)}\r\nconnection: close\r\n\r\n"
        )
        writer.write(head.encode("latin-1") + body)
        async with asyncio.timeout(self.idle_timeout):
            await writer.drain()


def _reason(status: int) -> bytes:
    try:
        return http.HTTPStatus(status).phrase.encode()
    except ValueError:
        return b""


class _BodyTooLarge(Exception):
    pass


def _error(status: int, message: str) -> Response:
    return Response(status=status, body={"error": message})


def _to_response(result: object) -> Response:
    if isinstance(result, Response):
        return result
    if result is None:
        return Response(status=204)
    if isinstance(result, bytes | str | dict | list):
        return Response(body=result)  # type: ignore[arg-type]
    raise TypeError(
        f"a handler returned {type(result).__name__}; return bytes, str, dict, list, "
        "None or a Response"
    )


def _prepare(response: Response) -> Response:
    """The response with its body encoded to bytes and its Content-Type set, checked so that h11
    will send it: raises (and the caller answers 500) for a body that cannot be encoded, a status
    outside 200-599 or a header h11 refuses, instead of dropping the connection mid-answer."""
    body = response.body
    content_type = response.content_type
    if body is None:
        data = b""
    elif isinstance(body, bytes):
        data, content_type = body, content_type or "application/octet-stream"
    elif isinstance(body, str):
        data, content_type = body.encode("utf-8"), content_type or "text/plain; charset=utf-8"
    else:
        data, content_type = json.dumps(body).encode("utf-8"), content_type or "application/json"
    if not 200 <= response.status <= 599:
        raise ValueError(f"a handler answered status {response.status}; use 200 to 599")
    headers = {k.lower(): v for k, v in response.headers.items()}
    if content_type and data and "content-type" not in headers:
        headers["content-type"] = content_type
    h11.Response(status_code=response.status, headers=list(headers.items()))  # h11's checks
    return Response(response.status, data, headers, content_type)
