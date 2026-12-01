"""Raw TLS: your `async` handler gets each verified client's connection (protocols other than HTTP).

```python
server = TLSServer("fullchain.pem", "key.pem", ca="ca.crt", crl="crl-bundle.pem")

@server.handler
async def handle(conn: Connection) -> None:
    await conn.write(f"hello {conn.peer.name}\\n".encode())
    while line := await conn.readline():
        await conn.write(line)

server.run("127.0.0.1:9443")
```
"""

import asyncio
import contextlib
import datetime as dt
import inspect
import logging
import ssl
from collections.abc import AsyncGenerator, Awaitable, Callable

from ezmtls.errors import EzmtlsError
from ezmtls.tls import PeerIdentity
from ezmtls_server._base import DEFAULT_LISTEN, Passphrase, ServerBase, StrPath
from ezmtls_server.errors import IdleTimeoutError, LineTooLongError

__all__ = ["DEFAULT_LISTEN", "Connection", "Handler", "TLSServer"]

log = logging.getLogger("ezmtls_server")

Handler = Callable[["Connection"], Awaitable[None]]
"""An `async def handler(conn)`: serves one client, then returns (the connection is closed)."""


class Connection:
    """One verified client. Every read and write waits at most the server's `idle_timeout`, then
    raises IdleTimeoutError; a client that disconnects raises ConnectionError (or ends reads with
    b"")."""

    def __init__(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        peer: PeerIdentity,
        idle_timeout: float,
        max_line: int,
    ) -> None:
        self._reader = reader
        self._writer = writer
        self._idle = idle_timeout
        self._max_line = max_line
        self.peer = peer
        """Who the client is, from its verified certificate."""
        address = writer.get_extra_info("peername")
        self.remote: tuple[str, int] = (str(address[0]), int(address[1]))
        """The client's address and port."""

    async def read(self, n: int = 65536) -> bytes:
        """Up to `n` bytes as soon as some arrive; b"" once the client has finished sending."""
        async with self._deadline("data"):
            return await self._reader.read(n)

    async def readline(self) -> bytes:
        """One line including its b"\\n" (the last line may lack it); b"" once the client has
        finished sending. A line over `max_line` bytes raises LineTooLongError."""
        try:
            async with self._deadline("line"):
                return await self._reader.readline()
        except (asyncio.LimitOverrunError, ValueError) as exc:
            raise LineTooLongError(f"the client sent a line over {self._max_line} bytes") from exc

    async def readexactly(self, n: int) -> bytes:
        """Exactly `n` bytes; asyncio.IncompleteReadError (an EOFError) if the client stops
        sending first."""
        async with self._deadline("data"):
            return await self._reader.readexactly(n)

    async def write(self, data: bytes) -> None:
        """Send `data`, waiting until the client has taken it in (or the idle timeout)."""
        self._writer.write(data)
        async with self._deadline("read of what was sent"):
            await self._writer.drain()

    def close(self) -> None:
        """Close the connection now (the server also closes it when the handler returns)."""
        self._writer.close()

    @contextlib.asynccontextmanager
    async def _deadline(self, what: str) -> AsyncGenerator[None]:
        try:
            async with asyncio.timeout(self._idle):
                yield
        except TimeoutError:
            raise IdleTimeoutError(f"no {what} from the client within {self._idle:g} s") from None


class TLSServer(ServerBase):
    """A raw TLS server requiring client certificates from your CA. Give it one `async` handler
    with `@server.handler`, then `server.run()` (or `await server.serve()` in your event loop).

    `cert` is the server's certificate chain (fullchain.pem) with `key`, or a single file holding
    both; `ca` the CA certificate clients must chain to; `crl` the CRL bundle checked for every
    client (reloaded when it changes). Limits: a handshake within `handshake_timeout` seconds; each
    read and write within `idle_timeout`; lines up to `max_line` bytes; at most `max_connections`
    at once; with `handler_timeout`, a handler running longer is cancelled.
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
        idle_timeout: float = 60.0,
        max_line: int = 64 * 1024,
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
        if max_line < 1:
            raise ValueError(f"max_line must be positive, not {max_line}")
        if handler_timeout is not None and handler_timeout <= 0:
            raise ValueError(f"handler_timeout must be positive, not {handler_timeout}")
        self.max_line = max_line
        self.handler_timeout = handler_timeout
        self._stream_limit = max_line
        self._handler: Handler | None = None

    def handler(self, fn: Handler) -> Handler:
        """Decorator: the `async def` function that serves each connection."""
        if not inspect.iscoroutinefunction(fn):
            raise TypeError("the handler must be an `async def` function")
        self._handler = fn
        return fn

    def _before_serve(self) -> None:
        if self._handler is None:
            raise EzmtlsError("no handler: decorate an `async def` function with @server.handler")

    async def _handle(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter, peer: PeerIdentity
    ) -> None:
        handler = self._handler
        if handler is None:  # serve() refuses to start without one
            return
        conn = Connection(reader, writer, peer, self.idle_timeout, self.max_line)
        try:
            async with asyncio.timeout(self.handler_timeout):
                await handler(conn)
        except (IdleTimeoutError, LineTooLongError) as exc:
            log.debug("closed %s (%s): %s", peer.name or peer.subject, conn.remote[0], exc)
        except TimeoutError:
            log.warning(
                "the handler for %s ran over %g s; closed the connection",
                peer.name or peer.subject,
                self.handler_timeout,
            )
        except (ConnectionError, ssl.SSLError, asyncio.IncompleteReadError) as exc:
            log.debug("connection with %s ended: %s", peer.name or peer.subject, exc)
