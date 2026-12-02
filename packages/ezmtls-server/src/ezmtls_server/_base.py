"""What every ezmtls-server server shares: the TLS listener and its protections.

Failure handling (see upcoming-changes.md, "Unattended failure list (ezmtls-server)"):
- The port is bound before anything else, so "address in use" is a clear error.
- TLS 1.3 with a required client certificate from the CA, no session tickets; a handshake must
  finish within `handshake_timeout` (scanners and stalled clients are closed, logged at debug
  level).
- At most `max_connections` at once; beyond that new connections are closed and a warning is logged
  (at most every `_CAP_LOG_EVERY` seconds).
- The certificate, key and CRL are watched every `reload_interval` seconds and reloaded when they
  change; a file that does not load leaves the previous ones in use (logged). The CRL's expiry is
  watched too: a warning within `crl_warning`, an error once it has expired (OpenSSL then refuses
  every client).
- A handler raising is logged and closes that connection only; the server keeps serving.
- `stop()` (or Ctrl+C / SIGTERM / Ctrl+Break with `run()`) stops accepting, gives open connections
  `stop_timeout` seconds, then cancels them; a second stop request (or signal) cancels them at once.
"""

import asyncio
import contextlib
import datetime as dt
import logging
import os
import signal
import socket
import ssl
import sys
import threading
import time
from collections.abc import Generator
from pathlib import Path
from types import FrameType
from typing import Any

from cryptography import x509

from ezmtls._net import bind
from ezmtls._x509 import now
from ezmtls.errors import EzmtlsError, PeerNotVerifiedError
from ezmtls.tls import PeerIdentity, ReloadableServerContext

log = logging.getLogger("ezmtls_server")

#: Where servers listen unless told otherwise: loopback. Other addresses must be asked for.
DEFAULT_LISTEN = "127.0.0.1:9443"
_CAP_LOG_EVERY = 10.0
_CLOSE_TIMEOUT = 1.0

StrPath = str | os.PathLike[str]
Passphrase = str | bytes


def parse_listen(listen: str) -> tuple[str, int]:
    """ "HOST:PORT" (IPv6 in brackets) into a host and a port, or an EzmtlsError."""
    host, sep, port = listen.rpartition(":")
    host = host.removeprefix("[").removesuffix("]")
    if not sep or not port.isascii() or not port.isdigit():
        raise EzmtlsError(f"listen on HOST:PORT (an IP address and a port), not {listen!r}")
    return host, int(port)


def _positive(name: str, value: float) -> float:
    if value <= 0:
        raise ValueError(f"{name} must be positive, not {value}")
    return value


class ServerBase:
    """The listener: subclasses implement `_handle` for one verified connection."""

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
        max_connections: int = 256,
        stop_timeout: float = 10.0,
        reload_interval: float = 5.0,
        crl_warning: dt.timedelta = dt.timedelta(days=1),
    ) -> None:
        self.handshake_timeout = _positive("handshake_timeout", handshake_timeout)
        self.idle_timeout = _positive("idle_timeout", idle_timeout)
        self.max_connections = int(_positive("max_connections", max_connections))
        self.stop_timeout = _positive("stop_timeout", stop_timeout)
        self.reload_interval = _positive("reload_interval", reload_interval)
        self.crl_warning = crl_warning
        self.tls = ReloadableServerContext(cert, key, ca=ca, crl=crl, key_passphrase=key_passphrase)
        self._watched = tuple(Path(p) for p in (cert, key, crl) if p is not None)
        self._crl = Path(crl) if crl is not None else None
        self._mtimes = self._current_mtimes()
        self._crl_next_update = self._read_crl_next_update()
        self._crl_state = "ok"
        self._stream_limit = 64 * 1024
        self._active: set[asyncio.Task[None]] = set()
        self._writers: set[asyncio.StreamWriter] = set()
        self._loop: asyncio.AbstractEventLoop | None = None
        self._stop_event: asyncio.Event | None = None
        self._force_event: asyncio.Event | None = None
        self._stop_requested = False
        self._last_cap_log = 0.0
        self._refused = 0
        self._port: int | None = None

    @property
    def port(self) -> int | None:
        """The port listened on while serving (useful with port 0), else None."""
        return self._port

    # ----- running ---------------------------------------------------------------------------

    def run(self, listen: str = DEFAULT_LISTEN, *, sock: socket.socket | None = None) -> None:
        """Serve until Ctrl+C, SIGTERM or Ctrl+Break (Windows), then stop gracefully; a second
        signal stops at once. Blocks; for use in a program's main thread."""
        with self._signals():
            asyncio.run(self.serve(listen, sock=sock))

    async def serve(
        self, listen: str = DEFAULT_LISTEN, *, sock: socket.socket | None = None
    ) -> None:
        """Serve until `stop()` is called or the task is cancelled. With `sock` (bound and
        listening), serve on it instead of binding `listen`. A stop asked for before this starts
        (a signal during start-up) makes it stop as soon as it is listening."""
        self._before_serve()
        if sock is None:
            sock = bind(*parse_listen(listen))
        self._loop = asyncio.get_running_loop()
        self._stop_event = asyncio.Event()
        self._force_event = asyncio.Event()
        if self._stop_requested:  # asked before the loop was known: stop() could not set it
            self._stop_event.set()
        server = await asyncio.start_server(
            self._accept,
            sock=sock,
            ssl=self.tls.context,
            ssl_handshake_timeout=self.handshake_timeout,
            limit=self._stream_limit,
        )
        self._port = int(sock.getsockname()[1])
        watcher = asyncio.create_task(self._watch(), name="ezmtls-server watcher")
        try:
            await server.start_serving()
            log.info("listening on %s port %d", sock.getsockname()[0], self._port)
            stopped = asyncio.create_task(self._stop_event.wait())
            done, _ = await asyncio.wait({stopped, watcher}, return_when=asyncio.FIRST_COMPLETED)
            stopped.cancel()
            if watcher in done:
                watcher.result()  # it only ends by raising: let that stop the server
        finally:
            server.close()  # no new connections
            await self._drain(self._force_event)
            # Server.wait_closed() waits for every connection's TLS shutdown, which a client that
            # never answers can hold up for asyncio's 30 s SSL shutdown timeout: abort leftovers.
            for writer in list(self._writers):
                writer.transport.abort()
            with contextlib.suppress(TimeoutError):
                async with asyncio.timeout(_CLOSE_TIMEOUT):
                    await server.wait_closed()
            watcher.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await watcher
            self._port = None
            self._loop = None
            self._stop_requested = False  # used up: a later serve() starts afresh
            log.info("stopped")

    def stop(self, force: bool = False) -> None:
        """Ask the server to stop (from any thread): open connections get `stop_timeout` seconds,
        or are cancelled at once with `force` (or when stop was already asked for)."""
        force = force or self._stop_requested
        self._stop_requested = True  # before reading the loop: serve() checks it after setting it
        loop = self._loop
        if loop is None:
            return  # serve() has not started: it sees _stop_requested

        def apply() -> None:
            if self._stop_event is not None:
                self._stop_event.set()
            if force and self._force_event is not None:
                self._force_event.set()

        with contextlib.suppress(RuntimeError):  # the loop has already closed
            loop.call_soon_threadsafe(apply)

    async def _drain(self, force_event: asyncio.Event) -> None:
        loop = asyncio.get_running_loop()
        deadline = loop.time() + self.stop_timeout
        if self._active:
            log.info(
                "waiting up to %g s for %d connection(s)", self.stop_timeout, len(self._active)
            )
        while self._active and not force_event.is_set():
            remaining = deadline - loop.time()
            if remaining <= 0:
                break
            forced = asyncio.create_task(force_event.wait())
            await asyncio.wait(
                {*self._active, forced}, timeout=remaining, return_when=asyncio.FIRST_COMPLETED
            )
            forced.cancel()
        pending = set(self._active)
        if pending:
            log.warning("cancelling %d connection(s) still open", len(pending))
            for task in pending:
                task.cancel()
            await asyncio.wait(pending, timeout=self.stop_timeout)

    @contextlib.contextmanager
    def _signals(self) -> Generator[None]:
        if threading.current_thread() is not threading.main_thread():
            yield
            return
        handled = [signal.SIGINT, signal.SIGTERM]
        if sys.platform == "win32":
            handled.append(signal.SIGBREAK)  # Windows: Ctrl+Break and console close

        def handler(sig: int, frame: FrameType | None) -> None:
            log.info("stopping (signal %d)", sig)
            self.stop()

        previous: dict[int, Any] = {sig: signal.signal(sig, handler) for sig in handled}
        try:
            yield
        finally:
            for sig, old in previous.items():
                signal.signal(sig, old)

    # ----- connections -----------------------------------------------------------------------

    async def _accept(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        task = asyncio.current_task()
        stopping = self._stop_event is None or self._stop_event.is_set()
        if task is None or stopping or len(self._active) >= self.max_connections:
            if not stopping:
                self._refuse()
            writer.transport.abort()
            return
        self._active.add(task)
        self._writers.add(writer)
        try:
            peer = self._peer(writer)
            if peer is not None:
                await self._handle(reader, writer, peer)
        except Exception:
            log.exception("unexpected error on a connection; closed it")
        finally:
            self._active.discard(task)
            await self._close(writer)
            self._writers.discard(writer)

    @staticmethod
    async def _close(writer: asyncio.StreamWriter) -> None:
        """Close gracefully (TLS close_notify) if the client answers within a second, else abort."""
        writer.close()
        try:
            async with asyncio.timeout(_CLOSE_TIMEOUT):
                await writer.wait_closed()
        except (Exception, asyncio.CancelledError):
            writer.transport.abort()

    def _before_serve(self) -> None:
        """Refuse to start when the subclass is not ready (no handler yet)."""

    async def _handle(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter, peer: PeerIdentity
    ) -> None:
        raise NotImplementedError

    def _refuse(self) -> None:
        self._refused += 1
        now_ = time.monotonic()
        if now_ - self._last_cap_log >= _CAP_LOG_EVERY:
            log.warning(
                "connection limit of %d reached: refused %d connection(s)",
                self.max_connections,
                self._refused,
            )
            self._last_cap_log = now_
            self._refused = 0

    @staticmethod
    def _peer(writer: asyncio.StreamWriter) -> PeerIdentity | None:
        ssl_object: ssl.SSLObject | None = writer.get_extra_info("ssl_object")
        der = ssl_object.getpeercert(binary_form=True) if ssl_object is not None else None
        if not der:
            return None
        try:
            return PeerIdentity.from_certificate(x509.load_der_x509_certificate(der))
        except PeerNotVerifiedError as exc:
            log.warning("refused a client: %s", exc)
            return None

    # ----- certificate, key and CRL ----------------------------------------------------------

    def _current_mtimes(self) -> tuple[int | None, ...]:
        def mtime(path: Path) -> int | None:
            try:
                return path.stat().st_mtime_ns
            except OSError:
                return None

        return tuple(mtime(p) for p in self._watched)

    def _read_crl_next_update(self) -> dt.datetime | None:
        """The earliest next-update of the CRLs in the file (a bundle may hold several)."""
        if self._crl is None:
            return None
        try:
            data = self._crl.read_bytes()
        except OSError:
            return None
        marker = b"-----BEGIN X509 CRL-----"
        times: list[dt.datetime] = []
        for block in data.split(marker)[1:]:
            with contextlib.suppress(ValueError):
                crl = x509.load_pem_x509_crl(marker + block)
                if crl.next_update_utc is not None:
                    times.append(crl.next_update_utc)
        return min(times) if times else None

    async def _watch(self) -> None:
        """Reload changed files and watch the CRL's expiry. Never ends on an error: a dead
        watcher would leave the server with an old CRL for good."""
        while True:
            await asyncio.sleep(self.reload_interval)
            try:
                self._check_files()
                self._check_crl_expiry()
            except Exception:
                log.exception("unexpected error watching the certificate files; retrying")

    def _check_files(self) -> None:
        mtimes = self._current_mtimes()
        if mtimes == self._mtimes:
            return
        self._mtimes = mtimes  # retried on the next change, not every interval
        try:
            self.tls.reload()
        except (OSError, ssl.SSLError, ValueError, EzmtlsError) as exc:
            log.error("could not reload the certificate, key or CRL; keeping the previous: %s", exc)
            return
        self._crl_next_update = self._read_crl_next_update()
        log.info("reloaded the certificate, key and CRL")

    def _check_crl_expiry(self) -> None:
        next_update = self._crl_next_update
        if next_update is None:
            return
        left = next_update - now()
        state = (
            "expired" if left <= dt.timedelta(0) else "soon" if left < self.crl_warning else "ok"
        )
        if state == self._crl_state:
            return
        self._crl_state = state
        if state == "expired":
            log.error(
                "the CRL expired at %s UTC: every client is refused until a fresh one is published",
                f"{next_update:%Y-%m-%d %H:%M}",
            )
        elif state == "soon":
            log.warning(
                "the CRL expires at %s UTC; publish a fresh one before then",
                f"{next_update:%Y-%m-%d %H:%M}",
            )
        else:
            log.info("the CRL is fresh again")
