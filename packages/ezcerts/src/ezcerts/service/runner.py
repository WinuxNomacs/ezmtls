"""Run the CA service: one process, one CA owner, a public listener and an optional admin listener.

Failure handling (see upcoming-changes.md, "CA service"):
- Ports are bound before anything starts, so "address in use" is a clear error, not a crash.
- The CRL refresh task is supervised: if it dies unexpectedly the whole service stops (exit code
  1) instead of quietly serving a CRL that will expire.
- SIGINT/SIGTERM (Ctrl+C / Ctrl+Break on Windows) stop both listeners gracefully; open requests
  get `graceful_timeout` seconds, then are cancelled; a second Ctrl+C forces the stop.
- Slow clients: header size is capped (h11); a connection must deliver a complete request head
  within `head_timeout` of opening, and again after each response (so a client that sends nothing,
  or drips bytes, is closed); request bodies have a size limit and a deadline (in the app);
  connections are capped at `MAX_CONNECTIONS` (beyond that, requests get 503).
"""

import asyncio
import contextlib
import ipaddress
import logging
import signal
import ssl
import sys
import threading
from collections.abc import Callable, Generator
from dataclasses import dataclass, field
from pathlib import Path
from types import FrameType
from typing import Any

import h11
import uvicorn
from starlette.applications import Starlette
from uvicorn.protocols.http.h11_impl import H11Protocol

from ezcerts.errors import EzcertsError
from ezcerts.service.app import (
    PEER_CERT_STATE,
    create_admin_app,
    create_public_app,
    identity_from_proxy,
    identity_from_tls,
)
from ezcerts.service.core import CAService, ServiceConfig
from ezmtls._net import bind
from ezmtls.tls import ReloadableServerContext

log = logging.getLogger(__name__)

MAX_HEADER_BYTES = 16 * 1024
MAX_CONNECTIONS = 256


class _PeerAwareH11(H11Protocol):
    """uvicorn's HTTP/1.1 protocol, adding the verified client certificate to every request and a
    deadline for each request head.

    uvicorn does not expose the TLS peer certificate to applications, so the DER certificate is
    copied into the per-connection `state` that uvicorn hands to each request's scope. uvicorn also
    starts no timer before the first request and cancels its keep-alive timer on every byte
    received, so a client that never completes a request would hold the connection forever.
    """

    head_timeout: float = 10.0
    _head_deadline: asyncio.TimerHandle | None = None

    def connection_made(self, transport: asyncio.Transport) -> None:  # type: ignore[override]
        super().connection_made(transport)
        ssl_object = transport.get_extra_info("ssl_object")
        der = ssl_object.getpeercert(binary_form=True) if ssl_object is not None else None
        self.app_state = {**self.app_state, PEER_CERT_STATE: der}
        self._arm_head_deadline()

    def handle_events(self) -> None:
        super().handle_events()
        # The head has arrived once h11 moved past waiting for it (the body has its own deadline).
        if self.conn.their_state is not h11.IDLE:
            self._cancel_head_deadline()

    def on_response_complete(self) -> None:
        self._arm_head_deadline()  # the next request (keep-alive) gets the same deadline
        super().on_response_complete()

    def connection_lost(self, exc: Exception | None) -> None:
        self._cancel_head_deadline()
        super().connection_lost(exc)

    def _arm_head_deadline(self) -> None:
        self._cancel_head_deadline()
        self._head_deadline = self.loop.call_later(self.head_timeout, self._head_too_slow)

    def _cancel_head_deadline(self) -> None:
        if self._head_deadline is not None:
            self._head_deadline.cancel()
            self._head_deadline = None

    def _head_too_slow(self) -> None:
        self._head_deadline = None
        if not self.transport.is_closing():
            log.debug("closing %s: no complete request head in time", self.client)
            self.transport.close()


class _Server(uvicorn.Server):
    """A uvicorn server that leaves signal handling to the runner (two servers share signals)."""

    @contextlib.contextmanager
    def capture_signals(self) -> Generator[None]:
        yield


@dataclass
class Listener:
    host: str
    port: int
    app: Starlette
    tls: ReloadableServerContext | None = None
    files: tuple[Path, ...] = ()
    """The certificate and key files the TLS context reloads when they change."""


def _uvicorn_config(
    listener: Listener, graceful_timeout: float, head_timeout: float = 10.0
) -> uvicorn.Config:
    tls = listener.tls
    factory: Callable[[uvicorn.Config, Callable[[], ssl.SSLContext]], ssl.SSLContext] | None = (
        (lambda _config, _default: tls.context) if tls is not None else None
    )
    return uvicorn.Config(
        listener.app,
        lifespan="off",
        http=type("_Protocol", (_PeerAwareH11,), {"head_timeout": head_timeout}),
        limit_concurrency=MAX_CONNECTIONS,
        ssl_context_factory=factory,
        # The client address must be the real TCP peer: trusted-proxy checks depend on it.
        proxy_headers=False,
        server_header=False,
        timeout_keep_alive=5,
        timeout_graceful_shutdown=int(graceful_timeout),
        h11_max_incomplete_event_size=MAX_HEADER_BYTES,
        log_config=None,
    )


@dataclass
class ServiceRunner:
    """Owns the event-loop side of the service. `run()` returns the process exit code."""

    config: ServiceConfig
    public: tuple[str, int]
    public_tls_cert: str | None = None
    """Name of a server certificate in the CA: the public listener serves mTLS itself (dev)."""
    admin: tuple[str, int] | None = None
    admin_cert: str | None = None
    tls_key_passphrase: str | None = None
    """Passphrase of the TLS certificates' keys (public and admin), when they are encrypted."""
    graceful_timeout: float = 10.0
    head_timeout: float = 10.0
    stop_timeout: float = 10.0
    """Seconds a stop waits for a running CA operation before abandoning it (see `serve`)."""
    ca_work_abandoned: bool = False
    """True when the stop gave up on a stuck CA operation: the process should exit at once."""
    _loop: asyncio.AbstractEventLoop | None = None
    """Seconds a connection gets to deliver a complete request head (also after each response)."""
    ready: threading.Event = field(default_factory=threading.Event)
    ports: dict[str, int] = field(default_factory=lambda: {})
    _servers: list[_Server] = field(default_factory=lambda: [])
    _stop_requested: bool = False

    def request_stop(self, force: bool = False) -> None:
        """Ask the service to stop (from any thread). Asked during start-up, it stops as soon as
        its listeners exist."""
        self._stop_requested = True  # before reading _servers: run() checks it after adding one
        for server in self._servers:
            server.should_exit = True
            if force:
                server.force_exit = True
        if force and self._loop is not None:
            # May be called from another thread (a signal handler runs on the loop's own thread).
            self._loop.call_soon_threadsafe(self._force_close)

    def _force_close(self) -> None:
        """uvicorn's force_exit only skips its waiting loops: cancel the requests in flight and
        close their connections, so the stop does not wait for them."""
        for server in self._servers:
            for task in list(server.server_state.tasks):
                task.cancel()
            for connection in list(server.server_state.connections):
                transport = getattr(connection, "transport", None)
                if transport is not None:
                    transport.close()

    async def run(self) -> int:
        self._loop = asyncio.get_running_loop()
        if self.admin is not None:
            host = self.admin[0]
            try:
                loopback = ipaddress.ip_address(host).is_loopback
            except ValueError:
                loopback = False
            if not loopback:
                raise EzcertsError(f"the admin API only listens on loopback, not {host}")
            if self.admin_cert is None:
                raise EzcertsError("the admin listener needs a server certificate (admin_cert)")
        sockets = {"public": bind(*self.public)}
        service = CAService(self.config)
        try:
            if self.admin is not None:
                sockets["admin"] = bind(*self.admin)
            self.ports = {k: s.getsockname()[1] for k, s in sockets.items()}
            await service.start()
        except BaseException:
            # A failed start (a wrong passphrase, a port in use) leaves nothing behind.
            await service.stop()
            for s in sockets.values():
                s.close()
            raise
        try:
            listeners = await self._listeners(service)
            for name, listener in listeners.items():
                if listener.tls is not None:
                    service.add_listener(name, listener.tls.reload, listener.files)
                config = _uvicorn_config(listener, self.graceful_timeout, self.head_timeout)
                self._servers.append(_Server(config))
                if self._stop_requested:  # asked during start-up, before this server existed
                    self._servers[-1].should_exit = True
            crl_task = asyncio.create_task(service.crl_loop(), name="crl-refresh")
            failure: list[BaseException] = []

            def supervise(task: asyncio.Task[None]) -> None:
                if task.cancelled():
                    return
                error = task.exception()
                if error is not None:
                    log.critical(
                        "CRL refresh stopped unexpectedly; stopping the service", exc_info=error
                    )
                    failure.append(error)
                    self.request_stop()

            crl_task.add_done_callback(supervise)
            with self._signals():
                serving = [
                    asyncio.create_task(server.serve(sockets=[sockets[name]]))
                    for name, server in zip(listeners, self._servers, strict=True)
                ]
                started = asyncio.create_task(self._announce_when_started())
                await asyncio.gather(*serving)
                started.cancel()
            if not crl_task.done():
                crl_task.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await crl_task
            return 1 if failure else 0
        finally:
            forced = any(s.force_exit for s in self._servers)
            if not await service.stop(self.stop_timeout if forced else None):
                self.ca_work_abandoned = True
            for s in sockets.values():
                s.close()

    async def _listeners(self, service: CAService) -> dict[str, Listener]:
        # CA lookups run on the CA thread: its SQLite connection belongs there.
        ca = service.ca
        result: dict[str, Listener] = {}
        if self.public_tls_cert is not None:
            cert = await service.call(ca.get, self.public_tls_cert)
            tls = ReloadableServerContext(
                cert.fullchain_path,
                cert.key_path,
                ca=ca.root_cert_path,
                crl=ca.crl_bundle_path,
                key_passphrase=self.tls_key_passphrase,
                require_client_cert=False,  # CA certs and CRLs are fetched without one
            )
            app = create_public_app(service, identity_from_tls)
            files = (cert.fullchain_path, cert.key_path)
            result["public"] = Listener(*self.public, app=app, tls=tls, files=files)
        else:
            chain = ca.home / "intermediate" / "chain.pem"
            if self.config.proxy_secret is None:
                log.warning(
                    "no proxy secret: identity headers are believed from any process at %s,"
                    " including other local users; pass --proxy-secret-file",
                    ", ".join(self.config.trusted_proxies),
                )
            source = identity_from_proxy(
                self.config.trusted_proxies, chain, self.config.proxy_secret
            )
            app = create_public_app(service, source)
            result["public"] = Listener(*self.public, app=app)
        if self.admin is not None and self.admin_cert is not None:
            cert = await service.call(ca.get, self.admin_cert)
            tls = ReloadableServerContext(
                cert.fullchain_path,
                cert.key_path,
                ca=ca.root_cert_path,
                crl=ca.crl_bundle_path,
                key_passphrase=self.tls_key_passphrase,
            )
            files = (cert.fullchain_path, cert.key_path)
            app = create_admin_app(service)
            result["admin"] = Listener(*self.admin, app=app, tls=tls, files=files)
        return result

    async def _announce_when_started(self) -> None:
        while not all(s.started for s in self._servers):
            if self._stop_requested:
                return
            await asyncio.sleep(0.02)
        for name, port in self.ports.items():
            log.info("%s listener ready on port %d", name, port)
        self.ready.set()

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
            self.request_stop(force=self._stop_requested and sig == signal.SIGINT)

        previous: dict[int, Any] = {sig: signal.signal(sig, handler) for sig in handled}
        try:
            yield
        finally:
            for sig, old in previous.items():
                signal.signal(sig, old)
