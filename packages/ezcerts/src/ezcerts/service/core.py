"""The service's single owner of the CA: every CA operation runs on one worker thread.

The CA's methods are synchronous (CPU-bound signing, small file writes, SQLite), so they run off the
event loop, one at a time, on a dedicated thread that also opened the CA (SQLite connections belong
to the thread that made them). Requests never wait on a lock held by slow work in the loop.
"""

import asyncio
import contextlib
import datetime as dt
import functools
import logging
import sqlite3
import time
from collections.abc import Callable, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, TypeVar

from cryptography import x509

from ezcerts import _x509
from ezcerts.ca import CertificateAuthority
from ezcerts.errors import CABusyError, EzcertsError
from ezmtls.errors import EzmtlsError

log = logging.getLogger(__name__)

T = TypeVar("T")


@dataclass
class ServiceConfig:
    home: Path
    ca_passphrase: str
    renew_window_days: float = 10.0
    """Clients may renew within this many days of expiry."""
    revoke_on_renew: bool = False
    """Revoke the old certificate when a client renews (default: let it expire)."""
    allow_same_key_renewal: bool = False
    """Let a client renew with its current key (keys in hardware), on /renew and EST."""
    crl_days: int = 30
    """Lifetime of each published intermediate CRL."""
    crl_check_interval: float = 3600.0
    """Seconds between checks whether the CRL needs republishing."""
    crl_watch_interval: float = 5.0
    """Seconds between checks for a CRL written outside the service (the CLI revoking)."""
    max_body_bytes: int = 64 * 1024
    ca_call_timeout: float = 60.0
    """Seconds a request waits for a CA operation before getting 503 (the CA thread is stuck)."""
    body_timeout: float = 10.0
    trusted_proxies: tuple[str, ...] = ("127.0.0.1/32", "::1/128")
    proxy_secret: str | None = None
    """Proxy mode: the secret nginx sends in X-Ezmtls-Proxy-Secret (None: address only)."""


#: /health turns "degraded" this long before the root CRL expires (only the root key can renew it).
ROOT_CRL_WARNING = dt.timedelta(days=30)


@dataclass
class CRLHealth:
    next_update: dt.datetime | None = None
    root_next_update: dt.datetime | None = None
    """The root CRL: the service cannot renew it (no root key); someone must, in time."""
    last_published: dt.datetime | None = None
    last_error: str | None = None
    consecutive_failures: int = 0
    listener_errors: dict[str, str] = field(default_factory=lambda: {})
    """Listeners whose TLS context could not be reloaded (they keep the previous one)."""


@dataclass
class CAService:
    """Owns the CA for the lifetime of the service process."""

    config: ServiceConfig
    crl: CRLHealth = field(default_factory=CRLHealth)
    _listeners: list["_Listener"] = field(default_factory=lambda: [])
    _executor: ThreadPoolExecutor = field(
        default_factory=lambda: ThreadPoolExecutor(max_workers=1, thread_name_prefix="ezcerts-ca")
    )
    _ca: CertificateAuthority | None = None
    _busy_since: float | None = None
    _crl_mtime: int = 0

    # ----- lifecycle ---------------------------------------------------------------------------

    async def start(self) -> None:
        """Open the CA (unlocking the intermediate key) and publish a CRL if one is due."""
        self._ca = await self._run(
            CertificateAuthority.open, self.config.home, ca_passphrase=self.config.ca_passphrase
        )
        if self._ca.inventory_rebuilt:
            log.warning("the CA inventory was rebuilt from the files on disk at start")
        await self._read_expiry()
        self._crl_mtime = self._crl_mtime_now()
        try:
            await self.refresh_crl_if_due()  # also when the CRL is missing or damaged
        except (OSError, EzmtlsError, sqlite3.OperationalError) as exc:
            # Start anyway while the current CRL is valid; /health shows the problem.
            log.error("publishing the CRL at start failed (%s); will retry", exc)

    async def stop(self, timeout: float | None = None) -> bool:
        """Close the CA and its worker. With `timeout`, give up waiting for a stuck CA operation
        after that many seconds; returns False when it had to be abandoned."""
        ca, self._ca = self._ca, None
        try:
            async with asyncio.timeout(timeout):
                if ca is not None:
                    await self._run(ca.close)
                await asyncio.to_thread(self._executor.shutdown, wait=True)
        except TimeoutError:
            log.critical("a CA operation is still running after %s s; abandoning it", timeout)
            # The timeout cancelled the queued close along with its asyncio future: queue it again
            # directly, so it runs (on the CA thread, which owns the SQLite connection) if the
            # stuck operation ever finishes, instead of leaving the connection to the GC.
            if ca is not None:
                self._executor.submit(ca.close)
            self._executor.shutdown(wait=False)
            return False
        return True

    @property
    def ca(self) -> CertificateAuthority:
        if self._ca is None:
            raise EzcertsError("the CA service is not running")
        return self._ca

    def add_listener(self, name: str, reload: Callable[[], None], files: Sequence[Path]) -> None:
        """Call `reload` (in the event loop) after a new CRL is published and whenever one of
        `files` (the listener's certificate and key) changes; failures show in /health."""
        listener = _Listener(name, reload, tuple(files))
        listener.mtimes = listener.current_mtimes()
        self._listeners.append(listener)

    def _reload(self, listener: "_Listener") -> None:
        try:
            listener.reload()
        except Exception as exc:
            # The listener keeps serving its previous context; say so loudly, and in /health.
            self.crl.listener_errors[listener.name] = _public_error(exc)
            log.exception("could not reload the %s listener's TLS context", listener.name)
        else:
            self.crl.listener_errors.pop(listener.name, None)

    async def _run(self, fn: Callable[..., T], *args: Any, **kwargs: Any) -> T:
        loop = asyncio.get_running_loop()
        return await loop.run_in_executor(
            self._executor, functools.partial(self._timed, fn, *args, **kwargs)
        )

    def _timed(self, fn: Callable[..., T], *args: Any, **kwargs: Any) -> T:
        """Runs on the CA thread: remembers since when it is busy, for /health. Each operation
        reads the inventory afresh, so changes by other processes (the CLI) are seen even where
        file sharing caches open files (Docker Desktop for Mac)."""
        self._busy_since = time.monotonic()
        try:
            if self._ca is not None:
                self._ca._reopen_inventory()  # pyright: ignore[reportPrivateUsage]
            return fn(*args, **kwargs)
        finally:
            self._busy_since = None

    async def call(self, fn: Callable[..., T], *args: Any, **kwargs: Any) -> T:
        """Run a CA operation on the CA thread. Listeners are told if the CRL may have changed."""
        before = self._crl_mtime_now()
        try:
            async with asyncio.timeout(self.config.ca_call_timeout):
                return await self._run(fn, *args, **kwargs)
        except TimeoutError:
            # The CA thread keeps working on it; the request is answered instead of waiting.
            raise CABusyError(
                "the CA is busy with an operation that is taking too long; try again later"
            ) from None
        finally:
            if self._crl_mtime_now() != before:
                self._crl_published()

    def _crl_mtime_now(self) -> int:
        """The CRL file's modification time, 0 when it is missing (then it must be republished)."""
        try:
            return self.ca.ca_crl_path.stat().st_mtime_ns
        except OSError:
            return 0

    async def _read_expiry(self) -> None:
        try:
            self.crl.next_update, self.crl.root_next_update = await self._run(self.ca.crl_expiry)
        except (OSError, ValueError, EzmtlsError):
            pass  # unreadable: the due check republishes it; /health keeps the last known times

    def _crl_unreadable(self) -> bool:
        try:
            x509.load_pem_x509_crl(self.ca.ca_crl_path.read_bytes())
        except (OSError, ValueError):
            return True
        return False

    # ----- CRL refresh -------------------------------------------------------------------------

    def _crl_due(self) -> bool:
        try:
            next_update, _ = self.ca.crl_expiry()
        except (OSError, ValueError, EzmtlsError):
            return True  # missing or damaged: the service holds the key, so publish a fresh one
        remaining = next_update - _x509.now()
        # Republish once a third of the lifetime has passed: two thirds stay as a safety margin.
        return remaining < dt.timedelta(days=self.config.crl_days) * 2 / 3

    async def refresh_crl_if_due(self) -> bool:
        if not await self._run(self._crl_due):
            await self._read_expiry()
            return False
        await self.publish_crl()
        return True

    async def publish_crl(self) -> None:
        try:
            next_update = await self._run(self.ca.crl, days=self.config.crl_days)
        except Exception as exc:
            self.crl.last_error = _public_error(exc)
            self.crl.consecutive_failures += 1
            raise
        self.crl.next_update = next_update
        self.crl.last_published = _x509.now()
        self.crl.last_error = None
        self.crl.consecutive_failures = 0
        self._crl_published()

    def _crl_published(self) -> None:
        with contextlib.suppress(OSError):
            self._crl_mtime = self.ca.ca_crl_path.stat().st_mtime_ns
        for listener in self._listeners:
            self._reload(listener)

    async def crl_loop(self) -> None:
        """Keep the CRL fresh. Errors are recorded (and shown by /health) and retried; anything
        unexpected escapes so the supervisor stops the service rather than serve a stale CRL.

        Two schedules: every `crl_watch_interval` a cheap look at the CRL file picks up one
        published outside the service (the CLI revoking on this host); every
        `crl_check_interval` the CRL is republished if due."""
        loop = asyncio.get_running_loop()
        tick = min(self.config.crl_watch_interval, self.config.crl_check_interval)
        next_due_check = loop.time() + self.config.crl_check_interval
        while True:
            await asyncio.sleep(tick)
            try:
                if loop.time() >= next_due_check:
                    next_due_check = loop.time() + self.config.crl_check_interval
                    await self.refresh_crl_if_due()
                if await self._run(self._crl_unreadable):
                    log.warning("the CRL file is missing or damaged; publishing a fresh one")
                    await self.publish_crl()
                if await self._run(self.ca.unpublished_revocations):
                    # A revocation was recorded but its CRL never got out (the write failed).
                    log.warning("the published CRL lacks recorded revocations; republishing")
                    await self.publish_crl()
                if self._crl_mtime_now() != self._crl_mtime:
                    await self._read_expiry()
                    self._crl_published()
                for listener in self._listeners:
                    mtimes = listener.current_mtimes()
                    if mtimes != listener.mtimes:  # its certificate was renewed (the CLI)
                        listener.mtimes = mtimes
                        self._reload(listener)
            except (OSError, ValueError, EzmtlsError, sqlite3.OperationalError) as exc:
                # Temporary (disk, a locked inventory, a damaged file): shown in /health, retried.
                self.crl.last_error = _public_error(exc)
                log.error("keeping the CRL fresh failed (%s); will retry", exc)

    def health(self) -> tuple[int, dict[str, Any]]:
        """HTTP status and body for /health: 503 when either CRL expires within a day; degraded
        while publishing fails or the root CRL expires within `ROOT_CRL_WARNING`."""
        now = _x509.now()
        next_update = self.crl.next_update
        root = self.crl.root_next_update
        body: dict[str, Any] = {
            "status": "ok",
            "crl_next_update": next_update.isoformat() if next_update else None,
            "crl_last_published": self.crl.last_published.isoformat()
            if self.crl.last_published
            else None,
            "crl_last_error": self.crl.last_error,
            "root_crl_next_update": root.isoformat() if root else None,
            "listener_errors": dict(self.crl.listener_errors),
        }
        busy = self._busy_since
        if busy is not None and time.monotonic() - busy > self.config.ca_call_timeout:
            body["ca_busy"] = f"a CA operation has been running for {time.monotonic() - busy:.0f} s"
        if root is not None and root - now < ROOT_CRL_WARNING:
            body["root_crl_hint"] = (
                f"the root CRL expires {root:%Y-%m-%d %H:%M} UTC; every client is refused after"
                " that. Refresh it where the root key is: ezcerts crl --with-root"
            )
        if next_update is None or next_update - now < dt.timedelta(days=1):
            body["status"] = "failing"
            return 503, body
        if root is not None and root - now < dt.timedelta(days=1):
            body["status"] = "failing"
            return 503, body
        if (
            self.crl.last_error
            or "root_crl_hint" in body
            or self.crl.listener_errors
            or "ca_busy" in body
        ):
            body["status"] = "degraded"
        return 200, body


def _public_error(exc: BaseException) -> str:
    """What /health says about a failure. It is unauthenticated, so only the kind of error: the
    message (paths in the CA folder, OS details) goes to the service log."""
    return f"{type(exc).__name__} (details in the service log)"


@dataclass
class _Listener:
    name: str
    reload: Callable[[], None]
    files: tuple[Path, ...]
    mtimes: tuple[int, ...] = ()

    def current_mtimes(self) -> tuple[int, ...]:
        result: list[int] = []
        for path in self.files:
            try:
                result.append(path.stat().st_mtime_ns)
            except OSError:
                result.append(0)
        return tuple(result)
