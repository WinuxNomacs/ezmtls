"""Renew a client certificate automatically, before it expires, over EST.

```python
from ezmtls.est import ESTClient
from ezmtls.renew import Renewer

renewer = Renewer(ESTClient("https://ca.internal:8443", ca="ca.crt"), "device.pem",
                  on_renewed=lambda enrollment: rebuild_my_contexts())
renewer.start()        # a background thread; renewer.stop() at shutdown
```

It renews once less than `renew_within` (a third) of the certificate's lifetime is left, replacing
the files atomically; a failure is logged and retried every `retry_every` seconds, louder once the
certificate has expired. Nothing it meets ends the thread: it is never silently dead. Only client
certificates can renew this way (a server certificate cannot authenticate as a TLS client).
"""

import datetime as dt
import logging
import os
import threading
import time
from collections.abc import Callable
from pathlib import Path

from cryptography import x509

from ezmtls import _x509
from ezmtls.errors import EzmtlsError
from ezmtls.est import Enrollment, ESTClient

__all__ = ["Renewer"]

log = logging.getLogger(__name__)

_StrPath = str | os.PathLike[str]
_Passphrase = str | bytes


class Renewer:
    """Keeps the certificate in `cert` (with `key`, or one file holding both) renewed through
    `client`. `on_renewed(enrollment)` runs after each renewal (to reload contexts, for example)."""

    def __init__(
        self,
        client: ESTClient,
        cert: _StrPath,
        key: _StrPath | None = None,
        *,
        key_passphrase: _Passphrase | None = None,
        same_key: bool = False,
        renew_within: float = 1 / 3,
        check_every: float = 3600.0,
        retry_every: float = 300.0,
        on_renewed: Callable[[Enrollment], None] | None = None,
    ) -> None:
        if not 0 < renew_within < 1:
            raise ValueError(f"renew_within is a fraction of the lifetime, not {renew_within}")
        if check_every <= 0 or retry_every <= 0:
            raise ValueError("check_every and retry_every must be positive")
        self.client = client
        self.cert = Path(cert)
        self.key = Path(key) if key is not None else None
        self.key_passphrase = key_passphrase
        self.same_key = same_key
        self.renew_within = renew_within
        self.check_every = check_every
        self.retry_every = retry_every
        self.on_renewed = on_renewed
        self.last_check: dt.datetime | None = None
        """When `check()` last ran."""
        self.last_error: str | None = None
        """Why the last renewal attempt failed (None after a success or while not due)."""
        self.next_check: dt.datetime | None = None
        """When the background thread looks again."""
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    # ----- one check -------------------------------------------------------------------------

    def renew_at(self) -> dt.datetime:
        """When the current certificate becomes due for renewal."""
        current = self._current()
        lifetime = current.not_valid_after_utc - current.not_valid_before_utc
        return current.not_valid_after_utc - lifetime * self.renew_within

    def due(self) -> bool:
        """Whether less than `renew_within` of the current certificate's lifetime is left."""
        return _x509.now() >= self.renew_at()

    def check(self) -> bool:
        """Renew if due. Returns whether it renewed; failures are logged and kept in `last_error`,
        never raised."""
        self.last_check = _x509.now()
        try:
            if not self.due():
                self.last_error = None
                return False
            renewed = self.client.reenroll(
                self.cert, self.key, key_passphrase=self.key_passphrase, same_key=self.same_key
            )
            renewed.save(self.cert, self.key, key_passphrase=self.key_passphrase)
        except (EzmtlsError, OSError, ValueError) as exc:
            self.last_error = str(exc)
            if self._expired():
                log.error(
                    "the certificate in %s has EXPIRED and renewal failed: %s", self.cert, exc
                )
            else:
                log.warning(
                    "renewing the certificate in %s failed (will retry): %s", self.cert, exc
                )
            return False
        self.last_error = None
        log.info(
            "renewed the certificate in %s: serial %x, expires %s",
            self.cert,
            renewed.certificate.serial_number,
            f"{renewed.certificate.not_valid_after_utc:%Y-%m-%d %H:%M} UTC",
        )
        if self.on_renewed is not None:
            try:
                self.on_renewed(renewed)
            except Exception:
                log.exception("on_renewed failed after renewing %s (the renewal stands)", self.cert)
        return True

    # ----- running ---------------------------------------------------------------------------

    def start(self) -> None:
        """Check now and then in a daemon thread until `stop()`."""
        if self._thread is not None and self._thread.is_alive():
            raise RuntimeError("the renewer is already running")
        self._stop.clear()
        self._thread = threading.Thread(target=self.run, name="ezmtls-renewer", daemon=True)
        self._thread.start()

    def stop(self, timeout: float = 30.0) -> None:
        """End the loop; waits up to `timeout` for a renewal in progress to finish."""
        self._stop.set()
        thread = self._thread
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout)
            if thread.is_alive():
                log.warning("the renewer did not stop within %g s", timeout)

    def run(self) -> None:
        """Check, wait, repeat, until `stop()` (blocking: for a program's main loop)."""
        while not self._stop.is_set():
            try:
                self.check()
                wait = self._wait()
            except Exception:  # never let the loop die quietly
                log.exception("unexpected error in the renewer for %s; retrying", self.cert)
                wait = self.retry_every
            self.next_check = _x509.now() + dt.timedelta(seconds=wait)
            # In slices: on Windows a long wait cannot be interrupted, so signals would go unseen.
            deadline = time.monotonic() + wait
            while not self._stop.is_set() and time.monotonic() < deadline:
                self._stop.wait(min(1.0, deadline - time.monotonic()))

    def _wait(self) -> float:
        if self.last_error is not None:
            return self.retry_every
        try:
            until_due = (self.renew_at() - _x509.now()).total_seconds()
        except (EzmtlsError, OSError, ValueError):
            return self.retry_every
        return max(1.0, min(self.check_every, until_due))

    def _current(self) -> x509.Certificate:
        try:
            return x509.load_pem_x509_certificates(self.cert.read_bytes())[0]
        except (OSError, ValueError, IndexError) as exc:
            raise EzmtlsError(f"no readable certificate in {self.cert}") from exc

    def _expired(self) -> bool:
        try:
            return _x509.now() >= self._current().not_valid_after_utc
        except EzmtlsError:
            return False
