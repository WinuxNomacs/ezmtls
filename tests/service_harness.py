"""Run the real CA service (ServiceRunner) in a background thread, on loopback ports only."""

import asyncio
import threading
from types import TracebackType
from typing import Self

from helpers import CA_PASS

from ezcerts import CertificateAuthority
from ezcerts.service.core import ServiceConfig
from ezcerts.service.runner import ServiceRunner


def make_runner(
    ca: CertificateAuthority,
    *,
    public_tls_cert: str | None = None,
    admin_cert: str | None = None,
    head_timeout: float = 10.0,
    tls_key_passphrase: str | None = None,
    **config: object,
) -> ServiceRunner:
    settings: dict[str, object] = {
        "crl_check_interval": 0.2,
        "crl_watch_interval": 0.2,
        "body_timeout": 2.0,
        **config,
    }
    service_config = ServiceConfig(home=ca.home, ca_passphrase=CA_PASS, **settings)  # type: ignore[arg-type]
    return ServiceRunner(
        service_config,
        public=("127.0.0.1", 0),
        public_tls_cert=public_tls_cert,
        admin=("127.0.0.1", 0) if admin_cert else None,
        admin_cert=admin_cert,
        graceful_timeout=2,
        head_timeout=head_timeout,
        tls_key_passphrase=tls_key_passphrase,
    )


class RunningService:
    def __init__(self, runner: ServiceRunner) -> None:
        self.runner = runner
        self.exit_code: int | None = None
        self.error: BaseException | None = None
        self._thread = threading.Thread(target=self._main, daemon=True)

    def _main(self) -> None:
        try:
            self.exit_code = asyncio.run(self.runner.run())
        except BaseException as exc:
            self.error = exc
        finally:
            self.runner.ready.set()

    @property
    def public_url(self) -> str:
        scheme = "https" if self.runner.public_tls_cert else "http"
        return f"{scheme}://127.0.0.1:{self.runner.ports['public']}"

    @property
    def admin_url(self) -> str:
        return f"https://127.0.0.1:{self.runner.ports['admin']}"

    def wait_stopped(self, timeout: float = 15) -> int | None:
        self._thread.join(timeout)
        assert not self._thread.is_alive(), "the service did not stop"
        return self.exit_code

    def __enter__(self) -> Self:
        self._thread.start()
        assert self.runner.ready.wait(15), "the service did not start"
        if self.error is not None:
            raise self.error
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.runner.request_stop()
        self.wait_stopped()
