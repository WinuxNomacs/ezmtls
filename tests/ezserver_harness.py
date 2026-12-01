"""Run an ezmtls-server server on a random 127.0.0.1 port in a background thread, for tests."""

import asyncio
import threading
import time
from collections.abc import Callable, Generator
from contextlib import contextmanager

from ezmtls_server import HTTPSServer, TLSServer

Server = TLSServer | HTTPSServer


def wait_for(condition: Callable[[], bool], timeout: float = 5.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if condition():
            return True
        time.sleep(0.02)
    return False


class Running:
    """A server serving on a random 127.0.0.1 port in a background thread."""

    def __init__(self, server: Server) -> None:
        self.server = server
        self.error: BaseException | None = None
        self.thread = threading.Thread(target=self._run, daemon=True)

    def _run(self) -> None:
        try:
            asyncio.run(self.server.serve("127.0.0.1:0"))
        except BaseException as exc:  # reported by the test
            self.error = exc

    @property
    def port(self) -> int:
        assert self.server.port is not None
        return self.server.port

    def start(self) -> "Running":
        self.thread.start()
        assert wait_for(lambda: self.server.port is not None or self.error is not None)
        assert self.error is None, self.error
        return self

    def stop(self, timeout: float = 20.0) -> float:
        start = time.monotonic()
        self.server.stop()
        self.thread.join(timeout)
        assert not self.thread.is_alive(), "the server did not stop"
        return time.monotonic() - start


@contextmanager
def running(server: Server) -> Generator[Running]:
    run = Running(server).start()
    try:
        yield run
    finally:
        if run.thread.is_alive():
            run.stop()
    assert run.error is None, run.error
