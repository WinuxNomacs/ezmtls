"""ezmtls-server's TLSServer on 127.0.0.1: each failure from its unattended-failure list is made to
happen (see upcoming-changes.md, "Unattended failure list (ezmtls-server)")."""

import asyncio
import datetime as dt
import json
import logging
import os
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Generator
from contextlib import contextmanager
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.serialization import Encoding
from helpers import CA_PASS

from ezcerts import CertificateAuthority, IssuedCertificate, _x509
from ezmtls import tls
from ezmtls.errors import EzmtlsError, PassphraseRequiredError
from ezmtls_server import Connection, TLSServer
from ezmtls_server.echo import echo_server
from ezmtls_server.errors import IdleTimeoutError

LOGGER = "ezmtls_server"


def _wait_for(condition: Callable[[], bool], timeout: float = 5.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if condition():
            return True
        time.sleep(0.02)
    return False


class Running:
    """A server serving on a random 127.0.0.1 port in a background thread."""

    def __init__(self, server: TLSServer) -> None:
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
        assert _wait_for(lambda: self.server.port is not None or self.error is not None)
        assert self.error is None, self.error
        return self

    def stop(self, timeout: float = 20.0) -> float:
        start = time.monotonic()
        self.server.stop()
        self.thread.join(timeout)
        assert not self.thread.is_alive(), "the server did not stop"
        return time.monotonic() - start


@contextmanager
def running(server: TLSServer) -> Generator[Running]:
    run = Running(server).start()
    try:
        yield run
    finally:
        if run.thread.is_alive():
            run.stop()
    assert run.error is None, run.error


@pytest.fixture
def web(ca: CertificateAuthority, tmp_path: Path) -> dict[str, Path]:
    """The server's files, copied out of the CA so tests can damage them."""
    issued = ca.issue_server("web", ["127.0.0.1"])
    files = {
        "cert": tmp_path / "fullchain.pem",
        "key": tmp_path / "key.pem",
        "ca": tmp_path / "ca.crt",
        "crl": tmp_path / "crl-bundle.pem",
    }
    shutil.copyfile(issued.fullchain_path, files["cert"])
    shutil.copyfile(issued.key_path, files["key"])
    shutil.copyfile(ca.root_cert_path, files["ca"])
    shutil.copyfile(ca.crl_bundle_path, files["crl"])
    return files


def _server(web: dict[str, Path], **options: object) -> TLSServer:
    return TLSServer(web["cert"], web["key"], ca=web["ca"], crl=web["crl"], **options)  # type: ignore[arg-type]


def _echo(server: TLSServer) -> TLSServer:
    @server.handler
    async def echo(conn: Connection) -> None:
        await conn.write(f"hello {conn.peer.name}\n".encode())
        while line := await conn.readline():
            await conn.write(line)

    return server


def _client(ca: CertificateAuthority, who: IssuedCertificate | None) -> ssl.SSLContext:
    if who is None:
        ctx = ssl.create_default_context(cafile=ca.root_cert_path)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        return ctx
    return tls.client_context(who.fullchain_path, who.key_path, ca=ca.root_cert_path)


@contextmanager
def _connect(port: int, ctx: ssl.SSLContext) -> Generator[ssl.SSLSocket]:
    raw = socket.create_connection(("127.0.0.1", port), timeout=5)
    with ctx.wrap_socket(raw, server_hostname="127.0.0.1") as conn:
        yield conn


def _closed_by_server(conn: socket.socket, within: float) -> float:
    """Seconds until the server closed `conn` (fails if it did not within `within`)."""
    conn.settimeout(within)
    start = time.monotonic()
    try:
        while conn.recv(4096):
            pass
    except TimeoutError:
        pytest.fail(f"the server kept the connection open for over {within} s")
    except (ssl.SSLError, ConnectionError):
        pass
    return time.monotonic() - start


def _greeting(port: int, ctx: ssl.SSLContext) -> bytes:
    try:
        with _connect(port, ctx) as conn:
            return conn.makefile("rb").readline()
    except (ssl.SSLError, ConnectionError):
        return b""


# ----- what it does ---------------------------------------------------------------------------


def test_the_handler_gets_the_verified_client_and_its_lines(
    ca: CertificateAuthority, web: dict[str, Path]
):
    alice = ca.issue_client("alice")
    with running(_echo(_server(web))) as run, _connect(run.port, _client(ca, alice)) as conn:
        stream = conn.makefile("rwb")
        assert stream.readline() == b"hello alice\n"
        stream.write(b"ping\n")
        stream.flush()
        assert stream.readline() == b"ping\n"


def test_a_client_without_a_certificate_gets_nothing(
    ca: CertificateAuthority, web: dict[str, Path]
):
    with running(_echo(_server(web))) as run:
        assert _greeting(run.port, _client(ca, None)) == b""


def test_a_revoked_client_gets_nothing(ca: CertificateAuthority, web: dict[str, Path]):
    alice = ca.issue_client("alice")
    ca.revoke("alice")
    shutil.copyfile(ca.crl_bundle_path, web["crl"])
    with running(_echo(_server(web))) as run:
        assert _greeting(run.port, _client(ca, alice)) == b""


def test_a_handler_must_be_async_and_a_server_without_one_does_not_start(web: dict[str, Path]):
    server = _server(web)

    def plain(conn: Connection) -> None:
        pass

    with pytest.raises(TypeError, match="async def"):
        server.handler(plain)  # type: ignore[arg-type]
    with pytest.raises(EzmtlsError, match="no handler"):
        asyncio.run(server.serve("127.0.0.1:0"))


def test_an_encrypted_server_key_is_used_with_its_passphrase(
    ca: CertificateAuthority, tmp_path: Path
):
    web = ca.issue_server("locked", ["127.0.0.1"], key_passphrase="server key passphrase 1")
    alice = ca.issue_client("alice")
    with pytest.raises(PassphraseRequiredError):
        TLSServer(web.fullchain_path, web.key_path, ca=ca.root_cert_path)
    server = _echo(
        TLSServer(
            web.fullchain_path,
            web.key_path,
            ca=ca.root_cert_path,
            key_passphrase="server key passphrase 1",
        )
    )
    with running(server) as run:
        assert _greeting(run.port, _client(ca, alice)) == b"hello alice\n"


def test_echo_greets_with_the_identity_as_json_and_echoes_lines(
    ca: CertificateAuthority, web: dict[str, Path]
):
    alice = ca.issue_client("alice")
    server = echo_server(web["cert"], web["key"], ca=web["ca"], crl=web["crl"])
    with running(server) as run, _connect(run.port, _client(ca, alice)) as conn:
        stream = conn.makefile("rwb")
        hello = json.loads(stream.readline())
        assert (hello["name"], hello["role"]) == ("alice", "client")
        stream.write(b"ping\n")
        stream.flush()
        assert stream.readline() == b"ping\n"


# ----- clients that misbehave ------------------------------------------------------------------


def test_a_handshake_that_never_finishes_is_closed_after_the_deadline(web: dict[str, Path]):
    with running(_echo(_server(web, handshake_timeout=0.5))) as run:
        with socket.create_connection(("127.0.0.1", run.port), timeout=5) as raw:
            assert _closed_by_server(raw, within=4) < 4


def test_a_client_that_sends_nothing_is_closed_after_the_idle_timeout(
    ca: CertificateAuthority, web: dict[str, Path]
):
    seen: list[BaseException] = []
    server = _server(web, idle_timeout=0.5)

    @server.handler
    async def wait_for_a_line(conn: Connection) -> None:
        try:
            await conn.readline()
        except IdleTimeoutError as exc:
            seen.append(exc)
            raise

    alice = ca.issue_client("alice")
    with running(server) as run, _connect(run.port, _client(ca, alice)) as conn:
        assert _closed_by_server(conn, within=4) < 4
    assert seen and isinstance(seen[0], TimeoutError)


def test_a_client_that_drips_a_line_is_cut_off(ca: CertificateAuthority, web: dict[str, Path]):
    alice = ca.issue_client("alice")
    with running(_echo(_server(web, idle_timeout=0.6))) as run:
        with _connect(run.port, _client(ca, alice)) as conn:
            conn.makefile("rb").readline()  # the greeting
            start = time.monotonic()
            closed = False
            while time.monotonic() - start < 5:  # a byte every 0.2 s, never a whole line
                try:
                    conn.sendall(b"x")
                except (ssl.SSLError, OSError):
                    closed = True
                    break
                time.sleep(0.2)
                conn.settimeout(0.01)
                try:
                    if conn.recv(4096) == b"":
                        closed = True
                        break
                except TimeoutError:
                    pass
                except (ssl.SSLError, OSError):
                    closed = True
                    break
            assert closed and time.monotonic() - start < 3


def test_a_line_over_the_limit_closes_the_connection(
    ca: CertificateAuthority, web: dict[str, Path], caplog: pytest.LogCaptureFixture
):
    alice = ca.issue_client("alice")
    with running(_echo(_server(web, max_line=1024))) as run:
        with _connect(run.port, _client(ca, alice)) as conn:
            conn.makefile("rb").readline()
            conn.sendall(b"y" * 4096 + b"\n")
            _closed_by_server(conn, within=4)
    assert not [r for r in caplog.records if r.levelno >= logging.WARNING and r.name == LOGGER]


def test_a_client_that_never_reads_is_closed(ca: CertificateAuthority, web: dict[str, Path]):
    alice = ca.issue_client("alice")
    with running(_echo(_server(web, idle_timeout=0.5))) as run:
        with socket.create_connection(("127.0.0.1", run.port), timeout=5) as raw:
            raw.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
            with _client(ca, alice).wrap_socket(raw, server_hostname="127.0.0.1") as conn:
                conn.settimeout(0.5)
                line = b"x" * 60_000 + b"\n"
                start = time.monotonic()
                closed = False
                while time.monotonic() - start < 8:  # write without ever reading the echoes
                    try:
                        conn.sendall(line)
                    except TimeoutError:
                        continue  # our send buffer is full: the server stopped reading
                    except (ssl.SSLError, OSError):
                        closed = True
                        break
                assert closed, "the server kept a client that never reads"


def test_tls_garbage_and_plain_http_log_nothing_above_debug(
    ca: CertificateAuthority, web: dict[str, Path], caplog: pytest.LogCaptureFixture
):
    caplog.set_level(logging.DEBUG)
    alice = ca.issue_client("alice")
    with running(_echo(_server(web))) as run:
        for junk in (
            b"GET / HTTP/1.1\r\nHost: x\r\n\r\n",
            os.urandom(512),
            b"\x16\x03\x01\x00\x05hello",
        ):
            with socket.create_connection(("127.0.0.1", run.port), timeout=5) as raw:
                raw.sendall(junk)
                _closed_by_server(raw, within=12)
        assert _greeting(run.port, _client(ca, alice)) == b"hello alice\n"
    noisy = [r for r in caplog.records if r.levelno >= logging.WARNING]
    assert not noisy, [r.getMessage() for r in noisy]


# ----- the server's own limits and failures ----------------------------------------------------


def test_connections_over_the_limit_are_refused_and_logged(
    ca: CertificateAuthority, web: dict[str, Path], caplog: pytest.LogCaptureFixture
):
    release = threading.Event()
    server = _server(web, max_connections=2)

    @server.handler
    async def hold(conn: Connection) -> None:
        await conn.write(b"in\n")
        while not release.is_set():
            await asyncio.sleep(0.02)

    alice = ca.issue_client("alice")
    ctx = _client(ca, alice)
    with running(server) as run, _connect(run.port, ctx) as one, _connect(run.port, ctx) as two:
        assert one.makefile("rb").readline() == b"in\n"
        assert two.makefile("rb").readline() == b"in\n"
        assert _greeting(run.port, ctx) == b""  # the third is closed
        release.set()
    assert any("connection limit of 2" in r.getMessage() for r in caplog.records)


def test_a_handler_that_raises_is_logged_and_the_server_keeps_serving(
    ca: CertificateAuthority, web: dict[str, Path], caplog: pytest.LogCaptureFixture
):
    calls: list[str | None] = []
    server = _server(web)

    @server.handler
    async def fragile(conn: Connection) -> None:
        calls.append(conn.peer.name)
        if len(calls) == 1:
            raise RuntimeError("a bug in the handler")
        await conn.write(b"fine\n")

    alice = ca.issue_client("alice")
    with running(server) as run:
        assert _greeting(run.port, _client(ca, alice)) == b""
        assert _greeting(run.port, _client(ca, alice)) == b"fine\n"
    errors = [r for r in caplog.records if r.levelno == logging.ERROR and r.exc_info]
    assert errors and "a bug in the handler" in str(errors[0].exc_info[1])  # type: ignore[index]


def test_a_handler_over_its_time_is_cancelled_and_logged(
    ca: CertificateAuthority, web: dict[str, Path], caplog: pytest.LogCaptureFixture
):
    server = _server(web, handler_timeout=0.3)

    @server.handler
    async def stuck(conn: Connection) -> None:
        await asyncio.Event().wait()

    alice = ca.issue_client("alice")
    with running(server) as run, _connect(run.port, _client(ca, alice)) as conn:
        assert _closed_by_server(conn, within=4) < 4
    assert any("ran over 0.3 s" in r.getMessage() for r in caplog.records)


def test_listening_on_a_port_in_use_is_a_clear_error(web: dict[str, Path]):
    with socket.create_server(("127.0.0.1", 0)) as busy:
        port = busy.getsockname()[1]
        with pytest.raises(EzmtlsError, match="cannot listen on"):
            asyncio.run(_echo(_server(web)).serve(f"127.0.0.1:{port}"))


def test_a_listen_address_that_is_not_host_and_port_is_refused(web: dict[str, Path]):
    with pytest.raises(EzmtlsError, match="HOST:PORT"):
        asyncio.run(_echo(_server(web)).serve("localhost"))


# ----- certificate, key and CRL files ----------------------------------------------------------


def test_a_broken_key_at_reload_keeps_the_previous_one_until_a_good_one_arrives(
    ca: CertificateAuthority, web: dict[str, Path], caplog: pytest.LogCaptureFixture
):
    caplog.set_level(logging.INFO, logger=LOGGER)
    alice = ca.issue_client("alice")
    with running(_echo(_server(web, reload_interval=0.1))) as run:
        good = web["key"].read_bytes()
        web["key"].write_text("damaged")
        assert _wait_for(lambda: any("could not reload" in r.getMessage() for r in caplog.records))
        assert _greeting(run.port, _client(ca, alice)) == b"hello alice\n"  # still serving
        web["key"].write_bytes(good)
        assert _wait_for(lambda: any("reloaded the" in r.getMessage() for r in caplog.records))


def test_a_missing_crl_at_reload_keeps_the_previous_one(
    ca: CertificateAuthority, web: dict[str, Path], caplog: pytest.LogCaptureFixture
):
    alice = ca.issue_client("alice")
    ca.revoke("alice")
    shutil.copyfile(ca.crl_bundle_path, web["crl"])
    with running(_echo(_server(web, reload_interval=0.1))) as run:
        web["crl"].unlink()
        assert _wait_for(lambda: any("could not reload" in r.getMessage() for r in caplog.records))
        assert _greeting(run.port, _client(ca, alice)) == b""  # the revocation still applies


def test_a_new_crl_applies_to_new_connections(ca: CertificateAuthority, web: dict[str, Path]):
    alice = ca.issue_client("alice")
    with running(_echo(_server(web, reload_interval=0.1))) as run:
        assert _greeting(run.port, _client(ca, alice)) == b"hello alice\n"
        ca.revoke("alice")
        shutil.copyfile(ca.crl_bundle_path, web["crl"])
        assert _wait_for(lambda: _greeting(run.port, _client(ca, alice)) == b"")


def test_a_crl_near_its_expiry_is_warned_about_and_an_expired_one_is_an_error(
    ca: CertificateAuthority, web: dict[str, Path], caplog: pytest.LogCaptureFixture
):
    ca.crl(days=1)
    shutil.copyfile(ca.crl_bundle_path, web["crl"])
    with running(_echo(_server(web, reload_interval=0.1, crl_warning=dt.timedelta(days=2)))):
        assert _wait_for(lambda: any("expires at" in r.getMessage() for r in caplog.records))
    ca_key = _x509.issuer_key(ca.ca_key_path.read_bytes(), CA_PASS, "CA key")
    long_ago = _x509.now() - dt.timedelta(days=10)
    stale = _x509.build_crl(ca.ca_cert, ca_key, [], 999, days=1, at=long_ago)
    web["crl"].write_bytes(stale.public_bytes(Encoding.PEM) + ca.root_crl_path.read_bytes())
    with running(_echo(_server(web, reload_interval=0.1))):
        assert _wait_for(
            lambda: any(
                r.levelno == logging.ERROR and "CRL expired" in r.getMessage()
                for r in caplog.records
            )
        )


def test_an_unexpected_reload_error_does_not_stop_the_watcher(
    ca: CertificateAuthority, web: dict[str, Path], caplog: pytest.LogCaptureFixture
):
    alice = ca.issue_client("alice")
    server = _echo(_server(web, reload_interval=0.1))
    real = server.tls.reload
    attempts = {"n": 0}

    def flaky_reload() -> None:
        attempts["n"] += 1
        if attempts["n"] == 1:
            raise RuntimeError("unexpected failure while reloading")
        real()

    server.tls.reload = flaky_reload  # type: ignore[method-assign]
    with running(server) as run:
        web["crl"].write_bytes(web["crl"].read_bytes())  # a change: the first reload fails
        assert _wait_for(lambda: attempts["n"] >= 1)
        ca.revoke("alice")
        shutil.copyfile(ca.crl_bundle_path, web["crl"])
        assert _wait_for(lambda: _greeting(run.port, _client(ca, alice)) == b"")
    assert any("retrying" in r.getMessage() for r in caplog.records)


# ----- stopping --------------------------------------------------------------------------------


def test_stop_lets_a_finishing_handler_complete(ca: CertificateAuthority, web: dict[str, Path]):
    started = threading.Event()
    server = _server(web, stop_timeout=5)

    @server.handler
    async def slow(conn: Connection) -> None:
        started.set()
        await asyncio.sleep(0.5)
        await conn.write(b"done\n")

    alice = ca.issue_client("alice")
    run = Running(server).start()
    with _connect(run.port, _client(ca, alice)) as conn:
        assert started.wait(5)
        stopper = threading.Thread(target=run.stop)
        stopper.start()
        assert conn.makefile("rb").readline() == b"done\n"
        stopper.join(10)
    assert run.error is None


def test_stop_cancels_connections_still_open_after_the_grace_period(
    ca: CertificateAuthority, web: dict[str, Path]
):
    started = threading.Event()
    server = _server(web, stop_timeout=0.5)

    @server.handler
    async def forever(conn: Connection) -> None:
        started.set()
        await asyncio.Event().wait()

    alice = ca.issue_client("alice")
    run = Running(server).start()
    with _connect(run.port, _client(ca, alice)):
        assert started.wait(5)
        assert run.stop() < 3
    assert run.error is None


def test_a_second_stop_cancels_at_once(ca: CertificateAuthority, web: dict[str, Path]):
    started = threading.Event()
    server = _server(web, stop_timeout=30)

    @server.handler
    async def forever(conn: Connection) -> None:
        started.set()
        await asyncio.Event().wait()

    alice = ca.issue_client("alice")
    run = Running(server).start()
    with _connect(run.port, _client(ca, alice)):
        assert started.wait(5)
        server.stop()
        start = time.monotonic()
        server.stop()
        run.thread.join(10)
        assert not run.thread.is_alive() and time.monotonic() - start < 5


def test_the_echo_command_stops_on_a_signal(ca: CertificateAuthority, web: dict[str, Path]):
    exe = shutil.which("ezmtls-server")
    assert exe, "ezmtls-server is not installed in this environment"
    args = [exe, "echo", "--listen", "127.0.0.1:0", "--cert", str(web["cert"]),
            "--key", str(web["key"]), "--ca", str(web["ca"]), "--crl", str(web["crl"])]  # fmt: skip
    windows = sys.platform == "win32"
    flags = subprocess.CREATE_NEW_PROCESS_GROUP if windows else 0  # type: ignore[attr-defined]
    proc = subprocess.Popen(args, stderr=subprocess.PIPE, text=True, creationflags=flags)  # noqa: S603
    try:
        assert proc.stderr is not None
        line = proc.stderr.readline()
        while line and "echo server on" not in line:
            line = proc.stderr.readline()
        port = int(line.split("127.0.0.1:")[1].split(";")[0])
        alice = ca.issue_client("alice")
        assert b"alice" in _greeting(port, _client(ca, alice))
        proc.send_signal(signal.CTRL_BREAK_EVENT if windows else signal.SIGTERM)  # type: ignore[attr-defined]
        assert proc.wait(20) == 0
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(10)
        if proc.stderr is not None:
            proc.stderr.close()
