"""Mistakes and broken environments end in a one-line message and exit 1, not a traceback."""

import socket
import ssl
import threading
from collections.abc import Iterator
from pathlib import Path

import pytest
from click.testing import CliRunner, Result
from helpers import CA_PASS, ROOT_PASS

from ezmtls import CertificateAuthority
from ezmtls.cli import main


def _run(home: Path, *args: str) -> Result:
    env = {
        "EZMTLS_HOME": str(home),
        "EZMTLS_ROOT_PASSPHRASE": ROOT_PASS,
        "EZMTLS_CA_PASSPHRASE": CA_PASS,
        "EZMTLS_KEY_PASSPHRASE": "",
    }
    return CliRunner().invoke(main, list(args), env=env)


def _clean_failure(result: Result, *words: str) -> None:
    assert result.exit_code != 0
    assert result.exception is None or isinstance(result.exception, SystemExit), (
        f"traceback: {result.exception!r}"
    )
    for word in words:
        assert word in result.output, result.output


@pytest.fixture
def setup(ca: CertificateAuthority, tmp_path: Path) -> tuple[CertificateAuthority, Path]:
    ca.issue_server("web", ["127.0.0.1"])
    ca.issue_client("alice")
    pem = tmp_path / "alice.pem"
    assert _run(ca.home, "export", "alice", "--out", str(pem)).exit_code == 0
    return ca, pem


@pytest.fixture
def quiet_server(ca: CertificateAuthority) -> Iterator[tuple[int, list[bytes]]]:
    """A TLS server that answers what the test puts in the list, then keeps the connection open."""
    web = ca.issue_server("quiet", ["127.0.0.1"])
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(web.fullchain_path, web.key_path)
    listener = socket.create_server(("127.0.0.1", 0))
    answer: list[bytes] = []
    stop = threading.Event()

    def serve() -> None:
        conn, _ = listener.accept()
        with ctx.wrap_socket(conn, server_side=True) as tls_conn:
            tls_conn.recv(4096)
            if answer:
                tls_conn.sendall(answer[0])
            stop.wait(5)

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    yield listener.getsockname()[1], answer
    stop.set()
    thread.join(5)
    listener.close()


def test_connect_reports_a_server_that_never_answers(
    setup: tuple[CertificateAuthority, Path], quiet_server: tuple[int, list[bytes]]
):
    ca, pem = setup
    port, _ = quiet_server
    result = _run(
        ca.home, "connect", f"https://127.0.0.1:{port}/", "--cert", str(pem),
        "--ca", str(ca.root_cert_path), "--timeout", "1",
    )  # fmt: skip
    _clean_failure(result, "no response within")


def test_connect_shows_a_complete_response_even_if_the_server_keeps_the_connection_open(
    setup: tuple[CertificateAuthority, Path], quiet_server: tuple[int, list[bytes]]
):
    ca, pem = setup
    port, answer = quiet_server
    answer.append(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi")
    result = _run(
        ca.home, "connect", f"https://127.0.0.1:{port}/", "--cert", str(pem),
        "--ca", str(ca.root_cert_path), "--timeout", "1",
    )  # fmt: skip
    assert result.exit_code == 0, result.output
    assert "HTTP:    HTTP/1.1 200 OK" in result.output and "hi" in result.output


def test_connect_sends_a_non_ascii_path_percent_encoded(
    setup: tuple[CertificateAuthority, Path], quiet_server: tuple[int, list[bytes]]
):
    ca, pem = setup
    port, answer = quiet_server
    answer.append(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
    result = _run(
        ca.home, "connect", f"https://127.0.0.1:{port}/ä b", "--cert", str(pem),
        "--ca", str(ca.root_cert_path), "--timeout", "1",
    )  # fmt: skip
    assert result.exit_code == 0, result.output


def test_connect_with_a_ca_file_that_holds_no_certificate_says_so(
    setup: tuple[CertificateAuthority, Path], tmp_path: Path
):
    ca, pem = setup
    bad = tmp_path / "bad.crt"
    bad.write_text("garbage")
    result = _run(ca.home, "connect", "https://127.0.0.1:9/", "--cert", str(pem), "--ca", str(bad))
    _clean_failure(result, "no usable CA certificate")


@pytest.mark.parametrize(
    "listen", ["127.0.0.1:70000", "localhost:9443", "127.0.0.1:²", "127.0.0.1"]
)
def test_echo_and_serve_refuse_a_bad_listen_address_before_asking_anything(
    setup: tuple[CertificateAuthority, Path], listen: str
):
    ca, _ = setup
    _clean_failure(_run(ca.home, "echo", "--cert", "web", "--listen", listen), "HOST:PORT")
    _clean_failure(_run(ca.home, "serve", "--listen", listen), "HOST:PORT")
    admin = _run(ca.home, "serve", "--admin-listen", listen, "--admin-cert", "web")
    _clean_failure(admin, "HOST:PORT")


def test_echo_on_a_port_in_use_says_so(setup: tuple[CertificateAuthority, Path]):
    ca, _ = setup
    with socket.create_server(("127.0.0.1", 0)) as busy:
        port = busy.getsockname()[1]
        result = _run(ca.home, "echo", "--cert", "web", "--listen", f"127.0.0.1:{port}")
    _clean_failure(result, "cannot listen on")
    assert "echo server on" not in result.output  # nothing claims it started


def test_a_damaged_ca_certificate_file_is_named(setup: tuple[CertificateAuthority, Path]):
    ca, _ = setup
    ca.close()
    (ca.home / "intermediate" / "ca.crt").write_text("junk")
    _clean_failure(_run(ca.home, "list"), "intermediate", "ca.crt")
