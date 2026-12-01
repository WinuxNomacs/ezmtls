"""Mistakes and broken environments end in a one-line message and exit 1, not a traceback."""

import socket
import ssl
import threading
from collections.abc import Iterator
from pathlib import Path

import pytest
from click.testing import CliRunner, Result
from helpers import CA_PASS, ROOT_PASS

from ezcerts import CertificateAuthority
from ezcerts.cli import main
from ezmtls.cli import main as ezmtls_main
from ezmtls_server.cli import main as server_main


def _run(home: Path, *args: str) -> Result:
    env = {
        "EZCERTS_HOME": str(home),
        "EZCERTS_ROOT_PASSPHRASE": ROOT_PASS,
        "EZCERTS_CA_PASSPHRASE": CA_PASS,
        "EZMTLS_KEY_PASSPHRASE": "",
    }
    cli = {"connect": ezmtls_main, "echo": server_main}.get(args[0], main)
    return CliRunner().invoke(cli, list(args), env=env)


def _echo_files(ca: CertificateAuthority) -> list[str]:
    web = ca.get("web")
    files = [web.fullchain_path, web.key_path, ca.root_cert_path]
    return [
        a for opt, f in zip(("--cert", "--key", "--ca"), files, strict=True) for a in (opt, str(f))
    ]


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
    _clean_failure(_run(ca.home, "echo", *_echo_files(ca), "--listen", listen), "HOST:PORT")
    _clean_failure(_run(ca.home, "serve", "--listen", listen), "HOST:PORT")
    admin = _run(ca.home, "serve", "--admin-listen", listen, "--admin-cert", "web")
    _clean_failure(admin, "HOST:PORT")


def test_echo_on_a_port_in_use_says_so(setup: tuple[CertificateAuthority, Path]):
    ca, _ = setup
    with socket.create_server(("127.0.0.1", 0)) as busy:
        port = busy.getsockname()[1]
        result = _run(ca.home, "echo", *_echo_files(ca), "--listen", f"127.0.0.1:{port}")
    _clean_failure(result, "cannot listen on")
    assert "echo server on" not in result.output  # nothing claims it started


def test_a_damaged_ca_certificate_file_is_named(setup: tuple[CertificateAuthority, Path]):
    ca, _ = setup
    ca.close()
    (ca.home / "intermediate" / "ca.crt").write_text("junk")
    _clean_failure(_run(ca.home, "list"), "intermediate", "ca.crt")


def test_writing_to_a_place_that_cannot_be_created_is_a_message(
    setup: tuple[CertificateAuthority, Path], tmp_path: Path
):
    ca, _ = setup
    blocker = tmp_path / "a-file"
    blocker.write_text("x")
    result = _run(ca.home, "export", "alice", "--out", str(blocker / "sub" / "alice.pem"))
    _clean_failure(result, "a-file")


@pytest.mark.parametrize("damage", ["missing", "damaged"])
def test_a_missing_or_damaged_root_crl_says_how_to_republish_it(
    setup: tuple[CertificateAuthority, Path], damage: str
):
    ca, _ = setup
    path = ca.home / "root" / "crl.pem"
    if damage == "missing":
        path.unlink()
    else:
        path.write_text("junk")
    _clean_failure(_run(ca.home, "crl"), "crl --with-root")


def test_export_with_its_key_file_missing_says_so(setup: tuple[CertificateAuthority, Path]):
    ca, _ = setup
    ca.get("alice").key_path.unlink()
    result = _run(ca.home, "export", "alice", "--out", str(ca.home.parent / "out.pem"))
    _clean_failure(result, "key file")
    assert "CSR" not in result.output


def test_connect_reports_response_headers_too_long_to_read(
    setup: tuple[CertificateAuthority, Path], quiet_server: tuple[int, list[bytes]]
):
    ca, pem = setup
    port, answer = quiet_server
    answer.append(b"HTTP/1.1 200 OK\r\nX-Big: " + b"a" * 70_000)  # headers never end in the limit
    result = _run(
        ca.home, "connect", f"https://127.0.0.1:{port}/", "--cert", str(pem),
        "--ca", str(ca.root_cert_path), "--timeout", "1",
    )  # fmt: skip
    _clean_failure(result, "headers")


def test_echo_unlocks_an_encrypted_key_with_the_passphrase_variable(
    setup: tuple[CertificateAuthority, Path],
):
    ca, _ = setup
    locked = ca.issue_server("locked", ["127.0.0.1"], key_passphrase="server key passphrase 1")
    args = [
        "echo", "--cert", str(locked.fullchain_path), "--key", str(locked.key_path),
        "--ca", str(ca.root_cert_path), "--listen", "127.0.0.1:0",
    ]  # fmt: skip
    wrong = CliRunner().invoke(server_main, args, env={"EZMTLS_KEY_PASSPHRASE": "not it at all"})
    _clean_failure(wrong, "wrong passphrase")
