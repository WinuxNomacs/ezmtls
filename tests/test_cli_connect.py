"""`ezmtls connect` against a loopback server (127.0.0.1 only)."""

import socket
import ssl
import threading
from pathlib import Path

import pytest
from click.testing import CliRunner, Result
from servers import IdentityServer

from ezcerts import CertificateAuthority, IssuedCertificate
from ezcerts.cli import main as ezcerts_main
from ezmtls import tls
from ezmtls.cli import main
from ezmtls.errors import ProbeError
from ezmtls.probe import _parse_target as parse_target  # pyright: ignore[reportPrivateUsage]


def _serve(ca: CertificateAuthority) -> IdentityServer:
    web = ca.get("web") if any(c.name == "web" for c in ca.list()) else None
    web = web or ca.issue_server("web", ["127.0.0.1"])
    return IdentityServer(
        tls.server_context(
            web.fullchain_path, web.key_path, ca=ca.root_cert_path, crl=ca.crl_bundle_path
        )
    )


def _connect(
    ca: CertificateAuthority, client: IssuedCertificate, target: str, *extra: str
) -> Result:
    args = ["connect", target, "--cert", str(client.fullchain_path), "--key", str(client.key_path)]
    args += ["--ca", str(ca.root_cert_path), *extra]
    return CliRunner().invoke(main, args, env={"EZMTLS_KEY_PASSPHRASE": ""})


def test_connect_shows_the_tls_session_and_the_http_response(ca: CertificateAuthority):
    alice = ca.issue_client("alice")
    with _serve(ca) as server:
        result = _connect(ca, alice, server.url)
    assert result.exit_code == 0, result.output
    assert "TLSv1.3" in result.output
    assert "CN=web" in result.output
    assert "HTTP:    HTTP/1.1 200 OK" in result.output
    assert '"name": "alice"' in result.output


def test_connect_to_host_and_port_reports_an_accepted_certificate(ca: CertificateAuthority):
    alice = ca.issue_client("alice")
    with _serve(ca) as server:
        result = _connect(ca, alice, f"127.0.0.1:{server.port}")
    assert result.exit_code == 0, result.output
    assert "client certificate accepted" in result.output


def test_connect_with_a_revoked_certificate_explains_the_rejection(ca: CertificateAuthority):
    ca.issue_server("web", ["127.0.0.1"])
    alice = ca.issue_client("alice")
    ca.revoke("alice")
    with _serve(ca) as server:
        result = _connect(ca, alice, server.url)
    assert result.exit_code == 1
    assert "rejected the connection after the handshake" in result.output


def test_connect_explains_a_server_that_closes_silently_after_the_handshake(
    ca: CertificateAuthority,
):
    # uvicorn rejecting a revoked client on Windows: the handshake completes, then the connection
    # closes with no alert and no HTTP response.
    web = ca.issue_server("web", ["127.0.0.1"])
    alice = ca.issue_client("alice")
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(web.fullchain_path, web.key_path)
    listener = socket.create_server(("127.0.0.1", 0))
    port = listener.getsockname()[1]

    def close_after_handshake() -> None:
        conn, _ = listener.accept()
        with ctx.wrap_socket(conn, server_side=True) as tls_conn:
            tls_conn.recv(1)  # the request arrives; close without answering
            tls_conn.shutdown(socket.SHUT_RDWR)

    thread = threading.Thread(target=close_after_handshake, daemon=True)
    thread.start()
    try:
        result = _connect(ca, alice, f"https://127.0.0.1:{port}/")
    finally:
        thread.join(5)
        listener.close()
    assert result.exit_code == 1
    assert "rejected the connection after the handshake" in result.output


def test_connect_rejects_a_server_from_another_ca(
    ca: CertificateAuthority, other_ca: CertificateAuthority
):
    alice = ca.issue_client("alice")
    with _serve(other_ca) as impostor:
        result = _connect(ca, alice, impostor.url)
    assert result.exit_code == 1
    assert "server certificate rejected" in result.output


def test_connect_rejects_a_server_name_not_in_its_certificate(ca: CertificateAuthority):
    alice = ca.issue_client("alice")
    with _serve(ca) as server:
        result = _connect(ca, alice, server.url, "--server-name", "other.internal")
    assert result.exit_code == 1
    assert "server certificate rejected" in result.output


def test_connect_to_a_closed_port_says_so(ca: CertificateAuthority):
    alice = ca.issue_client("alice")
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]  # bound but not listening: connections are refused
        result = _connect(ca, alice, f"127.0.0.1:{port}", "--timeout", "3")
    assert result.exit_code == 1
    assert "could not connect" in result.output


def test_connect_prompts_for_an_encrypted_key(ca: CertificateAuthority, tmp_path: Path):
    alice = ca.issue_client("alice", key_passphrase="leaf")
    with _serve(ca) as server:
        args = ["connect", server.url, "--cert", str(alice.fullchain_path)]
        args += ["--key", str(alice.key_path), "--ca", str(ca.root_cert_path)]
        result = CliRunner().invoke(main, args, env={"EZMTLS_KEY_PASSPHRASE": ""}, input="leaf\n")
    assert result.exit_code == 0, result.output


def test_targets_are_parsed_into_host_port_and_path():
    assert parse_target("https://api.internal/x?y=1") == ("api.internal", 443, "/x?y=1")
    assert parse_target("https://[::1]:8443") == ("::1", 8443, "/")
    assert parse_target("db.internal:5432") == ("db.internal", 5432, None)
    for bad in ["http://plain.example", "no-port", "host:notaport"]:
        try:
            parse_target(bad)
        except ProbeError:
            continue
        raise AssertionError(f"{bad!r} was accepted")


@pytest.mark.parametrize(
    ("target", "words"),
    [
        ("https://[::1/", "not a valid target"),
        ("https://h.example:0/", "port"),
        ("h.example:443/path", "https://"),
        ("::1:443", "brackets"),
        ("https://::1/", "brackets"),
    ],
)
def test_targets_that_cannot_mean_what_was_typed_are_refused_with_a_hint(target: str, words: str):
    with pytest.raises(ProbeError, match=words):
        parse_target(target)


def test_a_key_passphrase_in_the_environment_does_not_break_unencrypted_keys(
    ca: CertificateAuthority, tmp_path: Path
):
    alice = ca.issue_client("alice")
    env = {"EZMTLS_KEY_PASSPHRASE": "for keys that need one 123", "EZCERTS_CA_PASSPHRASE": ""}
    exported = tmp_path / "alice.pem"
    result = CliRunner().invoke(
        ezcerts_main, ["--home", str(ca.home), "export", "alice", "--out", str(exported)], env=env
    )
    assert result.exit_code == 0, result.output
    with _serve(ca) as server:
        result = CliRunner().invoke(
            main,
            ["connect", server.url, "--cert", str(exported), "--ca", str(ca.root_cert_path)],
            env=env,
        )
    assert result.exit_code == 0, result.output
    assert '"name": "alice"' in result.output
    assert alice.serial  # the exported key is alice's


def test_a_wrong_key_passphrase_in_the_environment_still_fails_for_encrypted_keys(
    ca: CertificateAuthority, tmp_path: Path
):
    ca.issue_client("bob", key_passphrase="the right passphrase 1")
    env = {"EZMTLS_KEY_PASSPHRASE": "the wrong passphrase 2", "EZCERTS_EXPORT_PASSPHRASE": ""}
    result = CliRunner().invoke(
        ezcerts_main,
        ["--home", str(ca.home), "export", "bob", "--out", str(tmp_path / "b.pem")],
        env=env,
    )
    assert result.exit_code == 1
    assert "wrong passphrase" in result.output


def test_connect_to_host_and_port_reports_a_silent_close_as_a_rejection(
    ca: CertificateAuthority,
):
    # Final review before 1.0 (D1): a server that closes right after the handshake (how many refuse
    # a revoked client) was reported as "client certificate accepted", exit 0.
    web = ca.issue_server("web", ["127.0.0.1"])
    alice = ca.issue_client("alice")
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(web.fullchain_path, web.key_path)
    listener = socket.create_server(("127.0.0.1", 0))
    port = listener.getsockname()[1]

    def close_after_handshake() -> None:
        conn, _ = listener.accept()
        with ctx.wrap_socket(conn, server_side=True) as tls_conn:
            tls_conn.shutdown(socket.SHUT_RDWR)

    thread = threading.Thread(target=close_after_handshake, daemon=True)
    thread.start()
    try:
        result = _connect(ca, alice, f"127.0.0.1:{port}")
    finally:
        thread.join(5)
        listener.close()
    assert result.exit_code == 1, result.output
    assert "accepted" not in result.output
    assert "rejected the connection after the handshake" in result.output
