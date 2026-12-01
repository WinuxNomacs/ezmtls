"""The CA service serving mTLS itself (development mode), the loopback admin API, and echo."""

import asyncio
import json
import ssl
import threading
import time
from collections.abc import Callable, Iterator
from pathlib import Path

import httpx
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from service_harness import RunningService, make_runner

from ezcerts import CertificateAuthority, IssuedCertificate
from ezmtls import tls
from ezmtls_server.echo import EchoServer


def _ctx(ca: CertificateAuthority, who: IssuedCertificate | None) -> ssl.SSLContext:
    if who is None:
        return ssl.create_default_context(cafile=ca.root_cert_path)
    return tls.client_context(who.fullchain_path, who.key_path, ca=ca.root_cert_path)


def _wait_for(condition: Callable[[], bool], timeout: float = 5.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if condition():
            return True
        time.sleep(0.05)
    return False


@pytest.fixture
def direct(ca: CertificateAuthority) -> Iterator[RunningService]:
    ca.issue_server("ca-service", ["127.0.0.1"])
    ca.issue_server("admin-api", ["127.0.0.1"])
    runner = make_runner(ca, public_tls_cert="ca-service", admin_cert="admin-api")
    with RunningService(runner) as running:
        yield running


# ----- direct mTLS on the public listener --------------------------------------------------------


def test_ca_files_are_served_over_tls_without_a_client_certificate(
    ca: CertificateAuthority, direct: RunningService
):
    with httpx.Client(base_url=direct.public_url, verify=_ctx(ca, None)) as http:
        assert http.get("/ca.crt").content == ca.root_cert_path.read_bytes()
        assert http.get("/whoami").status_code == 401


def test_whoami_reports_the_client_certificate_of_the_tls_connection(
    ca: CertificateAuthority, direct: RunningService
):
    alice = ca.issue_client("alice")
    with httpx.Client(base_url=direct.public_url, verify=_ctx(ca, alice)) as http:
        body = http.get("/whoami").json()
    assert (body["name"], body["serial"]) == ("alice", f"{alice.serial:x}")


def test_forged_identity_headers_are_ignored_in_direct_mode(
    ca: CertificateAuthority, direct: RunningService
):
    from urllib.parse import quote

    alice = ca.issue_client("alice")
    headers = {
        "X-SSL-Client-Verify": "SUCCESS",
        "X-SSL-Client-Cert": quote(alice.cert_path.read_text()),
    }
    with httpx.Client(base_url=direct.public_url, verify=_ctx(ca, None)) as http:
        assert http.get("/whoami", headers=headers).status_code == 401


def test_a_client_renews_its_certificate_over_direct_tls(
    ca: CertificateAuthority, direct: RunningService
):
    alice = ca.issue_client("alice", days=5)
    key = ec.generate_private_key(ec.SECP256R1())
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "x")]))
        .sign(key, hashes.SHA256())
        .public_bytes(serialization.Encoding.PEM)
    )
    with httpx.Client(base_url=direct.public_url, verify=_ctx(ca, alice)) as http:
        response = http.post("/renew", content=csr)
    assert response.status_code == 201, response.text
    assert x509.load_pem_x509_certificates(response.content)[0].public_key() == key.public_key()


def test_a_revocation_made_with_the_cli_reaches_the_running_service_within_seconds(
    ca: CertificateAuthority,
):
    # The hourly republish check keeps its real interval: only the file watch can see this.
    ca.issue_server("ca-service", ["127.0.0.1"])
    runner = make_runner(ca, public_tls_cert="ca-service", crl_check_interval=3600.0)
    with RunningService(runner) as direct:
        _check_cli_revocation_is_applied(ca, direct)


def _check_cli_revocation_is_applied(ca: CertificateAuthority, direct: RunningService) -> None:
    alice = ca.issue_client("alice")
    ctx = _ctx(ca, alice)
    with httpx.Client(base_url=direct.public_url, verify=ctx) as http:
        assert http.get("/whoami").status_code == 200
    ca.revoke("alice")  # outside the service: the CLI on the CA host

    def rejected() -> bool:
        try:
            with httpx.Client(base_url=direct.public_url, verify=ctx) as fresh:
                fresh.get("/whoami")
        except httpx.TransportError:
            return True
        return False

    assert _wait_for(rejected)


# ----- the admin API -----------------------------------------------------------------------------


@pytest.fixture
def admin_http(ca: CertificateAuthority, direct: RunningService) -> Iterator[httpx.Client]:
    ops = ca.issue_admin("ops")
    with httpx.Client(base_url=direct.admin_url, verify=_ctx(ca, ops), timeout=10) as http:
        yield http


def test_the_admin_api_lists_certificates_for_an_admin(
    ca: CertificateAuthority, admin_http: httpx.Client
):
    ca.issue_client("alice")
    names = {c["name"] for c in admin_http.get("/admin/certificates").json()}
    assert {"alice", "ops", "ca-service", "admin-api"} <= names


def test_the_admin_api_refuses_a_plain_client_certificate(
    ca: CertificateAuthority, direct: RunningService
):
    alice = ca.issue_client("alice")
    with httpx.Client(base_url=direct.admin_url, verify=_ctx(ca, alice)) as http:
        response = http.get("/admin/certificates")
    assert response.status_code == 403
    assert "admin certificate" in response.json()["error"]


def test_the_admin_api_refuses_connections_without_a_certificate(
    ca: CertificateAuthority, direct: RunningService
):
    with httpx.Client(base_url=direct.admin_url, verify=_ctx(ca, None)) as http:
        with pytest.raises(httpx.TransportError):
            http.get("/admin/certificates")


def test_an_admin_token_enrolls_through_the_public_listener(
    ca: CertificateAuthority, direct: RunningService, admin_http: httpx.Client
):
    created = admin_http.post("/admin/tokens", json={"name": "device-9", "profile": "client"})
    assert created.status_code == 201
    key = ec.generate_private_key(ec.SECP256R1())
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "x")]))
        .sign(key, hashes.SHA256())
        .public_bytes(serialization.Encoding.PEM)
    )
    with httpx.Client(base_url=direct.public_url, verify=_ctx(ca, None)) as http:
        enrolled = http.post(
            "/enroll", content=csr, headers={"Authorization": f"Bearer {created.json()['token']}"}
        )
    assert enrolled.status_code == 201


def test_an_admin_revocation_applies_to_new_connections_at_once(
    ca: CertificateAuthority, direct: RunningService, admin_http: httpx.Client
):
    alice = ca.issue_client("alice")
    assert admin_http.post("/admin/certificates/alice/revoke", json={}).status_code == 200
    with httpx.Client(base_url=direct.public_url, verify=_ctx(ca, alice)) as http:
        with pytest.raises(httpx.TransportError):
            http.get("/whoami")


def test_the_admin_api_refuses_a_csr_that_asks_for_an_admin_identity(admin_http: httpx.Client):
    key = ec.generate_private_key(ec.SECP256R1())
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "mallory")]))
        .add_extension(
            x509.SubjectAlternativeName(
                [
                    x509.UniformResourceIdentifier("urn:ezmtls:admin:evil"),
                    x509.UniformResourceIdentifier("urn:ezmtls:client:mallory"),
                ]
            ),
            critical=False,
        )
        .sign(key, hashes.SHA256())
        .public_bytes(serialization.Encoding.PEM)
        .decode()
    )
    response = admin_http.post(
        "/admin/certificates", json={"name": "mallory", "profile": "client", "csr": csr}
    )
    assert response.status_code == 400
    assert "only DNS names and IP addresses" in response.json()["error"]


def test_the_admin_api_issues_certificates_with_their_key(admin_http: httpx.Client):
    response = admin_http.post(
        "/admin/certificates", json={"name": "web2", "profile": "server", "sans": ["web2.internal"]}
    )
    assert response.status_code == 201, response.text
    body = response.json()
    assert body["sans"] == ["web2.internal"]
    key = serialization.load_pem_private_key(body["private_key"].encode(), None)
    cert = x509.load_pem_x509_certificates(body["certificate"].encode())[0]
    assert cert.public_key() == key.public_key()


@pytest.mark.parametrize(
    ("payload", "status"),
    [
        (b"not json", 400),
        (b"[1, 2]", 400),
        (b'{"profile": "client"}', 400),
        (b'{"name": "x", "profile": "client", "days": "ten"}', 400),
        (b'{"name": "../x", "profile": "client"}', 400),
    ],
)
def test_the_admin_api_rejects_malformed_requests(
    admin_http: httpx.Client, payload: bytes, status: int
):
    response = admin_http.post("/admin/certificates", content=payload)
    assert response.status_code == status
    assert "error" in response.json()


# ----- the echo tool -----------------------------------------------------------------------------


@pytest.fixture
def echo(ca: CertificateAuthority) -> Iterator[EchoServer]:
    web = ca.issue_server("echo", ["127.0.0.1"])
    server = EchoServer(
        web.fullchain_path, web.key_path, ca=ca.root_cert_path, crl=ca.crl_bundle_path,
        idle_timeout=1.0, crl_poll_interval=0.1,
    )  # fmt: skip
    loop = asyncio.new_event_loop()
    started = asyncio.Event()
    task: list[asyncio.Task[None]] = []

    def run() -> None:
        asyncio.set_event_loop(loop)
        task.append(loop.create_task(server.serve("127.0.0.1", 0, started)))
        try:
            loop.run_until_complete(task[0])
        except asyncio.CancelledError:
            pass
        finally:
            loop.close()

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    assert _wait_for(started.is_set)
    yield server
    loop.call_soon_threadsafe(task[0].cancel)
    thread.join(10)


def _echo_session(ca: CertificateAuthority, port: int, who: IssuedCertificate) -> list[bytes]:
    import socket

    with socket.create_connection(("127.0.0.1", port), timeout=5) as raw:
        with _ctx(ca, who).wrap_socket(raw, server_hostname="127.0.0.1") as conn:
            stream = conn.makefile("rwb")
            hello = stream.readline()
            stream.write(b"ping\n")
            stream.flush()
            return [hello, stream.readline()]


def test_echo_greets_with_the_identity_and_echoes_lines(ca: CertificateAuthority, echo: EchoServer):
    alice = ca.issue_client("alice")
    hello, reply = _echo_session(ca, echo.port, alice)
    assert json.loads(hello)["name"] == "alice"
    assert reply == b"ping\n"


def test_echo_picks_up_a_new_crl(ca: CertificateAuthority, echo: EchoServer):
    alice = ca.issue_client("alice")
    _echo_session(ca, echo.port, alice)
    ca.revoke("alice")

    def rejected() -> bool:
        try:
            return _echo_session(ca, echo.port, alice)[0] == b""
        except (ssl.SSLError, OSError):
            return True

    assert _wait_for(rejected)


def test_echo_closes_idle_connections(ca: CertificateAuthority, echo: EchoServer, tmp_path: Path):
    import socket

    alice = ca.issue_client("alice")
    with socket.create_connection(("127.0.0.1", echo.port), timeout=5) as raw:
        with _ctx(ca, alice).wrap_socket(raw, server_hostname="127.0.0.1") as conn:
            stream = conn.makefile("rb")
            stream.readline()
            start = time.monotonic()
            assert stream.readline() == b""  # closed by the server after the idle timeout
            assert time.monotonic() - start < 4


def test_echo_keeps_watching_the_crl_after_an_unexpected_reload_error(
    ca: CertificateAuthority, echo: EchoServer
):
    alice = ca.issue_client("alice")
    real = echo.tls.reload
    attempts = {"n": 0}

    def flaky_reload() -> None:
        attempts["n"] += 1
        if attempts["n"] == 1:
            raise ValueError("unexpected failure while reloading")
        real()

    echo.tls.reload = flaky_reload  # type: ignore[method-assign]
    ca.revoke("alice")

    def rejected() -> bool:
        try:
            return _echo_session(ca, echo.port, alice)[0] == b""
        except (ssl.SSLError, OSError):
            return True

    assert _wait_for(rejected)  # the second attempt applied the CRL
    assert attempts["n"] >= 2


def test_echo_closes_a_connection_whose_client_never_reads(
    ca: CertificateAuthority, echo: EchoServer
):
    import socket

    alice = ca.issue_client("alice")
    with socket.create_connection(("127.0.0.1", echo.port), timeout=5) as raw:
        raw.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
        with _ctx(ca, alice).wrap_socket(raw, server_hostname="127.0.0.1") as conn:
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


def test_the_admin_api_renews_and_publishes_crls(
    ca: CertificateAuthority, admin_http: httpx.Client
):
    old = ca.issue_client("alice")
    renewed = admin_http.post("/admin/certificates/alice/renew", json={"revoke_old": True})
    assert renewed.status_code == 200, renewed.text
    assert renewed.json()["serial"] != f"{old.serial:x}"
    assert "private_key" in renewed.json()
    published = admin_http.post("/admin/crl")
    assert published.status_code == 200
    crl = x509.load_pem_x509_crl(ca.ca_crl_path.read_bytes())
    assert crl.get_revoked_certificate_by_serial_number(old.serial) is not None


def _served_serial(port: int, ctx: ssl.SSLContext) -> int:
    import socket

    with socket.create_connection(("127.0.0.1", port), timeout=5) as raw:
        with ctx.wrap_socket(raw, server_hostname="127.0.0.1") as conn:
            der = conn.getpeercert(binary_form=True)
    assert der is not None
    return x509.load_der_x509_certificate(der).serial_number


def test_a_renewed_listener_certificate_is_served_without_waiting_for_a_crl(
    ca: CertificateAuthority,
):
    first = ca.issue_server("ca-service", ["127.0.0.1"])
    alice = ca.issue_client("alice")
    with RunningService(make_runner(ca, public_tls_cert="ca-service")) as running:
        port = running.runner.ports["public"]
        ctx = _ctx(ca, alice)
        assert _served_serial(port, ctx) == first.serial
        renewed = ca.renew("ca-service")  # the CLI on the CA host: no CRL change
        assert _wait_for(lambda: _served_serial(port, ctx) == renewed.serial)


def test_a_listener_that_cannot_reload_shows_in_health_without_details(ca: CertificateAuthority):
    ca.issue_server("ca-service", ["127.0.0.1"])
    with RunningService(make_runner(ca, public_tls_cert="ca-service")) as running:
        url = running.public_url
        plain = ssl.create_default_context(cafile=ca.root_cert_path)
        key = ca.get("ca-service").key_path
        key.write_text("damaged")  # the listener's key no longer loads

        def degraded() -> bool:
            body = httpx.get(f"{url}/health", verify=plain, timeout=5).json()
            return body["status"] == "degraded" and "public" in body["listener_errors"]

        assert _wait_for(degraded)
        body = httpx.get(f"{url}/health", verify=plain, timeout=5).json()
        assert "key.pem" not in body["listener_errors"]["public"]  # /health is public


@pytest.mark.parametrize("path", ["/admin/certificates", "/admin/tokens"])
def test_the_admin_api_answers_an_unknown_profile_with_a_400(admin_http: httpx.Client, path: str):
    response = admin_http.post(path, json={"name": "x", "profile": "bogus"})
    assert response.status_code == 400
    assert "profile" in response.json()["error"]
