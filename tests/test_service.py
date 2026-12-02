"""The CA service, run for real on loopback ports, in proxy mode (as behind nginx)."""

import asyncio
import contextlib
import datetime as dt
import socket
import time
from collections.abc import Iterator
from pathlib import Path
from urllib.parse import quote

import httpx
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from helpers import CA_PASS
from service_harness import RunningService, make_runner

from ezcerts import CertificateAuthority, IssuedCertificate
from ezcerts.ca import CertificateAuthority as CA
from ezcerts.service.core import CAService
from ezmtls._files import atomic_write
from ezmtls.errors import EzmtlsError


def _csr(key: ec.EllipticCurvePrivateKey | None = None) -> tuple[ec.EllipticCurvePrivateKey, bytes]:
    key = key or ec.generate_private_key(ec.SECP256R1())
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "x")]))
        .sign(key, hashes.SHA256())
    )
    return key, csr.public_bytes(serialization.Encoding.PEM)


def _forwarded(cert: IssuedCertificate, verify: str = "SUCCESS") -> dict[str, str]:
    """The headers nginx sets after verifying the client certificate."""
    return {
        "X-SSL-Client-Verify": verify,
        "X-SSL-Client-Cert": quote(cert.cert_path.read_text()),
    }


@pytest.fixture
def service(ca: CertificateAuthority) -> Iterator[RunningService]:
    with RunningService(make_runner(ca)) as running:
        yield running


@pytest.fixture
def http(service: RunningService) -> Iterator[httpx.Client]:
    with httpx.Client(base_url=service.public_url, timeout=10) as client:
        yield client


# ----- public files and health -------------------------------------------------------------------


@pytest.mark.parametrize(
    ("path", "file"),
    [
        ("/ca.crt", "root/ca.crt"),
        ("/chain.pem", "intermediate/chain.pem"),
        ("/crl.pem", "intermediate/crl.pem"),
        ("/crl-bundle.pem", "crl-bundle.pem"),
    ],
)
def test_ca_certificates_and_crls_are_served_as_published(
    ca: CertificateAuthority, http: httpx.Client, path: str, file: str
):
    response = http.get(path)
    assert response.status_code == 200
    assert response.content == (ca.home / file).read_bytes()
    assert response.headers["content-type"] == "application/x-pem-file"


def test_health_reports_the_crl_expiry(http: httpx.Client):
    response = http.get("/health")
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ok"
    assert dt.datetime.fromisoformat(body["crl_next_update"]) > dt.datetime.now(dt.UTC)


def test_unknown_paths_get_404(http: httpx.Client):
    assert http.get("/nope").status_code == 404


# ----- enrollment --------------------------------------------------------------------------------


def test_a_device_enrolls_with_a_token_and_keeps_its_key(
    ca: CertificateAuthority, http: httpx.Client
):
    token = ca.create_token("device-7", "client")
    key, csr = _csr()
    response = http.post("/enroll", content=csr, headers={"Authorization": f"Bearer {token}"})
    assert response.status_code == 201, response.text
    certs = x509.load_pem_x509_certificates(response.content)
    assert certs[0].public_key() == key.public_key()
    assert certs[1].subject == ca.ca_cert.subject
    assert response.headers["x-certificate-name"] == "device-7"
    # The token is single use: asked again with the same key (a lost answer) it gets the same
    # certificate, which is useless without the key; any other key is refused.
    again = http.post("/enroll", content=csr, headers={"Authorization": f"Bearer {token}"})
    assert again.status_code == 201
    assert again.headers["x-certificate-serial"] == response.headers["x-certificate-serial"]
    replay = http.post("/enroll", content=_csr()[1], headers={"Authorization": f"Bearer {token}"})
    assert replay.status_code == 401


@pytest.mark.parametrize("auth", [None, "Basic abc", "Bearer", "Bearer ezm_wrong"])
def test_enrollment_without_a_valid_token_is_refused(http: httpx.Client, auth: str | None):
    headers = {"Authorization": auth} if auth else {}
    response = http.post("/enroll", content=_csr()[1], headers=headers)
    assert response.status_code == 401
    assert "error" in response.json()


def test_a_malformed_csr_is_a_400(ca: CertificateAuthority, http: httpx.Client):
    token = ca.create_token("device-7", "client")
    response = http.post("/enroll", content=b"junk", headers={"Authorization": f"Bearer {token}"})
    assert response.status_code == 400


# ----- identity through the proxy headers --------------------------------------------------------


def test_whoami_echoes_the_identity_forwarded_by_the_proxy(
    ca: CertificateAuthority, http: httpx.Client
):
    alice = ca.issue_client("alice")
    response = http.post("/whoami", content=b"hi", headers=_forwarded(alice))
    assert response.status_code == 200
    body = response.json()
    assert (body["name"], body["role"], body["serial"]) == ("alice", "client", f"{alice.serial:x}")
    assert (body["method"], body["body_bytes"]) == ("POST", 2)


def test_whoami_without_a_verified_client_is_401(ca: CertificateAuthority, http: httpx.Client):
    alice = ca.issue_client("alice")
    assert http.get("/whoami").status_code == 401
    assert http.get("/whoami", headers=_forwarded(alice, "FAILED:revoked")).status_code == 401


def test_identity_headers_from_an_untrusted_address_are_refused(ca: CertificateAuthority):
    alice = ca.issue_client("alice")
    runner = make_runner(ca, trusted_proxies=("10.0.0.0/8",))
    with RunningService(runner) as service, httpx.Client(base_url=service.public_url) as http:
        response = http.get("/whoami", headers=_forwarded(alice))
    assert response.status_code == 403


def test_x_forwarded_for_cannot_make_a_request_look_trusted(ca: CertificateAuthority):
    """uvicorn's proxy-header rewriting is off: the real TCP peer decides trust."""
    alice = ca.issue_client("alice")
    runner = make_runner(ca, trusted_proxies=("10.0.0.0/8",))
    with RunningService(runner) as service, httpx.Client(base_url=service.public_url) as http:
        headers = {**_forwarded(alice), "X-Forwarded-For": "10.1.2.3"}
        assert http.get("/whoami", headers=headers).status_code == 403


# ----- renewal -----------------------------------------------------------------------------------


def test_a_client_renews_inside_the_window_with_a_new_key(
    ca: CertificateAuthority, http: httpx.Client
):
    alice = ca.issue_client("alice", days=5)
    key, csr = _csr()
    response = http.post("/renew", content=csr, headers=_forwarded(alice))
    assert response.status_code == 201, response.text
    new = x509.load_pem_x509_certificates(response.content)[0]
    assert new.public_key() == key.public_key()
    assert new.serial_number != alice.serial


def test_renewal_outside_the_window_is_403_with_the_date_it_opens(
    ca: CertificateAuthority, http: httpx.Client
):
    alice = ca.issue_client("alice", days=30)
    response = http.post("/renew", content=_csr()[1], headers=_forwarded(alice))
    assert response.status_code == 403
    assert "renewal opens" in response.json()["error"]


def test_renewal_without_a_client_certificate_is_401(http: httpx.Client):
    assert http.post("/renew", content=_csr()[1]).status_code == 401


def _self_signed_with_serial(serial: int) -> str:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "forger")])
    now = dt.datetime.now(dt.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(serial)
        .not_valid_before(now - dt.timedelta(minutes=1))
        .not_valid_after(now + dt.timedelta(days=1))
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.PEM).decode()


@pytest.mark.parametrize("path", ["/renew", "/whoami"])
def test_a_forwarded_certificate_not_issued_by_this_ca_is_refused(
    ca: CertificateAuthority,
    http: httpx.Client,
    tmp_path_factory: pytest.TempPathFactory,
    path: str,
):
    victim = ca.issue_client("victim", days=5)
    other = CA.init(
        tmp_path_factory.mktemp("other") / "ca",
        "Other",
        root_passphrase="other root passphrase 1",
        ca_passphrase="other ca passphrase 2",
    )
    try:
        stranger = other.issue_client("victim", days=5)
        for forged in (_self_signed_with_serial(victim.serial), stranger.cert_path.read_text()):
            headers = {"X-SSL-Client-Verify": "SUCCESS", "X-SSL-Client-Cert": quote(forged)}
            response = http.post(path, content=_csr()[1], headers=headers)
            assert response.status_code == 401, response.text
            assert "not issued by this CA" in response.json()["error"]
    finally:
        other.close()
    assert ca.get("victim").serial == victim.serial  # nothing was renewed


def test_a_revocation_whose_crl_never_got_out_is_published_by_the_service(
    ca: CertificateAuthority, http: httpx.Client, monkeypatch: pytest.MonkeyPatch
):
    from ezcerts import ca as ca_module

    alice = ca.issue_client("alice")
    real = atomic_write  # what ezcerts.ca calls (imported from ezcerts._files)

    def crl_write_fails(path: Path, data: bytes, *, private: bool = False) -> None:
        if path.name == "crl.pem" and path.parent.name == "intermediate":
            raise OSError(28, "No space left on device")
        real(path, data, private=private)

    with CA.open(ca.home, ca_passphrase=CA_PASS) as cli:  # the CLI, on the same host
        monkeypatch.setattr(ca_module, "atomic_write", crl_write_fails)
        with pytest.raises(EzmtlsError, match="ezcerts crl"):
            cli.revoke("alice")
        monkeypatch.setattr(ca_module, "atomic_write", real)
    assert ca.get("alice").revoked

    def published() -> bool:
        crl = x509.load_pem_x509_crl(http.get("/crl.pem").content)
        return crl.get_revoked_certificate_by_serial_number(alice.serial) is not None

    assert _wait_for(published)


def test_with_a_proxy_secret_only_requests_carrying_it_are_believed(ca: CertificateAuthority):
    alice = ca.issue_client("alice")
    secret = "s3cret-from-ezcerts-nginx-0123456789abcdef"
    with RunningService(make_runner(ca, proxy_secret=secret)) as running:
        with httpx.Client(base_url=running.public_url, timeout=10) as http:
            # Another local process forwarding alice's real certificate, without the secret:
            forged = http.get("/whoami", headers=_forwarded(alice))
            wrong = http.get(
                "/whoami", headers={**_forwarded(alice), "X-Ezmtls-Proxy-Secret": "guess"}
            )
            right = http.get(
                "/whoami", headers={**_forwarded(alice), "X-Ezmtls-Proxy-Secret": secret}
            )
    assert (forged.status_code, wrong.status_code) == (403, 403)
    assert "proxy secret" in forged.json()["error"]
    assert right.status_code == 200 and right.json()["name"] == "alice"


def test_renewal_is_refused_for_a_certificate_that_only_shares_the_serial(
    ca: CertificateAuthority,
):
    import hashlib

    victim = ca.issue_client("victim", days=5)
    forged = x509.load_pem_x509_certificate(_self_signed_with_serial(victim.serial).encode())
    fingerprint = hashlib.sha256(forged.public_bytes(serialization.Encoding.DER)).hexdigest()
    with pytest.raises(EzmtlsError, match="not the current certificate"):
        ca.renew_with_csr(victim.serial, _csr()[1], fingerprint_sha256=fingerprint, window_days=10)


# ----- limits and errors -------------------------------------------------------------------------


def test_an_oversized_body_is_refused_with_413(ca: CertificateAuthority, http: httpx.Client):
    token = ca.create_token("big", "client")
    headers = {"Authorization": f"Bearer {token}"}
    assert http.post("/enroll", content=b"x" * 70_000, headers=headers).status_code == 413

    def chunks() -> Iterator[bytes]:
        for _ in range(20):
            yield b"x" * 8192

    assert http.post("/enroll", content=chunks(), headers=headers).status_code == 413
    # The token was not used up by the refused requests.
    assert http.post("/enroll", content=_csr()[1], headers=headers).status_code == 201


def test_a_body_that_never_arrives_gets_408(service: RunningService):
    port = service.runner.ports["public"]
    with socket.create_connection(("127.0.0.1", port), timeout=10) as conn:
        conn.sendall(
            b"POST /enroll HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer t\r\n"
            b"Content-Length: 100\r\n\r\n"
        )  # and then nothing
        response = conn.recv(4096)
    assert response.startswith(b"HTTP/1.1 408")


def _drip(conn: socket.socket, data: bytes, times: int) -> None:
    """Send one small piece every 0.25 s; stop early once the server has closed the connection."""
    for _ in range(times):
        try:
            conn.sendall(data)
        except OSError:
            return
        time.sleep(0.25)


def _closed_by_server(conn: socket.socket, within: float) -> bool:
    conn.settimeout(within)
    try:
        while conn.recv(1024):
            pass  # a 4xx answer may come first; then the server closes
        return True
    except TimeoutError:
        return False
    except OSError:
        return True


def test_connections_that_never_finish_a_request_head_are_closed(ca: CertificateAuthority):
    with RunningService(make_runner(ca, head_timeout=1.0)) as running:
        port = running.runner.ports["public"]
        silent = socket.create_connection(("127.0.0.1", port))
        partial = socket.create_connection(("127.0.0.1", port))
        partial.sendall(b"GET /health HTTP/1.1\r\nHost: x\r\n")  # the head never ends
        dripping = socket.create_connection(("127.0.0.1", port))
        try:
            started = time.monotonic()
            _drip(dripping, b"X", times=8)  # never idle, never finished
            assert _closed_by_server(silent, within=3)
            assert _closed_by_server(partial, within=3)
            assert _closed_by_server(dripping, within=3)
            assert time.monotonic() - started < 6
        finally:
            for conn in (silent, partial, dripping):
                conn.close()


def test_a_kept_alive_connection_gets_the_same_deadline_for_its_next_request(
    ca: CertificateAuthority,
):
    with RunningService(make_runner(ca, head_timeout=1.0)) as running:
        conn = socket.create_connection(("127.0.0.1", running.runner.ports["public"]))
        try:
            conn.sendall(b"GET /health HTTP/1.1\r\nHost: x\r\n\r\n")
            assert conn.recv(4096).startswith(b"HTTP/1.1 ")
            _drip(conn, b"G", times=8)  # busy, but never a complete request
            assert _closed_by_server(conn, within=3)
        finally:
            conn.close()


def test_an_unexpected_error_still_gets_an_answer_and_the_service_keeps_going(
    ca: CertificateAuthority, http: httpx.Client, monkeypatch: pytest.MonkeyPatch
):
    def broken(self: CA, token: str, csr: bytes) -> None:
        raise RuntimeError("bug")

    monkeypatch.setattr(CA, "enroll", broken)
    response = http.post("/enroll", content=b"x", headers={"Authorization": "Bearer t"})
    assert response.status_code == 500
    monkeypatch.undo()
    assert http.get("/health").status_code == 200


# ----- lifecycle ---------------------------------------------------------------------------------


def test_a_port_in_use_is_a_clear_error(ca: CertificateAuthority):
    with socket.create_server(("127.0.0.1", 0)) as taken:
        runner = make_runner(ca)
        runner.public = ("127.0.0.1", taken.getsockname()[1])
        with pytest.raises(EzmtlsError, match="cannot listen"):
            asyncio.run(runner.run())


def test_the_admin_api_refuses_to_listen_beyond_loopback(ca: CertificateAuthority):
    ca.issue_server("admin-api", ["127.0.0.1"])
    runner = make_runner(ca, admin_cert="admin-api")
    runner.admin = ("0.0.0.0", 0)  # noqa: S104 - checking that this is refused
    with pytest.raises(EzmtlsError, match="only listens on loopback"):
        asyncio.run(runner.run())


def test_a_stop_request_ends_the_service_cleanly(ca: CertificateAuthority):
    running = RunningService(make_runner(ca)).__enter__()
    running.runner.request_stop()
    assert running.wait_stopped() == 0


def _wait_for(condition: object, timeout: float = 5.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if condition():  # type: ignore[operator]
            return True
        time.sleep(0.05)
    return False


# ----- CRL refresh -------------------------------------------------------------------------------


def _crl_next_update(http: httpx.Client) -> dt.datetime:
    return dt.datetime.fromisoformat(http.get("/health").json()["crl_next_update"])


@pytest.mark.parametrize(
    ("days_left", "status", "state"), [(20, 200, "degraded"), (0.5, 503, "failing")]
)
def test_health_warns_before_the_root_crl_expires_and_fails_when_it_does(
    tmp_path: Path, days_left: float, status: int, state: str
):
    import math

    ca = CA.init(
        tmp_path / "ca",
        "Root CRL",
        root_passphrase="root passphrase for tests",
        ca_passphrase=CA_PASS,
        root_crl_days=max(1, math.ceil(days_left)),
    )
    try:
        if days_left < 1:  # shorten it below a day by publishing with a past "now"
            from ezcerts import _x509

            real = _x509.now
            _x509.now = lambda: real() - dt.timedelta(hours=12)  # type: ignore[assignment]
            try:
                ca.crl(root_passphrase="root passphrase for tests", root_days=1)
            finally:
                _x509.now = real  # type: ignore[assignment]
        with RunningService(make_runner(ca)) as running:
            response = httpx.get(f"{running.public_url}/health", timeout=10)
        assert response.status_code == status
        body = response.json()
        assert body["status"] == state
        assert body["root_crl_next_update"] is not None
        assert "ezcerts crl --with-root" in body["root_crl_hint"]
    finally:
        ca.close()


def test_a_crl_close_to_expiry_is_republished_automatically(
    ca: CertificateAuthority, http: httpx.Client
):
    ca.crl(days=2)  # now due: less than two thirds of the 30-day lifetime left
    later = dt.datetime.now(dt.UTC) + dt.timedelta(days=20)

    def served_next_update() -> dt.datetime:
        crl = x509.load_pem_x509_crl(http.get("/crl.pem").content)
        assert crl.next_update_utc is not None
        return crl.next_update_utc

    assert _wait_for(lambda: served_next_update() > later)
    assert _wait_for(lambda: _crl_next_update(http) > later)


def test_a_failing_crl_refresh_shows_in_health_without_details_and_the_service_keeps_serving(
    ca: CertificateAuthority, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
):
    ca.crl(days=1)  # expires within a day: due, and "failing" if it cannot be replaced

    def disk_full(self: CA, **kwargs: object) -> None:
        raise OSError(28, "No space left on device", str(self.home / "intermediate" / "crl.pem"))

    monkeypatch.setattr(CA, "crl", disk_full)
    with (
        RunningService(make_runner(ca)) as service,
        httpx.Client(base_url=service.public_url) as http,
    ):
        assert _wait_for(lambda: http.get("/health").status_code == 503)
        body = http.get("/health").json()
        assert body["status"] == "failing"
        assert body["crl_last_error"]  # says that it fails, but not where: /health is public
        assert "crl.pem" not in body["crl_last_error"]
        assert "No space left" not in body["crl_last_error"]
        assert http.get("/ca.crt").status_code == 200
    assert any("crl.pem" in r.getMessage() for r in caplog.records)  # the details are logged


def test_the_service_starts_with_a_damaged_crl_and_publishes_a_fresh_one(
    ca: CertificateAuthority,
):
    alice = ca.issue_client("alice")
    ca.revoke("alice")
    ca.ca_crl_path.write_text("damaged")
    with RunningService(make_runner(ca)) as running:
        with httpx.Client(base_url=running.public_url, timeout=10) as http:
            crl = x509.load_pem_x509_crl(http.get("/crl.pem").content)
            assert crl.get_revoked_certificate_by_serial_number(alice.serial) is not None
            assert http.get("/health").status_code == 200


def test_a_crl_deleted_while_running_is_republished_and_requests_keep_working(
    ca: CertificateAuthority, http: httpx.Client
):
    ca.ca_crl_path.unlink()
    assert _wait_for(lambda: http.get("/crl.pem").status_code == 200)
    token = ca.create_token("device-9", "client")
    response = http.post("/enroll", content=_csr()[1], headers={"Authorization": f"Bearer {token}"})
    assert response.status_code == 201, response.text


def test_a_temporary_database_error_in_the_crl_loop_is_retried_not_fatal(
    ca: CertificateAuthority, monkeypatch: pytest.MonkeyPatch
):
    import sqlite3

    real = CAService.refresh_crl_if_due
    calls = {"n": 0}

    async def locked_once(self: CAService) -> bool:
        calls["n"] += 1
        if calls["n"] == 2:
            raise sqlite3.OperationalError("database is locked")
        return await real(self)

    monkeypatch.setattr(CAService, "refresh_crl_if_due", locked_once)
    with RunningService(make_runner(ca)) as running:
        assert _wait_for(lambda: calls["n"] >= 4)  # the loop kept going after the error
        assert running.exit_code is None


def _slow_enroll(seconds: float):  # type: ignore[no-untyped-def]
    def enroll(self: CA, token: str, csr_pem: bytes) -> object:
        time.sleep(seconds)  # a CA operation stuck (a hung disk, a lock never released)
        raise EzmtlsError("too late")

    return enroll


def test_a_ca_call_that_hangs_gets_a_503_and_shows_in_health(
    ca: CertificateAuthority, monkeypatch: pytest.MonkeyPatch
):
    import threading

    monkeypatch.setattr(CA, "enroll", _slow_enroll(3.0))
    with RunningService(make_runner(ca, ca_call_timeout=0.5)) as running:
        with httpx.Client(base_url=running.public_url, timeout=10) as http:
            started = time.monotonic()
            response = http.post("/enroll", content=b"x", headers={"Authorization": "Bearer t"})
            assert response.status_code == 503, response.text
            assert time.monotonic() - started < 2
            assert "busy" in response.json()["error"]

            def busy_in_health() -> bool:
                health = http.get("/health").json()
                return health["status"] == "degraded" and "running for" in health.get("ca_busy", "")

            assert _wait_for(busy_in_health)
        done = threading.Event()
        threading.Timer(3.5, done.set).start()
        done.wait()  # let the stuck call finish before the service stops


def test_a_forced_stop_ends_the_service_promptly_despite_a_hung_ca_call(
    ca: CertificateAuthority, monkeypatch: pytest.MonkeyPatch
):
    import threading

    monkeypatch.setattr(CA, "enroll", _slow_enroll(2.5))
    real_close = CA.close
    closes = {"n": 0}

    def counting_close(self: CA) -> None:
        closes["n"] += 1
        real_close(self)

    monkeypatch.setattr(CA, "close", counting_close)
    runner = make_runner(ca, ca_call_timeout=30.0)
    runner.stop_timeout = 1.0
    running = RunningService(runner).__enter__()

    def stuck_request() -> None:
        with contextlib.suppress(httpx.HTTPError):  # the forced stop closes the connection
            httpx.post(
                f"{running.public_url}/enroll",
                content=b"x",
                headers={"Authorization": "Bearer t"},
                timeout=20,
            )

    hung = threading.Thread(target=stuck_request, daemon=True)
    hung.start()
    time.sleep(0.5)  # the request is now stuck inside the CA call
    started = time.monotonic()
    runner.request_stop(force=True)
    running.wait_stopped(timeout=6)
    assert time.monotonic() - started < 5
    assert runner.ca_work_abandoned
    # Once the stuck operation ends, the abandoned CA is still closed (not left to the GC).
    assert _wait_for(lambda: closes["n"] >= 1, timeout=6)


def test_a_ca_held_by_another_process_gets_a_503_not_a_400(
    ca: CertificateAuthority, http: httpx.Client, monkeypatch: pytest.MonkeyPatch
):
    from ezcerts import _lock

    monkeypatch.setattr(_lock, "LOCK_TIMEOUT", 0.3)
    token = ca.create_token("device-1", "client")
    with ca.locked():  # as if the CLI were in the middle of a long operation
        response = http.post(
            "/enroll", content=_csr()[1], headers={"Authorization": f"Bearer {token}"}
        )
    assert response.status_code == 503, response.text
    assert response.headers["Retry-After"]


def test_a_storage_failure_is_a_500_with_a_generic_message(
    ca: CertificateAuthority, http: httpx.Client, monkeypatch: pytest.MonkeyPatch
):
    from ezcerts.errors import CAStorageError

    def full(self: CA, token: str, csr_pem: bytes) -> object:
        raise CAStorageError("the inventory could not be written: the disk is full")

    monkeypatch.setattr(CA, "enroll", full)
    response = http.post("/enroll", content=b"x", headers={"Authorization": "Bearer t"})
    assert response.status_code == 500
    assert "disk" not in response.json()["error"]  # the details are logged, not sent


def test_a_wrong_token_is_a_401_whatever_the_body(ca: CertificateAuthority, http: httpx.Client):
    response = http.post(
        "/enroll", content=b"not a CSR", headers={"Authorization": "Bearer ezm_wrong"}
    )
    assert response.status_code == 401


def test_a_client_leaving_mid_body_is_not_logged_as_an_unexpected_error(
    ca: CertificateAuthority, service: RunningService, caplog: pytest.LogCaptureFixture
):
    token = ca.create_token("device-1", "client")  # a valid token: the body is then read
    with socket.create_connection(("127.0.0.1", service.runner.ports["public"])) as conn:
        conn.sendall(
            b"POST /enroll HTTP/1.1\r\nHost: x\r\nContent-Length: 1000\r\n"
            + f"Authorization: Bearer {token}\r\n\r\npartial".encode()
        )
    time.sleep(0.5)
    assert not [r for r in caplog.records if "unexpected error" in r.getMessage()]


def test_an_unexpected_crash_of_the_crl_task_stops_the_service(
    ca: CertificateAuthority, monkeypatch: pytest.MonkeyPatch
):
    real = CAService.refresh_crl_if_due
    calls = {"n": 0}

    async def crash_after_start(self: CAService) -> bool:
        calls["n"] += 1
        if calls["n"] > 1:
            raise RuntimeError("bug in the refresh loop")
        return await real(self)

    monkeypatch.setattr(CAService, "refresh_crl_if_due", crash_after_start)
    running = RunningService(make_runner(ca)).__enter__()
    assert running.wait_stopped() == 1
