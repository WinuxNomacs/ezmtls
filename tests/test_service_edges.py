"""The CA service's remaining review lows (R3-19, R3-24, R3-27), against the real service."""

import asyncio
import socket
import sqlite3
import ssl
import threading
import time
from collections.abc import Callable
from typing import Any

import httpx
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from helpers import CA_PASS
from service_harness import RunningService, make_runner

from ezcerts import CertificateAuthority
from ezcerts.service.core import ServiceConfig
from ezcerts.service.runner import ServiceRunner
from ezmtls.errors import BadPassphraseError


def _csr() -> bytes:
    key = ec.generate_private_key(ec.SECP256R1())
    return (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "x")]))
        .sign(key, hashes.SHA256())
        .public_bytes(serialization.Encoding.PEM)
    )


def test_the_service_serves_tls_with_an_encrypted_server_key(ca: CertificateAuthority):
    ca.issue_server("ca-service", ["127.0.0.1"], key_passphrase="service key passphrase 1")
    runner = make_runner(
        ca, public_tls_cert="ca-service", tls_key_passphrase="service key passphrase 1"
    )
    with RunningService(runner) as service:
        verify = ssl.create_default_context(cafile=ca.root_cert_path)
        assert (
            httpx.get(f"{service.public_url}/health", verify=verify, timeout=10).status_code == 200
        )


def test_a_failed_start_releases_the_ports_and_the_ca_thread(ca: CertificateAuthority):
    ca.close()
    config = ServiceConfig(home=ca.home, ca_passphrase="not the passphrase at all")
    with socket.create_server(("127.0.0.1", 0)) as probe:
        port = probe.getsockname()[1]
    runner = ServiceRunner(config, public=("127.0.0.1", port))
    with pytest.raises(BadPassphraseError):
        asyncio.run(runner.run())
    with socket.create_server(("127.0.0.1", port)):
        pass  # the port is free again
    deadline = time.monotonic() + 5
    while any(t.name.startswith("ezcerts-ca") for t in threading.enumerate()):
        assert time.monotonic() < deadline, "the CA thread outlived the failed start"
        time.sleep(0.05)


def test_an_enrollment_answer_matches_the_certificate_issued_even_with_a_concurrent_renewal(
    ca: CertificateAuthority, monkeypatch: pytest.MonkeyPatch
):
    # Another process (the CLI) renews the same name right after the service issued it: the answer
    # must still carry the certificate the service issued, not the other process's.
    real_enroll: Callable[..., Any] = CertificateAuthority.enroll
    racers: list[threading.Thread] = []

    def other_process_renews(name: str) -> None:
        with CertificateAuthority.open(ca.home, ca_passphrase=CA_PASS) as other:
            other.sign_csr(name, _csr(), "client", replace=True)

    def enroll_then_race(self: CertificateAuthority, *args: Any, **kwargs: Any) -> Any:
        issued = real_enroll(self, *args, **kwargs)
        racer = threading.Thread(target=other_process_renews, args=(issued.name,), daemon=True)
        racers.append(racer)
        racer.start()
        time.sleep(0.5)  # unguarded, the renewal replaces the files here
        return issued

    monkeypatch.setattr(CertificateAuthority, "enroll", enroll_then_race)
    token = ca.create_token("device-1", "client")
    try:
        with RunningService(make_runner(ca)) as service:
            response = httpx.post(
                f"{service.public_url}/enroll",
                content=_csr(),
                headers={"Authorization": f"Bearer {token}"},
                timeout=20,
            )
    finally:
        for racer in racers:
            racer.join(30)
    assert response.status_code == 201, response.text
    served = x509.load_pem_x509_certificates(response.content)[0]
    assert f"{served.serial_number:x}" == response.headers["X-Certificate-Serial"]


def test_serve_asks_for_the_passphrase_of_an_encrypted_tls_key(ca: CertificateAuthority):
    from click.testing import CliRunner

    from ezcerts.cli import main

    ca.issue_server("ca-service", ["127.0.0.1"], key_passphrase="service key passphrase 1")
    with socket.create_server(("127.0.0.1", 0)) as busy:  # it stops at binding, after asking
        port = busy.getsockname()[1]
        result = CliRunner().invoke(
            main,
            ["--home", str(ca.home), "serve", "--listen", f"127.0.0.1:{port}",
             "--tls-cert", "ca-service"],
            env={"EZCERTS_CA_PASSPHRASE": CA_PASS, "EZMTLS_KEY_PASSPHRASE": ""},
            input="service key passphrase 1\n",
        )  # fmt: skip
    assert "Passphrase for the key of ca-service" in result.output
    assert "cannot listen" in result.output


def test_a_stop_asked_for_during_start_stops_the_service_once_it_starts(
    ca: CertificateAuthority,
):
    # Final review before 1.0 (C8): request_stop() while the CA was still opening was lost.
    ca.close()
    runner = make_runner(ca)
    runner.request_stop()

    async def run() -> int:
        async with asyncio.timeout(15):
            return await runner.run()

    assert asyncio.run(run()) == 0


def test_the_service_sees_a_token_created_by_another_process_even_if_its_open_file_is_stale(
    ca: CertificateAuthority, monkeypatch: pytest.MonkeyPatch
):
    # Docker Desktop for Mac's file sharing can keep serving a container's open database file from
    # a stale cache (seen 2026-12-02): the service must read the inventory afresh per operation.
    real_open = CertificateAuthority.open.__func__

    def open_with_a_frozen_inventory(cls: type[CertificateAuthority], *args: Any, **kwargs: Any):
        opened = real_open(cls, *args, **kwargs)
        inventory = opened._inventory  # pyright: ignore[reportPrivateUsage]
        frozen = sqlite3.connect(":memory:", isolation_level=None)
        inventory._conn.backup(frozen)  # pyright: ignore[reportPrivateUsage]
        frozen.row_factory = sqlite3.Row
        inventory._conn.close()  # pyright: ignore[reportPrivateUsage]
        inventory._conn = frozen  # pyright: ignore[reportPrivateUsage]
        return opened

    monkeypatch.setattr(CertificateAuthority, "open", classmethod(open_with_a_frozen_inventory))
    with RunningService(make_runner(ca)) as service:
        token = ca.create_token("device-1", "client")  # the CLI, after the service started
        response = httpx.post(
            f"{service.public_url}/enroll",
            content=_csr(),
            headers={"Authorization": f"Bearer {token}"},
            timeout=20,
        )
    assert response.status_code == 201, response.text
