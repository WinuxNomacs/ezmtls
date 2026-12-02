"""ezmtls.renew.Renewer against the real CA service on 127.0.0.1: each item of its failure list made
to happen. The client's clock moves forward to make a certificate due; the service keeps time."""

import datetime as dt
import logging
import os
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from cryptography import x509
from service_harness import RunningService, make_runner

from ezcerts import CertificateAuthority
from ezmtls import _x509 as shared_x509
from ezmtls.errors import ESTError
from ezmtls.est import Enrollment, ESTClient
from ezmtls.renew import Renewer


@pytest.fixture
def service(ca: CertificateAuthority) -> Iterator[RunningService]:
    ca.issue_server("ca-service", ["127.0.0.1"])
    with RunningService(make_runner(ca, public_tls_cert="ca-service")) as running:
        yield running


@pytest.fixture
def device(ca: CertificateAuthority, service: RunningService, tmp_path: Path) -> Path:
    """A device certificate living 3 days (inside the service's 10-day renewal window)."""
    pem = tmp_path / "device.pem"
    est = ESTClient(service.public_url, ca=ca.root_cert_path)
    est.enroll("device-1", ca.create_token("device-1", "client", days=3)).save(pem)
    return pem


def _serial(pem: Path) -> int:
    return x509.load_pem_x509_certificates(pem.read_bytes())[0].serial_number


def _client_clock(monkeypatch: pytest.MonkeyPatch, days: float) -> None:
    moment = shared_x509.now() + dt.timedelta(days=days)
    monkeypatch.setattr(shared_x509, "now", lambda: moment)


def _unreachable(ca: CertificateAuthority) -> ESTClient:
    with socket.create_server(("127.0.0.1", 0)) as spare:
        port = spare.getsockname()[1]
    return ESTClient(f"https://127.0.0.1:{port}", ca=ca.root_cert_path, timeout=3)


def test_a_certificate_that_is_not_due_is_left_alone_without_asking_the_ca(
    ca: CertificateAuthority, device: Path
):
    renewer = Renewer(_unreachable(ca), device)  # would fail if it called out
    assert not renewer.due()
    assert not renewer.check()
    assert renewer.last_error is None and renewer.last_check is not None


def test_a_due_certificate_is_renewed_saved_and_reported(
    ca: CertificateAuthority,
    service: RunningService,
    device: Path,
    monkeypatch: pytest.MonkeyPatch,
):
    before = _serial(device)
    seen: list[Enrollment] = []
    renewer = Renewer(
        ESTClient(service.public_url, ca=ca.root_cert_path), device, on_renewed=seen.append
    )
    _client_clock(monkeypatch, 2.5)  # less than a third of 3 days left
    assert renewer.due()
    assert renewer.check()
    assert _serial(device) != before
    assert seen and seen[0].certificate.serial_number == _serial(device)
    assert ca.get("device-1").serial == _serial(device)


def test_an_unreachable_ca_is_logged_retried_and_the_files_kept(
    ca: CertificateAuthority,
    device: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
):
    before = device.read_bytes()
    renewer = Renewer(_unreachable(ca), device, retry_every=7)
    _client_clock(monkeypatch, 2.5)
    assert not renewer.check()
    assert renewer.last_error and "failed" in renewer.last_error
    assert device.read_bytes() == before
    assert renewer._wait() == 7  # pyright: ignore[reportPrivateUsage]
    assert any(r.levelno == logging.WARNING for r in caplog.records)
    _client_clock(monkeypatch, 3.5)  # now past expiry
    renewer.check()
    assert any(r.levelno == logging.ERROR and "EXPIRED" in r.getMessage() for r in caplog.records)


def test_a_refusal_is_kept_with_the_servers_reason(
    ca: CertificateAuthority,
    service: RunningService,
    device: Path,
    monkeypatch: pytest.MonkeyPatch,
):
    est = ESTClient(service.public_url, ca=ca.root_cert_path)
    renewer = Renewer(est, device, same_key=True)  # the service does not allow the same key
    _client_clock(monkeypatch, 2.5)
    assert not renewer.check()
    assert renewer.last_error and "new key" in renewer.last_error


def test_a_failed_save_leaves_the_old_files(
    ca: CertificateAuthority,
    service: RunningService,
    device: Path,
    monkeypatch: pytest.MonkeyPatch,
):
    before = device.read_bytes()

    def disk_full(self: Enrollment, *args: object, **kwargs: object) -> None:
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(Enrollment, "save", disk_full)
    renewer = Renewer(ESTClient(service.public_url, ca=ca.root_cert_path), device)
    _client_clock(monkeypatch, 2.5)
    assert not renewer.check()
    assert renewer.last_error and "No space left" in renewer.last_error
    assert device.read_bytes() == before


def test_a_failing_callback_does_not_undo_the_renewal(
    ca: CertificateAuthority,
    service: RunningService,
    device: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
):
    def broken(enrollment: Enrollment) -> None:
        raise RuntimeError("the app could not reload")

    before = _serial(device)
    renewer = Renewer(
        ESTClient(service.public_url, ca=ca.root_cert_path), device, on_renewed=broken
    )
    _client_clock(monkeypatch, 2.5)
    assert renewer.check()
    assert _serial(device) != before
    assert any("on_renewed failed" in r.getMessage() and r.exc_info for r in caplog.records)


def test_the_thread_renews_survives_an_unexpected_error_and_stops_promptly(
    ca: CertificateAuthority,
    service: RunningService,
    device: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
):
    renewer = Renewer(ESTClient(service.public_url, ca=ca.root_cert_path), device, retry_every=0.2)
    real_check = renewer.check
    calls = {"n": 0}

    def flaky() -> bool:
        calls["n"] += 1
        if calls["n"] == 1:
            raise RuntimeError("a bug")
        return real_check()

    monkeypatch.setattr(renewer, "check", flaky)
    before = _serial(device)
    _client_clock(monkeypatch, 2.5)
    renewer.start()
    deadline = time.monotonic() + 15
    while _serial(device) == before and time.monotonic() < deadline:
        time.sleep(0.1)
    start = time.monotonic()
    renewer.stop()
    assert time.monotonic() - start < 5
    assert _serial(device) != before
    assert any("unexpected error in the renewer" in r.getMessage() for r in caplog.records)


def test_renew_if_due_on_the_command_line_says_when_it_is_not_due(
    ca: CertificateAuthority, service: RunningService, device: Path
):
    from click.testing import CliRunner

    from ezmtls.cli import main

    result = CliRunner().invoke(
        main, ["est", "renew", service.public_url, "--cert", str(device),
               "--ca", str(ca.root_cert_path), "--if-due"],
        env={"EZMTLS_KEY_PASSPHRASE": ""},
    )  # fmt: skip
    assert result.exit_code == 0, result.output
    assert "not due: renewal starts" in result.output


def test_est_keep_runs_until_a_signal_and_exits_cleanly(
    ca: CertificateAuthority, service: RunningService, device: Path
):
    exe = shutil.which("ezmtls")
    assert exe, "ezmtls is not installed in this environment"
    windows = sys.platform == "win32"
    flags = subprocess.CREATE_NEW_PROCESS_GROUP if windows else 0  # type: ignore[attr-defined]
    proc = subprocess.Popen(  # noqa: S603
        [exe, "est", "keep", service.public_url, "--cert", str(device),
         "--ca", str(ca.root_cert_path), "--interval", "5"],
        stderr=subprocess.PIPE, text=True, creationflags=flags,
        env={**os.environ, "EZMTLS_KEY_PASSPHRASE": ""},
    )  # fmt: skip
    try:
        assert proc.stderr is not None
        line = proc.stderr.readline()
        assert "keeping" in line, line
        stopper = threading.Timer(
            1.0,
            proc.send_signal,
            [signal.CTRL_BREAK_EVENT if windows else signal.SIGTERM],  # type: ignore[attr-defined]
        )
        stopper.start()
        assert proc.wait(20) == 0
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(10)
        if proc.stderr is not None:
            proc.stderr.close()


# ----- final review before 1.0 (C1): a lost answer is asked for again --------------------------


def _lose_first_answer(monkeypatch: pytest.MonkeyPatch, operation: str) -> list[str]:
    """The first `operation` request reaches the CA (which issues), but its answer is lost."""
    real = ESTClient._request_typed  # pyright: ignore[reportPrivateUsage]
    lost: list[str] = []

    def lossy(self: ESTClient, method: str, op: str, *args: object) -> tuple[bytes, str]:
        answer = real(self, method, op, *args)  # type: ignore[arg-type]
        if op == operation and not lost:
            lost.append(op)
            raise ESTError(f"EST {op} failed: timed out")
        return answer

    monkeypatch.setattr(ESTClient, "_request_typed", lossy)
    return lost


def test_a_renewal_whose_answer_was_lost_is_completed_by_the_next_check(
    ca: CertificateAuthority,
    service: RunningService,
    device: Path,
    monkeypatch: pytest.MonkeyPatch,
):
    before = _serial(device)
    lost = _lose_first_answer(monkeypatch, "simplereenroll")
    renewer = Renewer(ESTClient(service.public_url, ca=ca.root_cert_path), device)
    _client_clock(monkeypatch, 2.5)
    assert not renewer.check()
    assert lost and ca.get("device-1").serial != before  # the CA renewed; the device missed it
    assert renewer.check(), renewer.last_error
    assert _serial(device) == ca.get("device-1").serial
    assert not list(device.parent.glob("*.pending"))  # the waiting key is gone once saved


def test_a_renewal_whose_save_failed_is_completed_by_the_next_check(
    ca: CertificateAuthority,
    service: RunningService,
    device: Path,
    monkeypatch: pytest.MonkeyPatch,
):
    real_save = Enrollment.save
    failures: list[int] = []

    def disk_full_once(self: Enrollment, *args: Any, **kwargs: Any) -> None:
        if not failures:
            failures.append(1)
            raise OSError(28, "No space left on device")
        real_save(self, *args, **kwargs)

    monkeypatch.setattr(Enrollment, "save", disk_full_once)
    renewer = Renewer(ESTClient(service.public_url, ca=ca.root_cert_path), device)
    _client_clock(monkeypatch, 2.5)
    assert not renewer.check()
    assert renewer.check(), renewer.last_error
    assert _serial(device) == ca.get("device-1").serial
