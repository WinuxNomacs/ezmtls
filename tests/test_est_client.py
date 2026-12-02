"""ezmtls.est (the EST client) and `ezmtls est` against the real CA service on 127.0.0.1."""

import os
import socket
from collections.abc import Iterator
from pathlib import Path

import httpx
import pytest
from click.testing import CliRunner
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from service_harness import RunningService, make_runner

from ezcerts import CertificateAuthority
from ezmtls import tls
from ezmtls.cli import main
from ezmtls.errors import ESTError
from ezmtls.est import ESTClient


def _service(ca: CertificateAuthority, allow_same_key_renewal: bool = False) -> RunningService:
    if not any(c.name == "ca-service" for c in ca.list()):
        ca.issue_server("ca-service", ["127.0.0.1"])
    runner = make_runner(
        ca, public_tls_cert="ca-service", allow_same_key_renewal=allow_same_key_renewal
    )
    return RunningService(runner)


@pytest.fixture
def service(ca: CertificateAuthority) -> Iterator[RunningService]:
    with _service(ca) as running:
        yield running


def _whoami(ca: CertificateAuthority, service: RunningService, pem: Path) -> str:
    """Use the saved file as a client certificate: the service says who it is."""
    ctx = tls.client_context(pem, ca=ca.root_cert_path)
    with httpx.Client(base_url=service.public_url, verify=ctx, timeout=10) as http:
        return http.get("/whoami").json()["name"]


# ----- the library -------------------------------------------------------------------------------


def test_enroll_makes_the_key_here_and_saves_a_usable_file(
    ca: CertificateAuthority, service: RunningService, tmp_path: Path
):
    est = ESTClient(service.public_url, ca=ca.root_cert_path)
    enrolled = est.enroll("device-1", ca.create_token("device-1", "client"))
    assert enrolled.certificate.public_key() == enrolled.key.public_key()
    assert [c.subject for c in enrolled.chain] == [ca.ca_cert.subject]  # the intermediate
    pem = tmp_path / "device.pem"
    enrolled.save(pem)
    if os.name == "posix":
        assert pem.stat().st_mode & 0o077 == 0
    assert _whoami(ca, service, pem) == "device-1"


def test_cacerts_and_csrattrs(ca: CertificateAuthority, service: RunningService):
    est = ESTClient(service.public_url, ca=ca.root_cert_path, label="main")
    assert {c.subject for c in est.cacerts()} == {ca.ca_cert.subject, ca.root_cert.subject}
    assert est.csrattrs().startswith(b"\x30")  # a DER SEQUENCE


def test_serverkeygen_gets_a_key_made_by_the_ca(
    ca: CertificateAuthority, service: RunningService, tmp_path: Path
):
    est = ESTClient(service.public_url, ca=ca.root_cert_path)
    enrolled = est.serverkeygen("sensor-1", ca.create_token("sensor-1", "client"))
    assert enrolled.certificate.public_key() == enrolled.key.public_key()
    enrolled.save(tmp_path / "sensor.pem")
    assert _whoami(ca, service, tmp_path / "sensor.pem") == "sensor-1"


def test_reenroll_gives_a_new_key_and_certificate_with_the_same_names(
    ca: CertificateAuthority, service: RunningService, tmp_path: Path
):
    est = ESTClient(service.public_url, ca=ca.root_cert_path)
    first = est.enroll("device-1", ca.create_token("device-1", "client", days=5))
    pem = tmp_path / "device.pem"
    first.save(pem)
    renewed = est.reenroll(pem)
    assert renewed.certificate.serial_number != first.certificate.serial_number
    assert renewed.certificate.public_key() != first.certificate.public_key()
    assert renewed.certificate.subject == first.certificate.subject
    renewed.save(pem)
    assert _whoami(ca, service, pem) == "device-1"


def test_reenroll_with_the_same_key_needs_the_server_to_allow_it(
    ca: CertificateAuthority, tmp_path: Path
):
    pem = tmp_path / "device.pem"
    with _service(ca) as service:
        est = ESTClient(service.public_url, ca=ca.root_cert_path)
        est.enroll("tpm-1", ca.create_token("tpm-1", "client", days=5)).save(pem)
        with pytest.raises(ESTError, match="new key") as refused:
            est.reenroll(pem, same_key=True)
        assert refused.value.status == 403
    with _service(ca, allow_same_key_renewal=True) as service:
        est = ESTClient(service.public_url, ca=ca.root_cert_path)
        renewed = est.reenroll(pem, same_key=True)
        current = x509.load_pem_x509_certificates(pem.read_bytes())[0]
        assert renewed.certificate.public_key() == current.public_key()


def test_a_wrong_token_is_reported_with_the_servers_reason(
    ca: CertificateAuthority, service: RunningService
):
    est = ESTClient(service.public_url, ca=ca.root_cert_path)
    with pytest.raises(ESTError, match="unknown, already used or expired") as refused:
        est.enroll("device-1", "ezm_not-a-token")
    assert refused.value.status == 401


def test_a_server_from_another_ca_is_not_trusted(
    ca: CertificateAuthority, other_ca: CertificateAuthority, service: RunningService
):
    est = ESTClient(service.public_url, ca=other_ca.root_cert_path)
    with pytest.raises(ESTError, match="not trusted"):
        est.cacerts()


def test_an_unreachable_server_is_a_clear_error(ca: CertificateAuthority):
    with socket.create_server(("127.0.0.1", 0)) as spare:
        port = spare.getsockname()[1]
    est = ESTClient(f"https://127.0.0.1:{port}", ca=ca.root_cert_path, timeout=3)
    with pytest.raises(ESTError, match="failed") as failed:
        est.cacerts()
    assert failed.value.status is None


@pytest.mark.parametrize(
    "url", ["http://ca.internal", "https://ca.internal/.well-known/est", "ca.internal:8443"]
)
def test_a_url_that_is_not_just_the_https_server_is_refused(ca: CertificateAuthority, url: str):
    with pytest.raises(ESTError, match="https://host"):
        ESTClient(url, ca=ca.root_cert_path)


# ----- the command line --------------------------------------------------------------------------


def test_the_cli_enrolls_then_renews_in_place_keeping_the_key_encrypted(
    ca: CertificateAuthority, service: RunningService, tmp_path: Path
):
    pem = tmp_path / "device.pem"
    token = ca.create_token("device-1", "client", days=5)
    env = {"EZMTLS_EST_TOKEN": token, "EZMTLS_KEY_PASSPHRASE": "device key passphrase 1"}
    common = ["--ca", str(ca.root_cert_path)]
    enrolled = CliRunner().invoke(
        main, ["est", "enroll", service.public_url, "device-1", *common, "--out", str(pem),
               "--encrypt-key"], env=env,
    )  # fmt: skip
    assert enrolled.exit_code == 0, enrolled.output
    assert b"ENCRYPTED PRIVATE KEY" in pem.read_bytes()
    first = x509.load_pem_x509_certificates(pem.read_bytes())[0]
    again = CliRunner().invoke(
        main, ["est", "enroll", service.public_url, "device-1", *common, "--out", str(pem)], env=env
    )
    assert again.exit_code != 0 and "exists" in again.output
    renewed = CliRunner().invoke(
        main, ["est", "renew", service.public_url, "--cert", str(pem), *common], env=env
    )
    assert renewed.exit_code == 0, renewed.output
    data = pem.read_bytes()
    assert b"ENCRYPTED PRIVATE KEY" in data
    assert x509.load_pem_x509_certificates(data)[0].serial_number != first.serial_number
    key = serialization.load_pem_private_key(data, b"device key passphrase 1")
    assert x509.load_pem_x509_certificates(data)[0].public_key() == key.public_key()


def test_the_cli_shows_the_ca_certificates_and_reports_refusals_plainly(
    ca: CertificateAuthority, service: RunningService, tmp_path: Path
):
    shown = CliRunner().invoke(
        main, ["est", "cacerts", service.public_url, "--ca", str(ca.root_cert_path)]
    )
    assert shown.exit_code == 0 and shown.output.count("BEGIN CERTIFICATE") == 2
    refused = CliRunner().invoke(
        main,
        [
            "est",
            "enroll",
            service.public_url,
            "x",
            "--ca",
            str(ca.root_cert_path),
            "--out",
            str(tmp_path / "x.pem"),
        ],
        env={"EZMTLS_EST_TOKEN": "ezm_wrong"},
    )
    assert refused.exit_code == 1
    assert "refused (401)" in refused.output and "Traceback" not in refused.output
    assert not list(tmp_path.glob("x.pem*"))  # a refusal leaves no waiting key behind


def test_a_failed_save_to_separate_files_leaves_the_old_key_and_certificate_together(
    ca: CertificateAuthority, tmp_path: Path
):
    # Final review before 1.0 (C2): the key was replaced first; a failed certificate write left a
    # new key next to the old certificate, and the client could neither connect nor renew.
    from cryptography.hazmat.primitives.asymmetric import ec

    from ezmtls.est import Enrollment

    issued = ca.issue_client("device-1")
    out = tmp_path / "device"
    out.mkdir()
    key_path = out / "key.pem"
    key_path.write_bytes(b"the old key")
    cert_path = out / "fullchain.pem"
    cert_path.mkdir()  # the certificate cannot be written: renaming onto a folder fails
    enrollment = Enrollment(
        x509.load_pem_x509_certificate(issued.cert_path.read_bytes()),
        ec.generate_private_key(ec.SECP256R1()),
    )
    with pytest.raises(OSError):
        enrollment.save(cert_path, key_path)
    assert key_path.read_bytes() == b"the old key"
    assert sorted(p.name for p in out.iterdir()) == ["fullchain.pem", "key.pem"]  # no temps


def test_an_enrollment_whose_answer_was_lost_succeeds_when_the_command_is_run_again(
    ca: CertificateAuthority,
    service: RunningService,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
):
    # Final review before 1.0 (C1): the token was used up by the lost attempt.
    real = ESTClient._request_typed  # pyright: ignore[reportPrivateUsage]
    lost: list[str] = []

    def lossy(self: ESTClient, method: str, op: str, *args: object) -> tuple[bytes, str]:
        answer = real(self, method, op, *args)  # type: ignore[arg-type]
        if op == "simpleenroll" and not lost:
            lost.append(op)
            raise ESTError(f"EST {op} failed: timed out")
        return answer

    monkeypatch.setattr(ESTClient, "_request_typed", lossy)
    pem = tmp_path / "device.pem"
    env = {"EZMTLS_EST_TOKEN": ca.create_token("device-1", "client"), "EZMTLS_KEY_PASSPHRASE": ""}
    args = ["est", "enroll", service.public_url, "device-1", "--ca", str(ca.root_cert_path)]
    first = CliRunner().invoke(main, [*args, "--out", str(pem)], env=env)
    assert first.exit_code == 1 and lost, first.output
    again = CliRunner().invoke(main, [*args, "--out", str(pem)], env=env)
    assert again.exit_code == 0, again.output
    assert x509.load_pem_x509_certificates(pem.read_bytes())[0].serial_number == (
        ca.get("device-1").serial
    )
    assert sorted(p.name for p in tmp_path.iterdir() if p.name.startswith("device")) == [
        "device.pem"
    ]
