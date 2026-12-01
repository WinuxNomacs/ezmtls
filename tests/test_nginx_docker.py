"""End to end through real containers: the generated compose project (nginx + CA service).

Run with: uv run pytest -m docker   (needs Docker; builds the CA service image from a fresh wheel).
Ports are published on 127.0.0.1 only; the project, its network and image are removed afterwards.
"""

import datetime as dt
import os
import random
import shutil
import ssl
import subprocess
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from pathlib import Path

import httpx
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from helpers import CA_PASS, ROOT_PASS

from ezcerts import CertificateAuthority, IssuedCertificate, _x509
from ezcerts.deploy import Deployment, write_deployment
from ezmtls import tls

pytestmark = pytest.mark.docker

REPO = Path(__file__).resolve().parents[1]


def _docker_ok() -> bool:
    if shutil.which("docker") is None:
        return False
    return subprocess.run(["docker", "info"], capture_output=True, check=False).returncode == 0  # noqa: S607


@dataclass
class Stack:
    ca: CertificateAuthority
    folder: Path
    project: str
    app_url: str
    ca_url: str

    def compose(self, *args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
        cmd = ["docker", "compose", "-p", self.project, *args]
        return subprocess.run(  # noqa: S603
            cmd,
            cwd=self.folder,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=check,
        )


def _port(stack_folder: Path, project: str, service: str, port: int) -> int:
    out = subprocess.run(  # noqa: S603
        ["docker", "compose", "-p", project, "port", service, str(port)],  # noqa: S607
        cwd=stack_folder,
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()
    return int(out.rsplit(":", 1)[1])


@pytest.fixture(scope="module")
def stack(tmp_path_factory: pytest.TempPathFactory) -> Iterator[Stack]:
    if not _docker_ok():
        pytest.skip("Docker is not available")
    base = tmp_path_factory.mktemp("e2e")
    ca = CertificateAuthority.init(
        base / "ca", "E2E", root_passphrase=ROOT_PASS, ca_passphrase=CA_PASS
    )
    ca.issue_server("web", ["127.0.0.1"])
    ca.issue_server("ca-service", ["127.0.0.1"])
    wheels = base / "wheels"
    subprocess.run(  # noqa: S603
        ["uv", "build", "--all-packages", "--wheel", "--out-dir", str(wheels)],  # noqa: S607
        cwd=REPO,
        capture_output=True,
        check=True,
    )
    built = [next(wheels.glob(f"{name}-*.whl")) for name in ("ezmtls", "ezcerts")]
    deployment = Deployment(
        app_cert="web",
        app_server_name="127.0.0.1",
        app_upstream="http://ca-service:8080",  # the CA service's /whoami stands in for an app
        ca_service_cert="ca-service",
        ca_server_name="127.0.0.1",
        host_app_port=0,
        host_ca_port=0,
        subnet=f"10.89.{random.randint(1, 250)}.0/29",  # noqa: S311 - avoid clashing networks
        watch_interval=1,
        wheels=tuple(w.name for w in built),
    )
    out = base / "deploy"
    write_deployment(ca, deployment, out, systemd=False)
    folder = out / "compose"
    for wheel in built:
        shutil.copyfile(wheel, folder / "ca-service" / wheel.name)
    secrets = folder / "secrets"  # written by write_deployment (the proxy secrets)
    (secrets / "ca_passphrase").write_text(CA_PASS)
    # The stand-in app is the CA service, which checks the CA's proxy secret: send that one.
    shutil.copyfile(secrets / "proxy-secret-ca.conf", secrets / "proxy-secret-app.conf")
    project = f"ezmtls-e2e-{os.getpid()}"
    stack = Stack(ca, folder, project, "", "")
    try:
        up = stack.compose("up", "-d", "--build", "--wait", "--wait-timeout", "240", check=False)
        if up.returncode != 0:
            logs = stack.compose("logs", check=False).stdout
            pytest.fail(f"compose up failed:\n{up.stderr}\n{logs[-4000:]}")
        stack.app_url = f"https://127.0.0.1:{_port(folder, project, 'nginx', 443)}"
        stack.ca_url = f"https://127.0.0.1:{_port(folder, project, 'nginx', 8443)}"
        yield stack
    finally:
        stack.compose("down", "--volumes", "--rmi", "local", check=False)
        ca.close()


def _ctx(stack: Stack, who: IssuedCertificate | None) -> ssl.SSLContext:
    root = stack.ca.root_cert_path
    if who is None:
        return ssl.create_default_context(cafile=root)
    return tls.client_context(who.fullchain_path, who.key_path, ca=root)


def _get(stack: Stack, who: IssuedCertificate | None, path: str = "/whoami") -> httpx.Response:
    with httpx.Client(verify=_ctx(stack, who), timeout=10) as client:
        return client.get(stack.app_url + path)


def _wait_for(condition: Callable[[], bool], timeout: float = 20.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if condition():
            return True
        time.sleep(0.5)
    return False


def test_a_client_identity_travels_through_nginx_to_the_application(stack: Stack):
    alice = stack.ca.issue_client("alice")
    response = _get(stack, alice)
    assert response.status_code == 200, response.text
    body = response.json()
    assert (body["name"], body["serial"]) == ("alice", f"{alice.serial:x}")


def test_nginx_turns_away_clients_without_a_certificate(stack: Stack):
    assert _get(stack, None).status_code == 400


def test_nginx_turns_away_certificates_from_another_ca(stack: Stack, tmp_path: Path):
    with CertificateAuthority.init(
        tmp_path / "other", "Other", root_passphrase=ROOT_PASS, ca_passphrase=CA_PASS
    ) as other:
        mallory = other.issue_client("mallory")
        ctx = tls.client_context(
            mallory.fullchain_path, mallory.key_path, ca=stack.ca.root_cert_path
        )
        with httpx.Client(verify=ctx, timeout=10) as client:
            assert client.get(stack.app_url + "/whoami").status_code == 400


def test_a_revocation_reaches_nginx_through_the_watcher(stack: Stack):
    bob = stack.ca.issue_client("bob")
    assert _get(stack, bob).status_code == 200
    stack.ca.revoke("bob", reason="key_compromise")
    assert _wait_for(lambda: _get(stack, bob).status_code == 400)
    logs = stack.compose("logs", "nginx", check=False).stdout
    assert "ezcerts: reloaded nginx" in logs


def test_an_expired_crl_makes_nginx_refuse_every_client_until_refreshed(stack: Stack):
    carol = stack.ca.issue_client("carol")
    assert _get(stack, carol).status_code == 200
    ca_key = _x509.issuer_key(stack.ca.ca_key_path.read_bytes(), CA_PASS, "CA key")
    stale = _x509.build_crl(
        stack.ca.ca_cert, ca_key, [], 99999, days=1, at=_x509.now() - dt.timedelta(days=40)
    ).public_bytes(serialization.Encoding.PEM)
    bundle = stack.ca.public_dir / "crl-bundle.pem"
    bundle.write_bytes(stale + stack.ca.root_crl_path.read_bytes())
    assert _wait_for(lambda: _get(stack, carol).status_code == 400)
    stack.ca.crl()  # publishing a fresh CRL brings clients back
    assert _wait_for(lambda: _get(stack, carol).status_code == 200)


def test_a_device_enrolls_through_the_ca_service_block_without_a_certificate(stack: Stack):
    token = stack.ca.create_token("device-1", "client")
    key = ec.generate_private_key(ec.SECP256R1())
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "d")]))
        .sign(key, hashes.SHA256())
        .public_bytes(serialization.Encoding.PEM)
    )
    with httpx.Client(verify=_ctx(stack, None), timeout=10) as client:
        enrolled = client.post(
            stack.ca_url + "/enroll", content=csr, headers={"Authorization": f"Bearer {token}"}
        )
        assert enrolled.status_code == 201, enrolled.text
        assert client.get(stack.ca_url + "/crl-bundle.pem").status_code == 200


def test_forged_identity_headers_are_overwritten_by_nginx(stack: Stack):
    from urllib.parse import quote

    alice = stack.ca.issue_client("eve")  # whose identity the forged headers claim
    dave = stack.ca.issue_client("dave")
    forged = {
        "X-SSL-Client-Verify": "SUCCESS",
        "X-SSL-Client-Cert": quote(alice.cert_path.read_text()),
    }
    with httpx.Client(verify=_ctx(stack, dave), timeout=10) as client:
        body = client.get(stack.app_url + "/whoami", headers=forged).json()
    assert body["name"] == "dave"


def test_the_ca_service_container_cannot_read_the_root_key(stack: Stack):
    result = stack.compose(
        "exec", "-T", "ca-service", "python", "-c",
        "import pathlib; print(len(pathlib.Path('/var/lib/ezcerts/root/ca.key').read_bytes()))",
    )  # fmt: skip
    assert result.stdout.strip() == "0"
