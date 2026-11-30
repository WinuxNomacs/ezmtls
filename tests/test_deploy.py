"""The generated nginx, compose and systemd files: content and safety (the docker test runs it)."""

from pathlib import Path

import pytest
from click.testing import CliRunner
from helpers import CA_PASS

from icanhazmtls import CertificateAuthority
from icanhazmtls.cli import main
from icanhazmtls.deploy import (
    Deployment,
    Site,
    compose_files,
    nginx_site,
    systemd_files,
    write_deployment,
)
from icanhazmtls.errors import IcanhazError


@pytest.fixture
def deployment(ca: CertificateAuthority) -> Deployment:
    ca.issue_server("web", ["api.internal"])
    ca.issue_server("ca-service", ["ca.internal"])
    return Deployment(
        app_cert="web",
        app_server_name="api.internal",
        app_upstream="http://app:8000",
        ca_service_cert="ca-service",
        ca_server_name="ca.internal",
    )


def _site(**overrides: object) -> Site:
    values: dict[str, object] = {
        "server_name": "api.internal",
        "port": 443,
        "cert_dir": "/certs",
        "public_dir": "/public",
        "upstream": "http://app:8000",
        "client_cert": "on",
    }
    values.update(overrides)
    return Site(**values)  # type: ignore[arg-type]


def test_the_app_block_requires_client_certificates_checked_against_the_crls():
    conf = nginx_site(_site())
    for line in [
        "ssl_verify_client      on;",
        "ssl_client_certificate /public/chain.pem;",
        "ssl_crl                /public/crl-bundle.pem;",
        "ssl_protocols       TLSv1.3;",
        "proxy_pass http://app:8000;",
        "proxy_set_header X-SSL-Client-Verify $ssl_client_verify;",
        "proxy_set_header X-SSL-Client-Cert $ssl_client_escaped_cert;",
    ]:
        assert line in conf


@pytest.mark.parametrize(
    "overrides",
    [
        {"server_name": "api.internal; include /etc/passwd"},
        {"server_name": "a b"},
        {"upstream": "http://app:8000; return 200"},
        {"upstream": "http://app:8000/path"},
        {"upstream": "file:///etc"},
        {"cert_dir": "/certs; ssl_verify_client off"},
        {"cert_dir": "/my certs"},
        {"public_dir": '/p"x'},
        {"max_body": "1m; x"},
    ],
)
def test_values_that_could_inject_configuration_are_refused(overrides: dict[str, object]):
    with pytest.raises(IcanhazError):
        nginx_site(_site(**overrides))


def test_compose_publishes_on_loopback_only_by_default(
    ca: CertificateAuthority, deployment: Deployment
):
    compose = compose_files(ca, deployment)["compose.yaml"]
    assert '- "127.0.0.1:443:443"' in compose
    assert '- "127.0.0.1:8443:8443"' in compose
    deployment.publish_all = True
    assert '- "443:443"' in compose_files(ca, deployment)["compose.yaml"]


def test_compose_hides_the_root_key_from_the_ca_service(
    ca: CertificateAuthority, deployment: Deployment
):
    files = compose_files(ca, deployment)
    compose = files["compose.yaml"]
    assert (
        'source: "./ca-service/empty"\n        target: "/var/lib/icanhazmtls/root/ca.key"'
        in compose
    )
    assert files["ca-service/empty"] == ""


def test_nginx_only_mounts_public_files_and_its_own_certificates(
    ca: CertificateAuthority, deployment: Deployment
):
    compose = compose_files(ca, deployment)["compose.yaml"]
    nginx_part = compose.split("  ca-service:")[0]
    home = str(ca.home.resolve()).replace("\\", "/")
    sources = [line.split('"')[1] for line in nginx_part.splitlines() if "source:" in line]
    assert sources == [
        f"{home}/public",
        f"{home}/issued/web",
        f"{home}/issued/ca-service",
        "./nginx/conf.d",
        "./nginx/crl-watch.sh",
    ]


def test_the_ca_service_trusts_identity_headers_only_from_the_nginx_container(
    ca: CertificateAuthority, deployment: Deployment
):
    deployment.subnet = "10.77.0.0/29"
    compose = compose_files(ca, deployment)["compose.yaml"]
    assert "ipv4_address: 10.77.0.2" in compose  # nginx
    assert '"--trusted-proxy"\n      - "10.77.0.2/32"' in compose


def test_the_watcher_reloads_only_after_nginx_accepts_the_new_files(
    ca: CertificateAuthority, deployment: Deployment
):
    script = compose_files(ca, deployment)["nginx/crl-watch.sh"]
    assert "if nginx -t -q" in script
    assert "nginx -s reload" in script
    assert "/etc/icanhazmtls/public/crl-bundle.pem" in script
    assert script.rstrip().endswith("watch &")  # backgrounded: nginx still starts


def test_systemd_units_reload_nginx_when_the_crl_changes(
    ca: CertificateAuthority, deployment: Deployment
):
    units = systemd_files(ca, deployment)
    home = str(ca.home.resolve()).replace("\\", "/")
    assert f"PathChanged={home}/public/crl-bundle.pem" in units["icanhazmtls-nginx-reload.path"]
    reload = units["icanhazmtls-nginx-reload.service"]
    assert reload.index("nginx -t") < reload.index("systemctl reload")
    service = units["icanhazmtls-ca.service"]
    assert "LoadCredential=ca_passphrase:" in service and "Restart=on-failure" in service
    deployment.executable = "icanhazmtls"
    with pytest.raises(IcanhazError, match="absolute path"):
        systemd_files(ca, deployment)


def test_a_client_certificate_cannot_be_used_for_nginx(ca: CertificateAuthority, tmp_path: Path):
    ca.issue_client("alice")
    d = Deployment(app_cert="alice", app_server_name="api.internal", app_upstream="http://a:1")
    with pytest.raises(IcanhazError, match="not a server one"):
        write_deployment(ca, d, tmp_path / "out")


def test_existing_files_are_not_overwritten_without_force(
    ca: CertificateAuthority, deployment: Deployment, tmp_path: Path
):
    out = tmp_path / "out"
    written = write_deployment(ca, deployment, out)
    assert (out / "compose" / "compose.yaml") in written
    with pytest.raises(IcanhazError, match="exists"):
        write_deployment(ca, deployment, out)
    write_deployment(ca, deployment, out, force=True)


def test_the_cli_writes_the_deployment_and_says_what_to_do_next(
    ca: CertificateAuthority, deployment: Deployment, tmp_path: Path
):
    out = tmp_path / "deploy"
    args = [
        "--home", str(ca.home), "nginx", "--out", str(out),
        "--app-cert", "web", "--app-name", "api.internal", "--app-upstream", "http://app:8000",
        "--ca-service-cert", "ca-service", "--ca-name", "ca.internal",
        "--executable", "/usr/local/bin/icanhazmtls",
    ]  # fmt: skip
    result = CliRunner().invoke(main, args, env={"ICANHAZMTLS_CA_PASSPHRASE": CA_PASS})
    assert result.exit_code == 0, result.output
    assert (out / "compose" / "nginx" / "conf.d" / "icanhazmtls.conf").is_file()
    assert (out / "systemd" / "icanhazmtls-ca.service").is_file()
    assert (out / "nginx-host" / "icanhazmtls.conf").is_file()
    assert "secrets" in result.output and "docker compose up" in result.output
