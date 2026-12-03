"""The generated nginx, compose and systemd files: content and safety (the docker test runs it)."""

import os
import re
from pathlib import Path

import pytest
from click.testing import CliRunner
from helpers import CA_PASS, ROOT_PASS

from ezcerts import CertificateAuthority
from ezcerts.cli import main
from ezcerts.deploy import (
    Deployment,
    Site,
    ca_service_dockerfile,
    compose_files,
    host_nginx_conf,
    nginx_site,
    systemd_files,
    write_deployment,
)
from ezmtls.errors import EzmtlsError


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
    with pytest.raises(EzmtlsError):
        nginx_site(_site(**overrides))


@pytest.mark.parametrize(
    "listen",
    [
        "127.0.0.1:8080\nExecStartPre=+/bin/sh -c id\nX=:8080",
        "127.0.0.1:8080 --trusted-proxy 0.0.0.0/0 x:8080",
        "localhost:8080",
        "127.0.0.1:99999",
        "127.0.0.1",
    ],
    ids=["newline", "extra-arguments", "host-name", "port-range", "no-port"],
)
def test_the_service_address_must_be_an_ip_and_port_even_without_the_ca_service_block(
    ca: CertificateAuthority, deployment: Deployment, tmp_path: Path, listen: str
):
    deployment.ca_service_cert = None
    deployment.ca_server_name = None
    deployment.service_listen = listen
    with pytest.raises(EzmtlsError, match="IP address and port"):
        systemd_files(ca, deployment)
    with pytest.raises(EzmtlsError, match="IP address and port"):
        write_deployment(ca, deployment, tmp_path, compose=False)
    assert not (tmp_path / "systemd").exists()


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
    assert 'source: "./ca-service/empty"\n        target: "/var/lib/ezcerts/root/ca.key"' in compose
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
        "./secrets/proxy-secret-app.conf",
        f"{home}/issued/ca-service",
        "./secrets/proxy-secret-ca.conf",
        "./nginx/conf.d",
        "./nginx/crl-watch.sh",
    ]


def test_each_upstream_gets_its_own_proxy_secret_kept_out_of_the_main_config(
    ca: CertificateAuthority, deployment: Deployment, tmp_path: Path
):
    import os
    import re

    write_deployment(ca, deployment, tmp_path)
    for folder in ("nginx-host", "compose"):
        secrets = tmp_path / folder / "secrets"
        app = (secrets / "app_proxy_secret").read_text().strip()
        ca_secret = (secrets / "ca_proxy_secret").read_text().strip()
        assert len(app) >= 40 and len(ca_secret) >= 40 and app != ca_secret
        assert f'X-Ezmtls-Proxy-Secret "{app}";' in (secrets / "proxy-secret-app.conf").read_text()
        ca_include = (secrets / "proxy-secret-ca.conf").read_text()
        assert f'X-Ezmtls-Proxy-Secret "{ca_secret}";' in ca_include
        if os.name == "posix":
            assert all((p.stat().st_mode & 0o077) == 0 for p in secrets.iterdir())
        assert "secrets/" in (tmp_path / folder / ".gitignore").read_text()
    conf = (tmp_path / "nginx-host" / "ezcerts.conf").read_text()
    assert "include /etc/ezcerts/proxy-secret-app.conf;" in conf
    assert "include /etc/ezcerts/proxy-secret-ca.conf;" in conf
    assert not re.search(r"X-Ezmtls-Proxy-Secret\s+\"", conf), "no secret in the main config"
    compose = (tmp_path / "compose" / "compose.yaml").read_text()
    assert '"--proxy-secret-file"' in compose and "file: ./secrets/ca_proxy_secret" in compose
    unit = (tmp_path / "systemd" / "ezcerts-ca.service").read_text()
    assert "LoadCredential=proxy_secret:/etc/ezcerts/ca_proxy_secret" in unit
    assert "--proxy-secret-file ${CREDENTIALS_DIRECTORY}/proxy_secret" in unit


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
    assert "/etc/ezcerts/public/crl-bundle.pem" in script
    assert "done ) &" in script  # backgrounded: nginx still starts


def test_systemd_units_reload_nginx_when_the_crl_changes(
    ca: CertificateAuthority, deployment: Deployment
):
    units = systemd_files(ca, deployment)
    home = str(ca.home.resolve()).replace("\\", "/")
    assert f"PathChanged={home}/public/crl-bundle.pem" in units["ezcerts-nginx-reload.path"]
    reload = units["ezcerts-nginx-reload.service"]
    assert reload.index("nginx -t") < reload.index("systemctl reload")
    service = units["ezcerts-ca.service"]
    assert "LoadCredential=ca_passphrase:" in service and "Restart=on-failure" in service
    deployment.executable = "ezcerts"
    with pytest.raises(EzmtlsError, match="absolute path"):
        systemd_files(ca, deployment)


def test_a_client_certificate_cannot_be_used_for_nginx(ca: CertificateAuthority, tmp_path: Path):
    ca.issue_client("alice")
    d = Deployment(app_cert="alice", app_server_name="api.internal", app_upstream="http://a:1")
    with pytest.raises(EzmtlsError, match="not a server one"):
        write_deployment(ca, d, tmp_path / "out")


def test_existing_files_are_not_overwritten_without_force(
    ca: CertificateAuthority, deployment: Deployment, tmp_path: Path
):
    out = tmp_path / "out"
    written = write_deployment(ca, deployment, out)
    assert (out / "compose" / "compose.yaml") in written
    with pytest.raises(EzmtlsError, match="exists"):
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
        "--executable", "/usr/local/bin/ezcerts",
    ]  # fmt: skip
    result = CliRunner().invoke(main, args, env={"EZCERTS_CA_PASSPHRASE": CA_PASS})
    assert result.exit_code == 0, result.output
    assert (out / "compose" / "nginx" / "conf.d" / "ezcerts.conf").is_file()
    assert (out / "systemd" / "ezcerts-ca.service").is_file()
    assert (out / "nginx-host" / "ezcerts.conf").is_file()
    assert "secrets" in result.output and "docker compose up" in result.output


def test_the_cli_refuses_a_wheel_nothing_would_use(
    ca: CertificateAuthority, deployment: Deployment, tmp_path: Path
):
    wheel = tmp_path / "ezcerts-0.1.0-py3-none-any.whl"
    wheel.write_bytes(b"not really")
    args = [
        "--home", str(ca.home), "nginx", "--out", str(tmp_path / "deploy"),
        "--app-cert", "web", "--app-name", "api.internal", "--app-upstream", "http://app:8000",
        "--wheel", str(wheel), "--executable", "/usr/local/bin/ezcerts",
    ]  # fmt: skip
    result = CliRunner().invoke(main, args, env={"EZCERTS_CA_PASSPHRASE": CA_PASS})
    assert result.exit_code == 2
    assert "--wheel" in result.output
    assert not (tmp_path / "deploy").exists()


def test_the_wheel_copy_is_not_overwritten_without_force(
    ca: CertificateAuthority, deployment: Deployment, tmp_path: Path
):
    wheel = tmp_path / "ezcerts-0.1.0-py3-none-any.whl"
    wheel.write_bytes(b"new")
    out = tmp_path / "deploy"
    target = out / "compose" / "ca-service" / wheel.name
    target.parent.mkdir(parents=True)
    target.write_bytes(b"old")
    args = [
        "--home", str(ca.home), "nginx", "--out", str(out),
        "--app-cert", "web", "--app-name", "api.internal", "--app-upstream", "http://app:8000",
        "--ca-service-cert", "ca-service", "--ca-name", "ca.internal",
        "--wheel", str(wheel), "--executable", "/usr/local/bin/ezcerts",
    ]  # fmt: skip
    result = CliRunner().invoke(main, args, env={"EZCERTS_CA_PASSPHRASE": CA_PASS})
    assert result.exit_code != 0
    assert target.read_bytes() == b"old"


def test_both_containers_run_without_extra_privileges_on_a_read_only_filesystem(
    ca: CertificateAuthority, deployment: Deployment
):
    compose = compose_files(ca, deployment)["compose.yaml"]
    nginx, service = compose.split("\n  ca-service:\n")
    for block in (nginx, service):
        assert '"no-new-privileges:true"' in block
        assert "cap_drop:\n      - ALL" in block
        assert "read_only: true\n" in block
    assert "cap_add" not in service


def test_the_systemd_unit_sandboxes_the_ca_service(
    ca: CertificateAuthority, deployment: Deployment
):
    unit = systemd_files(ca, deployment)["ezcerts-ca.service"]
    for line in (
        "UMask=0077",
        "NoNewPrivileges=yes",
        "CapabilityBoundingSet=\n",
        "PrivateDevices=yes",
    ):
        assert line in unit


def _nginx_args(ca: CertificateAuthority, out: Path, *extra: str) -> list[str]:
    return [
        "--home", str(ca.home), "nginx", "--out", str(out), "--no-compose",
        "--app-cert", "web", "--app-name", "api.internal", "--app-upstream", "http://app:8000",
        *extra,
    ]  # fmt: skip


def test_the_systemd_unit_runs_a_root_installed_ezmtls_unless_told_otherwise(
    ca: CertificateAuthority, deployment: Deployment, tmp_path: Path
):
    out = tmp_path / "deploy"
    result = CliRunner().invoke(main, _nginx_args(ca, out))  # an ezcerts is on PATH: the dev's own
    assert result.exit_code == 0, result.output
    unit = (out / "systemd" / "ezcerts-ca.service").read_text()
    assert "ExecStart=/usr/local/bin/ezcerts " in unit


@pytest.mark.skipif(os.name != "posix", reason="systemd units need POSIX paths")
def test_an_executable_users_other_than_root_can_change_is_warned_about(
    ca: CertificateAuthority, deployment: Deployment, tmp_path: Path
):
    exe = tmp_path / "venv" / "bin" / "ezcerts"
    exe.parent.mkdir(parents=True)
    exe.write_text("")  # the developer's own environment: owned by them
    args = _nginx_args(ca, tmp_path / "deploy", "--executable", exe.as_posix())
    result = CliRunner().invoke(main, args)
    assert result.exit_code == 0, result.output
    assert "other than root" in result.output


def test_the_ca_service_image_installs_every_given_wheel_with_the_server_extra_on_ezcerts():
    dockerfile = ca_service_dockerfile(
        ("ezmtls-1.0.0-py3-none-any.whl", "ezcerts-1.0.0-py3-none-any.whl")
    )
    assert (
        "COPY ezmtls-1.0.0-py3-none-any.whl ezcerts-1.0.0-py3-none-any.whl /wheels/" in dockerfile
    )
    assert (
        '"/wheels/ezmtls-1.0.0-py3-none-any.whl" "/wheels/ezcerts-1.0.0-py3-none-any.whl[server]"'
        in dockerfile
    )
    only_client = ca_service_dockerfile(("ezmtls-1.0.0-py3-none-any.whl",))
    assert '"ezcerts[server]==' in only_client  # ezcerts itself still comes from PyPI
    with pytest.raises(EzmtlsError, match="wheel"):
        ca_service_dockerfile(("evil; rm -rf /.whl",))


def test_nginx_never_resumes_tls_sessions(ca: CertificateAuthority, deployment: Deployment):
    # A resumed session skips the client certificate and CRL checks (a revoked client gets back in).
    for conf in (
        compose_files(ca, deployment)["nginx/conf.d/ezcerts.conf"],
        host_nginx_conf(ca, deployment),
    ):
        servers = conf.count("server {")
        assert len(re.findall(r"ssl_session_tickets\s+off;", conf)) == servers
        assert len(re.findall(r"ssl_session_cache\s+off;", conf)) == servers


def test_tls_1_2_can_be_allowed_for_the_ca_service_block_only(
    ca: CertificateAuthority, deployment: Deployment
):
    default = compose_files(ca, deployment)["nginx/conf.d/ezcerts.conf"]
    assert "TLSv1.2" not in default
    deployment.ca_min_tls = "1.2"
    for conf in (compose_files(ca, deployment)["nginx/conf.d/ezcerts.conf"],
                 host_nginx_conf(ca, deployment)):  # fmt: skip
        app_block, ca_block = conf.split("server {")[1:]
        assert "ssl_protocols       TLSv1.3;" in app_block and "TLSv1.2" not in app_block
        assert "ssl_protocols       TLSv1.2 TLSv1.3;" in ca_block
        assert "ssl_ciphers         ECDHE-ECDSA-" in ca_block
        assert "ssl_session_cache   off;" in ca_block  # resumption off matters most for 1.2


def test_nginx_can_front_only_the_ca_service(ca: CertificateAuthority, tmp_path: Path):
    ca.issue_server("ca-service", ["localhost"])
    d = Deployment(ca_service_cert="ca-service", ca_server_name="localhost")
    write_deployment(ca, d, tmp_path / "out")
    compose = (tmp_path / "out/compose/compose.yaml").read_text()
    assert '- "127.0.0.1:8443:8443"' in compose
    assert ":443:443" not in compose and "proxy-secret-app" not in compose
    for conf in ("compose/nginx/conf.d/ezcerts.conf", "nginx-host/ezcerts.conf"):
        assert (tmp_path / "out" / conf).read_text().count("server {") == 1
    assert not (tmp_path / "out/compose/secrets/app_proxy_secret").exists()


@pytest.mark.parametrize(
    ("given", "message"),
    [
        ({}, "nothing to put nginx in front of"),
        ({"app_cert": "web", "app_server_name": "api.internal"}, "an app needs"),
        (
            {"app_upstream": "http://app:8000", "ca_service_cert": "web", "ca_server_name": "x"},
            "an app needs",
        ),
    ],
)
def test_a_missing_or_half_described_app_is_refused(
    ca: CertificateAuthority, tmp_path: Path, given: dict[str, str], message: str
):
    ca.issue_server("web", ["api.internal"])
    with pytest.raises(EzmtlsError, match=message):
        write_deployment(ca, Deployment(**given), tmp_path / "out")  # type: ignore[arg-type]
    assert not (tmp_path / "out").exists()


def test_the_compose_project_accepts_a_ca_folder_with_spaces_and_dollar_signs(tmp_path: Path):
    home = tmp_path / "Jane Doe $HOME" / "ca"
    home.parent.mkdir()
    with CertificateAuthority.init(
        home, "Spaces", root_passphrase=ROOT_PASS, ca_passphrase=CA_PASS
    ) as ca:
        ca.issue_server("ca-service", ["localhost"])
        d = Deployment(ca_service_cert="ca-service", ca_server_name="localhost")
        write_deployment(ca, d, tmp_path / "out", host=False, systemd=False)
        compose = (tmp_path / "out/compose/compose.yaml").read_text()
        assert "/Jane Doe $$HOME/ca/public" in compose  # compose reads $$ as one $
        assert not (tmp_path / "out/nginx-host").exists()
        with pytest.raises(EzmtlsError, match="simpler path"):  # nginx's own files cannot
            write_deployment(ca, d, tmp_path / "host")


def test_the_cli_fronts_only_the_ca_service_when_no_app_is_given(
    ca: CertificateAuthority, tmp_path: Path
):
    ca.issue_server("ca-service", ["localhost"])
    args = [
        "--home", str(ca.home), "nginx", "--out", str(tmp_path / "deploy"),
        "--ca-service-cert", "ca-service", "--ca-name", "localhost", "--no-host", "--no-systemd",
    ]  # fmt: skip
    result = CliRunner().invoke(main, args, env={"EZCERTS_CA_PASSPHRASE": CA_PASS})
    assert result.exit_code == 0, result.output
    assert "your app" not in result.output and "/etc/ezcerts" not in result.output
    assert sorted(p.name for p in (tmp_path / "deploy").iterdir()) == ["compose"]
