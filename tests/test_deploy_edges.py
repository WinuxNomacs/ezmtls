"""Deployment details from the code review's remaining lows (R2-14, R2-15, R2-16, R2-23)."""

import os
import socket
import stat
from pathlib import Path

import pytest
from click.testing import CliRunner
from helpers import CA_PASS, ROOT_PASS

from ezcerts import CertificateAuthority
from ezcerts.cli import main
from ezcerts.deploy import Deployment, compose_files, host_nginx_conf, systemd_files


def _deployment(ca: CertificateAuthority, upstream: str = "http://app:8000") -> Deployment:
    ca.issue_server("web", ["api.internal"])
    ca.issue_server("ca-service", ["ca.internal"])
    return Deployment(
        app_cert="web",
        app_server_name="api.internal",
        app_upstream=upstream,
        ca_service_cert="ca-service",
        ca_server_name="ca.internal",
    )


def test_a_percent_in_the_ca_path_is_escaped_in_systemd_units(tmp_path: Path):
    home = tmp_path / "100%ca"
    with CertificateAuthority.init(
        home, "T", root_passphrase=ROOT_PASS, ca_passphrase=CA_PASS
    ) as ca:
        units = systemd_files(ca, _deployment(ca))
    service = units["ezcerts-ca.service"]
    assert "100%%ca" in service and "100%ca" not in service.replace("100%%ca", "")
    assert "100%%ca" in units["ezcerts-nginx-reload.path"]


def test_the_root_key_is_hidden_from_the_ca_service_only_when_it_is_there(
    ca: CertificateAuthority,
):
    deployment = _deployment(ca)
    with_key = compose_files(ca, deployment)["compose.yaml"]
    assert "/root/ca.key" in with_key
    (ca.home / "root" / "ca.key").rename(ca.home / "root-key-offline.key")  # kept offline
    without = compose_files(ca, deployment)["compose.yaml"]
    assert "/root/ca.key" not in without  # Docker would create an empty file to mount over


def test_the_crl_watcher_retries_a_failed_reload_and_restarts_itself(ca: CertificateAuthority):
    files = compose_files(ca, _deployment(ca))
    script = files["nginx/crl-watch.sh"]
    start = script.index("if nginx -s reload")
    reload_branch = script[start : script.index("else", start)]
    assert 'last="$now"' in reload_branch  # only a successful reload marks the change handled
    assert "watcher stopped" in script  # the loop is restarted if it ever ends
    assert "/tmp/ezcerts-watcher.alive" in script  # noqa: S108 (a path in the container)
    compose = files["compose.yaml"]
    assert "ezcerts-watcher.alive" in compose and "healthcheck" in compose.split("ca-service:")[0]
    assert "EZCERTS_WATCH_INTERVAL" in compose and "EZMTLS_WATCH_INTERVAL" not in script


def test_nginx_sends_the_real_client_address_not_a_forwarded_chain(ca: CertificateAuthority):
    conf = host_nginx_conf(ca, _deployment(ca))
    assert "X-Forwarded-For $remote_addr;" in conf
    assert "$proxy_add_x_forwarded_for" not in conf


def test_an_https_upstream_is_verified_against_this_ca(ca: CertificateAuthority):
    deployment = _deployment(ca)
    plain = host_nginx_conf(ca, deployment)
    deployment.app_upstream = "https://app.internal:8443"
    conf = host_nginx_conf(ca, deployment)
    assert "proxy_ssl_verify on;" in conf
    assert "proxy_ssl_trusted_certificate" in conf and "proxy_ssl_server_name on;" in conf
    assert "proxy_ssl_verify" not in plain


def test_exporting_a_stored_encrypted_key_in_the_clear_warns(
    ca: CertificateAuthority, tmp_path: Path
):
    ca.issue_client("alice", key_passphrase="stored key passphrase 1")
    out = tmp_path / "alice.pem"
    result = CliRunner().invoke(
        main,
        ["--home", str(ca.home), "export", "alice", "--out", str(out)],
        env={"EZMTLS_KEY_PASSPHRASE": "stored key passphrase 1"},
    )
    assert result.exit_code == 0, result.output
    assert "warning" in result.output and "unencrypted" in result.output


@pytest.mark.skipif(os.name != "posix", reason="POSIX permissions")
def test_a_passphrase_file_others_can_read_is_warned_about(
    ca: CertificateAuthority, tmp_path: Path
):
    secret = tmp_path / "ca_passphrase"
    secret.write_text(CA_PASS)
    secret.chmod(0o644)
    with socket.create_server(
        ("127.0.0.1", 0)
    ) as busy:  # serve stops at binding, after the warning
        port = busy.getsockname()[1]
        result = CliRunner().invoke(
            main,
            ["--home", str(ca.home), "serve", "--ca-passphrase-file", str(secret),
             "--listen", f"127.0.0.1:{port}"],
        )  # fmt: skip
    assert "readable by others" in result.output


@pytest.mark.skipif(os.name != "posix", reason="POSIX permissions")
def test_a_new_ca_folder_is_private_to_its_owner(tmp_path: Path):
    with CertificateAuthority.init(
        tmp_path / "ca", "T", root_passphrase=ROOT_PASS, ca_passphrase=CA_PASS
    ) as ca:
        assert stat.S_IMODE(ca.home.stat().st_mode) == 0o700
