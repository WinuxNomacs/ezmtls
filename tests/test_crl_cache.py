"""ezmtls.crl.CRLCache against the real CA service on 127.0.0.1: each way the CRLs can go wrong."""

import datetime as dt
import logging
import socket
import ssl
from collections.abc import Iterator
from pathlib import Path

import httpx
import pytest
from service_harness import RunningService, make_runner

from ezcerts import CertificateAuthority, IssuedCertificate
from ezmtls import _x509 as shared_x509
from ezmtls.crl import CRLCache
from ezmtls.errors import CRLError


@pytest.fixture
def service(ca: CertificateAuthority) -> Iterator[RunningService]:
    ca.issue_server("ca-service", ["127.0.0.1"])
    with RunningService(make_runner(ca, public_tls_cert="ca-service")) as running:
        yield running


@pytest.fixture
def alice(ca: CertificateAuthority) -> IssuedCertificate:
    return ca.issue_client("alice")


def _cache(
    ca: CertificateAuthority, service: RunningService, tmp_path: Path, **kw: object
) -> CRLCache:
    return CRLCache(service.public_url, ca=ca.root_cert_path, path=tmp_path / "crls.pem", **kw)  # type: ignore[arg-type]


def _whoami(service: RunningService, ctx: ssl.SSLContext) -> int:
    with httpx.Client(base_url=service.public_url, verify=ctx, timeout=10) as http:
        return http.get("/whoami").status_code


def _at(monkeypatch: pytest.MonkeyPatch, moment: dt.datetime) -> None:
    monkeypatch.setattr(shared_x509, "now", lambda: moment)


def _answers(monkeypatch: pytest.MonkeyPatch, answers: dict[str, bytes]) -> None:
    """The CA service is replaced by these answers (path -> body)."""

    def get(self: CRLCache, path: str) -> bytes:
        return answers[path]

    monkeypatch.setattr(CRLCache, "_get", get)


def test_fresh_crls_make_the_client_refuse_a_revoked_server(
    ca: CertificateAuthority, service: RunningService, alice: IssuedCertificate, tmp_path: Path
):
    crls = _cache(ca, service, tmp_path)
    assert crls.refresh_if_due()
    assert _whoami(service, crls.context(alice.fullchain_path, alice.key_path)) == 200
    ca.revoke("ca-service", reason="key_compromise")  # the server keeps using it
    crls.refresh()
    with pytest.raises(httpx.ConnectError, match="revoked"):
        _whoami(service, crls.context(alice.fullchain_path, alice.key_path))


def test_a_refresh_is_due_only_after_half_the_lifetime(
    ca: CertificateAuthority,
    service: RunningService,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
):
    crls = _cache(ca, service, tmp_path)
    crls.refresh()
    assert not crls.refresh_if_due()  # just fetched
    _at(monkeypatch, shared_x509.now() + dt.timedelta(days=16))  # CRLs live 30 days
    assert crls.due()


def test_crls_signed_by_another_ca_are_refused_and_the_cache_kept(
    ca: CertificateAuthority,
    other_ca: CertificateAuthority,
    service: RunningService,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
):
    crls = _cache(ca, service, tmp_path)
    crls.refresh()
    good = crls.path.read_bytes()
    other_chain = (other_ca.home / "intermediate" / "chain.pem").read_bytes()
    _answers(monkeypatch, {"/crl-bundle.pem": other_ca.crl_bundle_path.read_bytes(),
                           "/chain.pem": other_chain})  # fmt: skip
    with pytest.raises(CRLError, match="not this CA"):
        crls.refresh()
    assert crls.path.read_bytes() == good


def test_an_older_crl_than_the_cached_one_is_refused(
    ca: CertificateAuthority,
    service: RunningService,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
):
    old_bundle = ca.crl_bundle_path.read_bytes()
    ca.revoke(ca.issue_client("bob").name)  # a newer CRL, with bob in it
    crls = _cache(ca, service, tmp_path)
    crls.refresh()
    chain = (ca.home / "intermediate" / "chain.pem").read_bytes()
    _answers(monkeypatch, {"/crl-bundle.pem": old_bundle, "/chain.pem": chain})
    with pytest.raises(CRLError, match="older than the cached one"):
        crls.refresh()


def test_stale_crls_fail_closed_by_default(
    ca: CertificateAuthority,
    service: RunningService,
    alice: IssuedCertificate,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
):
    crls = _cache(ca, service, tmp_path)
    crls.refresh()
    _at(monkeypatch, shared_x509.now() + dt.timedelta(days=60))
    assert crls.stale()
    with pytest.raises(CRLError, match="missing or expired"):
        crls.context(alice.fullchain_path, alice.key_path)


def test_stale_crls_can_be_allowed_with_a_warning(
    ca: CertificateAuthority,
    service: RunningService,
    alice: IssuedCertificate,
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
):
    crls = _cache(ca, service, tmp_path, on_stale="allow")  # no cache at all: stale
    ctx = crls.context(alice.fullchain_path, alice.key_path)
    assert _whoami(service, ctx) == 200
    assert any("WITHOUT checking revocation" in r.getMessage() for r in caplog.records)


def test_an_unreachable_service_keeps_the_cache_and_says_so(
    ca: CertificateAuthority,
    service: RunningService,
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
    monkeypatch: pytest.MonkeyPatch,
):
    crls = _cache(ca, service, tmp_path)
    crls.refresh()
    good = crls.path.read_bytes()
    with socket.create_server(("127.0.0.1", 0)) as spare:
        port = spare.getsockname()[1]
    gone = CRLCache(f"https://127.0.0.1:{port}", ca=ca.root_cert_path, path=crls.path, timeout=3)
    _at(monkeypatch, shared_x509.now() + dt.timedelta(days=16))
    with caplog.at_level(logging.WARNING):
        assert not gone.refresh_if_due()
    assert crls.path.read_bytes() == good
    assert any("could not refresh" in r.getMessage() for r in caplog.records)


def test_a_url_that_is_not_just_the_https_server_is_refused(
    ca: CertificateAuthority, tmp_path: Path
):
    with pytest.raises(CRLError, match="https://host"):
        CRLCache("http://ca.internal", ca=ca.root_cert_path, path=tmp_path / "c.pem")
    with pytest.raises(ValueError, match="on_stale"):
        CRLCache("https://ca.internal", ca=ca.root_cert_path, path=tmp_path / "c.pem",
                 on_stale="maybe")  # type: ignore[arg-type]  # fmt: skip


def test_the_cli_fetches_crls_and_connect_refuses_a_revoked_server_with_them(
    ca: CertificateAuthority, service: RunningService, alice: IssuedCertificate, tmp_path: Path
):
    from click.testing import CliRunner

    from ezmtls.cli import main

    out = tmp_path / "crls.pem"
    common = ["--ca", str(ca.root_cert_path)]
    fetched = CliRunner().invoke(
        main, ["crl", "fetch", service.public_url, *common, "--out", str(out)]
    )
    assert fetched.exit_code == 0, fetched.output
    again = CliRunner().invoke(
        main, ["crl", "fetch", service.public_url, *common, "--out", str(out), "--if-due"]
    )
    assert again.exit_code == 0 and "not due" in again.output
    connect = ["connect", f"{service.public_url}/whoami", "--cert", str(alice.fullchain_path),
               "--key", str(alice.key_path), *common, "--crl", str(out)]  # fmt: skip
    assert CliRunner().invoke(main, connect, env={"EZMTLS_KEY_PASSPHRASE": ""}).exit_code == 0
    ca.revoke("ca-service")
    CliRunner().invoke(main, ["crl", "fetch", service.public_url, *common, "--out", str(out)])
    refused = CliRunner().invoke(main, connect, env={"EZMTLS_KEY_PASSPHRASE": ""})
    assert refused.exit_code == 1 and "revoked" in refused.output
