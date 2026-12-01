from pathlib import Path

import click
import pytest
from click.testing import CliRunner, Result
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.serialization import pkcs12
from helpers import CA_PASS, ROOT_PASS

from ezcerts import CertificateAuthority, __version__
from ezcerts.cli import main
from ezmtls.cli import main as ezmtls_main
from ezmtls_server.cli import main as server_main


@pytest.fixture
def home(tmp_path: Path) -> Path:
    return tmp_path / "ca"


def run(
    home: Path, *args: str, env: dict[str, str] | None = None, input: str | None = None
) -> Result:
    base = {
        "EZCERTS_HOME": str(home),
        "EZCERTS_ROOT_PASSPHRASE": ROOT_PASS,
        "EZCERTS_CA_PASSPHRASE": CA_PASS,
    }
    return CliRunner().invoke(main, list(args), env={**base, **(env or {})}, input=input)


def test_help_lists_every_command_once_under_workflow_sections_in_order():
    result = CliRunner().invoke(main, ["--help"])
    assert result.exit_code == 0, result.output
    names = [
        line.split()[0]
        for line in result.output.splitlines()
        if line.startswith("  ") and not line.startswith("   ") and line.split()[0][0].isalpha()
    ]
    commands = [n for n in names if n in main.commands]
    assert commands == [
        "init", "issue", "sign-csr", "list", "renew", "revoke", "crl", "export",
        "token", "serve", "nginx",
    ]  # fmt: skip
    assert sorted(commands) == sorted(main.commands)
    for heading in ("Run the CA:", "CA service:", "Server side:"):
        assert heading in result.output


@pytest.mark.parametrize(
    ("cli", "commands"), [(ezmtls_main, ["connect", "crl", "est"]), (server_main, ["echo"])]
)
def test_the_client_and_server_clis_list_their_commands(cli: click.Group, commands: list[str]):
    result = CliRunner().invoke(cli, ["--help"])
    assert result.exit_code == 0, result.output
    assert sorted(cli.commands) == commands
    for name in commands:
        assert f"  {name}" in result.output


def test_version_option_prints_the_package_version():
    result = CliRunner().invoke(main, ["--version"])
    assert result.exit_code == 0
    assert __version__ in result.output


def test_running_without_a_command_shows_help():
    result = CliRunner().invoke(main, [])
    assert "Usage:" in result.output


def test_subcommand_help_works_without_a_ca_folder():
    result = CliRunner().invoke(main, ["issue", "server", "--help"], env={"EZCERTS_HOME": ""})
    assert result.exit_code == 0
    assert "--san" in result.output


def test_a_command_without_a_ca_folder_says_how_to_give_one():
    result = CliRunner().invoke(main, ["list"], env={"EZCERTS_HOME": ""})
    assert result.exit_code == 2
    assert "--home" in result.output and "EZCERTS_HOME" in result.output


def test_full_lifecycle_init_issue_revoke_crl_list(home: Path):
    assert run(home, "init", "Acme", "--org", "Acme Inc").exit_code == 0
    server = run(home, "issue", "server", "web", "--san", "localhost", "--san", "127.0.0.1")
    assert server.exit_code == 0, server.output
    assert "localhost, 127.0.0.1" in server.output
    assert run(home, "issue", "client", "alice").exit_code == 0
    revoked = run(home, "revoke", "alice", "--reason", "key_compromise")
    assert revoked.exit_code == 0, revoked.output
    assert run(home, "crl").exit_code == 0

    listing = run(home, "list", env={"EZCERTS_CA_PASSPHRASE": ""})
    assert listing.exit_code == 0, listing.output
    lines = listing.output.splitlines()
    assert lines[0].split()[:5] == ["NAME", "PROFILE", "SERIAL", "EXPIRES", "STATUS"]
    status = {line.split()[0]: line.split()[4] for line in lines[1:]}
    assert status == {"alice": "revoked", "web": "valid"}

    with CertificateAuthority.open(home) as ca:
        crl = x509.load_pem_x509_crl(ca.ca_crl_path.read_bytes())
        assert crl.get_revoked_certificate_by_serial_number(ca.get("alice").serial) is not None
        subject = ca.root_cert.subject.get_attributes_for_oid(x509.NameOID.ORGANIZATION_NAME)
        assert subject[0].value == "Acme Inc"


def test_errors_are_one_line_with_exit_code_1(home: Path):
    run(home, "init", "Acme")
    run(home, "issue", "client", "alice")
    result = run(home, "issue", "client", "alice")
    assert result.exit_code == 1
    assert result.output.strip() == (
        "Error: a certificate named 'alice' already exists; renew it instead"
    )


def test_a_wrong_ca_passphrase_is_reported_clearly(home: Path):
    run(home, "init", "Acme")
    result = run(home, "issue", "client", "bob", env={"EZCERTS_CA_PASSPHRASE": "nope"})
    assert result.exit_code == 1
    assert "wrong passphrase for the CA key" in result.output


def test_passphrases_are_prompted_for_when_not_in_the_environment(home: Path):
    no_env = {"EZCERTS_ROOT_PASSPHRASE": "", "EZCERTS_CA_PASSPHRASE": ""}
    root, ca = "a long root passphrase", "a long ca passphrase"
    answers = f"{root}\n{root}\n{ca}\n{ca}\n"
    result = run(home, "init", "Acme", env=no_env, input=answers)
    assert result.exit_code == 0, result.output
    assert root not in result.output  # hidden input is not echoed
    issued = run(home, "issue", "client", "alice", env=no_env, input=f"{ca}\n")
    assert issued.exit_code == 0, issued.output


def test_init_refuses_a_short_passphrase_as_soon_as_it_is_typed(home: Path):
    no_env = {"EZCERTS_ROOT_PASSPHRASE": "", "EZCERTS_CA_PASSPHRASE": ""}
    result = run(home, "init", "Acme", env=no_env, input="short\nshort\n")
    assert result.exit_code == 2
    assert "at least 16 characters" in result.output
    assert "New CA passphrase" not in result.output  # not asked for the second one
    assert not (home / "root").exists()


def test_init_warns_when_root_and_ca_passphrases_match(home: Path):
    result = run(home, "init", "Acme", env={"EZCERTS_CA_PASSPHRASE": ROOT_PASS})
    assert result.exit_code == 0
    assert "the same" in result.output


def test_renew_and_list_all_show_the_superseded_certificate(home: Path):
    run(home, "init", "Acme")
    run(home, "issue", "server", "web", "--san", "localhost")
    assert run(home, "renew", "web").exit_code == 0
    statuses = [line.split()[4] for line in run(home, "list", "--all").output.splitlines()[1:]]
    assert statuses == ["superseded", "valid"]


def test_export_pkcs12_round_trips_with_its_passphrase(home: Path):
    run(home, "init", "Acme")
    run(home, "issue", "client", "alice")
    out = home.parent / "alice.p12"
    result = run(
        home,
        "export",
        "alice",
        "--format",
        "pkcs12",
        "--out",
        str(out),
        "--encrypt",
        env={"EZCERTS_EXPORT_PASSPHRASE": "p12 pass"},
    )
    assert result.exit_code == 0, result.output
    key, cert, extra = pkcs12.load_key_and_certificates(out.read_bytes(), b"p12 pass")
    assert key is not None and cert is not None and len(extra) == 1


def test_export_pem_contains_key_certificate_and_intermediate(home: Path):
    run(home, "init", "Acme")
    run(home, "issue", "client", "alice")
    out = home.parent / "alice.pem"
    assert run(home, "export", "alice", "--out", str(out)).exit_code == 0
    data = out.read_bytes()
    serialization.load_pem_private_key(data, None)
    assert len(x509.load_pem_x509_certificates(data)) == 2


def test_export_refuses_to_overwrite_without_force(home: Path):
    run(home, "init", "Acme")
    run(home, "issue", "client", "alice")
    out = home.parent / "alice.pem"
    out.write_text("keep me")
    result = run(home, "export", "alice", "--out", str(out))
    assert result.exit_code == 2
    assert out.read_text() == "keep me"
    assert run(home, "export", "alice", "--out", str(out), "--force").exit_code == 0


def test_export_of_an_encrypted_key_asks_for_its_passphrase(home: Path):
    run(home, "init", "Acme")
    run(home, "issue", "client", "alice", "--encrypt-key", env={"EZMTLS_KEY_PASSPHRASE": "k"})
    out = home.parent / "alice.pem"
    result = run(home, "export", "alice", "--out", str(out), input="k\n")
    assert result.exit_code == 0, result.output
    serialization.load_pem_private_key(out.read_bytes(), None)


def test_sign_csr_from_a_file(home: Path, tmp_path: Path):
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec

    run(home, "init", "Acme")
    key = ec.generate_private_key(ec.SECP256R1())
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "svc")]))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("svc.internal")]), critical=False)
        .sign(key, hashes.SHA256())
    )
    csr_file = tmp_path / "svc.csr"
    csr_file.write_bytes(csr.public_bytes(serialization.Encoding.PEM))
    result = run(home, "sign-csr", "svc", str(csr_file), "--profile", "server")
    assert result.exit_code == 0, result.output
    assert "svc.internal" in result.output


def test_a_bad_serial_is_a_usage_error(home: Path):
    run(home, "init", "Acme")
    result = run(home, "revoke", "alice", "--serial", "xyz")
    assert result.exit_code == 2
    assert "hex serial" in result.output


def test_crl_with_root_refreshes_the_root_crl(home: Path):
    run(home, "init", "Acme")
    result = run(home, "crl", "--with-root", "--days", "7")
    assert result.exit_code == 0, result.output
    assert "root CRL valid until" in result.output


def test_the_cli_warns_when_it_had_to_rebuild_the_inventory(home: Path):
    run(home, "init", "Acme")
    run(home, "issue", "client", "alice")
    (home / "inventory.sqlite3").unlink()
    result = run(home, "list")
    assert result.exit_code == 0
    assert "rebuilt it from the files on disk" in result.output
    assert "alice" in result.output


def test_token_create_prints_a_token_that_enrolls_once(home: Path):
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec

    run(home, "init", "Acme")
    result = run(home, "token", "create", "device-1", "--profile", "client", "--valid-hours", "2")
    assert result.exit_code == 0, result.output
    token = result.output.splitlines()[0]
    assert token.startswith("ezm_")
    key = ec.generate_private_key(ec.SECP256R1())
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "d")]))
        .sign(key, hashes.SHA256())
        .public_bytes(serialization.Encoding.PEM)
    )
    with CertificateAuthority.open(home, ca_passphrase=CA_PASS) as ca:
        assert ca.enroll(token, csr).name == "device-1"


def test_issue_admin_creates_an_admin_certificate(home: Path):
    run(home, "init", "Acme")
    result = run(home, "issue", "admin", "ops")
    assert result.exit_code == 0, result.output
    assert "urn:ezmtls:admin:ops" in result.output


def test_serve_checks_its_options_before_starting(home: Path):
    run(home, "init", "Acme")
    result = run(home, "serve", "--admin-listen", "127.0.0.1:8443")
    assert result.exit_code == 2
    assert "go together" in result.output
    result = run(home, "serve", "--listen", "localhost")
    assert result.exit_code == 2
    assert "HOST:PORT" in result.output


def test_serve_hands_the_proxy_secret_from_its_file_to_the_service(
    home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    from ezcerts.service import runner

    seen: list[str | None] = []

    async def fake_run(self: runner.ServiceRunner) -> int:
        seen.append(self.config.proxy_secret)
        return 0

    monkeypatch.setattr(runner.ServiceRunner, "run", fake_run)
    run(home, "init", "Acme")
    secret = tmp_path / "proxy_secret"
    secret.write_text("the-secret-value\n")
    assert run(home, "serve", "--proxy-secret-file", str(secret)).exit_code == 0
    assert run(home, "serve").exit_code == 0
    assert seen == ["the-secret-value", None]
    secret.write_text("  \n")
    result = run(home, "serve", "--proxy-secret-file", str(secret))
    assert result.exit_code == 2 and "is empty" in result.output
