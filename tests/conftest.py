from collections.abc import Iterator
from pathlib import Path

import pytest
from helpers import CA_PASS, ROOT_PASS

from ezcerts import CertificateAuthority


@pytest.fixture(autouse=True)
def fast_ca_key_kdf(monkeypatch: pytest.MonkeyPatch) -> None:
    """CA keys normally take 600,000 PBKDF2 rounds to unlock; tests that create hundreds of CAs
    use far fewer. test_ca_lifecycle checks the real default."""
    from ezcerts import _x509

    monkeypatch.setattr(_x509, "CA_KEY_KDF_ROUNDS", 1_000)


@pytest.fixture
def ca(tmp_path: Path) -> Iterator[CertificateAuthority]:
    """A fresh CA in a temp folder, unlocked for issuing. Nothing is ever written to the repo."""
    authority = CertificateAuthority.init(
        tmp_path / "ca", "Test", root_passphrase=ROOT_PASS, ca_passphrase=CA_PASS
    )
    yield authority
    authority.close()


@pytest.fixture
def other_ca(tmp_path: Path) -> Iterator[CertificateAuthority]:
    """An unrelated CA, for checking that its certificates are not trusted."""
    authority = CertificateAuthority.init(
        tmp_path / "other", "Other", root_passphrase=ROOT_PASS, ca_passphrase=CA_PASS
    )
    yield authority
    authority.close()
