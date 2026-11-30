from collections.abc import Iterator
from pathlib import Path

import pytest
from helpers import CA_PASS, ROOT_PASS

from icanhazmtls import CertificateAuthority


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
