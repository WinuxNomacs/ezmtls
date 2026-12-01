"""Several processes using one CA folder at once (the CLI while the service runs, two CLIs)."""

import os
import subprocess
import sys
from pathlib import Path

import pytest
from helpers import CA_PASS

from ezcerts import CertificateAuthority
from ezmtls.errors import EzmtlsError

_ISSUE = """
import sys
from ezcerts import CertificateAuthority, _x509
_x509.CA_KEY_KDF_ROUNDS = 1_000
from ezmtls.errors import EzmtlsError
try:
    with CertificateAuthority.open(sys.argv[1], ca_passphrase=sys.argv[2]) as ca:
        ca.issue_client(sys.argv[3])
except EzmtlsError as exc:
    print(exc)
    sys.exit(3)
"""


def test_two_processes_issuing_the_same_name_at_once_do_not_both_succeed(
    ca: CertificateAuthority, tmp_path: Path
):
    script = tmp_path / "issue.py"
    script.write_text(_ISSUE)
    ca.close()
    env = {**os.environ, "PYTHONPATH": os.pathsep.join(sys.path)}
    for attempt in range(4):
        name = f"same-{attempt}"
        procs = [
            subprocess.Popen(  # noqa: S603 (our own script, fixed arguments)
                [sys.executable, str(script), str(ca.home), CA_PASS, name],
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                env=env,
            )
            for _ in range(2)
        ]
        outputs = [p.communicate(timeout=60)[0] for p in procs]
        codes = sorted(p.returncode for p in procs)
        assert codes == [0, 3], outputs
    with CertificateAuthority.open(ca.home, ca_passphrase=CA_PASS) as reopened:
        assert len(reopened.list(include_superseded=True)) == 4


def test_an_operation_waits_for_another_holder_of_the_ca_and_then_gives_up_clearly(
    ca: CertificateAuthority, monkeypatch: pytest.MonkeyPatch
):
    from ezcerts import _lock

    monkeypatch.setattr(_lock, "LOCK_TIMEOUT", 0.3)
    with CertificateAuthority.open(ca.home, ca_passphrase=CA_PASS) as other:
        with ca.locked():  # as if another process were in the middle of an operation
            with pytest.raises(EzmtlsError, match="another ezcerts process"):
                other.issue_client("waiting")
        other.issue_client("after")  # released: it goes through
    assert [c.name for c in ca.list()] == ["after"]


def test_operations_on_one_ca_object_nest_without_deadlocking(ca: CertificateAuthority):
    with ca.locked():
        ca.issue_client("alice")
        ca.revoke("alice")  # revoke publishes a CRL: both take the lock again
    assert ca.get("alice").revoked
