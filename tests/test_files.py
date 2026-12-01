import os
import stat
import sys
from pathlib import Path

import pytest

from ezmtls._files import atomic_write


def test_atomic_write_replaces_the_file_contents(tmp_path: Path):
    target = tmp_path / "f.pem"
    atomic_write(target, b"old")
    atomic_write(target, b"new")
    assert target.read_bytes() == b"new"


def test_a_crash_before_the_rename_leaves_the_old_file_and_no_temp_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    target = tmp_path / "f.pem"
    atomic_write(target, b"old")

    def crash(self: Path, target: Path) -> Path:
        raise OSError("disk unplugged")

    monkeypatch.setattr(Path, "replace", crash)
    with pytest.raises(OSError, match="disk unplugged"):
        atomic_write(target, b"new")
    assert target.read_bytes() == b"old"
    assert sorted(p.name for p in tmp_path.iterdir()) == ["f.pem"]


def test_a_crash_while_writing_leaves_the_old_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    target = tmp_path / "f.pem"
    atomic_write(target, b"old")

    def fail_fsync(fd: int) -> None:
        raise OSError("no space left on device")

    monkeypatch.setattr(os, "fsync", fail_fsync)
    with pytest.raises(OSError, match="no space"):
        atomic_write(target, b"new")
    assert target.read_bytes() == b"old"
    assert sorted(p.name for p in tmp_path.iterdir()) == ["f.pem"]


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX permissions are not enforced on Windows")
def test_private_files_are_readable_by_the_owner_only(tmp_path: Path):
    atomic_write(tmp_path / "key.pem", b"secret", private=True)
    atomic_write(tmp_path / "cert.pem", b"public")
    assert stat.S_IMODE((tmp_path / "key.pem").stat().st_mode) == 0o600
    assert stat.S_IMODE((tmp_path / "cert.pem").stat().st_mode) == 0o644


def test_a_replace_refused_for_a_moment_on_windows_is_retried(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    from ezmtls import _files

    monkeypatch.setattr(_files, "_WINDOWS", True)
    target = tmp_path / "crl.pem"
    target.write_bytes(b"old")
    real = Path.replace
    refusals = {"left": 3}

    def busy_replace(self: Path, other: Path) -> Path:
        if refusals["left"]:
            refusals["left"] -= 1
            raise PermissionError(5, "Access is denied")  # another process has the file open
        return real(self, other)

    monkeypatch.setattr(Path, "replace", busy_replace)
    atomic_write(target, b"new")
    assert target.read_bytes() == b"new"
    assert [p.name for p in tmp_path.iterdir()] == ["crl.pem"]  # no temp file left


def test_a_replace_refused_for_too_long_still_fails_and_cleans_up(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    from ezmtls import _files

    monkeypatch.setattr(_files, "_WINDOWS", True)
    monkeypatch.setattr(_files, "REPLACE_RETRY_SECONDS", 0.2)

    def always_busy(self: Path, other: Path) -> Path:
        raise PermissionError(5, "Access is denied")

    monkeypatch.setattr(Path, "replace", always_busy)
    with pytest.raises(PermissionError):
        atomic_write(tmp_path / "crl.pem", b"new")
    assert list(tmp_path.iterdir()) == []
