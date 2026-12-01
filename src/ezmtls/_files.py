"""Crash-safe file writes."""

import contextlib
import os
import tempfile
import time
from collections.abc import Callable
from pathlib import Path

#: On Windows a file another process has open cannot be replaced or opened for a moment (the CA
#: service serving crl.pem while the CLI publishes a new one): retry for this long.
REPLACE_RETRY_SECONDS = 1.0
_RETRY_STEP = 0.05
_WINDOWS = os.name == "nt"


def atomic_write(path: Path, data: bytes, *, private: bool = False) -> None:
    """Write `data` to `path` so that readers see either the old file or the new one, never a mix.

    The data goes to a temporary file in the same folder, is flushed to disk, then renamed over the
    target. Private files (keys) are readable by the owner only on POSIX systems; on Windows the
    file inherits the folder's permissions.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    # mkstemp creates the file with mode 0600 on POSIX.
    fd, tmp_name = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    tmp = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        if not private:
            tmp.chmod(0o644)
        _retry_on_windows(lambda: tmp.replace(path))
    except BaseException:
        with contextlib.suppress(FileNotFoundError):
            tmp.unlink()
        raise


def read_bytes(path: Path) -> bytes:
    """`path.read_bytes()`, retried briefly on Windows while another process replaces the file."""
    return _retry_on_windows(path.read_bytes)


def _retry_on_windows[T](action: Callable[[], T]) -> T:
    deadline = time.monotonic() + REPLACE_RETRY_SECONDS
    while True:
        try:
            return action()
        except PermissionError:
            if not _WINDOWS or time.monotonic() >= deadline:
                raise
            time.sleep(_RETRY_STEP)
