"""Crash-safe file writes."""

import contextlib
import functools
import os
import tempfile
import time
from collections.abc import Callable, Sequence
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
    tmp = _stage(path, data, private)
    try:
        _retry_on_windows(lambda: tmp.replace(path))
    except BaseException:
        with contextlib.suppress(FileNotFoundError):
            tmp.unlink()
        raise


def atomic_write_all(files: Sequence[tuple[Path, bytes, bool]]) -> None:
    """Write several `(path, data, private)` files that belong together (a key and its
    certificate): all or none. Every file is written to its temporary file first, so a full disk
    or an unwritable folder changes nothing; then each is renamed over its target, and if a rename
    fails the targets already replaced get their old contents back. Only a crash between the
    renames can leave a mix."""
    staged: list[tuple[Path, Path, bytes | None, bool]] = []
    try:
        for path, data, private in files:
            old = read_bytes(path) if path.is_file() else None
            staged.append((path, _stage(path, data, private), old, private))
        for i, (path, tmp, _, _) in enumerate(staged):
            try:
                _retry_on_windows(functools.partial(tmp.replace, path))
            except BaseException:
                for done, _, old, private in staged[:i]:
                    with contextlib.suppress(OSError):
                        if old is None:
                            done.unlink()
                        else:
                            atomic_write(done, old, private=private)
                raise
    finally:
        for _, tmp, _, _ in staged:
            with contextlib.suppress(FileNotFoundError):
                tmp.unlink()


def _stage(path: Path, data: bytes, private: bool) -> Path:
    """A flushed temporary file holding `data`, next to `path`, for renaming over it."""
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
    except BaseException:
        with contextlib.suppress(FileNotFoundError):
            tmp.unlink()
        raise
    return tmp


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
