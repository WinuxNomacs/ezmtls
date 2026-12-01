"""An exclusive lock on a CA folder, shared by every ezmtls process using it.

The CLI and the CA service (or two CLIs) can work on one CA at once. Each operation that changes the
CA (issue, renew, revoke, publish a CRL, tokens, rebuilding the inventory) holds this lock, so the
"does the name exist" check, the files and the inventory row of one operation cannot interleave
with another's, and a CRL cannot be overwritten by an older one.

It is an OS file lock on `.ezmtls.lock` in the CA folder (`fcntl.flock` on POSIX, `msvcrt.locking`
on Windows): released by the OS if the process dies. Within one CA object it is reentrant, because
operations call each other (revoke publishes a CRL). Locks may not work across Docker Desktop's
shared folders (a VM in between).
"""

import os
import time
from pathlib import Path
from types import TracebackType
from typing import IO, Self

from ezmtls.errors import EzmtlsError

#: Seconds an operation waits for another process to finish with the CA before giving up.
LOCK_TIMEOUT = 30.0
_POLL = 0.05

LOCK_FILE = ".ezmtls.lock"


class CALock:
    def __init__(self, home: Path) -> None:
        self.path = home / LOCK_FILE
        self._file: IO[bytes] | None = None
        self._depth = 0

    def __enter__(self) -> Self:
        if self._depth == 0:
            self._acquire()
        self._depth += 1
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self._depth -= 1
        if self._depth == 0:
            self._release()

    def _acquire(self) -> None:
        handle = self.path.open("a+b")
        try:
            if handle.seek(0, os.SEEK_END) == 0:
                handle.write(b"\0")  # Windows locks a byte range: make sure there is a byte
                handle.flush()
            deadline = time.monotonic() + LOCK_TIMEOUT
            while not _try_lock(handle):
                if time.monotonic() >= deadline:
                    raise EzmtlsError(
                        f"the CA folder is in use by another ezmtls process (the CA service or"
                        f" another command) for over {LOCK_TIMEOUT:g} s; try again"
                    )
                time.sleep(_POLL)
        except BaseException:
            handle.close()
            raise
        self._file = handle

    def _release(self) -> None:
        handle, self._file = self._file, None
        if handle is not None:
            try:
                _unlock(handle)
            finally:
                handle.close()


if os.name == "nt":
    import msvcrt

    def _try_lock(handle: IO[bytes]) -> bool:
        handle.seek(0)
        try:
            msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
        except OSError:
            return False
        return True

    def _unlock(handle: IO[bytes]) -> None:
        handle.seek(0)
        msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)

else:
    import fcntl

    def _try_lock(handle: IO[bytes]) -> bool:
        try:
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return False
        return True

    def _unlock(handle: IO[bytes]) -> None:
        fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
