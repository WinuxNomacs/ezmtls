"""SQLite record of every certificate the intermediate CA issued, and which are revoked."""

import contextlib
import datetime as dt
import json
import logging
import sqlite3
from collections.abc import Generator
from contextlib import AbstractContextManager, closing
from dataclasses import dataclass
from pathlib import Path

from ezcerts.errors import CABusyError, CAStorageError, EzcertsError
from ezmtls.errors import EzmtlsError

log = logging.getLogger(__name__)

# 1: certificates. 2: + enrollment tokens (created on open; older files are upgraded in place).
SCHEMA_VERSION = 2

_META = """
CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"""

_SCHEMA = """
CREATE TABLE IF NOT EXISTS certificates (
    serial     TEXT PRIMARY KEY,           -- lower-case hex
    name       TEXT NOT NULL,
    profile    TEXT NOT NULL,              -- server | client
    subject    TEXT NOT NULL,
    sans       TEXT NOT NULL,              -- JSON list of strings
    not_before TEXT NOT NULL,              -- ISO 8601, UTC
    not_after  TEXT NOT NULL,
    current    INTEGER NOT NULL,           -- 1 for the certificate in issued/<name>/cert.pem
    from_csr   INTEGER NOT NULL,           -- 1 when the requester holds the key
    revoked_at TEXT,
    reason     TEXT
);
CREATE INDEX IF NOT EXISTS certificates_name ON certificates (name);
CREATE TABLE IF NOT EXISTS tokens (
    token_hash TEXT PRIMARY KEY,           -- SHA-256 of the token; the token itself is never stored
    name       TEXT NOT NULL,
    profile    TEXT NOT NULL,
    sans       TEXT NOT NULL,              -- JSON list: the names the certificate will carry
    days       INTEGER NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    used_at    TEXT
);
"""


@dataclass(frozen=True)
class Record:
    serial: int
    name: str
    profile: str
    subject: str
    sans: tuple[str, ...]
    not_before: dt.datetime
    not_after: dt.datetime
    current: bool
    from_csr: bool
    revoked_at: dt.datetime | None
    reason: str | None

    @property
    def revoked(self) -> bool:
        return self.revoked_at is not None


def _ts(value: dt.datetime) -> str:
    return value.astimezone(dt.UTC).isoformat()


def _from_ts(value: str) -> dt.datetime:
    return dt.datetime.fromisoformat(value)


def _record(row: sqlite3.Row) -> Record:
    return Record(
        serial=int(row["serial"], 16),
        name=row["name"],
        profile=row["profile"],
        subject=row["subject"],
        sans=tuple(json.loads(row["sans"])),
        not_before=_from_ts(row["not_before"]),
        not_after=_from_ts(row["not_after"]),
        current=bool(row["current"]),
        from_csr=bool(row["from_csr"]),
        revoked_at=_from_ts(row["revoked_at"]) if row["revoked_at"] else None,
        reason=row["reason"],
    )


@dataclass(frozen=True)
class TokenRecord:
    name: str
    profile: str
    sans: tuple[str, ...]
    days: int
    expires_at: dt.datetime


#: Seconds a write waits for another process holding the database before giving up.
BUSY_TIMEOUT = 30.0


class Inventory:
    """One connection to the inventory database. Each public method is one transaction."""

    def __init__(self, conn: sqlite3.Connection, path: Path) -> None:
        self._conn = conn
        self.path = path
        self._bulk = False

    @classmethod
    def open(cls, path: Path) -> tuple["Inventory", Path | None]:
        """Open (creating if needed) the inventory.

        A file that is not a readable inventory is renamed aside and a fresh one is created; the
        second value is then the path it was moved to, so the caller can rebuild the records.
        """
        try:
            return cls._connect(path), None
        except sqlite3.DatabaseError as exc:
            if not _is_damage(exc):
                # Locked by another process, read-only, disk full: not corruption. Moving the file
                # aside would lose its records (or, under a running service, split them in two).
                raise _usable_error(exc, path) from exc
            stamp = dt.datetime.now(dt.UTC).strftime("%Y%m%dT%H%M%S%fZ")
            aside = path.with_name(f"{path.name}.corrupt-{stamp}")
            path.replace(aside)
            log.warning("inventory %s was unreadable (%s); moved to %s", path, exc, aside)
            return cls._connect(path), aside

    @classmethod
    def _connect(cls, path: Path) -> "Inventory":
        conn = sqlite3.connect(path, timeout=BUSY_TIMEOUT, isolation_level=None)
        try:
            conn.row_factory = sqlite3.Row
            if conn.execute("PRAGMA quick_check").fetchone()[0] != "ok":
                raise _Damaged("integrity check failed")
            conn.executescript(_META)
            with closing(conn.execute("SELECT value FROM meta WHERE key = 'schema'")) as cur:
                row = cur.fetchone()
            if row is not None and int(row[0]) > SCHEMA_VERSION:
                # Not corruption: written by a newer version. Never move it aside or change it.
                raise EzcertsError(
                    f"{path} uses inventory format {row[0]}; this version of ezcerts"
                    f" understands format {SCHEMA_VERSION}: upgrade ezcerts"
                )
            conn.executescript(_SCHEMA)
            conn.execute(
                "INSERT INTO meta (key, value) VALUES ('schema', ?)"
                " ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (str(SCHEMA_VERSION),),
            )
        except BaseException:
            conn.close()
            raise
        return cls(conn, path)

    def close(self) -> None:
        self._conn.close()

    def reopen(self) -> None:
        """Replace the connection with a fresh one to the same file, between transactions.

        File sharing that caches open files (Docker Desktop for Mac, seen 2026-12-02) can keep
        showing a long-lived connection the file as it was, hiding what other processes wrote. A
        fresh open reads it anew. The file must exist (`mode=rw`): a deleted inventory is an error
        here, never silently recreated empty; on any failure the current connection stays.
        """
        uri = self.path.absolute().as_uri()
        if not uri.startswith("file:///"):
            # A Windows network share, file://server/share: SQLite takes the server only as path.
            uri = "file://" + uri.removeprefix("file:")
        conn = sqlite3.connect(
            uri + "?mode=rw",
            uri=True,
            timeout=BUSY_TIMEOUT,
            isolation_level=None,
        )
        conn.row_factory = sqlite3.Row
        old, self._conn = self._conn, conn
        old.close()

    def _tx(self) -> AbstractContextManager[None]:
        # Inside `rebuilding()` every write joins the one rebuild transaction.
        return contextlib.nullcontext() if self._bulk else _Transaction(self._conn)

    def is_complete(self) -> bool:
        """Whether this inventory was fully written by `init` or a rebuild (see `mark_complete`).

        A zero-byte or schema-less file, or a rebuild that never finished, lacks the mark.
        """
        row = self._conn.execute("SELECT value FROM meta WHERE key = 'complete'").fetchone()
        return row is not None and row[0] == "1"

    def mark_complete(self) -> None:
        with self._tx():
            self._conn.execute(
                "INSERT INTO meta (key, value) VALUES ('complete', '1')"
                " ON CONFLICT(key) DO UPDATE SET value = excluded.value"
            )

    @contextlib.contextmanager
    def rebuilding(self) -> Generator[None]:
        """One transaction for a whole rebuild, marked complete at the end: a rebuild that fails
        halfway leaves nothing behind, so the next open starts it again."""
        with _Transaction(self._conn):
            self._bulk = True
            try:
                yield
                self.mark_complete()
            finally:
                self._bulk = False

    def add(
        self,
        *,
        serial: int,
        name: str,
        profile: str,
        subject: str,
        sans: list[str],
        not_before: dt.datetime,
        not_after: dt.datetime,
        from_csr: bool,
        current: bool = True,
        revoked_at: dt.datetime | None = None,
        reason: str | None = None,
    ) -> None:
        """Record a new certificate. A current one replaces the name's previous current one."""
        with self._tx():
            if current:
                self._conn.execute("UPDATE certificates SET current = 0 WHERE name = ?", (name,))
            self._conn.execute(
                "INSERT INTO certificates (serial, name, profile, subject, sans, not_before,"
                " not_after, current, from_csr, revoked_at, reason)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    format(serial, "x"),
                    name,
                    profile,
                    subject,
                    json.dumps(sans),
                    _ts(not_before),
                    _ts(not_after),
                    int(current),
                    int(from_csr),
                    _ts(revoked_at) if revoked_at else None,
                    reason,
                ),
            )

    def current(self, name: str) -> Record | None:
        row = self._conn.execute(
            "SELECT * FROM certificates WHERE name = ? AND current = 1", (name,)
        ).fetchone()
        return _record(row) if row else None

    def by_serial(self, serial: int) -> Record | None:
        row = self._conn.execute(
            "SELECT * FROM certificates WHERE serial = ?", (format(serial, "x"),)
        ).fetchone()
        return _record(row) if row else None

    def require(self, serial: int) -> Record:
        record = self.by_serial(serial)
        if record is None:
            raise LookupError(f"serial {serial:x} is not in the inventory")
        return record

    def name_ignoring_case(self, name: str) -> str | None:
        """Another stored name equal to `name` when case is ignored (folders on Windows and
        macOS ignore case), or None."""
        row = self._conn.execute(
            "SELECT name FROM certificates WHERE lower(name) = lower(?) AND name != ? LIMIT 1",
            (name, name),
        ).fetchone()
        return str(row[0]) if row else None

    def name_exists(self, name: str) -> bool:
        row = self._conn.execute("SELECT 1 FROM certificates WHERE name = ?", (name,)).fetchone()
        return row is not None

    def all(self) -> list[Record]:
        rows = self._conn.execute("SELECT * FROM certificates ORDER BY name, not_before").fetchall()
        return [_record(r) for r in rows]

    def revoked(self) -> list[Record]:
        rows = self._conn.execute(
            "SELECT * FROM certificates WHERE revoked_at IS NOT NULL ORDER BY revoked_at"
        ).fetchall()
        return [_record(r) for r in rows]

    def revoke(self, serial: int, at: dt.datetime, reason: str) -> bool:
        """Mark a certificate revoked. Returns False if it already was."""
        with self._tx():
            cur = self._conn.execute(
                "UPDATE certificates SET revoked_at = ?, reason = ?"
                " WHERE serial = ? AND revoked_at IS NULL",
                (_ts(at), reason, format(serial, "x")),
            )
            return cur.rowcount == 1

    def add_token(
        self,
        *,
        token_hash: str,
        name: str,
        profile: str,
        sans: list[str],
        days: int,
        created_at: dt.datetime,
        expires_at: dt.datetime,
    ) -> None:
        with self._tx():
            self._conn.execute(
                "INSERT INTO tokens (token_hash, name, profile, sans, days, created_at, expires_at)"
                " VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    token_hash,
                    name,
                    profile,
                    json.dumps(sans),
                    days,
                    _ts(created_at),
                    _ts(expires_at),
                ),
            )

    def release_token(self, token_hash: str) -> None:
        """Make a taken token usable again (its enrollment failed)."""
        with self._tx():
            self._conn.execute(
                "UPDATE tokens SET used_at = NULL WHERE token_hash = ?", (token_hash,)
            )

    def take_token(self, token_hash: str, at: dt.datetime) -> TokenRecord | None:
        """Mark an unused, unexpired token used and return it, in one transaction (single use)."""
        with self._tx():
            row = self._conn.execute(
                "SELECT * FROM tokens WHERE token_hash = ? AND used_at IS NULL AND expires_at > ?",
                (token_hash, _ts(at)),
            ).fetchone()
            if row is None:
                return None
            self._conn.execute(
                "UPDATE tokens SET used_at = ? WHERE token_hash = ?", (_ts(at), token_hash)
            )
            return TokenRecord(
                name=row["name"],
                profile=row["profile"],
                sans=tuple(json.loads(row["sans"])),
                days=int(row["days"]),
                expires_at=_from_ts(row["expires_at"]),
            )

    def used_token(self, token_hash: str, at: dt.datetime) -> TokenRecord | None:
        """A token already used but not yet expired (an enrollment asked for again)."""
        row = self._conn.execute(
            "SELECT * FROM tokens WHERE token_hash = ? AND used_at IS NOT NULL AND expires_at > ?",
            (token_hash, _ts(at)),
        ).fetchone()
        if row is None:
            return None
        return TokenRecord(
            name=row["name"],
            profile=row["profile"],
            sans=tuple(json.loads(row["sans"])),
            days=int(row["days"]),
            expires_at=_from_ts(row["expires_at"]),
        )

    def open_token_for(self, name: str, at: dt.datetime) -> bool:
        row = self._conn.execute(
            "SELECT 1 FROM tokens WHERE name = ? AND used_at IS NULL AND expires_at > ?",
            (name, _ts(at)),
        ).fetchone()
        return row is not None

    def next_crl_number(self) -> int:
        """Increment and return the CRL number (RFC 5280 requires it to grow with each CRL)."""
        with self._tx():
            row = self._conn.execute("SELECT value FROM meta WHERE key = 'crl_number'").fetchone()
            number = int(row[0]) + 1 if row else 1
            self._conn.execute(
                "INSERT INTO meta (key, value) VALUES ('crl_number', ?)"
                " ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (str(number),),
            )
            return number

    def set_crl_number_at_least(self, number: int) -> None:
        with self._tx():
            row = self._conn.execute("SELECT value FROM meta WHERE key = 'crl_number'").fetchone()
            if row is None or int(row[0]) < number:
                self._conn.execute(
                    "INSERT INTO meta (key, value) VALUES ('crl_number', ?)"
                    " ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    (str(number),),
                )


class _Transaction:
    """BEGIN IMMEDIATE ... COMMIT/ROLLBACK, so concurrent writers queue instead of racing."""

    def __init__(self, conn: sqlite3.Connection) -> None:
        self._conn = conn

    def __enter__(self) -> None:
        try:
            self._conn.execute("BEGIN IMMEDIATE")
        except sqlite3.OperationalError as exc:
            raise _usable_error(exc, None) from exc

    def __exit__(self, exc_type: type[BaseException] | None, *_: object) -> None:
        if exc_type is not None:
            if self._conn.in_transaction:
                self._conn.execute("ROLLBACK")
            return
        try:
            self._conn.execute("COMMIT")
        except sqlite3.Error as exc:
            # A failed COMMIT leaves the transaction open: every later write would fail with
            # "cannot start a transaction within a transaction". Roll back, then report it.
            if self._conn.in_transaction:
                with contextlib.suppress(sqlite3.Error):
                    self._conn.execute("ROLLBACK")
            raise _usable_error(exc, None) from exc


class _Damaged(sqlite3.DatabaseError):
    """The file is not a sound SQLite database (as opposed to busy or read-only)."""


def _is_damage(exc: sqlite3.DatabaseError) -> bool:
    if isinstance(exc, _Damaged):
        return True
    code = getattr(exc, "sqlite_errorcode", None)
    if code is None:
        return not isinstance(exc, sqlite3.OperationalError)
    return code & 0xFF in (sqlite3.SQLITE_CORRUPT, sqlite3.SQLITE_NOTADB)


def _usable_error(exc: sqlite3.Error, path: Path | None) -> EzmtlsError:
    """A message for an inventory that works but cannot be used right now: busy (try again) or a
    storage problem on this host, never the requester's fault."""
    where = f"the inventory {path}" if path is not None else "the inventory"
    code = getattr(exc, "sqlite_errorcode", 0) & 0xFF
    if code in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED):
        return CABusyError(
            f"{where} is locked by another process (another ezcerts command, the CA service, or a"
            " backup); try again"
        )
    if code == sqlite3.SQLITE_READONLY:
        return CAStorageError(f"{where} is read-only: give the CA's owner write permission")
    if code == sqlite3.SQLITE_FULL:
        return CAStorageError(f"{where} could not be written: the disk is full")
    return CAStorageError(f"{where} could not be used: {exc}")
