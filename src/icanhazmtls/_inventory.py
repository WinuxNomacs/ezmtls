"""SQLite record of every certificate the intermediate CA issued, and which are revoked."""

import datetime as dt
import json
import logging
import sqlite3
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path

from icanhazmtls.errors import IcanhazError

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


class Inventory:
    """One connection to the inventory database. Each public method is one transaction."""

    def __init__(self, conn: sqlite3.Connection, path: Path) -> None:
        self._conn = conn
        self.path = path

    @classmethod
    def open(cls, path: Path) -> tuple["Inventory", Path | None]:
        """Open (creating if needed) the inventory.

        A file that is not a readable inventory is renamed aside and a fresh one is created; the
        second value is then the path it was moved to, so the caller can rebuild the records.
        """
        try:
            return cls._connect(path), None
        except sqlite3.DatabaseError as exc:
            stamp = dt.datetime.now(dt.UTC).strftime("%Y%m%dT%H%M%S%fZ")
            aside = path.with_name(f"{path.name}.corrupt-{stamp}")
            path.replace(aside)
            log.warning("inventory %s was unreadable (%s); moved to %s", path, exc, aside)
            return cls._connect(path), aside

    @classmethod
    def _connect(cls, path: Path) -> "Inventory":
        conn = sqlite3.connect(path, timeout=30, isolation_level=None)
        try:
            conn.row_factory = sqlite3.Row
            if conn.execute("PRAGMA quick_check").fetchone()[0] != "ok":
                raise sqlite3.DatabaseError("integrity check failed")
            conn.executescript(_META)
            with closing(conn.execute("SELECT value FROM meta WHERE key = 'schema'")) as cur:
                row = cur.fetchone()
            if row is not None and int(row[0]) > SCHEMA_VERSION:
                # Not corruption: written by a newer version. Never move it aside or change it.
                raise IcanhazError(
                    f"{path} uses inventory format {row[0]}; this version of icanhazmtls"
                    f" understands format {SCHEMA_VERSION}: upgrade icanhazmtls"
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

    def _tx(self) -> "_Transaction":
        return _Transaction(self._conn)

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
        self._conn.execute("BEGIN IMMEDIATE")

    def __exit__(self, exc_type: type[BaseException] | None, *_: object) -> None:
        self._conn.execute("ROLLBACK" if exc_type else "COMMIT")
