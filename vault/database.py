"""SQLite storage. This layer only stores and fetches rows; it never sees plain-text secrets.

Schema
------
meta          key/value settings of the vault (format version, KDF salt and
              iterations, the wrapped data key)
credentials   one row per login:
              id, site, username       - plain text, so the list can be shown and searched
              secret                   - Fernet token with the password and notes (encrypted)
              created_at, updated_at   - ISO timestamps
"""

from __future__ import annotations

import os
import sqlite3
import sys
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from .errors import DuplicateEntryError, VaultCorruptError, VaultError

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS credentials (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    site       TEXT NOT NULL,
    username   TEXT NOT NULL,
    secret     TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS credentials_site_user
    ON credentials (site COLLATE NOCASE, username COLLATE NOCASE);
"""

Row = Tuple[int, str, str, str, str, str]  # id, site, username, secret, created_at, updated_at


class VaultDatabase:
    """Thin wrapper around the SQLite file."""

    def __init__(self, path: Path) -> None:
        self.path = Path(path).expanduser()
        try:
            self.conn = sqlite3.connect(str(self.path))
            self.conn.execute("PRAGMA foreign_keys = ON")
            self.conn.execute("PRAGMA secure_delete = ON")  # overwrite deleted rows on disk
        except sqlite3.Error as exc:
            raise VaultError(f"Cannot open {self.path}: {exc}") from None

    @staticmethod
    def restrict_permissions(path: Path) -> None:
        """Only the owner may read the file (no effect on Windows)."""
        if sys.platform != "win32":
            try:
                os.chmod(path, 0o600)
            except OSError:
                pass

    def create_schema(self, meta: Dict[str, str]) -> None:
        with self._transaction():
            self.conn.executescript(SCHEMA)
            self.conn.executemany("INSERT INTO meta (key, value) VALUES (?, ?)", list(meta.items()))
        self.restrict_permissions(self.path)

    def read_meta(self) -> Dict[str, str]:
        try:
            rows = self.conn.execute("SELECT key, value FROM meta").fetchall()
        except sqlite3.DatabaseError:
            raise VaultCorruptError(f"{self.path} is not a password vault") from None
        return dict(rows)

    def set_meta(self, values: Dict[str, str]) -> None:
        with self._transaction():
            self.conn.executemany(
                "INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                list(values.items()),
            )

    # ---- credentials ---------------------------------------------------

    def insert(self, site: str, username: str, secret: str, created_at: str, updated_at: str) -> int:
        with self._transaction():
            cur = self.conn.execute(
                "INSERT INTO credentials (site, username, secret, created_at, updated_at) VALUES (?, ?, ?, ?, ?)",
                (site, username, secret, created_at, updated_at),
            )
        return int(cur.lastrowid)

    def update(self, entry_id: int, site: str, username: str, secret: str, updated_at: str) -> bool:
        with self._transaction():
            cur = self.conn.execute(
                "UPDATE credentials SET site = ?, username = ?, secret = ?, updated_at = ? WHERE id = ?",
                (site, username, secret, updated_at, entry_id),
            )
        return cur.rowcount > 0

    def update_secrets(self, secrets: List[Tuple[int, str]]) -> None:
        """Replace many encrypted values in one transaction (all or nothing)."""
        with self._transaction():
            self.conn.executemany("UPDATE credentials SET secret = ? WHERE id = ?", [(s, i) for i, s in secrets])

    def delete(self, entry_id: int) -> bool:
        with self._transaction():
            cur = self.conn.execute("DELETE FROM credentials WHERE id = ?", (entry_id,))
        return cur.rowcount > 0

    def get(self, entry_id: int) -> Optional[Row]:
        return self._query_one("SELECT id, site, username, secret, created_at, updated_at FROM credentials WHERE id = ?",
                               (entry_id,))

    def find(self, site: str, username: str) -> Optional[Row]:
        return self._query_one(
            "SELECT id, site, username, secret, created_at, updated_at FROM credentials "
            "WHERE site = ? COLLATE NOCASE AND username = ? COLLATE NOCASE",
            (site, username),
        )

    def list(self, query: str = "") -> List[Tuple[int, str, str, str]]:
        """(id, site, username, updated_at), sorted by site. ``query`` matches site or username."""
        sql = "SELECT id, site, username, updated_at FROM credentials"
        params: tuple = ()
        if query:
            escaped = query.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
            sql += " WHERE site LIKE ? ESCAPE '\\' OR username LIKE ? ESCAPE '\\'"
            params = (f"%{escaped}%", f"%{escaped}%")
        sql += " ORDER BY site COLLATE NOCASE, username COLLATE NOCASE"
        return self._query_all(sql, params)

    def all_rows(self) -> List[Row]:
        return self._query_all("SELECT id, site, username, secret, created_at, updated_at FROM credentials ORDER BY id")

    def count(self) -> int:
        return int(self._query_one("SELECT COUNT(*) FROM credentials")[0])

    def close(self) -> None:
        self.conn.close()

    # ---- helpers -------------------------------------------------------

    def _transaction(self):
        return _Transaction(self.conn)

    def _query_one(self, sql: str, params: tuple = ()):
        try:
            return self.conn.execute(sql, params).fetchone()
        except sqlite3.DatabaseError as exc:
            raise VaultCorruptError(f"Database error: {exc}") from None

    def _query_all(self, sql: str, params: tuple = ()):
        try:
            return self.conn.execute(sql, params).fetchall()
        except sqlite3.DatabaseError as exc:
            raise VaultCorruptError(f"Database error: {exc}") from None


class _Transaction:
    """``with`` block: commit on success, roll back on any error, translate SQLite errors."""

    def __init__(self, conn: sqlite3.Connection) -> None:
        self.conn = conn

    def __enter__(self):
        return self.conn

    def __exit__(self, exc_type, exc, tb):
        if exc_type is None:
            try:
                self.conn.commit()
            except sqlite3.Error as e:
                self.conn.rollback()
                raise VaultError(f"Could not save: {e}") from None
            return False
        self.conn.rollback()
        if isinstance(exc, sqlite3.IntegrityError):
            raise DuplicateEntryError("An entry with this site and username already exists") from None
        if isinstance(exc, sqlite3.OperationalError):
            raise VaultError(f"Could not save ({exc}). Is the file read-only or in use?") from None
        if isinstance(exc, sqlite3.DatabaseError):
            raise VaultCorruptError(f"Database error: {exc}") from None
        return False
