"""The Vault: master password, encryption and the credential operations."""

from __future__ import annotations

import json
import time
from datetime import datetime
from pathlib import Path
from typing import Callable, List, Optional

from .crypto import DEFAULT_ITERATIONS, CryptoBox, InvalidToken, b64d, b64e, new_salt
from .database import VaultDatabase
from .errors import (
    DuplicateEntryError,
    EntryNotFoundError,
    TooManyAttemptsError,
    ValidationError,
    VaultCorruptError,
    VaultError,
    VaultLockedError,
    WrongPasswordError,
)
from .models import Credential, EntrySummary, master_password_problems

FORMAT_VERSION = "1"
FREE_ATTEMPTS = 3      # wrong master passwords allowed before a delay
MAX_DELAY = 30.0       # seconds


def _now() -> str:
    return datetime.now().isoformat(timespec="seconds")


class Vault:
    """A password vault stored in one SQLite file.

    Typical use::

        vault = Vault.create(path, "master password")      # first time
        vault = Vault.open(path); vault.unlock("master password")
        entry_id = vault.add(Credential("github.com", "me", "s3cret"))
        vault.get(entry_id).password                        # decrypted
        vault.lock()

    While locked, the data key is not in memory and every operation that
    needs it raises VaultLockedError.
    """

    def __init__(self, db: VaultDatabase, clock: Callable[[], float] = time.monotonic) -> None:
        self._db = db
        self._box: Optional[CryptoBox] = None
        self._clock = clock
        self._failed_attempts = 0
        self._blocked_until = 0.0
        try:
            self._meta = db.read_meta()
        except VaultError:
            db.close()
            raise
        if self._meta.get("format") != FORMAT_VERSION or "wrapped_key" not in self._meta:
            db.close()
            raise VaultCorruptError(f"{db.path} is not a password vault (or was made by another version)")

    # ---- creating and opening --------------------------------------------

    @staticmethod
    def exists(path: Path) -> bool:
        p = Path(path).expanduser()
        return p.is_file() and p.stat().st_size > 0

    @classmethod
    def create(cls, path: Path, master_password: str, iterations: int = DEFAULT_ITERATIONS) -> "Vault":
        """Create a new vault file and return it unlocked."""
        problems = master_password_problems(master_password)
        if problems:
            raise ValidationError(problems)
        path = Path(path).expanduser()
        if cls.exists(path):
            raise VaultError(f"A vault already exists at {path}")
        path.parent.mkdir(parents=True, exist_ok=True)

        salt = new_salt()
        data_key = CryptoBox.generate_key()
        kek = CryptoBox.from_password(master_password, salt, iterations)
        db = VaultDatabase(path)
        db.create_schema({
            "format": FORMAT_VERSION,
            "kdf": "pbkdf2-sha256",
            "iterations": str(iterations),
            "salt": b64e(salt),
            "wrapped_key": kek.encrypt(data_key),
            "created_at": _now(),
        })
        vault = cls(db)
        vault._box = CryptoBox(data_key)
        return vault

    @classmethod
    def open(cls, path: Path, clock: Callable[[], float] = time.monotonic) -> "Vault":
        """Open an existing vault (locked)."""
        path = Path(path).expanduser()
        if not cls.exists(path):
            raise VaultError(f"No vault found at {path}")
        return cls(VaultDatabase(path), clock)

    @property
    def path(self) -> Path:
        return self._db.path

    # ---- locking ---------------------------------------------------------

    @property
    def is_unlocked(self) -> bool:
        return self._box is not None

    def unlock(self, master_password: str) -> None:
        """Raises WrongPasswordError, or TooManyAttemptsError after repeated failures."""
        wait = self._blocked_until - self._clock()
        if wait > 0:
            raise TooManyAttemptsError(wait)
        try:
            kek = CryptoBox.from_password(master_password, b64d(self._meta["salt"]), int(self._meta["iterations"]))
            data_key = kek.decrypt(self._meta["wrapped_key"])
        except InvalidToken:
            self._failed_attempts += 1
            if self._failed_attempts >= FREE_ATTEMPTS:
                delay = min(MAX_DELAY, 2.0 ** (self._failed_attempts - FREE_ATTEMPTS + 1))
                self._blocked_until = self._clock() + delay
            raise WrongPasswordError("Wrong master password") from None
        except (KeyError, ValueError) as exc:
            raise VaultCorruptError(f"The vault's key data is damaged ({exc})") from None
        self._failed_attempts = 0
        self._box = CryptoBox(data_key)

    def lock(self) -> None:
        self._box = None

    def close(self) -> None:
        self.lock()
        self._db.close()

    def change_master_password(self, current: str, new: str) -> None:
        """Re-wraps the data key with a key from the new password. Entries are not re-encrypted."""
        self._require_unlocked()
        problems = master_password_problems(new)
        if problems:
            raise ValidationError(problems)
        iterations = int(self._meta["iterations"])
        try:
            old_kek = CryptoBox.from_password(current, b64d(self._meta["salt"]), iterations)
            data_key = old_kek.decrypt(self._meta["wrapped_key"])
        except InvalidToken:
            raise WrongPasswordError("The current master password is wrong") from None
        salt = new_salt()
        new_meta = {"salt": b64e(salt), "wrapped_key": CryptoBox.from_password(new, salt, iterations).encrypt(data_key)}
        self._db.set_meta(new_meta)
        self._meta.update(new_meta)

    # ---- credentials -----------------------------------------------------

    def _require_unlocked(self) -> CryptoBox:
        if self._box is None:
            raise VaultLockedError("The vault is locked")
        return self._box

    def _encrypt_secret(self, c: Credential) -> str:
        # site and username are encrypted together with the password. On decryption
        # they are compared with the row, so encrypted values cannot be swapped
        # between rows by someone editing the database file.
        payload = {"site": c.site, "username": c.username, "password": c.password, "notes": c.notes}
        return self._require_unlocked().encrypt_text(json.dumps(payload, ensure_ascii=False))

    def _decrypt_row(self, row) -> Credential:
        entry_id, site, username, secret, created_at, updated_at = row
        try:
            payload = json.loads(self._require_unlocked().decrypt_text(secret))
        except InvalidToken:
            raise VaultCorruptError(f"Entry {entry_id} cannot be decrypted (damaged or modified)") from None
        except ValueError:
            raise VaultCorruptError(f"Entry {entry_id} is damaged") from None
        if payload.get("site") != site or payload.get("username") != username:
            raise VaultCorruptError(f"Entry {entry_id} was modified outside the program")
        return Credential(site=site, username=username, password=payload["password"], notes=payload.get("notes", ""),
                          id=entry_id, created_at=created_at, updated_at=updated_at)

    def add(self, credential: Credential) -> int:
        """Encrypts and saves a credential. Returns its ID."""
        self._require_unlocked()
        c = credential.cleaned()
        c.validate()
        now = _now()
        return self._db.insert(c.site, c.username, self._encrypt_secret(c), now, now)

    def get(self, entry_id: int) -> Credential:
        """The credential with its password decrypted."""
        self._require_unlocked()
        row = self._db.get(entry_id)
        if row is None:
            raise EntryNotFoundError(f"No entry with ID {entry_id}")
        return self._decrypt_row(row)

    def find(self, site: str, username: str) -> Optional[Credential]:
        self._require_unlocked()
        row = self._db.find(site.strip(), username.strip())
        return self._decrypt_row(row) if row else None

    def list(self, query: str = "") -> List[EntrySummary]:
        """Entries matching ``query`` in site or username, sorted by site. Nothing is decrypted."""
        self._require_unlocked()
        return [EntrySummary(*row) for row in self._db.list(query.strip())]

    def all(self) -> List[Credential]:
        """Every credential, decrypted (used for backups)."""
        self._require_unlocked()
        return [self._decrypt_row(row) for row in self._db.all_rows()]

    def update(self, entry_id: int, credential: Credential) -> None:
        self._require_unlocked()
        if self._db.get(entry_id) is None:
            raise EntryNotFoundError(f"No entry with ID {entry_id}")
        c = credential.cleaned()
        c.validate()
        if not self._db.update(entry_id, c.site, c.username, self._encrypt_secret(c), _now()):
            raise EntryNotFoundError(f"No entry with ID {entry_id}")

    def delete(self, entry_id: int) -> None:
        self._require_unlocked()
        if not self._db.delete(entry_id):
            raise EntryNotFoundError(f"No entry with ID {entry_id}")

    def count(self) -> int:
        return self._db.count()

    def verify_all(self) -> List[str]:
        """Try to decrypt every entry. Returns a message for each one that fails."""
        self._require_unlocked()
        problems = []
        for row in self._db.all_rows():
            try:
                self._decrypt_row(row)
            except VaultCorruptError as exc:
                problems.append(str(exc))
        return problems


__all__ = ["Vault", "DuplicateEntryError"]
