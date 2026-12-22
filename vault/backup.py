"""Encrypted backups as .txt files.

File format (plain text, so it can be stored or e-mailed safely)::

    PASSWORD-VAULT-BACKUP v1
    kdf: pbkdf2-sha256
    iterations: 600000
    salt: <base64>
    created: 2026-12-22T14:03:11
    entries: 12

    gAAAAABn...   <- Fernet token: all entries as JSON, encrypted

The backup has its own salt and is encrypted with a key derived from the
backup password, so it can be restored on another computer, into a new vault,
even if the original vault file is lost.
"""

from __future__ import annotations

import json
import os
import sys
import tempfile
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Dict, List

from .crypto import DEFAULT_ITERATIONS, CryptoBox, InvalidToken, b64d, b64e, new_salt
from .errors import DuplicateEntryError, ValidationError, VaultCorruptError, VaultError, WrongPasswordError
from .models import Credential, master_password_problems
from .vault import Vault

MAGIC = "PASSWORD-VAULT-BACKUP v1"


@dataclass
class ImportResult:
    added: int = 0
    updated: int = 0
    skipped: int = 0
    invalid: int = 0


class BackupManager:
    """Exports a vault to an encrypted .txt file and imports it back."""

    def __init__(self, iterations: int = DEFAULT_ITERATIONS) -> None:
        self.iterations = iterations

    def export(self, vault: Vault, path: Path, backup_password: str) -> int:
        """Writes every entry to ``path``. Returns the number of entries."""
        problems = master_password_problems(backup_password)
        if problems:
            raise ValidationError([p.replace("Master password", "Backup password") for p in problems])
        entries = vault.all()
        payload = {
            "format": 1,
            "exported_at": datetime.now().isoformat(timespec="seconds"),
            "entries": [
                {"site": c.site, "username": c.username, "password": c.password, "notes": c.notes,
                 "created_at": c.created_at, "updated_at": c.updated_at}
                for c in entries
            ],
        }
        salt = new_salt()
        token = CryptoBox.from_password(backup_password, salt, self.iterations).encrypt_text(
            json.dumps(payload, ensure_ascii=False))
        header = [
            MAGIC,
            "kdf: pbkdf2-sha256",
            f"iterations: {self.iterations}",
            f"salt: {b64e(salt)}",
            f"created: {payload['exported_at']}",
            f"entries: {len(entries)}",
            "",
            token,
            "",
        ]
        self._write_private(Path(path).expanduser(), "\n".join(header))
        return len(entries)

    def read(self, path: Path, backup_password: str) -> List[Dict[str, str]]:
        """Decrypts a backup file and returns its entries."""
        path = Path(path).expanduser()
        try:
            text = path.read_text(encoding="utf-8")
        except FileNotFoundError:
            raise VaultError(f"Backup file not found: {path}") from None
        except (OSError, UnicodeDecodeError) as exc:
            raise VaultError(f"Cannot read {path}: {exc}") from None

        lines = text.splitlines()
        if not lines or lines[0].strip() != MAGIC:
            raise VaultCorruptError(f"{path.name} is not a Password Vault backup")
        header: Dict[str, str] = {}
        token = ""
        for line in lines[1:]:
            if ": " in line and not token:
                key, _, value = line.partition(": ")
                header[key.strip()] = value.strip()
            elif line.strip():
                token = line.strip()
        try:
            box = CryptoBox.from_password(backup_password, b64d(header["salt"]), int(header["iterations"]))
        except (KeyError, ValueError):
            raise VaultCorruptError("The backup header is damaged") from None
        try:
            payload = json.loads(box.decrypt_text(token))
        except InvalidToken:
            raise WrongPasswordError("Wrong backup password, or the file was modified") from None
        except ValueError:
            raise VaultCorruptError("The backup content is damaged") from None
        entries = payload.get("entries")
        if not isinstance(entries, list):
            raise VaultCorruptError("The backup content is damaged")
        return entries

    def import_into(self, vault: Vault, path: Path, backup_password: str, overwrite: bool = False) -> ImportResult:
        """Adds the backup's entries to ``vault``.

        An entry whose site and username already exist is skipped, or replaced
        if ``overwrite`` is True. Invalid entries are counted and skipped.
        """
        result = ImportResult()
        for item in self.read(path, backup_password):
            try:
                c = Credential(site=str(item.get("site", "")), username=str(item.get("username", "")),
                               password=str(item.get("password", "")), notes=str(item.get("notes", "")))
                c.validate()
            except ValidationError:
                result.invalid += 1
                continue
            existing = vault.find(c.site, c.username)
            if existing is None:
                try:
                    vault.add(c)
                    result.added += 1
                except DuplicateEntryError:
                    result.skipped += 1
            elif overwrite:
                vault.update(existing.id, c)
                result.updated += 1
            else:
                result.skipped += 1
        return result

    @staticmethod
    def _write_private(path: Path, content: str) -> None:
        """Write via a temporary file (never a half-written backup), readable only by the owner."""
        if path.is_dir():
            raise VaultError(f"{path} is a folder")
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            fd, tmp = tempfile.mkstemp(dir=str(path.parent), suffix=".tmp")
        except OSError as exc:
            raise VaultError(f"Cannot write to {path.parent}: {exc.strerror or exc}") from None
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(content)
            if sys.platform != "win32":
                os.chmod(tmp, 0o600)
            os.replace(tmp, path)
        except OSError as exc:
            if os.path.exists(tmp):
                os.remove(tmp)
            raise VaultError(f"Cannot write {path}: {exc.strerror or exc}") from None
