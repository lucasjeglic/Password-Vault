"""Password Vault: an encrypted password manager stored in a local SQLite file."""

from .backup import BackupManager, ImportResult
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
from .generator import PasswordGenerator, strength
from .models import Credential, EntrySummary, master_password_problems
from .vault import Vault

__version__ = "1.0.0"

__all__ = [
    "BackupManager", "ImportResult", "Credential", "EntrySummary", "PasswordGenerator", "Vault",
    "DuplicateEntryError", "EntryNotFoundError", "TooManyAttemptsError", "ValidationError",
    "VaultCorruptError", "VaultError", "VaultLockedError", "WrongPasswordError",
    "master_password_problems", "strength",
]
