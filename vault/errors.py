"""Exceptions raised by the vault. All derive from VaultError, so callers can catch one type."""


class VaultError(Exception):
    """Base class for all vault errors. The message is meant for the user."""


class WrongPasswordError(VaultError):
    """The master password (or backup password) is not correct."""


class TooManyAttemptsError(VaultError):
    """Unlocking is temporarily blocked after repeated wrong passwords."""

    def __init__(self, wait_seconds: float) -> None:
        self.wait_seconds = wait_seconds
        super().__init__(f"Too many wrong attempts. Try again in {wait_seconds:.0f} second(s).")


class VaultLockedError(VaultError):
    """An operation needs the vault to be unlocked."""


class VaultCorruptError(VaultError):
    """The file is not a vault, or its data was damaged or modified."""


class EntryNotFoundError(VaultError):
    """No entry with the requested ID."""


class DuplicateEntryError(VaultError):
    """An entry with the same site and username already exists."""


class ValidationError(VaultError):
    """Input does not meet the rules (see Credential.validate)."""

    def __init__(self, problems):
        self.problems = list(problems)
        super().__init__("; ".join(self.problems))
