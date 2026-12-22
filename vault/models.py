"""Data classes and input validation."""

from __future__ import annotations

from dataclasses import dataclass
from typing import List, Optional

from .errors import ValidationError

MAX_SITE = 100
MAX_USERNAME = 100
MAX_PASSWORD = 256
MAX_NOTES = 2000
MIN_MASTER_PASSWORD = 8


def _has_control_chars(text: str, allow_newlines: bool = False) -> bool:
    allowed = {"\n", "\r", "\t"} if allow_newlines else set()
    return any((ord(c) < 32 or ord(c) == 127) and c not in allowed for c in text)


@dataclass
class Credential:
    """One saved login. ``password`` and ``notes`` are stored encrypted."""

    site: str
    username: str
    password: str
    notes: str = ""
    id: Optional[int] = None
    created_at: str = ""
    updated_at: str = ""

    def cleaned(self) -> "Credential":
        """A copy with surrounding whitespace removed from site and username."""
        return Credential(
            site=self.site.strip(),
            username=self.username.strip(),
            password=self.password,  # spaces can be part of a password: keep exactly as typed
            notes=self.notes.strip(),
            id=self.id,
            created_at=self.created_at,
            updated_at=self.updated_at,
        )

    def problems(self) -> List[str]:
        """Everything wrong with this credential (empty list = valid)."""
        p = []
        if not self.site.strip():
            p.append("Site is required")
        elif len(self.site) > MAX_SITE:
            p.append(f"Site is too long (max {MAX_SITE} characters)")
        if not self.username.strip():
            p.append("Username is required")
        elif len(self.username) > MAX_USERNAME:
            p.append(f"Username is too long (max {MAX_USERNAME} characters)")
        if not self.password:
            p.append("Password is required")
        elif len(self.password) > MAX_PASSWORD:
            p.append(f"Password is too long (max {MAX_PASSWORD} characters)")
        if len(self.notes) > MAX_NOTES:
            p.append(f"Notes are too long (max {MAX_NOTES} characters)")
        for name, value, newlines in (("Site", self.site, False), ("Username", self.username, False),
                                      ("Password", self.password, False), ("Notes", self.notes, True)):
            if _has_control_chars(value, allow_newlines=newlines):
                p.append(f"{name} contains invalid characters")
        return p

    def validate(self) -> None:
        problems = self.problems()
        if problems:
            raise ValidationError(problems)


@dataclass(frozen=True)
class EntrySummary:
    """What the list shows. Nothing secret, so no decryption is needed."""

    id: int
    site: str
    username: str
    updated_at: str


def master_password_problems(password: str, confirm: Optional[str] = None) -> List[str]:
    p = []
    if len(password) < MIN_MASTER_PASSWORD:
        p.append(f"Master password must be at least {MIN_MASTER_PASSWORD} characters")
    if password != password.strip():
        p.append("Master password must not start or end with a space")
    if _has_control_chars(password):
        p.append("Master password contains invalid characters")
    if confirm is not None and password != confirm:
        p.append("The two passwords do not match")
    return p
