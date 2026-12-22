"""Random password generation and a simple strength estimate."""

from __future__ import annotations

import math
import secrets
import string
from dataclasses import dataclass
from typing import List, Tuple

SYMBOLS = "!@#$%^&*()-_=+[]{};:,.?/"
AMBIGUOUS = set("Il1O0o|`'\"")

# A few of the most common passwords: anything on this list is rated "very weak".
COMMON = {
    "password", "123456", "123456789", "12345678", "12345", "qwerty", "abc123", "password1",
    "111111", "123123", "admin", "letmein", "welcome", "iloveyou", "monkey", "dragon",
    "football", "sunshine", "princess", "qwerty123", "1q2w3e4r", "passw0rd", "000000",
}


@dataclass
class PasswordGenerator:
    """Makes random passwords with the ``secrets`` module (cryptographically secure).

    At least one character of every selected type is always included, and the
    positions are shuffled so the guaranteed characters are not predictable.
    """

    length: int = 20
    lowercase: bool = True
    uppercase: bool = True
    digits: bool = True
    symbols: bool = True
    avoid_ambiguous: bool = False  # leave out characters like l, 1, I, O, 0

    MIN_LENGTH = 4
    MAX_LENGTH = 128

    def pools(self) -> List[str]:
        selected = []
        if self.lowercase:
            selected.append(string.ascii_lowercase)
        if self.uppercase:
            selected.append(string.ascii_uppercase)
        if self.digits:
            selected.append(string.digits)
        if self.symbols:
            selected.append(SYMBOLS)
        if self.avoid_ambiguous:
            selected = ["".join(c for c in pool if c not in AMBIGUOUS) for pool in selected]
        return selected

    def generate(self) -> str:
        pools = self.pools()
        if not pools:
            raise ValueError("Select at least one type of character")
        if not self.MIN_LENGTH <= self.length <= self.MAX_LENGTH:
            raise ValueError(f"Length must be between {self.MIN_LENGTH} and {self.MAX_LENGTH}")
        if self.length < len(pools):
            raise ValueError("Length is too short for the selected character types")
        everything = "".join(pools)
        chars = [secrets.choice(pool) for pool in pools]
        chars += [secrets.choice(everything) for _ in range(self.length - len(chars))]
        secrets.SystemRandom().shuffle(chars)
        return "".join(chars)

    def entropy_bits(self) -> float:
        return self.length * math.log2(len("".join(self.pools()))) if self.pools() else 0.0


def strength(password: str) -> Tuple[int, str]:
    """(score 0-4, label) based on estimated entropy. A rough guide, not a guarantee."""
    if not password:
        return 0, "empty"
    if password.lower() in COMMON or len(set(password)) <= 2:
        return 0, "very weak"
    pool = 0
    if any(c.islower() for c in password):
        pool += 26
    if any(c.isupper() for c in password):
        pool += 26
    if any(c.isdigit() for c in password):
        pool += 10
    if any(not c.isalnum() for c in password):
        pool += 33
    bits = len(password) * math.log2(max(pool, 2))
    if bits < 28:
        return 0, "very weak"
    if bits < 40:
        return 1, "weak"
    if bits < 60:
        return 2, "fair"
    if bits < 80:
        return 3, "strong"
    return 4, "very strong"
