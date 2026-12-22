"""Encryption helpers.

How keys work in this vault
---------------------------
1. The master password is never stored. PBKDF2-HMAC-SHA256 with a random salt
   and 600,000 iterations turns it into a 256-bit *key-encryption key* (KEK).
   The high iteration count makes guessing master passwords slow.
2. A random *data key* is generated once, when the vault is created. It is
   stored encrypted with the KEK ("wrapped"). Entries are encrypted with the
   data key, so changing the master password only re-wraps the data key.
3. Encryption uses Fernet (AES-128-CBC + HMAC-SHA256). Every token is
   authenticated: a wrong key or a modified token is always detected.
"""

from __future__ import annotations

import base64
import os

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

# OWASP Password Storage Cheat Sheet (2023+) recommendation for PBKDF2-HMAC-SHA256.
DEFAULT_ITERATIONS = 600_000
SALT_BYTES = 16

__all__ = ["CryptoBox", "InvalidToken", "derive_key", "new_salt", "b64e", "b64d", "DEFAULT_ITERATIONS"]


def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64d(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"), validate=True)


def new_salt() -> bytes:
    return os.urandom(SALT_BYTES)


def derive_key(password: str, salt: bytes, iterations: int = DEFAULT_ITERATIONS) -> bytes:
    """Turn a password into a Fernet key (url-safe base64 of 32 bytes)."""
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=iterations)
    return base64.urlsafe_b64encode(kdf.derive(password.encode("utf-8")))


class CryptoBox:
    """Encrypts and decrypts text with one Fernet key."""

    def __init__(self, key: bytes) -> None:
        self._fernet = Fernet(key)

    @staticmethod
    def generate_key() -> bytes:
        return Fernet.generate_key()

    @classmethod
    def from_password(cls, password: str, salt: bytes, iterations: int = DEFAULT_ITERATIONS) -> "CryptoBox":
        return cls(derive_key(password, salt, iterations))

    def encrypt(self, data: bytes) -> str:
        return self._fernet.encrypt(data).decode("ascii")

    def decrypt(self, token: str) -> bytes:
        """Raises InvalidToken if the key is wrong or the token was modified."""
        return self._fernet.decrypt(token.encode("ascii"))

    def encrypt_text(self, text: str) -> str:
        return self.encrypt(text.encode("utf-8"))

    def decrypt_text(self, token: str) -> str:
        return self.decrypt(token).decode("utf-8")
