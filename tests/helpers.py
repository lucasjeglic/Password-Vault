"""Shared test helpers: temporary vault files and mock data."""

from __future__ import annotations

import shutil
import tempfile
import unittest
from pathlib import Path

from vault import Credential, Vault

FAST = 1_000  # PBKDF2 iterations for tests (the real default is 600 000)
MASTER = "correct horse battery"

MOCK_DATA = [
    Credential("github.com", "alice", "gh-Secret-111", "work account"),
    Credential("gmail.com", "alice@gmail.com", "mail-Pass-222"),
    Credential("bank.example.com", "AL-1234", "b@nk-Pass-333", "PIN not stored"),
    Credential("netflix.com", "family@example.com", "nfx-Pass-444"),
    Credential("router.local", "admin", "router-Pass-555", "Wi-Fi: HomeNet\nchannel 36"),
]


class TempDirTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="vault-test-"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.path = self.tmp / "vault.db"

    def new_vault(self, with_data: bool = False) -> Vault:
        vault = Vault.create(self.path, MASTER, iterations=FAST)
        self.addCleanup(vault.close)
        if with_data:
            for c in MOCK_DATA:
                vault.add(c)
        return vault
