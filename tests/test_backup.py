import os
import stat
import unittest

from vault import BackupManager, Credential, ValidationError, Vault, VaultCorruptError, VaultError, WrongPasswordError
from vault.backup import MAGIC

from .helpers import FAST, MASTER, MOCK_DATA, TempDirTest

BACKUP_PW = "backup password 1"


class BackupTest(TempDirTest):
    def setUp(self):
        super().setUp()
        self.vault = self.new_vault(with_data=True)
        self.manager = BackupManager(iterations=FAST)
        self.file = self.tmp / "backup.txt"

    def test_export_writes_encrypted_text(self):
        n = self.manager.export(self.vault, self.file, BACKUP_PW)
        self.assertEqual(n, len(MOCK_DATA))
        text = self.file.read_text(encoding="utf-8")
        self.assertTrue(text.startswith(MAGIC))
        self.assertIn(f"entries: {n}", text)
        for c in MOCK_DATA:
            self.assertNotIn(c.password, text)
            self.assertNotIn(c.site, text)
            self.assertNotIn(c.username, text)

    @unittest.skipIf(os.name == "nt", "POSIX permissions")
    def test_export_file_is_private(self):
        self.manager.export(self.vault, self.file, BACKUP_PW)
        self.assertEqual(stat.S_IMODE(self.file.stat().st_mode), 0o600)

    def test_export_rejects_weak_backup_password(self):
        with self.assertRaises(ValidationError) as ctx:
            self.manager.export(self.vault, self.file, "short")
        self.assertIn("Backup password", str(ctx.exception))
        self.assertFalse(self.file.exists())

    def test_read_back(self):
        self.manager.export(self.vault, self.file, BACKUP_PW)
        entries = self.manager.read(self.file, BACKUP_PW)
        self.assertEqual({e["password"] for e in entries}, {c.password for c in MOCK_DATA})

    def test_wrong_backup_password(self):
        self.manager.export(self.vault, self.file, BACKUP_PW)
        with self.assertRaises(WrongPasswordError):
            self.manager.read(self.file, "not the backup password")

    def test_restore_into_a_new_vault(self):
        self.manager.export(self.vault, self.file, BACKUP_PW)
        other = Vault.create(self.tmp / "other.db", "other master pw", iterations=FAST)
        self.addCleanup(other.close)
        r = self.manager.import_into(other, self.file, BACKUP_PW)
        self.assertEqual((r.added, r.updated, r.skipped, r.invalid), (len(MOCK_DATA), 0, 0, 0))
        self.assertEqual(other.find("router.local", "admin").notes, MOCK_DATA[4].notes)

    def test_import_skips_or_overwrites_existing(self):
        self.manager.export(self.vault, self.file, BACKUP_PW)
        self.vault.update(1, Credential("github.com", "alice", "changed-later"))
        self.vault.delete(2)

        r = self.manager.import_into(self.vault, self.file, BACKUP_PW)
        self.assertEqual((r.added, r.skipped), (1, len(MOCK_DATA) - 1))
        self.assertEqual(self.vault.find("github.com", "alice").password, "changed-later")

        r = self.manager.import_into(self.vault, self.file, BACKUP_PW, overwrite=True)
        self.assertEqual((r.added, r.updated), (0, len(MOCK_DATA)))
        self.assertEqual(self.vault.find("github.com", "alice").password, MOCK_DATA[0].password)

    def test_modified_backup_is_rejected(self):
        self.manager.export(self.vault, self.file, BACKUP_PW)
        lines = self.file.read_text().splitlines()
        token = lines[-1]
        lines[-1] = token[:40] + ("A" if token[40] != "A" else "B") + token[41:]
        self.file.write_text("\n".join(lines))
        with self.assertRaises(WrongPasswordError):
            self.manager.read(self.file, BACKUP_PW)

    def test_not_a_backup(self):
        self.file.write_text("hello\nworld\n")
        with self.assertRaises(VaultCorruptError):
            self.manager.read(self.file, BACKUP_PW)

    def test_damaged_header(self):
        self.manager.export(self.vault, self.file, BACKUP_PW)
        text = self.file.read_text().replace("salt: ", "salz: ")
        self.file.write_text(text)
        with self.assertRaises(VaultCorruptError):
            self.manager.read(self.file, BACKUP_PW)

    def test_missing_file(self):
        with self.assertRaises(VaultError):
            self.manager.read(self.tmp / "missing.txt", BACKUP_PW)

    def test_export_creates_missing_folders(self):
        target = self.tmp / "new" / "folder" / "b.txt"
        self.manager.export(self.vault, target, BACKUP_PW)
        self.assertTrue(target.exists())

    def test_export_onto_a_folder_fails_cleanly(self):
        with self.assertRaises(VaultError):
            self.manager.export(self.vault, self.tmp, BACKUP_PW)
        self.assertEqual([p.name for p in self.tmp.iterdir() if p.suffix == ".tmp"], [])

    def test_empty_vault(self):
        empty = Vault.create(self.tmp / "empty.db", MASTER, iterations=FAST)
        self.addCleanup(empty.close)
        self.assertEqual(self.manager.export(empty, self.file, BACKUP_PW), 0)
        self.assertEqual(self.manager.read(self.file, BACKUP_PW), [])


if __name__ == "__main__":
    unittest.main()
