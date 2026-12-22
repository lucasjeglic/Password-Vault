import os
import sqlite3
import stat
import unittest

from vault import (
    Credential,
    DuplicateEntryError,
    EntryNotFoundError,
    TooManyAttemptsError,
    ValidationError,
    Vault,
    VaultCorruptError,
    VaultError,
    VaultLockedError,
    WrongPasswordError,
)
from vault.vault import FREE_ATTEMPTS, MAX_DELAY

from .helpers import FAST, MASTER, MOCK_DATA, TempDirTest


class FakeClock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


class CreateOpenTest(TempDirTest):
    def test_create_then_open(self):
        self.new_vault(with_data=True).close()
        self.assertTrue(Vault.exists(self.path))
        vault = Vault.open(self.path)
        self.addCleanup(vault.close)
        self.assertFalse(vault.is_unlocked)
        vault.unlock(MASTER)
        self.assertEqual(vault.count(), len(MOCK_DATA))
        self.assertEqual(vault.get(1).password, MOCK_DATA[0].password)

    def test_create_refuses_existing_file(self):
        self.new_vault()
        with self.assertRaises(VaultError):
            Vault.create(self.path, MASTER, iterations=FAST)

    def test_create_validates_master_password(self):
        with self.assertRaises(ValidationError):
            Vault.create(self.path, "short", iterations=FAST)
        self.assertFalse(self.path.exists())

    def test_create_makes_parent_folder(self):
        path = self.tmp / "a" / "b" / "vault.db"
        Vault.create(path, MASTER, iterations=FAST).close()
        self.assertTrue(path.exists())

    def test_open_missing(self):
        with self.assertRaises(VaultError):
            Vault.open(self.tmp / "nope.db")

    def test_open_file_that_is_not_a_vault(self):
        bad = self.tmp / "bad.db"
        bad.write_bytes(b"this is not sqlite" * 100)
        with self.assertRaises(VaultError):
            Vault.open(bad)

    def test_open_sqlite_file_without_vault_tables(self):
        other = self.tmp / "other.db"
        con = sqlite3.connect(other)
        con.execute("CREATE TABLE t (x)")
        con.commit()
        con.close()
        with self.assertRaises(VaultError):
            Vault.open(other)

    @unittest.skipIf(os.name == "nt", "POSIX permissions")
    def test_file_is_private(self):
        self.new_vault()
        self.assertEqual(stat.S_IMODE(self.path.stat().st_mode), 0o600)


class EncryptionAtRestTest(TempDirTest):
    def test_secrets_are_not_stored_in_plain_text(self):
        self.new_vault(with_data=True).close()
        raw = self.path.read_bytes()
        for c in MOCK_DATA:
            self.assertNotIn(c.password.encode(), raw)
            if c.notes:
                self.assertNotIn(c.notes.encode(), raw)
        self.assertNotIn(MASTER.encode(), raw)

    def test_rows_hold_fernet_tokens(self):
        self.new_vault(with_data=True).close()
        con = sqlite3.connect(self.path)
        rows = con.execute("SELECT secret FROM credentials").fetchall()
        con.close()
        self.assertEqual(len(rows), len(MOCK_DATA))
        self.assertTrue(all(r[0].startswith("gAAAA") for r in rows))

    def test_tampered_secret_is_detected(self):
        self.new_vault(with_data=True).close()
        con = sqlite3.connect(self.path)
        con.execute("UPDATE credentials SET secret = 'gAAAAAbroken' WHERE id = 1")
        con.commit()
        con.close()
        vault = Vault.open(self.path)
        self.addCleanup(vault.close)
        vault.unlock(MASTER)
        with self.assertRaises(VaultCorruptError):
            vault.get(1)
        self.assertEqual(len(vault.verify_all()), 1)
        self.assertEqual(vault.get(2).password, MOCK_DATA[1].password)  # others still work

    def test_swapped_secrets_are_detected(self):
        self.new_vault(with_data=True).close()
        con = sqlite3.connect(self.path)
        s1, s2 = [r[0] for r in con.execute("SELECT secret FROM credentials WHERE id IN (1, 2) ORDER BY id")]
        con.execute("UPDATE credentials SET secret = ? WHERE id = 1", (s2,))
        con.execute("UPDATE credentials SET secret = ? WHERE id = 2", (s1,))
        con.commit()
        con.close()
        vault = Vault.open(self.path)
        self.addCleanup(vault.close)
        vault.unlock(MASTER)
        with self.assertRaises(VaultCorruptError):
            vault.get(1)


class LockTest(TempDirTest):
    def test_locked_vault_refuses_access(self):
        vault = self.new_vault(with_data=True)
        vault.lock()
        for call in (lambda: vault.get(1), lambda: vault.list(), lambda: vault.all(),
                     lambda: vault.add(Credential("a", "b", "c")), lambda: vault.delete(1)):
            with self.assertRaises(VaultLockedError):
                call()
        self.assertEqual(vault.count(), len(MOCK_DATA))  # count needs no key
        vault.unlock(MASTER)
        self.assertEqual(len(vault.list()), len(MOCK_DATA))

    def test_wrong_password(self):
        self.new_vault().close()
        vault = Vault.open(self.path)
        self.addCleanup(vault.close)
        with self.assertRaises(WrongPasswordError):
            vault.unlock("wrong password")
        self.assertFalse(vault.is_unlocked)
        vault.unlock(MASTER)
        self.assertTrue(vault.is_unlocked)

    def test_lockout_after_repeated_failures(self):
        self.new_vault().close()
        clock = FakeClock()
        vault = Vault.open(self.path, clock=clock)
        self.addCleanup(vault.close)
        for _ in range(FREE_ATTEMPTS):
            with self.assertRaises(WrongPasswordError):
                vault.unlock("wrong password")
        # now blocked, even for the right password
        with self.assertRaises(TooManyAttemptsError) as ctx:
            vault.unlock(MASTER)
        self.assertAlmostEqual(ctx.exception.wait_seconds, 2.0)
        clock.now += 2.0
        with self.assertRaises(WrongPasswordError):
            vault.unlock("wrong again")
        with self.assertRaises(TooManyAttemptsError) as ctx:
            vault.unlock(MASTER)
        self.assertAlmostEqual(ctx.exception.wait_seconds, 4.0)  # the wait doubles
        clock.now += 4.0
        vault.unlock(MASTER)
        self.assertTrue(vault.is_unlocked)

    def test_lockout_delay_is_capped(self):
        self.new_vault().close()
        clock = FakeClock()
        vault = Vault.open(self.path, clock=clock)
        self.addCleanup(vault.close)
        for _ in range(20):
            clock.now += 1000
            with self.assertRaises(WrongPasswordError):
                vault.unlock("wrong password")
        with self.assertRaises(TooManyAttemptsError) as ctx:
            vault.unlock(MASTER)
        self.assertLessEqual(ctx.exception.wait_seconds, MAX_DELAY)

    def test_change_master_password(self):
        vault = self.new_vault(with_data=True)
        vault.change_master_password(MASTER, "a brand new master")
        vault.close()
        vault = Vault.open(self.path)
        self.addCleanup(vault.close)
        with self.assertRaises(WrongPasswordError):
            vault.unlock(MASTER)
        vault.unlock("a brand new master")
        self.assertEqual(vault.get(3).password, MOCK_DATA[2].password)

    def test_change_master_password_errors(self):
        vault = self.new_vault()
        with self.assertRaises(WrongPasswordError):
            vault.change_master_password("not the master", "a brand new master")
        with self.assertRaises(ValidationError):
            vault.change_master_password(MASTER, "short")
        vault.lock()
        with self.assertRaises(VaultLockedError):
            vault.change_master_password(MASTER, "a brand new master")


class CrudTest(TempDirTest):
    def setUp(self):
        super().setUp()
        self.vault = self.new_vault(with_data=True)

    def test_add_and_get(self):
        new_id = self.vault.add(Credential("  example.org ", " bob ", " pw with spaces ", "n"))
        c = self.vault.get(new_id)
        self.assertEqual((c.site, c.username, c.password, c.notes), ("example.org", "bob", " pw with spaces ", "n"))
        self.assertEqual(c.id, new_id)
        self.assertTrue(c.created_at and c.updated_at)

    def test_unicode(self):
        new_id = self.vault.add(Credential("bücher.de", "jürgen", "pässwörd-€-✓", "日本語"))
        c = self.vault.get(new_id)
        self.assertEqual((c.site, c.password, c.notes), ("bücher.de", "pässwörd-€-✓", "日本語"))

    def test_add_invalid(self):
        with self.assertRaises(ValidationError):
            self.vault.add(Credential("", "bob", "pw"))
        self.assertEqual(self.vault.count(), len(MOCK_DATA))

    def test_duplicate_is_case_insensitive(self):
        with self.assertRaises(DuplicateEntryError):
            self.vault.add(Credential("GitHub.com", "ALICE", "other"))
        self.vault.add(Credential("github.com", "bob", "other"))  # other username is fine

    def test_get_missing(self):
        with self.assertRaises(EntryNotFoundError):
            self.vault.get(999)

    def test_find(self):
        self.assertEqual(self.vault.find("GMAIL.com", "alice@gmail.com").password, "mail-Pass-222")
        self.assertIsNone(self.vault.find("gmail.com", "nobody"))

    def test_list_is_sorted_and_hides_secrets(self):
        entries = self.vault.list()
        self.assertEqual([e.site for e in entries], sorted(c.site for c in MOCK_DATA))
        self.assertFalse(hasattr(entries[0], "password"))

    def test_search(self):
        self.assertEqual([e.site for e in self.vault.list("GIT")], ["github.com"])
        self.assertEqual(len(self.vault.list("example.com")), 2)  # site or username
        self.assertEqual(self.vault.list("nothing-matches"), [])

    def test_search_wildcards_are_literal(self):
        self.vault.add(Credential("100%_off.shop", "x", "pw"))
        self.assertEqual([e.site for e in self.vault.list("%_")], ["100%_off.shop"])
        self.assertEqual(self.vault.list("_x_"), [])

    def test_update(self):
        before = self.vault.get(1)
        self.vault.update(1, Credential("github.com", "alice", "new-Secret", "changed"))
        after = self.vault.get(1)
        self.assertEqual((after.password, after.notes), ("new-Secret", "changed"))
        self.assertEqual(after.created_at, before.created_at)

    def test_update_errors(self):
        with self.assertRaises(EntryNotFoundError):
            self.vault.update(999, Credential("a", "b", "c"))
        with self.assertRaises(ValidationError):
            self.vault.update(1, Credential("github.com", "alice", ""))
        with self.assertRaises(DuplicateEntryError):
            self.vault.update(1, Credential("gmail.com", "alice@gmail.com", "x"))
        self.assertEqual(self.vault.get(1).password, MOCK_DATA[0].password)  # unchanged

    def test_delete(self):
        self.vault.delete(2)
        with self.assertRaises(EntryNotFoundError):
            self.vault.get(2)
        with self.assertRaises(EntryNotFoundError):
            self.vault.delete(2)
        self.assertEqual(self.vault.count(), len(MOCK_DATA) - 1)

    def test_all_and_verify(self):
        self.assertEqual({c.password for c in self.vault.all()}, {c.password for c in MOCK_DATA})
        self.assertEqual(self.vault.verify_all(), [])

    def test_read_only_file_reports_a_clear_error(self):
        if os.name == "nt" or os.geteuid() == 0:
            self.skipTest("needs POSIX permissions as a normal user")
        self.vault.close()
        os.chmod(self.path, 0o400)
        self.addCleanup(os.chmod, self.path, 0o600)
        vault = Vault.open(self.path)
        self.addCleanup(vault.close)
        vault.unlock(MASTER)
        with self.assertRaises(VaultError):
            vault.add(Credential("new.site", "u", "p"))
        self.assertEqual(vault.get(1).password, MOCK_DATA[0].password)  # reading still works


if __name__ == "__main__":
    unittest.main()
