"""CLI tests: input, getpass and print are replaced by scripted answers."""

import argparse
import unittest
from typing import List

from vault import BackupManager, Credential, Vault
from vault.cli import VaultCLI, add_subcommands

from .helpers import FAST, MASTER, MOCK_DATA, TempDirTest


class Script:
    """Returns the prepared answers one by one and records every prompt."""

    def __init__(self, answers: List[str]) -> None:
        self.answers = list(answers)
        self.prompts: List[str] = []

    def __call__(self, prompt: str) -> str:
        self.prompts.append(prompt)
        if not self.answers:
            raise EOFError
        return self.answers.pop(0)


class CLITest(TempDirTest):
    def setUp(self):
        super().setUp()
        self.parser = argparse.ArgumentParser()
        add_subcommands(self.parser)
        self.out: List[str] = []

    def run_cli(self, argv, inputs=(), secrets=()):
        self.inputs, self.secrets = Script(inputs), Script(secrets)
        self.out = []
        cli = VaultCLI(self.path, input_fn=self.inputs, secret_fn=self.secrets, output_fn=self.out.append,
                       backup=BackupManager(iterations=FAST))
        return cli.run(self.parser.parse_args(argv))

    @property
    def text(self) -> str:
        return "\n".join(self.out)

    def make_vault(self):
        self.new_vault(with_data=True).close()

    def open_vault(self) -> Vault:
        v = Vault.open(self.path)
        self.addCleanup(v.close)
        v.unlock(MASTER)
        return v

    # ---- init / unlock ---------------------------------------------------

    def test_init(self):
        self.assertEqual(self.run_cli(["init"], secrets=["short", "short", MASTER, MASTER]), 0)
        self.assertIn("at least 8 characters", self.text)
        self.assertIn("Vault created", self.text)
        self.assertEqual(self.open_vault().count(), 0)

    def test_init_refuses_existing(self):
        self.make_vault()
        self.assertEqual(self.run_cli(["init"]), 1)
        self.assertIn("already exists", self.text)

    def test_no_vault_yet(self):
        self.assertEqual(self.run_cli(["list"]), 1)
        self.assertIn("No vault found", self.text)

    def test_three_wrong_passwords(self):
        self.make_vault()
        self.assertEqual(self.run_cli(["list"], secrets=["bad1", "bad2", "bad3"]), 1)
        self.assertIn("(3/3)", self.text)
        self.assertIn("Could not unlock", self.text)
        self.assertNotIn("github.com", self.text)

    def test_wrong_then_right_password(self):
        self.make_vault()
        self.assertEqual(self.run_cli(["list"], secrets=["bad1", MASTER]), 0)
        self.assertIn("github.com", self.text)

    # ---- entries -----------------------------------------------------------

    def test_list_and_search(self):
        self.make_vault()
        self.run_cli(["list"], secrets=[MASTER])
        self.assertIn(f"{len(MOCK_DATA)} entries", self.text)
        for c in MOCK_DATA:
            self.assertNotIn(c.password, self.text)  # list never shows passwords
        self.run_cli(["list", "git"], secrets=[MASTER])
        self.assertIn("github.com", self.text)
        self.assertIn("1 entry", self.text)
        self.run_cli(["list", "zzz"], secrets=[MASTER])
        self.assertIn("No entries match", self.text)

    def test_show(self):
        self.make_vault()
        self.assertEqual(self.run_cli(["show", "1"], secrets=[MASTER]), 0)
        self.assertIn(MOCK_DATA[0].password, self.text)
        self.assertIn(MOCK_DATA[0].notes, self.text)
        self.assertEqual(self.run_cli(["show", "99"], secrets=[MASTER]), 1)
        self.assertIn("No entry with ID 99", self.text)

    def test_add_with_validation_retry(self):
        self.make_vault()
        code = self.run_cli(["add"], inputs=["", "bob", "", "example.org", "bob", "my notes"],
                            secrets=[MASTER, "typed-Password-1", "typed-Password-1"])
        self.assertEqual(code, 0)
        self.assertIn("Site is required", self.text)
        self.assertEqual(self.open_vault().find("example.org", "bob").notes, "my notes")

    def test_add_with_generated_password(self):
        self.make_vault()
        self.run_cli(["add"], inputs=["example.org", "bob", ""], secrets=[MASTER, ""])
        self.assertIn("Generated password:", self.text)
        pw = self.open_vault().find("example.org", "bob").password
        self.assertEqual(len(pw), 20)
        self.assertIn(pw, self.text)

    def test_add_weak_password_warns(self):
        self.make_vault()
        self.run_cli(["add"], inputs=["example.org", "bob", ""], secrets=[MASTER, "password"])
        self.assertIn("very weak", self.text)

    def test_add_duplicate(self):
        self.make_vault()
        code = self.run_cli(["add"], inputs=["github.com", "alice", ""], secrets=[MASTER, "x-Password-9"])
        self.assertEqual(code, 1)
        self.assertIn("already", self.text.lower())

    def test_edit_keeps_values_on_enter(self):
        self.make_vault()
        code = self.run_cli(["edit", "1"], inputs=["", "alice2", ""], secrets=[MASTER, ""])
        self.assertEqual(code, 0)
        c = self.open_vault().get(1)
        self.assertEqual((c.site, c.username, c.password, c.notes),
                         ("github.com", "alice2", MOCK_DATA[0].password, MOCK_DATA[0].notes))

    def test_edit_password(self):
        self.make_vault()
        self.run_cli(["edit", "1"], inputs=["", "", ""], secrets=[MASTER, "brand-New-pass-7"])
        self.assertEqual(self.open_vault().get(1).password, "brand-New-pass-7")

    def test_delete_needs_confirmation(self):
        self.make_vault()
        self.run_cli(["delete", "1"], inputs=["n"], secrets=[MASTER])
        self.assertIn("Not deleted", self.text)
        self.assertEqual(self.open_vault().count(), len(MOCK_DATA))
        self.run_cli(["delete", "1"], inputs=["y"], secrets=[MASTER])
        self.assertIn("Deleted", self.text)
        self.assertIsNone(self.open_vault().find("github.com", "alice"))

    def test_generate(self):
        self.assertEqual(self.run_cli(["generate", "-n", "12", "-c", "3", "--no-symbols"]), 0)
        passwords = self.out[:3]
        self.assertEqual([len(p) for p in passwords], [12, 12, 12])
        self.assertTrue(all(p.isalnum() for p in passwords))
        self.assertIn("bits of entropy", self.text)

    def test_generate_invalid_length(self):
        self.assertEqual(self.run_cli(["generate", "-n", "2"]), 1)
        self.assertIn("Error:", self.text)

    # ---- backup / master password ---------------------------------------

    def test_export_and_import(self):
        self.make_vault()
        backup = str(self.tmp / "b.txt")
        self.assertEqual(self.run_cli(["export", backup], secrets=[MASTER, "backup pw 123", "backup pw 123"]), 0)
        self.assertIn(f"Exported {len(MOCK_DATA)} entries", self.text)

        v = self.open_vault()
        v.delete(1)
        v.close()
        self.assertEqual(self.run_cli(["import", backup], secrets=[MASTER, "backup pw 123"]), 0)
        self.assertIn(f"1 added, 0 replaced, {len(MOCK_DATA) - 1} already existed", self.text)
        self.assertEqual(self.run_cli(["import", backup], secrets=[MASTER, "wrong one"]), 1)
        self.assertIn("Wrong backup password", self.text)

    def test_passwd(self):
        self.make_vault()
        code = self.run_cli(["passwd"], secrets=[MASTER, MASTER, "new master pw", "new master pw"])
        self.assertEqual(code, 0)
        v = Vault.open(self.path)
        self.addCleanup(v.close)
        v.unlock("new master pw")

    def test_ctrl_c_and_ctrl_d(self):
        self.make_vault()
        self.assertEqual(self.run_cli(["add"], inputs=[], secrets=[MASTER]), 130)  # input ends (Ctrl+D)
        self.assertIn("Cancelled", self.text)

        def interrupt(_prompt):
            raise KeyboardInterrupt

        cli = VaultCLI(self.path, input_fn=interrupt, secret_fn=lambda _p: MASTER, output_fn=self.out.append)
        self.assertEqual(cli.run(self.parser.parse_args(["add"])), 130)

    def test_passwords_never_asked_with_plain_input(self):
        self.make_vault()
        self.run_cli(["add"], inputs=["example.org", "bob", ""], secrets=[MASTER, "typed-Password-1"])
        self.assertTrue(all("assword" not in p for p in self.inputs.prompts))


if __name__ == "__main__":
    unittest.main()
