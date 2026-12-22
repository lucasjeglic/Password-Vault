"""Command line interface: ``python main.py <command>``.

Passwords are always read with getpass (not shown, not saved in shell history).
"""

from __future__ import annotations

import argparse
import getpass
from pathlib import Path
from typing import Callable, List, Optional

from .backup import BackupManager
from .errors import TooManyAttemptsError, VaultError, WrongPasswordError
from .generator import PasswordGenerator, strength
from .models import Credential, master_password_problems
from .vault import Vault

MAX_UNLOCK_TRIES = 3


class VaultCLI:
    def __init__(
        self,
        vault_path: Path,
        input_fn: Callable[[str], str] = input,
        secret_fn: Callable[[str], str] = getpass.getpass,
        output_fn: Callable[[str], None] = print,
        backup: Optional[BackupManager] = None,
    ) -> None:
        self.vault_path = Path(vault_path).expanduser()
        self.input = input_fn
        self.secret = secret_fn
        self.print = output_fn
        self.backup = backup or BackupManager()

    # ---- helpers -------------------------------------------------------

    def _new_master(self, label: str = "master password") -> str:
        while True:
            pw = self.secret(f"New {label}: ")
            problems = master_password_problems(pw, self.secret(f"Repeat {label}: "))
            if not problems:
                score, text = strength(pw)
                if score < 2:
                    self.print(f"Warning: this {label} is {text}.")
                return pw
            for p in problems:
                self.print(f"  x {p}")

    def _open(self) -> Vault:
        vault = Vault.open(self.vault_path)
        for attempt in range(1, MAX_UNLOCK_TRIES + 1):
            try:
                vault.unlock(self.secret("Master password: "))
                return vault
            except WrongPasswordError:
                self.print(f"  x Wrong master password ({attempt}/{MAX_UNLOCK_TRIES})")
            except TooManyAttemptsError as exc:
                self.print(f"  x {exc}")
                break
        vault.close()
        raise VaultError("Could not unlock the vault")

    def _ask(self, prompt: str, current: Optional[str] = None) -> str:
        suffix = f" [{current}]" if current is not None else ""
        answer = self.input(f"{prompt}{suffix}: ").strip()
        return current if (current is not None and answer == "") else answer

    def _ask_password(self, current: Optional[str] = None) -> str:
        hint = " (Enter = keep current" if current is not None else " (Enter = generate one"
        while True:
            pw = self.secret(f"Password{hint}, 'g' = generate): ")
            if pw == "" and current is not None:
                return current
            if pw in ("", "g"):
                pw = PasswordGenerator().generate()
                self.print(f"  Generated password: {pw}")
                return pw
            score, text = strength(pw)
            if score < 2:
                self.print(f"  Warning: this password is {text}.")
            return pw

    def _print_entries(self, vault: Vault, query: str = "") -> None:
        entries = vault.list(query)
        if not entries:
            self.print("No entries." if not query else f"No entries match '{query}'.")
            return
        self.print(f"{'ID':>4}  {'Site':<30}  {'Username':<28}  Updated")
        self.print(f"{'-' * 4}  {'-' * 30}  {'-' * 28}  {'-' * 19}")
        for e in entries:
            self.print(f"{e.id:>4}  {e.site[:30]:<30}  {e.username[:28]:<28}  {e.updated_at.replace('T', ' ')}")
        self.print(f"{len(entries)} entr{'y' if len(entries) == 1 else 'ies'}")

    # ---- commands --------------------------------------------------------

    def cmd_init(self, args) -> int:
        if Vault.exists(self.vault_path):
            self.print(f"A vault already exists at {self.vault_path}")
            return 1
        self.print(f"Creating a new vault at {self.vault_path}")
        self.print("Choose a master password. It cannot be recovered if you forget it.")
        Vault.create(self.vault_path, self._new_master()).close()
        self.print("Vault created.")
        return 0

    def cmd_add(self, args) -> int:
        vault = self._open()
        try:
            while True:
                c = Credential(site=self._ask("Site"), username=self._ask("Username"), password=self._ask_password(),
                               notes=self._ask("Notes (optional)"))
                problems = c.problems()
                if not problems:
                    break
                for p in problems:
                    self.print(f"  x {p}")
            entry_id = vault.add(c)
            self.print(f"Saved '{c.site}' as entry {entry_id}.")
            return 0
        finally:
            vault.close()

    def cmd_list(self, args) -> int:
        vault = self._open()
        try:
            self._print_entries(vault, args.query or "")
            return 0
        finally:
            vault.close()

    def cmd_show(self, args) -> int:
        vault = self._open()
        try:
            c = vault.get(args.id)
            self.print(f"Site:     {c.site}")
            self.print(f"Username: {c.username}")
            self.print(f"Password: {c.password}")
            if c.notes:
                self.print(f"Notes:    {c.notes}")
            self.print(f"Updated:  {c.updated_at.replace('T', ' ')}")
            return 0
        finally:
            vault.close()

    def cmd_edit(self, args) -> int:
        vault = self._open()
        try:
            current = vault.get(args.id)
            self.print("Press Enter to keep the current value.")
            while True:
                c = Credential(site=self._ask("Site", current.site), username=self._ask("Username", current.username),
                               password=self._ask_password(current.password),
                               notes=self._ask("Notes", current.notes))
                problems = c.problems()
                if not problems:
                    break
                for p in problems:
                    self.print(f"  x {p}")
            vault.update(args.id, c)
            self.print(f"Entry {args.id} updated.")
            return 0
        finally:
            vault.close()

    def cmd_delete(self, args) -> int:
        vault = self._open()
        try:
            c = vault.get(args.id)
            if self.input(f"Delete '{c.site}' ({c.username})? [y/N] ").strip().lower() not in ("y", "yes"):
                self.print("Not deleted.")
                return 0
            vault.delete(args.id)
            self.print("Deleted.")
            return 0
        finally:
            vault.close()

    def cmd_generate(self, args) -> int:
        gen = PasswordGenerator(length=args.length, symbols=not args.no_symbols, avoid_ambiguous=args.no_ambiguous)
        for _ in range(args.count):
            self.print(gen.generate())
        self.print(f"(~{gen.entropy_bits():.0f} bits of entropy each)")
        return 0

    def cmd_export(self, args) -> int:
        vault = self._open()
        try:
            self.print("Choose a password for the backup (it can be the same as the master password).")
            n = self.backup.export(vault, Path(args.file), self._new_master("backup password"))
            self.print(f"Exported {n} entr{'y' if n == 1 else 'ies'} to {args.file} (encrypted).")
            return 0
        finally:
            vault.close()

    def cmd_import(self, args) -> int:
        vault = self._open()
        try:
            r = self.backup.import_into(vault, Path(args.file), self.secret("Backup password: "), args.overwrite)
            self.print(f"Imported: {r.added} added, {r.updated} replaced, {r.skipped} already existed"
                       + (f", {r.invalid} invalid" if r.invalid else "") + ".")
            return 0
        finally:
            vault.close()

    def cmd_passwd(self, args) -> int:
        vault = self._open()
        try:
            current = self.secret("Current master password (again, to confirm): ")
            vault.change_master_password(current, self._new_master())
            self.print("Master password changed.")
            return 0
        finally:
            vault.close()

    # ---- entry point ---------------------------------------------------

    def run(self, args: argparse.Namespace) -> int:
        handler = getattr(self, f"cmd_{args.command}")
        try:
            return handler(args)
        except (VaultError, ValueError) as exc:
            self.print(f"Error: {exc}")
            return 1
        except (KeyboardInterrupt, EOFError):
            self.print("\nCancelled.")
            return 130


def add_subcommands(parser: argparse.ArgumentParser) -> None:
    sub = parser.add_subparsers(dest="command", metavar="COMMAND")
    sub.add_parser("init", help="create a new vault")
    sub.add_parser("add", help="add an entry")
    p = sub.add_parser("list", help="list entries (optionally matching a search)")
    p.add_argument("query", nargs="?", help="text to search for in site and username")
    p = sub.add_parser("show", help="show an entry with its password")
    p.add_argument("id", type=int)
    p = sub.add_parser("edit", help="edit an entry")
    p.add_argument("id", type=int)
    p = sub.add_parser("delete", help="delete an entry")
    p.add_argument("id", type=int)
    p = sub.add_parser("generate", help="generate random passwords")
    p.add_argument("-n", "--length", type=int, default=20)
    p.add_argument("-c", "--count", type=int, default=1)
    p.add_argument("--no-symbols", action="store_true")
    p.add_argument("--no-ambiguous", action="store_true", help="avoid characters like l 1 I O 0")
    p = sub.add_parser("export", help="export an encrypted backup (.txt)")
    p.add_argument("file")
    p = sub.add_parser("import", help="import an encrypted backup")
    p.add_argument("file")
    p.add_argument("--overwrite", action="store_true", help="replace entries that already exist")
    sub.add_parser("passwd", help="change the master password")


def main_cli(vault_path: Path, argv: List[str]) -> int:
    parser = argparse.ArgumentParser(prog="main.py")
    add_subcommands(parser)
    args = parser.parse_args(argv)
    return VaultCLI(vault_path).run(args)
