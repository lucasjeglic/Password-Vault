"""Password Vault - entry point.

    python main.py                  open the GUI
    python main.py list             command line (see: python main.py --help)
    python main.py --vault FILE ... use another vault file
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path


def default_vault_path() -> Path:
    env = os.environ.get("PASSWORD_VAULT_PATH")
    return Path(env).expanduser() if env else Path.home() / ".password_vault" / "vault.db"


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    try:
        from vault.cli import add_subcommands, VaultCLI
    except ImportError as exc:  # most likely: cryptography is not installed
        print(f"{exc}\nInstall the requirements first:  pip install -r requirements.txt", file=sys.stderr)
        return 1

    parser = argparse.ArgumentParser(prog="main.py", description="Encrypted password manager (SQLite + Fernet).")
    parser.add_argument("--vault", type=Path, default=default_vault_path(),
                        help=f"vault file (default: {default_vault_path()})")
    add_subcommands(parser)
    args = parser.parse_args(argv)

    if args.command:
        return VaultCLI(args.vault).run(args)

    try:
        from vault.gui import launch, tk_problem
        problem = tk_problem()
    except ImportError as exc:
        problem = f"The GUI needs tkinter ({exc})."
    if problem:
        print(f"{problem}\nThe command line works without it, e.g.:  python main.py list", file=sys.stderr)
        return 1
    launch(args.vault)
    return 0


if __name__ == "__main__":
    sys.exit(main())
