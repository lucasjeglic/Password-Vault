"""Create a vault filled with fake credentials, for testing and demos.

Usage:
    python tools/make_mock_vault.py                      -> demo/demo_vault.db
    python tools/make_mock_vault.py --out my.db --count 50

The master password of the demo vault is printed at the end. All data is made
up (example.com style domains); never put real passwords in a demo vault.
"""

from __future__ import annotations

import argparse
import random
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from vault import Credential, PasswordGenerator, Vault  # noqa: E402

DEMO_MASTER = "demo-Master-2026!"

MOCK = [
    ("github.com", "lucas.dev", "Work account, 2FA with the phone app"),
    ("gmail.com", "lucas.example@gmail.com", "Recovery e-mail: backup.example@outlook.com"),
    ("netflix.com", "family@example.com", ""),
    ("bank.example.com", "LH-204817", "PIN is not stored here"),
    ("eutech-intranet.example", "lhoffman", "VPN uses the same login"),
    ("amazon.de", "lucas.example@gmail.com", ""),
    ("spotify.com", "lucas_music", "Family plan"),
    ("linkedin.com", "lucas.example@gmail.com", ""),
    ("router.local", "admin", "Wi-Fi: HomeNet-5G"),
    ("stackoverflow.com", "lucas.dev", ""),
    ("university.example.edu", "s1234567", "Student portal and Moodle"),
    ("steam.example", "lucas_gamer", "Steam Guard on"),
]

EXTRA_SITES = ["shop", "mail", "cloud", "forum", "news", "travel", "games", "photos", "notes", "fitness"]


def build(path: Path, count: int, master: str, seed: int) -> int:
    rng = random.Random(seed)
    if path.exists():
        path.unlink()
    path.parent.mkdir(parents=True, exist_ok=True)
    vault = Vault.create(path, master)
    gen = PasswordGenerator()
    try:
        rows = list(MOCK)
        i = 1
        while len(rows) < count:
            rows.append((f"{rng.choice(EXTRA_SITES)}{i}.example.com", f"user{rng.randint(100, 999)}", ""))
            i += 1
        for site, username, notes in rows[:count]:
            gen.length = rng.choice([16, 20, 24])
            vault.add(Credential(site=site, username=username, password=gen.generate(), notes=notes))
        return vault.count()
    finally:
        vault.close()


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", type=Path, default=ROOT / "demo" / "demo_vault.db")
    ap.add_argument("--count", type=int, default=len(MOCK))
    ap.add_argument("--master", default=DEMO_MASTER)
    ap.add_argument("--seed", type=int, default=7)
    args = ap.parse_args()
    n = build(args.out, args.count, args.master, args.seed)
    print(f"Created {args.out} with {n} fake entries.")
    print(f"Master password: {args.master}")
    print(f"Open it with:    python main.py --vault {args.out}")


if __name__ == "__main__":
    main()
