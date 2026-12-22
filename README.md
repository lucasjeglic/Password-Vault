# Password Vault

A password manager that keeps logins (site, username, password, notes) in a
local SQLite database. Passwords and notes are encrypted with Fernet
(`cryptography` package), and the vault is opened with one master password.
It has a tkinter GUI and a command line, a password generator, and encrypted
`.txt` backups.

Written in object-oriented Python.

![Vault with search and a revealed password](docs/screenshots/4-search-and-reveal.png)

## Features

| Task | How it is done |
|---|---|
| Research: cryptography / Fernet and SQLite | Fernet (AES-128-CBC + HMAC-SHA256) from the `cryptography` package; keys derived from the master password with PBKDF2-HMAC-SHA256 (600 000 iterations); `sqlite3` from the standard library. See [Security design](#security-design). |
| Database schema: site, username, password, notes | Table `credentials (id, site, username, secret, created_at, updated_at)`; `secret` holds the encrypted password and notes. A `meta` table stores the salt and the encrypted data key. See [Database schema](#database-schema). |
| Add credentials, encrypt before storing | `Vault.add()` validates the entry, encrypts it, then inserts it. The database never sees a plain-text password. |
| Retrieve credentials (decrypt) | `Vault.get()` / `Vault.find()` decrypt one entry. `Vault.list()` returns only site and username, so listing and searching decrypt nothing. |
| Documented code | Every module, class and public method has a docstring; this README explains the design. |
| Edit and delete, validate inputs | `Vault.update()` / `Vault.delete()`. Required fields, maximum lengths, invalid characters and duplicates (same site + username, case-insensitive) are rejected with a clear message. |
| Master password | Needed to unlock the vault. It is never stored. After 3 wrong tries the next try is delayed (2 s, 4 s, 8 s … up to 30 s). It can be changed. |
| Password generator | `PasswordGenerator` uses `secrets` (cryptographically secure). Length 4–128, choice of character types, option to avoid look-alike characters. At least one character of each chosen type. Strength meter for every password field. |
| CLI and tkinter GUI: list, search, view decrypted passwords | GUI with a searchable list, a details panel with Show/Copy, add/edit/delete dialogs and auto-lock. The command line has the same functions (`list`, `show`, `add`, …). |
| Export to an encrypted `.txt` backup | A text file with a short header and one Fernet token. It has its own salt and password, so it can be restored into a new vault on another computer. Import skips or replaces existing entries. |
| Error handling, testing with mock data | Wrong passwords, locked vault, damaged or modified data, missing / read-only / non-vault files, damaged backups, Ctrl+C. 99 unit tests use mock data; `tools/make_mock_vault.py` builds a demo vault. |

## Requirements

- Python **3.9 or newer**
- `cryptography` (installed from `requirements.txt`)
- tkinter for the GUI (included with the python.org installers; with Homebrew: `brew install python-tk`).
  The command line works without it.

> **macOS:** Apple's own `/usr/bin/python3` ships an old Tk that does not work on
> current macOS. The program detects this and tells you to use Python from
> python.org or Homebrew. The command line works with any Python.

## Getting started

```bash
git clone https://github.com/lucasjeglic/Password-Vault.git
cd Password-Vault
python3 -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt

python main.py                     # open the GUI
```

On the first start you choose a master password and the vault is created.
By default the vault is stored in `~/.password_vault/vault.db`. Use another file with
`--vault FILE`, or set the `PASSWORD_VAULT_PATH` environment variable.

### Try it with mock data

```bash
python tools/make_mock_vault.py               # creates demo/demo_vault.db with 12 fake logins
python main.py --vault demo/demo_vault.db     # master password: demo-Master-2026!
```

All demo data is made up. The `demo/` folder is ignored by Git.

### GUI

| | |
|---|---|
| **Search** | Filters by site or username while you type. |
| **＋ Add / Edit / Delete** | Add or change an entry (double-click also edits; Delete/Backspace deletes after a confirmation). |
| **Generator** | Make a random password and copy it. In the add/edit dialog, **Generate…** puts it straight into the password field. |
| **Show / Copy** | Show the selected password, or copy the password or username. A copied password is **removed from the clipboard after 20 seconds**, unless you copied something else in the meantime. |
| **Vault ▾** | Export an encrypted backup, import a backup, change the master password. |
| **🔒 Lock** | Locks the vault: the key is removed from memory and the unlock screen is shown. The vault also **locks itself after 5 minutes without activity**, and closes any open dialogs. |

### Command line

Every command asks for the master password first. Passwords are typed hidden (`getpass`),
so they never appear on screen or in the shell history.

```text
python main.py init                 create a new vault
python main.py add                  add an entry (press Enter at the password prompt to generate one)
python main.py list [SEARCH]        list entries, optionally only those matching SEARCH
python main.py show ID              show an entry with its password
python main.py edit ID              edit an entry (Enter keeps the current value)
python main.py delete ID            delete an entry (asks for confirmation)
python main.py generate [-n 24] [-c 5] [--no-symbols] [--no-ambiguous]
python main.py export FILE.txt      export an encrypted backup
python main.py import FILE.txt [--overwrite]
python main.py passwd               change the master password
```

Example (mock data):

```text
$ python main.py --vault demo/demo_vault.db list mail
Master password:
  ID  Site                            Username                      Updated
----  ------------------------------  ----------------------------  -------------------
   6  amazon.de                       lucas.example@gmail.com       2026-12-22 21:50:46
   2  gmail.com                       lucas.example@gmail.com       2026-12-22 21:50:46
   8  linkedin.com                    lucas.example@gmail.com       2026-12-22 21:50:46
3 entries

$ python main.py generate -c 3
LLQ3O^!?2tcK4V_-Gv^g
=m#D_A([0kKVmv385TMB
xhumZip=LU%xylq4OZOv
(~129 bits of entropy each)
```

## Security design

```
master password ──PBKDF2-HMAC-SHA256 (600 000 rounds, random salt)──► key-encryption key
                                                                          │ decrypts
                                                                          ▼
                                  meta.wrapped_key ──────────────────► data key (random, 256 bit)
                                                                          │ encrypts / decrypts
                                                                          ▼
                                  credentials.secret = Fernet({site, username, password, notes})
```

- **Two keys.** A random data key encrypts the entries. The data key itself is stored
  encrypted with a key derived from the master password. Changing the master password only
  re-encrypts the data key, so it is instant and every entry stays readable.
- **The master password is never stored.** A wrong password is detected because the data key
  cannot be decrypted (Fernet checks an HMAC), so there is no password hash to attack.
- **Slow key derivation.** PBKDF2 with 600 000 iterations (the current OWASP recommendation)
  makes guessing passwords from a stolen file slow. A 16-byte random salt per vault means the
  same password gives a different key in every vault.
- **Fernet** = AES-128 in CBC mode + HMAC-SHA256 + a random IV per message. The same password saved
  twice gives two different tokens, and any change to a token is detected.
- **Protection against editing the file.** The site and username are encrypted together with the
  password and compared when decrypting. Swapping encrypted values between rows, or changing
  a site name in the database file, is reported as modified instead of showing a wrong password.
- **Only what is needed is decrypted.** The list and search use site and username (stored in plain text so
  they can be searched). A password is only decrypted when an entry is opened.
- **File safety.** The vault and backups are created with permissions `0600` (owner only). SQLite
  `secure_delete` overwrites deleted data. Backups are written to a temporary file first, so a
  failed export never leaves a half-written file.
- **Brute-force delay.** After 3 wrong master passwords, each further try is delayed
  (2 s, doubling, max 30 s).
- **In the GUI**, copied passwords are cleared from the clipboard after 20 s, and the vault
  locks after 5 minutes of inactivity.

**Limits.** Site and username are not encrypted (needed for search). Python cannot reliably
wipe strings from memory, so the key stays in memory while the vault is unlocked; locking
drops it. Someone with control of the computer while the vault is open (e.g. a keylogger)
is outside what any password manager can protect against.

## Database schema

```sql
CREATE TABLE meta (                      -- one row per setting
    key   TEXT PRIMARY KEY,              -- format, kdf, iterations, salt, wrapped_key, created_at
    value TEXT NOT NULL
);

CREATE TABLE credentials (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    site       TEXT NOT NULL,
    username   TEXT NOT NULL,
    secret     TEXT NOT NULL,            -- Fernet token: {site, username, password, notes}
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE UNIQUE INDEX credentials_site_user ON credentials (site COLLATE NOCASE, username COLLATE NOCASE);
```

What is actually in the file (mock data):

```text
id | site        | username                | secret
 1 | github.com  | lucas.dev               | gAAAAABrKvC2HX8teJTM6n_TpYLzSn9DXCxDeOMt…
 2 | gmail.com   | lucas.example@gmail.com | gAAAAABrKvC2ToPOPZTqHr_2-MdRyyFAsqiri8YZ…
```

## Backup file format

```text
PASSWORD-VAULT-BACKUP v1
kdf: pbkdf2-sha256
iterations: 600000
salt: lf3bfs2j5HpiZvIusczRMw==
created: 2026-12-22T21:51:15
entries: 12

gAAAAABrKvDTu2o_MGS0SZVJSJgeom2YLWjXl7ho_VQ6FjVx1_cfG2cRZXK0qv9kY7TwEo34kyn7…
```

It is plain text, so it can be stored anywhere or sent by e-mail, but everything below the header
(all sites, usernames, passwords and notes) is one encrypted token. The backup password can
be different from the master password. To restore, create a new vault and use **Vault ▾ → Import
backup…** or `python main.py import FILE.txt`.

## Error handling

| Situation | What happens |
|---|---|
| Wrong master password | "Wrong master password"; after 3 tries an increasing delay with a countdown. |
| Vault locked (e.g. auto-lock) | Every operation refuses with `VaultLockedError`; the GUI shows the unlock screen. |
| Invalid input | All problems are listed at once (e.g. "Site is required", "Password is too long (max 256 characters)"). |
| Duplicate site + username | "An entry with this site and username already exists" (case-insensitive). |
| Entry modified or damaged in the file | "Entry 3 was modified outside the program" / "cannot be decrypted"; all other entries still work. |
| File is not a vault / damaged database | "… is not a password vault" / "Database error: …". |
| Vault file read-only or in use | Reading works; saving shows "Could not save (…). Is the file read-only or in use?". |
| Wrong backup password or modified backup | "Wrong backup password, or the file was modified". |
| Not a backup / damaged backup header | Clear message, nothing is imported. |
| Invalid entries inside a backup | Skipped and counted ("1 invalid"); the rest is imported. |
| Ctrl+C / Ctrl+D on the command line | "Cancelled.", nothing half-saved (every change is one transaction). |
| No tkinter / unsupported Tk | Message explaining how to install it; the command line still works. |

## Screenshots

| | |
|---|---|
| **Create a vault** (strength meter)<br>![](docs/screenshots/1-create-vault.png) | **Unlock** (delay after wrong passwords)<br>![](docs/screenshots/2-unlock-lockout.png) |
| **Vault** (password hidden)<br>![](docs/screenshots/3-vault-list.png) | **Search and show password**<br>![](docs/screenshots/4-search-and-reveal.png) |
| **Add entry** (generated password)<br>![](docs/screenshots/5-add-entry.png) | **Input validation**<br>![](docs/screenshots/6-validation.png) |
| **Password generator**<br>![](docs/screenshots/7-generator.png) | **Export encrypted backup**<br>![](docs/screenshots/8-export-password.png) |

## Testing

```bash
python -m unittest -v
```

99 tests in `tests/`, all using mock data and temporary files (your real vault is never touched).
They use 1 000 PBKDF2 iterations instead of 600 000 so they run in about a second.

| File | What it tests |
|---|---|
| `test_crypto_models.py` | Encryption round-trip, wrong key, modified token, key derivation, input validation, master password rules, generator (length, character types, uniqueness, look-alikes), strength meter |
| `test_vault.py` | Create/open, nothing stored in plain text, tampered and swapped rows, lock/unlock, brute-force delay, change master password, add/get/find/search/update/delete, duplicates, Unicode, SQL wildcards in search, read-only file |
| `test_backup.py` | Export is encrypted and private, wrong backup password, modified file, damaged header, restore into a new vault, skip/overwrite existing entries, empty vault |
| `test_cli.py` | Every command with scripted input: init, unlock tries, list/search, show, add (validation retry, generated password), edit, delete confirmation, generate, export/import, passwd, Ctrl+C/Ctrl+D, passwords only read with `getpass` |
| `test_gui.py` | Create screen, unlock, lockout, list/search/show, add/edit/delete, dialog validation, generator, clipboard clearing, lock and auto-lock. The clipboard is replaced by a fake, so tests never touch the real one. Skipped if no display is available. |

## Project structure

```
Password-Vault/
├── main.py                  entry point: GUI, or command line if a command is given
├── requirements.txt
├── vault/
│   ├── crypto.py            CryptoBox: Fernet + PBKDF2 key derivation
│   ├── database.py          VaultDatabase: SQLite schema and queries (no crypto)
│   ├── vault.py             Vault: master password, locking, encrypt/decrypt, CRUD
│   ├── models.py            Credential, EntrySummary, input validation
│   ├── generator.py         PasswordGenerator and strength meter
│   ├── backup.py            BackupManager: encrypted .txt export / import
│   ├── errors.py            exception classes
│   ├── cli.py               VaultCLI: command line
│   └── gui.py               VaultApp and dialogs: tkinter GUI
├── tests/                   unit tests (unittest)
├── tools/
│   ├── make_mock_vault.py   demo vault with fake data
│   └── build_pdf.py         builds the PDF report from this README
└── docs/screenshots/
```

### Design

- **Layers.** `VaultDatabase` only stores and queries rows. `CryptoBox` only encrypts. `Vault` combines
  them and is the only class the interfaces use. The GUI and the CLI contain no crypto or SQL.
- **Errors** are exception classes (`WrongPasswordError`, `ValidationError`, `VaultCorruptError`, …)
  that all inherit from `VaultError`. The interfaces catch `VaultError` and show its message.
- **Testable.** The CLI takes its input, password and output functions as parameters, and `Vault` takes
  a clock, so tests can script input and skip the brute-force delay without waiting.
- **Transactions.** Every change is one SQLite transaction: it is saved completely or not at all.
