"""tkinter GUI."""

from __future__ import annotations

import sys
import tkinter as tk
from datetime import date
from pathlib import Path
from tkinter import filedialog, messagebox, ttk
from typing import Callable, Optional

from .backup import BackupManager
from .errors import TooManyAttemptsError, VaultError, WrongPasswordError
from .generator import PasswordGenerator, strength
from .models import Credential, master_password_problems
from .vault import Vault

AUTO_LOCK_MS = 5 * 60 * 1000      # lock after 5 minutes without activity
CLIPBOARD_CLEAR_MS = 20 * 1000    # clear a copied password after 20 seconds
MASK = "•"
# readable on both light and dark backgrounds
STRENGTH_COLOURS = ["#e53935", "#f57c00", "#e0a800", "#43a047", "#2e9e44"]


def display_path(path: Path) -> str:
    """Path for display: the home folder is shown as ~."""
    try:
        return "~/" + str(Path(path).relative_to(Path.home()))
    except ValueError:
        return str(path)


def strength_text(password: str):
    score, label = strength(password)
    return (f"Strength: {label}" if password else ""), STRENGTH_COLOURS[score]


class Dialog(tk.Toplevel):
    """Base class for modal dialogs. ``result`` is set when the user confirms."""

    def __init__(self, parent: tk.Misc, title: str) -> None:
        super().__init__(parent)
        self.title(title)
        self.transient(parent.winfo_toplevel())
        self.resizable(False, False)
        self.result = None
        self.body = ttk.Frame(self, padding=14)
        self.body.pack(fill="both", expand=True)
        self.error_var = tk.StringVar()
        self.bind("<Escape>", lambda _e: self.destroy())

    def add_error_label(self, row: int, columnspan: int = 3) -> None:
        ttk.Label(self.body, textvariable=self.error_var, foreground="#c62828", wraplength=380,
                  justify="left").grid(row=row, column=0, columnspan=columnspan, sticky="w", pady=(6, 0))

    def add_buttons(self, row: int, ok_text: str, columnspan: int = 3) -> None:
        bar = ttk.Frame(self.body)
        bar.grid(row=row, column=0, columnspan=columnspan, sticky="e", pady=(12, 0))
        ttk.Button(bar, text="Cancel", command=self.destroy).pack(side="right")
        ttk.Button(bar, text=ok_text, command=self.on_ok).pack(side="right", padx=(0, 6))
        self.bind("<Return>", lambda _e: self.on_ok())

    def on_ok(self) -> None:  # overridden
        self.destroy()

    def show(self):
        self.update_idletasks()
        parent = self.master.winfo_toplevel()
        x = parent.winfo_rootx() + (parent.winfo_width() - self.winfo_width()) // 2
        y = parent.winfo_rooty() + 80
        self.geometry(f"+{max(x, 0)}+{max(y, 0)}")
        self.grab_set()
        self.wait_window()
        return self.result


class PasswordField(ttk.Frame):
    """Password entry with a Show/Hide toggle and an optional strength label."""

    def __init__(self, parent: tk.Misc, width: int = 32, show_strength: bool = False) -> None:
        super().__init__(parent)
        self.var = tk.StringVar()
        self.entry = ttk.Entry(self, textvariable=self.var, show=MASK, width=width)
        self.entry.pack(side="left", fill="x", expand=True)
        self.toggle = ttk.Button(self, text="Show", width=6, command=self._toggle)
        self.toggle.pack(side="left", padx=(4, 0))
        self.strength_label: Optional[ttk.Label] = None
        if show_strength:
            self.strength_label = ttk.Label(parent)
            self.var.trace_add("write", lambda *_: self._update_strength())

    def _toggle(self) -> None:
        hidden = self.entry.cget("show") == MASK
        self.entry.configure(show="" if hidden else MASK)
        self.toggle.configure(text="Hide" if hidden else "Show")

    def _update_strength(self) -> None:
        text, colour = strength_text(self.var.get())
        self.strength_label.configure(text=text, foreground=colour)

    def get(self) -> str:
        return self.var.get()

    def set(self, value: str) -> None:
        self.var.set(value)


class GeneratorDialog(Dialog):
    """Random password generator. With ``use_callback``, a "Use this password" button is shown."""

    def __init__(self, parent: tk.Misc, copy: Callable[[str], None],
                 use_callback: Optional[Callable[[str], None]] = None) -> None:
        super().__init__(parent, "Password generator")
        self.copy = copy
        self.use_callback = use_callback
        self.length = tk.IntVar(value=20)
        self.flags = {name: tk.BooleanVar(value=True) for name in ("lowercase", "uppercase", "digits", "symbols")}
        self.avoid = tk.BooleanVar(value=False)
        self.output = tk.StringVar()
        b = self.body

        ttk.Label(b, text="Length").grid(row=0, column=0, sticky="w")
        ttk.Scale(b, from_=8, to=64, variable=self.length, command=lambda _v: self._on_length()).grid(
            row=0, column=1, sticky="ew", padx=6)
        self.length_label = ttk.Label(b, width=3)
        self.length_label.grid(row=0, column=2, sticky="w")
        labels = {"lowercase": "a-z", "uppercase": "A-Z", "digits": "0-9", "symbols": "!@#$…"}
        boxes = ttk.Frame(b)
        boxes.grid(row=1, column=0, columnspan=3, sticky="w", pady=(8, 0))
        for name, var in self.flags.items():
            ttk.Checkbutton(boxes, text=labels[name], variable=var, command=self.regenerate).pack(side="left", padx=(0, 10))
        ttk.Checkbutton(b, text="Avoid look-alike characters (l 1 I O 0)", variable=self.avoid,
                        command=self.regenerate).grid(row=2, column=0, columnspan=3, sticky="w", pady=(4, 0))
        out = ttk.Entry(b, textvariable=self.output, width=46, font=("Menlo", 13), state="readonly")
        out.grid(row=3, column=0, columnspan=3, sticky="ew", pady=(12, 0))
        self.info = ttk.Label(b)
        self.info.grid(row=4, column=0, columnspan=3, sticky="w", pady=(4, 0))
        self.add_error_label(5)

        bar = ttk.Frame(b)
        bar.grid(row=6, column=0, columnspan=3, sticky="e", pady=(12, 0))
        ttk.Button(bar, text="Close", command=self.destroy).pack(side="right")
        if use_callback:
            ttk.Button(bar, text="Use this password", command=self.on_ok).pack(side="right", padx=(0, 6))
        ttk.Button(bar, text="Copy", command=lambda: self.copy(self.output.get())).pack(side="right", padx=(0, 6))
        ttk.Button(bar, text="↻ New", command=self.regenerate).pack(side="right", padx=(0, 6))
        b.columnconfigure(1, weight=1)
        self.regenerate()

    def _on_length(self) -> None:
        self.length.set(int(float(self.length.get())))
        self.regenerate()

    def regenerate(self) -> None:
        gen = PasswordGenerator(length=self.length.get(), avoid_ambiguous=self.avoid.get(),
                                **{k: v.get() for k, v in self.flags.items()})
        self.length_label.configure(text=str(self.length.get()))
        try:
            pw = gen.generate()
        except ValueError as exc:
            self.error_var.set(str(exc))
            return
        self.error_var.set("")
        self.output.set(pw)
        text, colour = strength_text(pw)
        self.info.configure(text=f"{text}  (~{gen.entropy_bits():.0f} bits)", foreground=colour)

    def on_ok(self) -> None:
        if self.use_callback and self.output.get():
            self.use_callback(self.output.get())
        self.destroy()


class EntryDialog(Dialog):
    """Add or edit a credential."""

    def __init__(self, parent: tk.Misc, copy: Callable[[str], None], current: Optional[Credential] = None) -> None:
        super().__init__(parent, "Edit entry" if current else "Add entry")
        self.copy = copy
        b = self.body
        self.site = tk.StringVar(value=current.site if current else "")
        self.username = tk.StringVar(value=current.username if current else "")

        ttk.Label(b, text="Site").grid(row=0, column=0, sticky="w", pady=3)
        site_entry = ttk.Entry(b, textvariable=self.site, width=40)
        site_entry.grid(row=0, column=1, columnspan=2, sticky="ew", pady=3)
        ttk.Label(b, text="Username").grid(row=1, column=0, sticky="w", pady=3)
        ttk.Entry(b, textvariable=self.username, width=40).grid(row=1, column=1, columnspan=2, sticky="ew", pady=3)
        ttk.Label(b, text="Password").grid(row=2, column=0, sticky="w", pady=3)
        self.password = PasswordField(b, width=28, show_strength=True)
        self.password.grid(row=2, column=1, sticky="ew", pady=3)
        ttk.Button(b, text="Generate…", command=self.generate).grid(row=2, column=2, padx=(4, 0))
        self.password.strength_label.grid(row=3, column=1, columnspan=2, sticky="w")
        ttk.Label(b, text="Notes").grid(row=4, column=0, sticky="nw", pady=3)
        self.notes = tk.Text(b, width=40, height=4, wrap="word", font="TkDefaultFont")
        self.notes.grid(row=4, column=1, columnspan=2, sticky="ew", pady=3)
        if current:
            self.password.set(current.password)
            self.notes.insert("1.0", current.notes)
        self.add_error_label(5)
        self.add_buttons(6, "Save")
        self.unbind("<Return>")  # Return is needed for new lines in the notes
        b.columnconfigure(1, weight=1)
        site_entry.focus_set()

    def generate(self) -> None:
        GeneratorDialog(self, self.copy, use_callback=self.password.set).show()

    def on_ok(self) -> None:
        c = Credential(site=self.site.get(), username=self.username.get(), password=self.password.get(),
                       notes=self.notes.get("1.0", "end-1c"))
        problems = c.problems()
        if problems:
            self.error_var.set("\n".join(problems))
            return
        self.result = c
        self.destroy()


class NewPasswordDialog(Dialog):
    """Ask for a new password twice (backup password, new master password)."""

    def __init__(self, parent: tk.Misc, title: str, label: str, intro: str, ask_current: bool = False) -> None:
        super().__init__(parent, title)
        b = self.body
        ttk.Label(b, text=intro, wraplength=380, justify="left").grid(row=0, column=0, columnspan=2, sticky="w",
                                                                      pady=(0, 8))
        row = 1
        self.current: Optional[PasswordField] = None
        if ask_current:
            ttk.Label(b, text="Current master password").grid(row=row, column=0, sticky="w", pady=3)
            self.current = PasswordField(b)
            self.current.grid(row=row, column=1, sticky="ew", pady=3)
            row += 1
        ttk.Label(b, text=label).grid(row=row, column=0, sticky="w", pady=3)
        self.new = PasswordField(b, show_strength=True)
        self.new.grid(row=row, column=1, sticky="ew", pady=3)
        self.new.strength_label.grid(row=row + 1, column=1, sticky="w")
        ttk.Label(b, text="Repeat").grid(row=row + 2, column=0, sticky="w", pady=3)
        self.repeat = PasswordField(b)
        self.repeat.grid(row=row + 2, column=1, sticky="ew", pady=3)
        self.add_error_label(row + 3, 2)
        self.add_buttons(row + 4, "OK", 2)
        (self.current or self.new).entry.focus_set()

    def on_ok(self) -> None:
        problems = master_password_problems(self.new.get(), self.repeat.get())
        if problems:
            self.error_var.set("\n".join(problems))
            return
        self.result = (self.current.get() if self.current else None, self.new.get())
        self.destroy()


class AskPasswordDialog(Dialog):
    def __init__(self, parent: tk.Misc, title: str, prompt: str, extra_check: Optional[str] = None) -> None:
        super().__init__(parent, title)
        ttk.Label(self.body, text=prompt).grid(row=0, column=0, sticky="w")
        self.field = PasswordField(self.body)
        self.field.grid(row=1, column=0, sticky="ew", pady=(4, 0))
        self.check = tk.BooleanVar(value=False)
        if extra_check:
            ttk.Checkbutton(self.body, text=extra_check, variable=self.check).grid(row=2, column=0, sticky="w",
                                                                                 pady=(8, 0))
        self.add_error_label(3, 1)
        self.add_buttons(4, "OK", 1)
        self.field.entry.focus_set()

    def on_ok(self) -> None:
        if not self.field.get():
            self.error_var.set("Please enter the password")
            return
        self.result = (self.field.get(), self.check.get())
        self.destroy()


class VaultApp:
    """Main window. Shows the create/unlock screen or the vault, depending on state."""

    def __init__(self, root: tk.Tk, vault_path: Path, backup: Optional[BackupManager] = None,
                 auto_lock_ms: int = AUTO_LOCK_MS) -> None:
        self.root = root
        self.vault_path = Path(vault_path).expanduser()
        self.backup = backup or BackupManager()
        self.auto_lock_ms = auto_lock_ms
        self.vault: Optional[Vault] = None
        self.screen: Optional[ttk.Frame] = None
        self._lock_job: Optional[str] = None
        self._clip_job: Optional[str] = None
        self._clip_value: Optional[str] = None
        self._countdown_job: Optional[str] = None
        self.selected: Optional[Credential] = None

        root.title("Password Vault")
        root.geometry("900x560")
        root.minsize(720, 440)
        root.protocol("WM_DELETE_WINDOW", self.on_close)
        for seq in ("<Any-KeyPress>", "<Any-ButtonPress>", "<Motion>"):
            root.bind_all(seq, lambda _e: self._reset_lock_timer(), add="+")

        self.status = tk.StringVar()
        ttk.Label(root, textvariable=self.status, anchor="w", padding=(10, 4)).pack(side="bottom", fill="x")
        self.show_start_screen()

    # ---- screens ---------------------------------------------------------

    def _swap(self, frame: ttk.Frame) -> None:
        if self.screen is not None:
            self.screen.destroy()
        self.screen = frame
        frame.pack(fill="both", expand=True)

    def show_start_screen(self) -> None:
        if Vault.exists(self.vault_path):
            self._build_unlock()
        else:
            self._build_create()

    def _centered(self) -> ttk.Frame:
        outer = ttk.Frame(self.root)
        inner = ttk.Frame(outer, padding=24)
        inner.place(relx=0.5, rely=0.42, anchor="center")
        self._swap(outer)
        return inner

    def _build_create(self) -> None:
        f = self._centered()
        ttk.Label(f, text="🔐  Create your password vault", font=("Helvetica", 20, "bold")).grid(
            row=0, column=0, columnspan=2, pady=(0, 6))
        ttk.Label(f, text="Choose a master password. It encrypts everything in the vault and\n"
                          "cannot be recovered if you forget it.", justify="center").grid(row=1, column=0,
                                                                                           columnspan=2, pady=(0, 14))
        ttk.Label(f, text="Master password").grid(row=2, column=0, sticky="w", pady=3)
        pw = PasswordField(f, width=30, show_strength=True)
        pw.grid(row=2, column=1, sticky="ew", pady=3)
        pw.strength_label.grid(row=3, column=1, sticky="w")
        ttk.Label(f, text="Repeat").grid(row=4, column=0, sticky="w", pady=3)
        repeat = PasswordField(f, width=30)
        repeat.grid(row=4, column=1, sticky="ew", pady=3)
        error = ttk.Label(f, foreground="#c62828", justify="left")
        error.grid(row=5, column=0, columnspan=2, sticky="w", pady=(6, 0))

        def create() -> None:
            problems = master_password_problems(pw.get(), repeat.get())
            if problems:
                error.configure(text="\n".join(problems))
                return
            try:
                self.vault = Vault.create(self.vault_path, pw.get())
            except VaultError as exc:
                error.configure(text=str(exc))
                return
            self.status.set(f"Vault created: {self.vault_path}")
            self._build_main()

        ttk.Button(f, text="Create vault", command=create).grid(row=6, column=0, columnspan=2, pady=(12, 0))
        ttk.Label(f, text=display_path(self.vault_path), foreground="#888").grid(row=7, column=0, columnspan=2, pady=(18, 0))
        pw.entry.bind("<Return>", lambda _e: create())
        repeat.entry.bind("<Return>", lambda _e: create())
        pw.entry.focus_set()

    def _build_unlock(self) -> None:
        f = self._centered()
        ttk.Label(f, text="🔒  Password Vault", font=("Helvetica", 20, "bold")).grid(row=0, column=0, columnspan=2,
                                                                                    pady=(0, 14))
        ttk.Label(f, text="Master password").grid(row=1, column=0, sticky="w", padx=(0, 8))
        pw = PasswordField(f, width=28)
        pw.grid(row=1, column=1, sticky="ew")
        error = ttk.Label(f, foreground="#c62828")
        error.grid(row=2, column=0, columnspan=2, pady=(8, 0))
        button = ttk.Button(f, text="Unlock")
        button.grid(row=3, column=0, columnspan=2, pady=(10, 0))
        ttk.Label(f, text=display_path(self.vault_path), foreground="#888").grid(row=4, column=0, columnspan=2, pady=(18, 0))

        def countdown(seconds: int) -> None:
            if not button.winfo_exists():
                return
            if seconds <= 0:
                button.state(["!disabled"])
                error.configure(text="")
                return
            button.state(["disabled"])
            error.configure(text=f"Too many wrong attempts. Wait {seconds} s.")
            self._countdown_job = self.root.after(1000, countdown, seconds - 1)

        def unlock() -> None:
            if button.instate(["disabled"]):
                return
            try:
                if self.vault is None:
                    self.vault = Vault.open(self.vault_path)
                self.vault.unlock(pw.get())
            except WrongPasswordError:
                pw.set("")
                error.configure(text="Wrong master password")
                return
            except TooManyAttemptsError as exc:
                countdown(int(exc.wait_seconds + 0.999))
                return
            except VaultError as exc:
                self.vault = None
                error.configure(text=str(exc))
                return
            self.status.set(f"Unlocked: {self.vault.count()} entries")
            self._build_main()

        button.configure(command=unlock)
        pw.entry.bind("<Return>", lambda _e: unlock())
        pw.entry.focus_set()

    def _build_main(self) -> None:
        frame = ttk.Frame(self.root, padding=(10, 10, 10, 0))
        self._swap(frame)

        bar = ttk.Frame(frame)
        bar.pack(fill="x")
        ttk.Label(bar, text="Search").pack(side="left")
        self.search_var = tk.StringVar()
        search = ttk.Entry(bar, textvariable=self.search_var, width=24)
        search.pack(side="left", padx=(6, 12))
        self.search_var.trace_add("write", lambda *_: self.refresh())
        ttk.Button(bar, text="＋ Add", command=self.add_entry).pack(side="left")
        self.edit_btn = ttk.Button(bar, text="Edit", command=self.edit_entry)
        self.edit_btn.pack(side="left", padx=(4, 0))
        self.delete_btn = ttk.Button(bar, text="Delete", command=self.delete_entry)
        self.delete_btn.pack(side="left", padx=(4, 0))
        ttk.Button(bar, text="Generator", command=self.open_generator).pack(side="left", padx=(12, 0))
        ttk.Button(bar, text="🔒 Lock", command=self.lock).pack(side="right")
        menu = tk.Menu(bar, tearoff=False)
        menu.add_command(label="Export encrypted backup…", command=self.export_backup)
        menu.add_command(label="Import backup…", command=self.import_backup)
        menu.add_separator()
        menu.add_command(label="Change master password…", command=self.change_master)
        menu_btn = ttk.Button(bar, text="Vault ▾")
        menu_btn.configure(command=lambda: menu.tk_popup(menu_btn.winfo_rootx(),
                                                         menu_btn.winfo_rooty() + menu_btn.winfo_height()))
        menu_btn.pack(side="right", padx=(0, 6))

        panes = ttk.PanedWindow(frame, orient="horizontal")
        panes.pack(fill="both", expand=True, pady=(10, 0))

        left = ttk.Frame(panes)
        self.tree = ttk.Treeview(left, columns=("site", "username", "updated"), show="headings", selectmode="browse")
        for col, text, width in (("site", "Site", 200), ("username", "Username", 180), ("updated", "Updated", 130)):
            self.tree.heading(col, text=text)
            self.tree.column(col, width=width, anchor="w")
        scroll = ttk.Scrollbar(left, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=scroll.set)
        self.tree.pack(side="left", fill="both", expand=True)
        scroll.pack(side="left", fill="y")
        self.tree.bind("<<TreeviewSelect>>", lambda _e: self.show_selected())
        self.tree.bind("<Double-1>", lambda _e: self.edit_entry())
        self.tree.bind("<Delete>", lambda _e: self.delete_entry())
        self.tree.bind("<BackSpace>", lambda _e: self.delete_entry())
        panes.add(left, weight=3)

        right = ttk.LabelFrame(panes, text="Details", padding=12)
        panes.add(right, weight=2)
        self.detail = {k: tk.StringVar() for k in ("site", "username", "password", "updated")}
        self.password_shown = False
        rows = (("Site", "site"), ("Username", "username"), ("Password", "password"), ("Updated", "updated"))
        values = []
        for r, (label, key) in enumerate(rows):
            header = ttk.Frame(right)
            header.grid(row=r * 2, column=0, sticky="ew", pady=(8 if r else 0, 0))
            ttk.Label(header, text=label, foreground="#888").pack(side="left")
            if key == "username":
                ttk.Button(header, text="Copy", width=5, command=self.copy_username).pack(side="right")
            elif key == "password":
                ttk.Button(header, text="Copy", width=5, command=self.copy_password).pack(side="right")
                self.show_btn = ttk.Button(header, text="Show", width=5, command=self.toggle_password)
                self.show_btn.pack(side="right", padx=(0, 4))
            font = ("Menlo", 13) if key == "password" else None
            value = ttk.Label(right, textvariable=self.detail[key], font=font)
            value.grid(row=r * 2 + 1, column=0, sticky="w")
            values.append(value)
        # wrap long values (e.g. a 64-character password) to the panel width
        right.bind("<Configure>", lambda e: [v.configure(wraplength=max(e.width - 30, 100)) for v in values])
        ttk.Label(right, text="Notes", foreground="#888").grid(row=8, column=0, sticky="w", pady=(6, 0))
        self.notes_view = tk.Text(right, height=6, width=32, wrap="word", relief="flat", font="TkDefaultFont")
        self.notes_view.grid(row=9, column=0, sticky="nsew")
        self.notes_view.configure(state="disabled")
        right.columnconfigure(0, weight=1)
        right.rowconfigure(9, weight=1)

        self.refresh()
        self._reset_lock_timer()
        search.focus_set()

    # ---- list and details --------------------------------------------------

    def refresh(self, select_id: Optional[int] = None) -> None:
        if self.vault is None or not self.vault.is_unlocked:
            return
        query = self.search_var.get()
        try:
            entries = self.vault.list(query)
        except VaultError as exc:
            messagebox.showerror("Error", str(exc))
            return
        self.tree.delete(*self.tree.get_children())
        for e in entries:
            self.tree.insert("", "end", iid=str(e.id), values=(e.site, e.username, e.updated_at.replace("T", " ")[:16]))
        if select_id is not None and self.tree.exists(str(select_id)):
            self.tree.selection_set(str(select_id))
            self.tree.see(str(select_id))
        elif entries:
            self.tree.selection_set(self.tree.get_children()[0])
        else:
            self.show_selected()
        total = self.vault.count()
        self.status.set(f"{len(entries)} of {total} entries" if query else f"{total} entries")

    def _selected_id(self) -> Optional[int]:
        sel = self.tree.selection()
        return int(sel[0]) if sel else None

    def show_selected(self) -> None:
        entry_id = self._selected_id()
        self.password_shown = False
        self.show_btn.configure(text="Show")
        self.selected = None
        if entry_id is not None:
            try:
                self.selected = self.vault.get(entry_id)
            except VaultError as exc:
                self.status.set(str(exc))
        c = self.selected
        self.detail["site"].set(c.site if c else "")
        self.detail["username"].set(c.username if c else "")
        self.detail["password"].set(MASK * 12 if c else "")
        self.detail["updated"].set(c.updated_at.replace("T", " ") if c else "")
        self.notes_view.configure(state="normal")
        self.notes_view.delete("1.0", "end")
        if c and c.notes:
            self.notes_view.insert("1.0", c.notes)
        self.notes_view.configure(state="disabled")
        for b in (self.edit_btn, self.delete_btn):
            b.state(["!disabled"] if c else ["disabled"])

    def toggle_password(self) -> None:
        if not self.selected:
            return
        self.password_shown = not self.password_shown
        self.detail["password"].set(self.selected.password if self.password_shown else MASK * 12)
        self.show_btn.configure(text="Hide" if self.password_shown else "Show")

    # ---- clipboard ---------------------------------------------------------

    def copy_secret(self, value: str, what: str = "Password") -> None:
        if not value:
            return
        self.root.clipboard_clear()
        self.root.clipboard_append(value)
        self._clip_value = value
        if self._clip_job:
            self.root.after_cancel(self._clip_job)
        self._clip_job = self.root.after(CLIPBOARD_CLEAR_MS, self.clear_clipboard)
        self.status.set(f"{what} copied. The clipboard will be cleared in {CLIPBOARD_CLEAR_MS // 1000} seconds.")

    def clear_clipboard(self) -> None:
        """Clear the clipboard, but only if it still holds what we put there."""
        self._clip_job = None
        try:
            if self._clip_value is not None and self.root.clipboard_get() == self._clip_value:
                self.root.clipboard_clear()
                self.root.clipboard_append("")
                self.status.set("Clipboard cleared.")
        except tk.TclError:
            pass
        self._clip_value = None

    def copy_password(self) -> None:
        if self.selected:
            self.copy_secret(self.selected.password)

    def copy_username(self) -> None:
        if self.selected:
            self.root.clipboard_clear()
            self.root.clipboard_append(self.selected.username)
            self.status.set("Username copied.")

    # ---- actions -----------------------------------------------------------

    def add_entry(self) -> None:
        c = EntryDialog(self.root, self.copy_secret).show()
        if c is None:
            return
        try:
            new_id = self.vault.add(c)
        except VaultError as exc:
            messagebox.showerror("Not saved", str(exc))
            return
        self.search_var.set("")
        self.refresh(select_id=new_id)
        self.status.set(f"Saved {c.site}.")

    def edit_entry(self) -> None:
        if not self.selected:
            return
        entry_id = self.selected.id
        c = EntryDialog(self.root, self.copy_secret, current=self.selected).show()
        if c is None:
            return
        try:
            self.vault.update(entry_id, c)
        except VaultError as exc:
            messagebox.showerror("Not saved", str(exc))
            return
        self.refresh(select_id=entry_id)
        self.status.set(f"Updated {c.site}.")

    def delete_entry(self) -> None:
        if not self.selected:
            return
        c = self.selected
        if not messagebox.askyesno("Delete entry", f"Delete {c.site} ({c.username})?\nThis cannot be undone."):
            return
        try:
            self.vault.delete(c.id)
        except VaultError as exc:
            messagebox.showerror("Not deleted", str(exc))
            return
        self.refresh()
        self.status.set(f"Deleted {c.site}.")

    def open_generator(self) -> None:
        GeneratorDialog(self.root, self.copy_secret).show()

    def export_backup(self) -> None:
        path = filedialog.asksaveasfilename(title="Export encrypted backup", defaultextension=".txt",
                                            initialfile=f"vault-backup-{date.today()}.txt",
                                            filetypes=[("Text files", "*.txt")])
        if not path:
            return
        answer = NewPasswordDialog(self.root, "Backup password", "Backup password",
                                   "The backup is encrypted with this password. You need it to restore the backup. "
                                   "It can be the same as your master password.").show()
        if answer is None:
            return
        try:
            n = self.backup.export(self.vault, Path(path), answer[1])
        except VaultError as exc:
            messagebox.showerror("Export failed", str(exc))
            return
        self.status.set(f"Exported {n} entries to {path} (encrypted).")
        messagebox.showinfo("Backup exported", f"{n} entries were exported to\n{path}")

    def import_backup(self) -> None:
        path = filedialog.askopenfilename(title="Import backup", filetypes=[("Text files", "*.txt"), ("All", "*")])
        if not path:
            return
        answer = AskPasswordDialog(self.root, "Import backup", "Backup password",
                                   extra_check="Replace entries that already exist").show()
        if answer is None:
            return
        try:
            r = self.backup.import_into(self.vault, Path(path), answer[0], overwrite=answer[1])
        except VaultError as exc:
            messagebox.showerror("Import failed", str(exc))
            return
        self.refresh()
        msg = f"{r.added} added, {r.updated} replaced, {r.skipped} already existed"
        if r.invalid:
            msg += f", {r.invalid} invalid"
        self.status.set("Imported: " + msg + ".")
        messagebox.showinfo("Backup imported", msg + ".")

    def change_master(self) -> None:
        answer = NewPasswordDialog(self.root, "Change master password", "New master password",
                                   "Enter your current master password and choose a new one.", ask_current=True).show()
        if answer is None:
            return
        try:
            self.vault.change_master_password(answer[0], answer[1])
        except VaultError as exc:
            messagebox.showerror("Not changed", str(exc))
            return
        messagebox.showinfo("Master password", "The master password was changed.")

    # ---- locking -----------------------------------------------------------

    def _reset_lock_timer(self) -> None:
        if self.vault is None or not self.vault.is_unlocked:
            return
        if self._lock_job:
            self.root.after_cancel(self._lock_job)
        self._lock_job = self.root.after(self.auto_lock_ms, self.auto_lock)

    def auto_lock(self) -> None:
        self._lock_job = None
        # Close any open dialog first: it may show a password.
        for w in self.root.winfo_children():
            if isinstance(w, tk.Toplevel):
                w.destroy()
        self.lock()
        self.status.set("Locked after 5 minutes without activity.")

    def lock(self) -> None:
        if self._lock_job:
            self.root.after_cancel(self._lock_job)
            self._lock_job = None
        if self.vault:
            self.vault.lock()
        self.selected = None
        if self._clip_value is not None:
            self.clear_clipboard()
        self.status.set("Locked.")
        self._build_unlock()

    def on_close(self) -> None:
        if self._clip_value is not None:
            self.clear_clipboard()
        if self.vault:
            self.vault.close()
        self.root.destroy()


def tk_problem() -> Optional[str]:
    """Why the GUI cannot start here, or None. Checked before creating any window."""
    if sys.platform == "darwin" and tk.TkVersion < 8.6:
        # Apple's own /usr/bin/python3 ships Tk 8.5, which aborts on new macOS versions.
        return (f"This Python uses Tk {tk.TkVersion}, which does not work on current macOS. "
                "Use Python from python.org or Homebrew (brew install python-tk).")
    return None


def launch(vault_path: Path) -> None:
    root = tk.Tk()
    VaultApp(root, vault_path)
    root.mainloop()
