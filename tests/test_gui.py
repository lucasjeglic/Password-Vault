"""GUI tests. They drive the real tkinter widgets; skipped if no display is available."""

import unittest
from unittest import mock

from vault import BackupManager, Credential, Vault

from .helpers import FAST, MASTER, MOCK_DATA, TempDirTest

try:
    import tkinter as tk

    from vault import gui

    HAVE_TK = True
except ImportError:
    HAVE_TK = False

# One Tk root for the whole module. Creating and destroying several Tk roots
# in one process can crash Tk 9 on macOS, so each test gets a Toplevel window.
_ROOT = None


def setUpModule():
    global _ROOT
    if HAVE_TK and gui.tk_problem() is None:
        try:
            _ROOT = tk.Tk()
            _ROOT.attributes("-alpha", 0.0)  # invisible (withdraw() can crash Tk 9 on macOS)
        except tk.TclError:  # no display
            _ROOT = None


def tearDownModule():
    if _ROOT is not None:
        _ROOT.destroy()


class FakeClipboard:
    """Stands in for the system clipboard, so tests never touch the real one."""

    def __init__(self, root) -> None:
        self.value = ""
        root.clipboard_clear = lambda: setattr(self, "value", "")
        root.clipboard_append = lambda text: setattr(self, "value", self.value + text)
        root.clipboard_get = lambda: self.value


class GuiTest(TempDirTest):
    def setUp(self):
        if _ROOT is None:
            self.skipTest("tkinter with a display is needed")
        super().setUp()
        self.root = tk.Toplevel(_ROOT)
        self.root.attributes("-alpha", 0.0)
        self.clip = FakeClipboard(self.root)
        self.addCleanup(self._close)

    def _close(self):
        for seq in ("<Any-KeyPress>", "<Any-ButtonPress>", "<Motion>"):
            _ROOT.unbind_all(seq)
        if getattr(self, "app", None) and self.app.vault:
            self.app.vault.close()
        self.root.destroy()
        _ROOT.update()

    def start(self, **kwargs):
        self.app = gui.VaultApp(self.root, self.path, backup=BackupManager(iterations=FAST), **kwargs)
        self.root.update()
        return self.app

    def find(self, widget_type, text=None, parent=None):
        """All widgets of a type below ``parent`` (optionally with a given text)."""
        found, stack = [], [parent or self.root]
        while stack:
            w = stack.pop()
            stack.extend(w.winfo_children())
            if isinstance(w, widget_type):
                try:
                    if text is None or w.cget("text") == text:
                        found.append(w)
                except tk.TclError:
                    pass
        return found

    def press(self, text):
        buttons = self.find(gui.ttk.Button, text)
        self.assertTrue(buttons, f"no button '{text}'")
        buttons[0].invoke()
        self.root.update()

    def unlock_with(self, password):
        field = self.find(gui.PasswordField)[0]
        field.set(password)
        self.press("Unlock")

    def labels_text(self):
        return " ".join(str(w.cget("text")) for w in self.find(gui.ttk.Label))

    def test_create_screen_validates_and_creates(self):
        self.start()
        a, b = self.find(gui.PasswordField)
        a.set("short")
        b.set("short")
        self.press("Create vault")
        self.assertIn("at least 8 characters", self.labels_text())
        self.assertFalse(Vault.exists(self.path))
        a.set(MASTER)
        b.set(MASTER)
        self.press("Create vault")
        self.assertTrue(Vault.exists(self.path))
        self.assertTrue(self.app.vault.is_unlocked)
        self.assertEqual(self.app.status.get(), "0 entries")

    def test_unlock_list_search_and_reveal(self):
        self.new_vault(with_data=True).close()
        self.start()
        self.unlock_with("wrong password")
        self.assertIn("Wrong master password", self.labels_text())
        self.unlock_with(MASTER)
        self.assertEqual(len(self.app.tree.get_children()), len(MOCK_DATA))

        self.app.search_var.set("git")
        self.root.update()
        self.assertEqual([self.app.tree.item(i, "values")[0] for i in self.app.tree.get_children()], ["github.com"])
        self.assertEqual(self.app.detail["site"].get(), "github.com")
        self.assertNotIn("gh-Secret", self.app.detail["password"].get())  # hidden by default
        self.app.toggle_password()
        self.assertEqual(self.app.detail["password"].get(), "gh-Secret-111")
        self.app.toggle_password()
        self.assertNotIn("gh-Secret", self.app.detail["password"].get())

    def test_lockout_disables_unlock_button(self):
        self.new_vault().close()
        self.start()
        for _ in range(3):
            self.unlock_with("wrong password")
        self.unlock_with(MASTER)
        self.assertIn("Too many wrong attempts", self.labels_text())
        self.assertTrue(self.find(gui.ttk.Button, "Unlock")[0].instate(["disabled"]))
        self.assertFalse(self.app.vault.is_unlocked)

    def test_copy_clears_clipboard_later(self):
        self.new_vault(with_data=True).close()
        self.start()
        self.unlock_with(MASTER)
        self.app.copy_password()
        self.assertEqual(self.clip.value, self.app.selected.password)
        self.assertIsNotNone(self.app._clip_job)
        self.app.clear_clipboard()
        self.assertEqual(self.clip.value, "")

    def test_clipboard_not_cleared_if_user_copied_something_else(self):
        self.new_vault(with_data=True).close()
        self.start()
        self.unlock_with(MASTER)
        self.app.copy_password()
        self.clip.value = "something the user copied"
        self.app.clear_clipboard()
        self.assertEqual(self.clip.value, "something the user copied")

    def test_add_edit_delete_through_the_app(self):
        self.new_vault().close()
        self.start()
        self.unlock_with(MASTER)
        with mock.patch.object(gui.EntryDialog, "show", return_value=Credential("example.org", "bob", "pw-One-1")):
            self.app.add_entry()
        self.root.update()
        self.assertEqual(self.app.detail["site"].get(), "example.org")
        with mock.patch.object(gui.EntryDialog, "show",
                               return_value=Credential("example.org", "bob", "pw-Two-2", "note")):
            self.app.edit_entry()
        self.root.update()
        self.assertEqual(self.app.selected.password, "pw-Two-2")
        self.assertEqual(self.app.notes_view.get("1.0", "end-1c"), "note")
        with mock.patch.object(gui.messagebox, "askyesno", return_value=False):
            self.app.delete_entry()
        self.assertEqual(self.app.vault.count(), 1)
        with mock.patch.object(gui.messagebox, "askyesno", return_value=True):
            self.app.delete_entry()
        self.root.update()
        self.assertEqual(self.app.vault.count(), 0)
        self.assertEqual(self.app.detail["site"].get(), "")

    def test_duplicate_shows_an_error(self):
        self.new_vault(with_data=True).close()
        self.start()
        self.unlock_with(MASTER)
        with mock.patch.object(gui.EntryDialog, "show", return_value=Credential("github.com", "alice", "x")), \
                mock.patch.object(gui.messagebox, "showerror") as showerror:
            self.app.add_entry()
        showerror.assert_called_once()
        self.assertEqual(self.app.vault.count(), len(MOCK_DATA))

    def test_entry_dialog_validation(self):
        self.new_vault().close()
        self.start()
        self.unlock_with(MASTER)
        dlg = gui.EntryDialog(self.root, self.app.copy_secret)
        dlg.on_ok()
        self.assertIn("Site is required", dlg.error_var.get())
        self.assertIsNone(dlg.result)
        dlg.site.set("example.org")
        dlg.username.set("bob")
        dlg.password.set("password")
        self.root.update()
        self.assertIn("very weak", dlg.password.strength_label.cget("text"))
        dlg.on_ok()
        self.assertEqual(dlg.result.site, "example.org")

    def test_generator_dialog(self):
        self.new_vault().close()
        self.start()
        self.unlock_with(MASTER)
        used = []
        dlg = gui.GeneratorDialog(self.root, self.app.copy_secret, use_callback=used.append)
        first = dlg.output.get()
        self.assertEqual(len(first), 20)
        dlg.regenerate()
        self.assertNotEqual(dlg.output.get(), first)
        for var in dlg.flags.values():
            var.set(False)
        dlg.regenerate()
        self.assertIn("at least one", dlg.error_var.get())
        dlg.flags["digits"].set(True)
        dlg.regenerate()
        self.assertTrue(dlg.output.get().isdigit())
        chosen = dlg.output.get()
        dlg.on_ok()
        self.assertEqual(used, [chosen])

    def test_lock_and_auto_lock(self):
        self.new_vault(with_data=True).close()
        self.start()
        self.unlock_with(MASTER)
        self.app.copy_password()
        self.app.lock()
        self.assertFalse(self.app.vault.is_unlocked)
        self.assertEqual(self.clip.value, "")  # locking clears a copied password
        self.assertTrue(self.find(gui.ttk.Button, "Unlock"))
        self.unlock_with(MASTER)
        gui.GeneratorDialog(self.root, self.app.copy_secret)  # an open dialog
        self.app.auto_lock()
        self.assertFalse(self.app.vault.is_unlocked)
        self.assertFalse([w for w in self.root.winfo_children() if isinstance(w, tk.Toplevel)])
        self.assertIn("without activity", self.app.status.get())


if __name__ == "__main__":
    unittest.main()
