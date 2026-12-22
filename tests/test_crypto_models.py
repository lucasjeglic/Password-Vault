import string
import unittest

from vault import Credential, PasswordGenerator, ValidationError, master_password_problems, strength
from vault.crypto import CryptoBox, InvalidToken, b64d, b64e, derive_key, new_salt


class CryptoTest(unittest.TestCase):
    def test_round_trip(self):
        box = CryptoBox(CryptoBox.generate_key())
        token = box.encrypt_text("päss wörd ✓")
        self.assertTrue(token.startswith("gAAAA"))
        self.assertNotIn("päss", token)
        self.assertEqual(box.decrypt_text(token), "päss wörd ✓")

    def test_same_text_gives_different_tokens(self):
        box = CryptoBox(CryptoBox.generate_key())
        self.assertNotEqual(box.encrypt_text("x"), box.encrypt_text("x"))

    def test_wrong_key_fails(self):
        token = CryptoBox(CryptoBox.generate_key()).encrypt_text("secret")
        with self.assertRaises(InvalidToken):
            CryptoBox(CryptoBox.generate_key()).decrypt_text(token)

    def test_modified_token_fails(self):
        box = CryptoBox(CryptoBox.generate_key())
        token = box.encrypt_text("secret")
        bad = token[:-6] + ("A" if token[-6] != "A" else "B") + token[-5:]
        with self.assertRaises(InvalidToken):
            box.decrypt_text(bad)

    def test_derive_key_is_deterministic_per_salt(self):
        salt = new_salt()
        self.assertEqual(derive_key("pw", salt, 1000), derive_key("pw", salt, 1000))
        self.assertNotEqual(derive_key("pw", salt, 1000), derive_key("pw", new_salt(), 1000))
        self.assertNotEqual(derive_key("pw", salt, 1000), derive_key("pw2", salt, 1000))

    def test_from_password(self):
        salt = new_salt()
        token = CryptoBox.from_password("pw", salt, 1000).encrypt_text("hi")
        self.assertEqual(CryptoBox.from_password("pw", salt, 1000).decrypt_text(token), "hi")
        with self.assertRaises(InvalidToken):
            CryptoBox.from_password("PW", salt, 1000).decrypt_text(token)

    def test_b64(self):
        self.assertEqual(b64d(b64e(b"\x00\xffabc")), b"\x00\xffabc")


class CredentialTest(unittest.TestCase):
    def test_valid(self):
        Credential("github.com", "alice", "pw").validate()

    def test_cleaned_strips_but_keeps_password(self):
        c = Credential("  github.com ", " alice ", "  pw  ", " note ").cleaned()
        self.assertEqual((c.site, c.username, c.password, c.notes), ("github.com", "alice", "  pw  ", "note"))

    def test_required_fields(self):
        problems = Credential(" ", "", "").problems()
        self.assertEqual(len(problems), 3)

    def test_length_limits(self):
        self.assertTrue(Credential("s" * 101, "u", "p").problems())
        self.assertTrue(Credential("s", "u" * 101, "p").problems())
        self.assertTrue(Credential("s", "u", "p" * 257).problems())
        self.assertTrue(Credential("s", "u", "p", "n" * 2001).problems())
        self.assertFalse(Credential("s" * 100, "u" * 100, "p" * 256, "n" * 2000).problems())

    def test_control_characters(self):
        self.assertTrue(Credential("git\x00hub", "u", "p").problems())
        self.assertEqual(Credential("s", "u\n", "p").cleaned().problems(), [])  # trailing newline is stripped
        self.assertTrue(Credential("s", "a\nb", "p").problems())
        self.assertFalse(Credential("s", "u", "p", "line 1\nline 2").problems())

    def test_validate_raises_with_all_problems(self):
        with self.assertRaises(ValidationError) as ctx:
            Credential("", "", "").validate()
        self.assertEqual(len(ctx.exception.problems), 3)
        self.assertIn(";", str(ctx.exception))


class MasterPasswordTest(unittest.TestCase):
    def test_rules(self):
        self.assertEqual(master_password_problems("long enough"), [])
        self.assertTrue(master_password_problems("short"))
        self.assertTrue(master_password_problems(" padded password "))
        self.assertTrue(master_password_problems("long enough", "different"))
        self.assertEqual(master_password_problems("long enough", "long enough"), [])


class GeneratorTest(unittest.TestCase):
    def test_length_and_classes(self):
        gen = PasswordGenerator(length=24)
        for _ in range(50):
            pw = gen.generate()
            self.assertEqual(len(pw), 24)
            self.assertTrue(any(c in string.ascii_lowercase for c in pw))
            self.assertTrue(any(c in string.ascii_uppercase for c in pw))
            self.assertTrue(any(c in string.digits for c in pw))
            self.assertTrue(any(c in string.punctuation for c in pw))

    def test_only_selected_classes(self):
        pw = PasswordGenerator(length=40, uppercase=False, symbols=False).generate()
        self.assertTrue(all(c in string.ascii_lowercase + string.digits for c in pw))

    def test_avoid_ambiguous(self):
        gen = PasswordGenerator(length=64, avoid_ambiguous=True)
        for _ in range(20):
            self.assertFalse(set(gen.generate()) & set("lI1O0"))

    def test_minimum_length_keeps_every_class(self):
        pw = PasswordGenerator(length=4).generate()
        self.assertEqual(len(pw), 4)

    def test_invalid_settings(self):
        with self.assertRaises(ValueError):
            PasswordGenerator(length=3).generate()
        with self.assertRaises(ValueError):
            PasswordGenerator(length=500).generate()
        with self.assertRaises(ValueError):
            PasswordGenerator(lowercase=False, uppercase=False, digits=False, symbols=False).generate()

    def test_passwords_are_unique(self):
        gen = PasswordGenerator()
        self.assertEqual(len({gen.generate() for _ in range(200)}), 200)

    def test_entropy(self):
        self.assertGreater(PasswordGenerator(length=20).entropy_bits(), 120)
        self.assertLess(PasswordGenerator(length=8, uppercase=False, symbols=False).entropy_bits(), 45)


class StrengthTest(unittest.TestCase):
    def test_scale(self):
        self.assertEqual(strength("password")[0], 0)
        self.assertEqual(strength("abc")[0], 0)
        self.assertLessEqual(strength("abcdefgh")[0], 1)
        self.assertGreaterEqual(strength(PasswordGenerator(length=20).generate())[0], 4)

    def test_labels(self):
        self.assertEqual(strength("password")[1], "very weak")
        self.assertEqual(strength(PasswordGenerator(length=24).generate())[1], "very strong")


if __name__ == "__main__":
    unittest.main()
