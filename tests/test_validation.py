import unittest

from app.validation import (
    ValidationError,
    validate_email,
    validate_password,
    validate_username,
)


class ValidateUsernameTests(unittest.TestCase):
    def test_accepts_valid_username(self):
        self.assertEqual(validate_username("alice_01"), "alice_01")

    def test_rejects_too_short(self):
        with self.assertRaises(ValidationError):
            validate_username("ab")

    def test_rejects_too_long(self):
        with self.assertRaises(ValidationError):
            validate_username("a" * 21)

    def test_rejects_special_characters(self):
        for bad in ["alice!", "al ice", "bob;DROP", "../etc", "x<script>"]:
            with self.subTest(bad=bad):
                with self.assertRaises(ValidationError):
                    validate_username(bad)

    def test_rejects_non_string(self):
        with self.assertRaises(ValidationError):
            validate_username(12345)


class ValidateEmailTests(unittest.TestCase):
    def test_accepts_valid_email(self):
        self.assertEqual(validate_email("user@example.com"), "user@example.com")

    def test_rejects_missing_at_sign(self):
        with self.assertRaises(ValidationError):
            validate_email("userexample.com")

    def test_rejects_header_injection_newline(self):
        with self.assertRaises(ValidationError):
            validate_email("user@example.com\nBcc: victim@example.com")

    def test_rejects_overlong_email(self):
        with self.assertRaises(ValidationError):
            validate_email("a" * 250 + "@example.com")


class ValidatePasswordTests(unittest.TestCase):
    def test_accepts_strong_password(self):
        self.assertEqual(validate_password("Str0ng-Passw0rd!"), "Str0ng-Passw0rd!")

    def test_rejects_short_password(self):
        with self.assertRaises(ValidationError):
            validate_password("Ab1!short")

    def test_rejects_missing_uppercase(self):
        with self.assertRaises(ValidationError):
            validate_password("lowercase-only1!")

    def test_rejects_missing_lowercase(self):
        with self.assertRaises(ValidationError):
            validate_password("UPPERCASE-ONLY1!")

    def test_rejects_missing_digit(self):
        with self.assertRaises(ValidationError):
            validate_password("NoDigits-Here!!")

    def test_rejects_missing_symbol(self):
        with self.assertRaises(ValidationError):
            validate_password("NoSymbolsHere123")

    def test_rejects_spaces(self):
        with self.assertRaises(ValidationError):
            validate_password("Has Space-1234")

    def test_rejects_overlong_password(self):
        with self.assertRaises(ValidationError):
            validate_password("Aa1!" + "x" * 130)


if __name__ == "__main__":
    unittest.main()
