import base64
import unittest

from app.totp import (
    new_secret,
    provisioning_uri,
    totp,
    verify_totp,
)

# RFC 6238 test secret: ASCII "12345678901234567890"
RFC_KEY_B32 = base64.b32encode(b"12345678901234567890").decode("ascii")


class TotpTests(unittest.TestCase):
    def test_matches_rfc6238_vectors_8_digits(self):
        # Official test vectors from RFC 6238, Appendix B (SHA-1)
        self.assertEqual(totp(RFC_KEY_B32, 59, digits=8), "94287082")
        self.assertEqual(totp(RFC_KEY_B32, 1111111109, digits=8), "07081804")
        self.assertEqual(totp(RFC_KEY_B32, 2000000000, digits=8), "69279037")

    def test_code_is_six_digits_by_default(self):
        code = totp(RFC_KEY_B32, 59)
        self.assertEqual(len(code), 6)
        self.assertTrue(code.isdigit())

    def test_verify_accepts_current_code(self):
        now = 1_000_000
        self.assertTrue(verify_totp(RFC_KEY_B32, totp(RFC_KEY_B32, now), now))

    def test_verify_accepts_one_step_of_drift(self):
        now = 1_000_000
        previous_code = totp(RFC_KEY_B32, now - 30)
        self.assertTrue(verify_totp(RFC_KEY_B32, previous_code, now))

    def test_verify_rejects_code_outside_window(self):
        now = 1_000_000
        old_code = totp(RFC_KEY_B32, now - 300)
        self.assertFalse(verify_totp(RFC_KEY_B32, old_code, now))

    def test_verify_rejects_malformed_input(self):
        now = 1_000_000
        for bad in ["", "12345", "1234567", "abcdef", None, 123456]:
            with self.subTest(bad=bad):
                self.assertFalse(verify_totp(RFC_KEY_B32, bad, now))

    def test_new_secret_is_random_base32(self):
        first, second = new_secret(), new_secret()
        self.assertNotEqual(first, second)
        self.assertEqual(len(first), 32)
        base64.b32decode(first)  # raises if not valid base32

    def test_provisioning_uri_contains_secret_and_label(self):
        uri = provisioning_uri("JBSWY3DPEHPK3PXP", "alice")
        self.assertTrue(uri.startswith("otpauth://totp/"))
        self.assertIn("secret=JBSWY3DPEHPK3PXP", uri)
        self.assertIn("alice", uri)


if __name__ == "__main__":
    unittest.main()
