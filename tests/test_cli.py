import contextlib
import time
import io
import os
import tempfile
import unittest
from unittest import mock

from app.auth import UserStore
from app.cli import main
from app.totp import totp

GOOD_PASSWORD = "Correct-Horse-9battery"


def run(argv, prompts=()):
    """Run the CLI with scripted password/code answers. Returns (exit_code, output)."""
    out = io.StringIO()
    with mock.patch("app.cli.getpass.getpass", side_effect=list(prompts)), \
            mock.patch("builtins.input", side_effect=[]), \
            contextlib.redirect_stdout(out):
        code = main(argv)
    return code, out.getvalue()


class CliTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = os.path.join(self.tmp.name, "test.db")

    def tearDown(self):
        self.tmp.cleanup()

    def test_register_then_login(self):
        code, out = run(["--db", self.db, "register", "alice", "alice@example.com"],
                        prompts=[GOOD_PASSWORD, GOOD_PASSWORD])
        self.assertEqual(code, 0)
        self.assertIn("created", out)

        code, out = run(["--db", self.db, "login", "alice"], prompts=[GOOD_PASSWORD])
        self.assertEqual(code, 0)
        self.assertIn("Logged in", out)

    def test_register_rejects_mismatched_passwords(self):
        code, out = run(["--db", self.db, "register", "alice", "alice@example.com"],
                        prompts=[GOOD_PASSWORD, "Different-Pass-9x"])
        self.assertEqual(code, 1)
        self.assertIn("do not match", out)

    def test_login_wrong_password_fails_without_traceback(self):
        run(["--db", self.db, "register", "alice", "alice@example.com"],
            prompts=[GOOD_PASSWORD, GOOD_PASSWORD])
        code, out = run(["--db", self.db, "login", "alice"], prompts=["Wrong-Password-1"])
        self.assertEqual(code, 1)
        self.assertIn("invalid username or password", out)

    def test_invalid_username_reports_error(self):
        code, out = run(["--db", self.db, "register", "a!", "alice@example.com"],
                        prompts=[GOOD_PASSWORD, GOOD_PASSWORD])
        self.assertEqual(code, 1)
        self.assertIn("Error:", out)

    def _enable_2fa_for_alice(self):
        """Register alice and turn on 2FA. Returns the TOTP secret."""
        run(["--db", self.db, "register", "alice", "alice@example.com"],
            prompts=[GOOD_PASSWORD, GOOD_PASSWORD])
        store = UserStore(db_path=self.db)
        secret = store.enable_2fa("alice", GOOD_PASSWORD)
        store.confirm_2fa("alice", totp(secret, time.time()))
        store.close()
        return secret

    def test_login_with_2fa_prompts_for_code_and_rejects_wrong_code(self):
        self._enable_2fa_for_alice()
        out_stream = io.StringIO()
        with mock.patch("app.cli.getpass.getpass", side_effect=[GOOD_PASSWORD]), \
                mock.patch("app.cli.input", return_value="000000", create=True), \
                contextlib.redirect_stdout(out_stream):
            code = main(["--db", self.db, "login", "alice"])
        self.assertEqual(code, 1)
        self.assertIn("invalid username or password", out_stream.getvalue())

    def test_login_with_2fa_accepts_correct_code(self):
        secret = self._enable_2fa_for_alice()
        out_stream = io.StringIO()
        with mock.patch("app.cli.getpass.getpass", side_effect=[GOOD_PASSWORD]), \
                mock.patch("app.cli.input", return_value=totp(secret, time.time()),
                           create=True), \
                contextlib.redirect_stdout(out_stream):
            code = main(["--db", self.db, "login", "alice"])
        self.assertEqual(code, 0)
        self.assertIn("Logged in", out_stream.getvalue())


if __name__ == "__main__":
    unittest.main()
