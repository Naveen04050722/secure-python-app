import os
import tempfile
import unittest

from app.auth import (
    LOCKOUT_SECONDS,
    MAX_FAILED_ATTEMPTS,
    AuthError,
    TwoFactorRequired,
    UserStore,
    hash_password,
    verify_password,
)
from app.totp import totp

GOOD_PASSWORD = "Correct-Horse-9battery"


class FakeClock:
    """Lets tests move time forward without sleeping."""

    def __init__(self, start=1_000_000.0):
        self.now = start

    def __call__(self):
        return self.now


class PasswordHashingTests(unittest.TestCase):
    def test_hash_is_not_plain_text(self):
        stored = hash_password(GOOD_PASSWORD)
        self.assertNotIn(GOOD_PASSWORD, stored)

    def test_same_password_gets_different_salts(self):
        self.assertNotEqual(hash_password(GOOD_PASSWORD), hash_password(GOOD_PASSWORD))

    def test_verify_accepts_correct_password(self):
        self.assertTrue(verify_password(GOOD_PASSWORD, hash_password(GOOD_PASSWORD)))

    def test_verify_rejects_wrong_password(self):
        self.assertFalse(verify_password("Wrong-Password-1", hash_password(GOOD_PASSWORD)))

    def test_verify_rejects_malformed_hash(self):
        self.assertFalse(verify_password(GOOD_PASSWORD, "not-a-valid-hash"))
        self.assertFalse(verify_password(GOOD_PASSWORD, "md5$1$2$3$aa$bb"))


class UserStoreTests(unittest.TestCase):
    def setUp(self):
        self.clock = FakeClock()
        self.store = UserStore(clock=self.clock)
        self.store.register("alice", "alice@example.com", GOOD_PASSWORD)

    def tearDown(self):
        self.store.close()

    def test_register_then_login_succeeds(self):
        self.assertTrue(self.store.login("alice", GOOD_PASSWORD))

    def test_register_rejects_weak_password(self):
        with self.assertRaises(ValueError):
            self.store.register("bob", "bob@example.com", "weak")

    def test_register_rejects_duplicate_username(self):
        with self.assertRaises(AuthError):
            self.store.register("alice", "other@example.com", GOOD_PASSWORD)

    def test_wrong_password_is_rejected(self):
        with self.assertRaises(AuthError):
            self.store.login("alice", "Wrong-Password-1")

    def test_unknown_user_gets_same_generic_message(self):
        with self.assertRaises(AuthError) as ctx:
            self.store.login("nobody", GOOD_PASSWORD)
        self.assertEqual(str(ctx.exception), "invalid username or password")

    def test_lockout_after_max_failed_attempts(self):
        for _ in range(MAX_FAILED_ATTEMPTS):
            with self.assertRaises(AuthError):
                self.store.login("alice", "Wrong-Password-1")
        # Even the correct password is blocked during lockout
        with self.assertRaises(AuthError) as ctx:
            self.store.login("alice", GOOD_PASSWORD)
        self.assertIn("locked", str(ctx.exception))

    def test_lockout_expires_after_timeout(self):
        for _ in range(MAX_FAILED_ATTEMPTS):
            with self.assertRaises(AuthError):
                self.store.login("alice", "Wrong-Password-1")
        self.clock.now += LOCKOUT_SECONDS + 1
        self.assertTrue(self.store.login("alice", GOOD_PASSWORD))

    def test_successful_login_resets_failure_count(self):
        for _ in range(MAX_FAILED_ATTEMPTS - 1):
            with self.assertRaises(AuthError):
                self.store.login("alice", "Wrong-Password-1")
        self.store.login("alice", GOOD_PASSWORD)
        # Counter was reset, so one more failure must not lock the account
        with self.assertRaises(AuthError):
            self.store.login("alice", "Wrong-Password-1")
        self.assertTrue(self.store.login("alice", GOOD_PASSWORD))

    def test_security_events_are_logged_without_password(self):
        with self.assertLogs("secure_app.security", level="INFO") as logs:
            with self.assertRaises(AuthError):
                self.store.login("alice", "Wrong-Password-1")
        output = "\n".join(logs.output)
        self.assertIn("security event=login", output)
        self.assertIn("username=alice", output)
        self.assertNotIn("Wrong-Password-1", output)

    def test_rate_limit_blocks_too_many_attempts_from_one_source(self):
        store = UserStore(clock=self.clock, rate_limit_max=3, rate_limit_window=60)
        store.register("carol", "carol@example.com", GOOD_PASSWORD)
        for _ in range(3):
            with self.assertRaises(AuthError):
                store.login("carol", "Wrong-Password-1", source="1.2.3.4")
        with self.assertRaises(AuthError) as ctx:
            store.login("carol", GOOD_PASSWORD, source="1.2.3.4")
        self.assertIn("too many attempts", str(ctx.exception))
        # A different source is not affected
        self.assertTrue(store.login("carol", GOOD_PASSWORD, source="5.6.7.8"))
        store.close()


class TwoFactorTests(unittest.TestCase):
    def setUp(self):
        self.clock = FakeClock()
        self.store = UserStore(clock=self.clock)
        self.store.register("alice", "alice@example.com", GOOD_PASSWORD)

    def tearDown(self):
        self.store.close()

    def _enable(self):
        secret = self.store.enable_2fa("alice", GOOD_PASSWORD)
        self.store.confirm_2fa("alice", totp(secret, self.clock()))
        return secret

    def test_2fa_is_off_until_confirmed(self):
        self.store.enable_2fa("alice", GOOD_PASSWORD)
        self.assertFalse(self.store.has_2fa("alice"))
        self.assertTrue(self.store.login("alice", GOOD_PASSWORD))

    def test_wrong_password_cannot_start_enrolment(self):
        with self.assertRaises(AuthError):
            self.store.enable_2fa("alice", "Wrong-Password-1")

    def test_confirm_rejects_wrong_code(self):
        self.store.enable_2fa("alice", GOOD_PASSWORD)
        with self.assertRaises(AuthError):
            self.store.confirm_2fa("alice", "000000")
        self.assertFalse(self.store.has_2fa("alice"))

    def test_login_requires_code_once_enabled(self):
        self._enable()
        with self.assertRaises(TwoFactorRequired):
            self.store.login("alice", GOOD_PASSWORD)

    def test_login_with_correct_code_succeeds(self):
        secret = self._enable()
        self.assertTrue(
            self.store.login("alice", GOOD_PASSWORD, totp_code=totp(secret, self.clock()))
        )

    def test_login_with_wrong_code_fails(self):
        self._enable()
        with self.assertRaises(AuthError) as ctx:
            self.store.login("alice", GOOD_PASSWORD, totp_code="000000")
        self.assertNotIsInstance(ctx.exception, TwoFactorRequired)

    def test_wrong_codes_count_toward_lockout(self):
        self._enable()
        for _ in range(MAX_FAILED_ATTEMPTS):
            with self.assertRaises(AuthError):
                self.store.login("alice", GOOD_PASSWORD, totp_code="000000")
        with self.assertRaises(AuthError) as ctx:
            self.store.login("alice", GOOD_PASSWORD, totp_code="000000")
        self.assertIn("locked", str(ctx.exception))


class PersistenceTests(unittest.TestCase):
    def test_account_survives_restart(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "users.db")
            first = UserStore(db_path=path)
            first.register("dave", "dave@example.com", GOOD_PASSWORD)
            first.close()

            second = UserStore(db_path=path)
            self.assertTrue(second.login("dave", GOOD_PASSWORD))
            second.close()


if __name__ == "__main__":
    unittest.main()
