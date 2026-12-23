import logging
import unittest

from app.auth import (
    LOCKOUT_SECONDS,
    MAX_FAILED_ATTEMPTS,
    AuthError,
    UserStore,
    hash_password,
    verify_password,
)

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


if __name__ == "__main__":
    unittest.main()
