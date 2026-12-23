"""Authentication: salted password hashing, registration, login, lockout and 2FA.

Passwords are stored with scrypt (a memory-hard key derivation function) and a
random per-user salt. Plain-text passwords are never stored or logged.
Users are stored in a SQLite database (in memory by default).
"""

import hashlib
import hmac
import secrets
import sqlite3
import time

from app.logging_utils import log_security_event
from app.ratelimit import RATE_LIMIT_MAX_ATTEMPTS, RATE_LIMIT_WINDOW_SECONDS, RateLimiter
from app.totp import new_secret, verify_totp
from app.validation import validate_email, validate_password, validate_username

# scrypt cost parameters (OWASP-style minimums: N=2**14, r=8, p=1)
SCRYPT_N = 2**14
SCRYPT_R = 8
SCRYPT_P = 1
SCRYPT_DKLEN = 32
SALT_BYTES = 16

MAX_FAILED_ATTEMPTS = 5
LOCKOUT_SECONDS = 300  # 5 minutes

GENERIC_LOGIN_ERROR = "invalid username or password"

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    username TEXT PRIMARY KEY,
    email TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    totp_secret TEXT,
    totp_pending TEXT
);
CREATE TABLE IF NOT EXISTS login_state (
    username TEXT PRIMARY KEY,
    failed INTEGER NOT NULL DEFAULT 0,
    locked_until REAL NOT NULL DEFAULT 0
);
"""


class AuthError(Exception):
    """Raised when registration or login fails. Message is safe to show users."""


class TwoFactorRequired(AuthError):
    """Password was correct but a 2FA code is needed to finish logging in."""


def hash_password(password):
    """Return a string containing the scrypt parameters, salt and hash."""
    salt = secrets.token_bytes(SALT_BYTES)
    digest = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=SCRYPT_N,
        r=SCRYPT_R,
        p=SCRYPT_P,
        dklen=SCRYPT_DKLEN,
    )
    return f"scrypt${SCRYPT_N}${SCRYPT_R}${SCRYPT_P}${salt.hex()}${digest.hex()}"


def verify_password(password, stored):
    """Check a password against a stored hash in constant time."""
    try:
        scheme, n, r, p, salt_hex, digest_hex = stored.split("$")
        if scheme != "scrypt":
            return False
        candidate = hashlib.scrypt(
            password.encode("utf-8"),
            salt=bytes.fromhex(salt_hex),
            n=int(n),
            r=int(r),
            p=int(p),
            dklen=len(digest_hex) // 2,
        )
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(candidate.hex(), digest_hex)


class UserStore:
    """User accounts backed by SQLite. Use a file path to keep data between runs."""

    def __init__(self, db_path=":memory:", clock=time.time,
                 rate_limit_max=RATE_LIMIT_MAX_ATTEMPTS,
                 rate_limit_window=RATE_LIMIT_WINDOW_SECONDS):
        self._db = sqlite3.connect(db_path)
        self._db.row_factory = sqlite3.Row
        self._db.executescript(SCHEMA)
        self._clock = clock
        self._limiter = RateLimiter(rate_limit_max, rate_limit_window, clock)

    def close(self):
        self._db.close()

    # ---- registration -------------------------------------------------

    def register(self, username, email, password):
        """Validate inputs, then store the user with a hashed password."""
        username = validate_username(username)
        email = validate_email(email)
        password = validate_password(password)

        exists = self._db.execute(
            "SELECT 1 FROM users WHERE username = ?", (username,)
        ).fetchone()
        if exists:
            # Generic message avoids confirming which usernames exist to attackers
            raise AuthError("registration failed")

        self._db.execute(
            "INSERT INTO users (username, email, password_hash) VALUES (?, ?, ?)",
            (username, email, hash_password(password)),
        )
        self._db.commit()
        log_security_event("register", username, True)
        return username

    # ---- login --------------------------------------------------------

    def login(self, username, password, source="local", totp_code=None):
        """Return True on success.

        Raises TwoFactorRequired if the password is right but a 2FA code is
        needed, and AuthError for any other failure.
        """
        if not isinstance(username, str) or not isinstance(password, str):
            raise AuthError(GENERIC_LOGIN_ERROR)

        if not self._limiter.allow(source):
            log_security_event("login", username, False, "rate_limited")
            raise AuthError("too many attempts, try again later")

        if self._is_locked(username):
            log_security_event("login", username, False, "account_locked")
            raise AuthError("account temporarily locked, try again later")

        user = self._db.execute(
            "SELECT * FROM users WHERE username = ?", (username,)
        ).fetchone()
        if user is None:
            # Still run a hash so response time does not reveal unknown usernames
            hash_password(password)
            self._record_failure(username, "unknown_user")
            raise AuthError(GENERIC_LOGIN_ERROR)

        if not verify_password(password, user["password_hash"]):
            self._record_failure(username, "bad_password")
            raise AuthError(GENERIC_LOGIN_ERROR)

        if user["totp_secret"]:
            if totp_code is None:
                # Password was right, so this is not counted as a failed attempt
                log_security_event("login", username, False, "totp_required")
                raise TwoFactorRequired("two-factor code required")
            if not verify_totp(user["totp_secret"], totp_code, self._clock()):
                self._record_failure(username, "bad_totp")
                raise AuthError(GENERIC_LOGIN_ERROR)

        self._reset_failures(username)
        log_security_event("login", username, True)
        return True

    # ---- two-factor authentication -----------------------------------

    def enable_2fa(self, username, password):
        """Start 2FA enrolment. Returns a new secret to add to an authenticator app.

        2FA stays off until confirm_2fa() is called with a valid code.
        """
        if not self._check_password(username, password):
            raise AuthError(GENERIC_LOGIN_ERROR)
        secret = new_secret()
        self._db.execute(
            "UPDATE users SET totp_pending = ? WHERE username = ?", (secret, username)
        )
        self._db.commit()
        return secret

    def confirm_2fa(self, username, code):
        """Turn on 2FA if `code` matches the pending secret from enable_2fa()."""
        row = self._db.execute(
            "SELECT totp_pending FROM users WHERE username = ?", (username,)
        ).fetchone()
        if row is None or not row["totp_pending"]:
            raise AuthError("no 2FA enrolment in progress")
        if not verify_totp(row["totp_pending"], code, self._clock()):
            raise AuthError("code is not valid")
        self._db.execute(
            "UPDATE users SET totp_secret = totp_pending, totp_pending = NULL "
            "WHERE username = ?",
            (username,),
        )
        self._db.commit()
        log_security_event("enable_2fa", username, True)
        return True

    def has_2fa(self, username):
        row = self._db.execute(
            "SELECT totp_secret FROM users WHERE username = ?", (username,)
        ).fetchone()
        return bool(row and row["totp_secret"])

    # ---- internals ----------------------------------------------------

    def _check_password(self, username, password):
        user = self._db.execute(
            "SELECT password_hash FROM users WHERE username = ?", (username,)
        ).fetchone()
        return bool(user) and verify_password(password, user["password_hash"])

    def _is_locked(self, username):
        row = self._db.execute(
            "SELECT locked_until FROM login_state WHERE username = ?", (username,)
        ).fetchone()
        if row is None or row["locked_until"] == 0:
            return False
        if self._clock() >= row["locked_until"]:
            # Lockout expired: clear state
            self._reset_failures(username)
            return False
        return True

    def _record_failure(self, username, reason):
        self._db.execute(
            "INSERT INTO login_state (username, failed) VALUES (?, 1) "
            "ON CONFLICT(username) DO UPDATE SET failed = failed + 1",
            (username,),
        )
        failed = self._db.execute(
            "SELECT failed FROM login_state WHERE username = ?", (username,)
        ).fetchone()["failed"]
        if failed >= MAX_FAILED_ATTEMPTS:
            self._db.execute(
                "UPDATE login_state SET locked_until = ? WHERE username = ?",
                (self._clock() + LOCKOUT_SECONDS, username),
            )
        self._db.commit()
        log_security_event("login", username, False, reason)
        if failed >= MAX_FAILED_ATTEMPTS:
            log_security_event("lockout", username, False, "too_many_failures")

    def _reset_failures(self, username):
        self._db.execute("DELETE FROM login_state WHERE username = ?", (username,))
        self._db.commit()
