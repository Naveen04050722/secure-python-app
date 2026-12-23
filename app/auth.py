"""Authentication: salted password hashing, registration, login and lockout.

Passwords are stored with scrypt (a memory-hard key derivation function) and a
random per-user salt. Plain-text passwords are never stored or logged.
"""

import hashlib
import hmac
import secrets
import time

from app.logging_utils import log_security_event
from app.validation import validate_email, validate_password, validate_username

# scrypt cost parameters (OWASP-style minimums: N=2**14, r=8, p=1)
SCRYPT_N = 2**14
SCRYPT_R = 8
SCRYPT_P = 1
SCRYPT_DKLEN = 32
SALT_BYTES = 16

MAX_FAILED_ATTEMPTS = 5
LOCKOUT_SECONDS = 300  # 5 minutes


class AuthError(Exception):
    """Raised when registration or login fails. Message is safe to show users."""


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
    """In-memory user store. Good enough for the MVP; swap for a database later."""

    def __init__(self, clock=time.time):
        self._users = {}  # username -> {"email", "password_hash"}
        self._failed = {}  # username -> failed attempt count
        self._locked_until = {}  # username -> unix timestamp
        self._clock = clock

    def register(self, username, email, password):
        """Validate inputs, then store the user with a hashed password."""
        username = validate_username(username)
        email = validate_email(email)
        password = validate_password(password)

        if username in self._users:
            # Generic message avoids confirming which usernames exist to attackers
            raise AuthError("registration failed")

        self._users[username] = {
            "email": email,
            "password_hash": hash_password(password),
        }
        log_security_event("register", username, True)
        return username

    def login(self, username, password):
        """Return True on success. Raise AuthError on failure or lockout."""
        if not isinstance(username, str) or not isinstance(password, str):
            raise AuthError("invalid username or password")

        if self._is_locked(username):
            log_security_event("login", username, False, "account_locked")
            raise AuthError("account temporarily locked, try again later")

        user = self._users.get(username)
        if user is None:
            # Still run a hash so response time does not reveal unknown usernames
            hash_password(password)
            self._record_failure(username, "unknown_user")
            raise AuthError("invalid username or password")

        if not verify_password(password, user["password_hash"]):
            self._record_failure(username, "bad_password")
            raise AuthError("invalid username or password")

        self._failed.pop(username, None)
        log_security_event("login", username, True)
        return True

    def _is_locked(self, username):
        until = self._locked_until.get(username)
        if until is None:
            return False
        if self._clock() >= until:
            # Lockout expired: clear state
            self._locked_until.pop(username, None)
            self._failed.pop(username, None)
            return False
        return True

    def _record_failure(self, username, reason):
        count = self._failed.get(username, 0) + 1
        self._failed[username] = count
        log_security_event("login", username, False, reason)
        if count >= MAX_FAILED_ATTEMPTS:
            self._locked_until[username] = self._clock() + LOCKOUT_SECONDS
            log_security_event("lockout", username, False, "too_many_failures")
