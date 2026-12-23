"""Time-based one-time passwords (TOTP, RFC 6238) using only the standard library.

Used as the second factor after a password. Codes are 6 digits and change every
30 seconds. Verification accepts one step before and after the current time to
allow for clock drift.
"""

import base64
import hashlib
import hmac
import secrets
import struct
import time
from urllib.parse import quote

TOTP_STEP_SECONDS = 30
TOTP_DIGITS = 6


def new_secret():
    """Return a random 160-bit secret encoded as base32 (the format apps expect)."""
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii")


def _hotp(key, counter, digits):
    """HOTP (RFC 4226): HMAC-SHA1 over the counter, dynamically truncated."""
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    value = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(value % (10 ** digits)).zfill(digits)


def totp(secret_b32, timestamp, digits=TOTP_DIGITS):
    """Return the TOTP code for a given unix timestamp."""
    key = base64.b32decode(secret_b32, casefold=True)
    return _hotp(key, int(timestamp // TOTP_STEP_SECONDS), digits)


def verify_totp(secret_b32, code, timestamp=None, window=1):
    """Return True if `code` matches the current step or `window` steps either side."""
    if timestamp is None:
        timestamp = time.time()
    if not isinstance(code, str) or len(code) != TOTP_DIGITS or not code.isdigit():
        return False
    matched = False
    for drift in range(-window, window + 1):
        expected = totp(secret_b32, timestamp + drift * TOTP_STEP_SECONDS)
        if hmac.compare_digest(expected, code):
            matched = True
    return matched


def provisioning_uri(secret_b32, username, issuer="SecureApp"):
    """Return an otpauth:// URI that authenticator apps can import (or turn into a QR code)."""
    label = quote(f"{issuer}:{username}")
    return f"otpauth://totp/{label}?secret={secret_b32}&issuer={quote(issuer)}"
