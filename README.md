# Secure Python Application (MVP)

A small Python application that demonstrates secure coding practices:
input validation, safe password storage, account lockout and security logging.
Uses only the Python standard library.

## Features

| Area | What it does | Module |
|---|---|---|
| Input validation | Strict allow-list rules for username, email and password | `app/validation.py` |
| Password storage | scrypt hashing with a random salt per user; plain-text passwords are never stored | `app/auth.py` |
| Login protection | Account locks for 5 minutes after 5 failed attempts | `app/auth.py` |
| Generic errors | Same message for "wrong password" and "unknown user" to prevent username enumeration | `app/auth.py` |
| Security logging | Logs login, lockout and registration events, never passwords | `app/logging_utils.py` |

## Requirements

- Python 3.9 or newer (tested on Python 3.13)
- No third-party packages

## Run the tests

```bash
python -m unittest discover -v
```

Expected result: `Ran 31 tests ... OK`

## Quick example

```python
from app.auth import UserStore, AuthError

store = UserStore()
store.register("alice_01", "alice@example.com", "Correct-Horse-9battery")

store.login("alice_01", "Correct-Horse-9battery")   # True
try:
    store.login("alice_01", "wrong-password")
except AuthError as e:
    print(e)                                        # invalid username or password
```

## Design decisions

- **Allow-list validation.** Inputs are checked against what is allowed instead of trying to remove bad characters. Unexpected input is rejected.
- **scrypt over plain SHA-256.** scrypt is memory-hard, which makes offline cracking expensive. Each user gets a random 16-byte salt.
- **Constant-time comparison.** `hmac.compare_digest` avoids leaking hash information through timing.
- **Max password length (128).** Stops very long inputs from slowing down the hash function.
- **Lockout after 5 failures.** Slows down brute-force and password-spray attempts. The lockout is per account, not per IP, so it does not block other users.
- **Limitations:** storage is in memory (data is lost on restart), there is no rate limiting per IP, and there is no MFA. These are listed as next steps below.

## Security events

Example log lines:

```
security event=register username=alice success=True detail=
security event=login username=alice success=False detail=bad_password
security event=lockout username=alice success=False detail=too_many_failures
```

These lines can be forwarded to a SIEM such as Splunk or Wazuh to build alerts (for example, 5 failed logins within 2 minutes).

## Project structure

```
secure-python-app/
├── app/
│   ├── __init__.py
│   ├── validation.py
│   ├── auth.py
│   └── logging_utils.py
├── tests/
│   ├── test_validation.py
│   └── test_auth.py
├── README.md
├── requirements.txt
└── .gitignore
```

## Next steps

- Store users in SQLite instead of memory
- Add per-IP rate limiting
- Add a command-line interface for register and login
- Add TOTP-based two-factor authentication
