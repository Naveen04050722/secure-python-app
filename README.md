# Secure Python Application

A small Python application that demonstrates secure coding practices:
input validation, safe password storage, two-factor authentication, rate
limiting, account lockout, security logging and SQLite persistence, with a
command-line interface. Uses only the Python standard library.

## Features

| Area | What it does | Module |
|---|---|---|
| Input validation | Strict allow-list rules for username, email and password | `app/validation.py` |
| Password storage | scrypt hashing with a random salt per user; plain-text passwords are never stored | `app/auth.py` |
| Two-factor auth (TOTP) | RFC 6238 six-digit codes, enrolment confirmed before it is turned on | `app/totp.py`, `app/auth.py` |
| Rate limiting | Max 20 login attempts per source per 60 seconds | `app/ratelimit.py` |
| Account lockout | Account locks for 5 minutes after 5 failed attempts | `app/auth.py` |
| Generic errors | Same message for "wrong password" and "unknown user" to prevent username enumeration | `app/auth.py` |
| Persistence | Users stored in SQLite (file or in memory) | `app/auth.py` |
| Security logging | Logs login, lockout, 2FA and registration events, never passwords | `app/logging_utils.py` |
| Command-line interface | `register`, `login`, `enable-2fa`; passwords typed with a hidden prompt | `app/cli.py` |

## Requirements

- Python 3.9 or newer (tested on Python 3.10 and 3.13)
- No third-party packages

## Run the tests

```bash
python -m unittest discover -v
```

Expected result: `Ran 58 tests ... OK`

## Use the command line

Create an account (you will be asked for the password twice):

```bash
python -m app.cli register alice alice@example.com
```

Log in:

```bash
python -m app.cli login alice
```

Turn on two-factor authentication. The command prints a secret and an `otpauth://` URI. Add it to an authenticator app (Google Authenticator, Microsoft Authenticator, Authy, and so on), then type the 6-digit code shown to confirm:

```bash
python -m app.cli enable-2fa alice
```

After this, `login` asks for a code as well as the password.

By default, data is stored in `secure_app.db` in the current folder. Use `--db` to choose another file:

```bash
python -m app.cli --db test.db register bob bob@example.com
```

## Use it from Python

```python
from app.auth import UserStore, AuthError, TwoFactorRequired

store = UserStore("users.db")   # or UserStore() for in-memory storage
store.register("alice_01", "alice@example.com", "Correct-Horse-9battery")

store.login("alice_01", "Correct-Horse-9battery")   # True (if 2FA is off)
try:
    store.login("alice_01", "wrong-password")
except AuthError as e:
    print(e)                                        # invalid username or password
store.close()
```

## Design decisions

- **Allow-list validation.** Inputs are checked against what is allowed instead of trying to remove bad characters. Unexpected input is rejected.
- **scrypt over plain SHA-256.** scrypt is memory-hard, which makes offline cracking expensive. Each user gets a random 16-byte salt.
- **Constant-time comparison.** `hmac.compare_digest` is used for password hashes and TOTP codes to avoid leaking information through timing.
- **Max password length (128).** Stops very long inputs from slowing down the hash function.
- **Two-factor enrolment is confirmed first.** The secret only becomes active after the user enters a valid code, so a mistyped setup cannot lock someone out.
- **Rate limit and lockout work together.** Rate limiting slows attackers who try many accounts from one source. Lockout protects one account from repeated guesses.
- **Parameterised SQL.** All database queries use `?` placeholders, so user input cannot change the SQL.
- **Passwords never on the command line.** The CLI uses a hidden prompt, so passwords do not appear in shell history or process lists.

## Limitations (be honest about these)

- The rate limiter lives in memory, so it resets when the program restarts. It is per process, not shared across servers.
- TOTP codes are not tracked after use, so a code could be replayed within its 30-second window (plus the one-step drift allowance).
- There is no password reset or account deletion.
- There is no web interface or HTTPS, so this is a learning MVP, not a production login service.
- Failed-login state is stored for unknown usernames too, so the database can grow if someone guesses many random names.

## Security events

Example log lines:

```
security event=register username=alice success=True detail=
security event=login username=alice success=False detail=bad_password
security event=login username=alice success=False detail=totp_required
security event=login username=alice success=False detail=rate_limited
security event=lockout username=alice success=False detail=too_many_failures
security event=enable_2fa username=alice success=True detail=
```

These lines can be forwarded to a SIEM such as Splunk or Wazuh to build alerts (for example, 5 failed logins within 2 minutes).

## Project structure

```
secure-python-app/
├── app/
│   ├── __init__.py
│   ├── auth.py            # users, login, lockout, 2FA, SQLite storage
│   ├── cli.py             # command-line interface
│   ├── logging_utils.py   # security event logging
│   ├── ratelimit.py       # sliding-window rate limiter
│   ├── totp.py            # TOTP (RFC 6238) using only the standard library
│   └── validation.py      # input validation rules
├── tests/
│   ├── test_auth.py
│   ├── test_cli.py
│   ├── test_ratelimit.py
│   ├── test_totp.py
│   └── test_validation.py
├── README.md
├── requirements.txt
└── .gitignore
```

## Possible next steps

- Track used TOTP codes to prevent replay
- Add password reset and account deletion
- Move the rate limiter to a shared store such as Redis
- Build a small web interface with HTTPS
