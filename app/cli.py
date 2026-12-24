"""Command-line interface.

Examples:
    python -m app.cli register alice alice@example.com
    python -m app.cli login alice
    python -m app.cli enable-2fa alice

Passwords are typed with a hidden prompt and are never passed as arguments,
so they do not appear in shell history or process lists.
"""
import logging
import argparse
import getpass
import sys

from app.auth import AuthError, TwoFactorRequired, UserStore
from app.totp import provisioning_uri

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(message)s",
    handlers=[
        logging.FileHandler("secure_app.log"),
        logging.StreamHandler()
    ]
)
DEFAULT_DB = "secure_app.db"


def build_parser():
    parser = argparse.ArgumentParser(prog="secure-app", description="Secure login demo")
    parser.add_argument("--db", default=DEFAULT_DB, help="SQLite database file")
    sub = parser.add_subparsers(dest="command", required=True)

    reg = sub.add_parser("register", help="create an account")
    reg.add_argument("username")
    reg.add_argument("email")

    login = sub.add_parser("login", help="log in")
    login.add_argument("username")

    twofa = sub.add_parser("enable-2fa", help="turn on two-factor authentication")
    twofa.add_argument("username")

    return parser


def run_register(store, args):
    password = getpass.getpass("Choose a password: ")
    confirm = getpass.getpass("Repeat password: ")
    if password != confirm:
        print("Passwords do not match.")
        return 1
    store.register(args.username, args.email, password)
    print(f"Account '{args.username}' created.")
    return 0


def run_login(store, args):
    password = getpass.getpass("Password: ")
    try:
        store.login(args.username, password, source="cli")
    except TwoFactorRequired:
        code = input("Two-factor code: ").strip()
        store.login(args.username, password, source="cli", totp_code=code)
    print(f"Logged in as '{args.username}'.")
    return 0


def run_enable_2fa(store, args):
    password = getpass.getpass("Password: ")
    secret = store.enable_2fa(args.username, password)
    print("Add this account to your authenticator app:")
    print(f"  Secret: {secret}")
    print(f"  URI:    {provisioning_uri(secret, args.username)}")
    code = input("Enter the 6-digit code shown in the app to confirm: ").strip()
    store.confirm_2fa(args.username, code)
    print("Two-factor authentication is now on.")
    return 0


COMMANDS = {
    "register": run_register,
    "login": run_login,
    "enable-2fa": run_enable_2fa,
}


def main(argv=None):
    args = build_parser().parse_args(argv)
    store = UserStore(db_path=args.db)
    try:
        return COMMANDS[args.command](store, args)
    except AuthError as error:
        print(f"Error: {error}")
        return 1
    except ValueError as error:  # validation errors
        print(f"Error: {error}")
        return 1
    finally:
        store.close()


if __name__ == "__main__":
    sys.exit(main())

