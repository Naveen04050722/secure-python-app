"""Input validation.

Every value coming from outside the program is checked here before it is used.
Rules are deliberately strict: reject unexpected input instead of trying to
clean it up.
"""

import re

USERNAME_PATTERN = re.compile(r"^[a-zA-Z0-9_]{3,20}$")
EMAIL_PATTERN = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")

MIN_PASSWORD_LENGTH = 12
MAX_PASSWORD_LENGTH = 128  # limit protects the hashing function from huge inputs
MAX_EMAIL_LENGTH = 254


class ValidationError(ValueError):
    """Raised when user input does not meet the rules."""


def validate_username(username):
    """Return the username if valid: 3-20 characters, letters, digits or underscore."""
    if not isinstance(username, str):
        raise ValidationError("username must be a string")
    if not USERNAME_PATTERN.fullmatch(username):
        raise ValidationError(
            "username must be 3-20 characters: letters, digits or underscore"
        )
    return username


def validate_email(email):
    """Return the email if it has a plausible format and length."""
    if not isinstance(email, str):
        raise ValidationError("email must be a string")
    if len(email) > MAX_EMAIL_LENGTH or not EMAIL_PATTERN.fullmatch(email):
        raise ValidationError("email format is invalid")
    return email


def validate_password(password):
    """Return the password if it meets the strength rules.

    Rules: 12-128 characters, at least one lowercase letter, one uppercase
    letter, one digit and one symbol. Spaces are not allowed.
    """
    if not isinstance(password, str):
        raise ValidationError("password must be a string")
    if not MIN_PASSWORD_LENGTH <= len(password) <= MAX_PASSWORD_LENGTH:
        raise ValidationError(
            f"password must be {MIN_PASSWORD_LENGTH}-{MAX_PASSWORD_LENGTH} characters"
        )
    if " " in password:
        raise ValidationError("password must not contain spaces")
    if not re.search(r"[a-z]", password):
        raise ValidationError("password needs a lowercase letter")
    if not re.search(r"[A-Z]", password):
        raise ValidationError("password needs an uppercase letter")
    if not re.search(r"[0-9]", password):
        raise ValidationError("password needs a digit")
    if not re.search(r"[^a-zA-Z0-9]", password):
        raise ValidationError("password needs a symbol")
    return password
