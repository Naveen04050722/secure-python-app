"""Security event logging.

Logs authentication outcomes so they can be monitored (for example by a SIEM).
Passwords, password hashes and salts are never written to the log.
"""

import logging

SECURITY_LOGGER_NAME = "secure_app.security"


def get_security_logger():
    """Return the logger used for security events."""
    return logging.getLogger(SECURITY_LOGGER_NAME)


def log_security_event(event, username, success, detail=""):
    """Write one security event line.

    Example output:
        security event=login username=alice success=False detail=bad_password
    """
    logger = get_security_logger()
    level = logging.INFO if success else logging.WARNING
    logger.log(
        level,
        "security event=%s username=%s success=%s detail=%s",
        event,
        username,
        success,
        detail,
    )
