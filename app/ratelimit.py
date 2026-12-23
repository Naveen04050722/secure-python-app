"""Sliding-window rate limiter.

Limits how many login attempts a single source (for example an IP address or
the local CLI) can make within a time window. This slows down brute-force and
password-spray attacks that spread guesses across many accounts.
"""

import time

RATE_LIMIT_MAX_ATTEMPTS = 20
RATE_LIMIT_WINDOW_SECONDS = 60


class RateLimiter:
    def __init__(self, max_attempts=RATE_LIMIT_MAX_ATTEMPTS,
                 window_seconds=RATE_LIMIT_WINDOW_SECONDS, clock=time.time):
        self._max = max_attempts
        self._window = window_seconds
        self._clock = clock
        self._hits = {}  # source -> list of recent attempt timestamps

    def allow(self, source):
        """Record an attempt from `source`. Return False if it is over the limit."""
        now = self._clock()
        recent = [t for t in self._hits.get(source, []) if now - t < self._window]
        if len(recent) >= self._max:
            self._hits[source] = recent
            return False
        recent.append(now)
        self._hits[source] = recent
        return True
