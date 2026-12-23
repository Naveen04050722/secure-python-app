import unittest

from app.ratelimit import RateLimiter


class FakeClock:
    def __init__(self):
        self.now = 0.0

    def __call__(self):
        return self.now


class RateLimiterTests(unittest.TestCase):
    def setUp(self):
        self.clock = FakeClock()
        self.limiter = RateLimiter(max_attempts=3, window_seconds=60, clock=self.clock)

    def test_allows_attempts_up_to_limit(self):
        self.assertTrue(all(self.limiter.allow("1.2.3.4") for _ in range(3)))

    def test_blocks_attempt_over_limit(self):
        for _ in range(3):
            self.limiter.allow("1.2.3.4")
        self.assertFalse(self.limiter.allow("1.2.3.4"))

    def test_sources_are_limited_separately(self):
        for _ in range(3):
            self.limiter.allow("1.2.3.4")
        self.assertTrue(self.limiter.allow("5.6.7.8"))

    def test_window_resets_after_time_passes(self):
        for _ in range(3):
            self.limiter.allow("1.2.3.4")
        self.clock.now += 61
        self.assertTrue(self.limiter.allow("1.2.3.4"))


if __name__ == "__main__":
    unittest.main()
