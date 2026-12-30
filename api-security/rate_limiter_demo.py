"""Thread-safe sliding-window rate limiter for API abuse prevention."""

from __future__ import annotations

import threading
import time
from collections import deque
from dataclasses import dataclass


@dataclass(frozen=True)
class RateLimitResult:
    allowed: bool
    remaining: int
    retry_after_seconds: float


class SlidingWindowRateLimiter:
    """In-memory per-key sliding-window rate limiter (use Redis/shared store in production)."""

    def __init__(self, max_requests: int, window_seconds: float) -> None:
        if max_requests <= 0 or window_seconds <= 0:
            raise ValueError("max_requests and window_seconds must be positive.")
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._buckets: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    def check(self, key: str, now: float | None = None) -> RateLimitResult:
        """Record a request if within quota and return the rate-limit decision."""
        ts = time.monotonic() if now is None else now
        cutoff = ts - self.window_seconds

        with self._lock:
            bucket = self._buckets.setdefault(key, deque())
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()

            if len(bucket) >= self.max_requests:
                retry_after = max(0.0, self.window_seconds - (ts - bucket[0]))
                return RateLimitResult(allowed=False, remaining=0, retry_after_seconds=retry_after)

            bucket.append(ts)
            return RateLimitResult(
                allowed=True,
                remaining=self.max_requests - len(bucket),
                retry_after_seconds=0.0,
            )


if __name__ == "__main__":
    limiter = SlidingWindowRateLimiter(max_requests=3, window_seconds=10.0)
    for i in range(1, 5):
        decision = limiter.check("client-198.51.100.10", now=100.0 + i)
        print(f"Request {i}: {decision}")
