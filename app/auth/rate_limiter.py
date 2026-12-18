
import time
from collections import defaultdict, deque
from threading import Lock


class RateLimiter:
    """Simple in-memory sliding-window rate limiter."""

    def __init__(self):
        self.requests = defaultdict(deque)
        self.lock = Lock()

    def is_allowed(
        self,
        key: str,
        limit: int,
        window_seconds: int
    ) -> bool:
        now = time.monotonic()
        window_start = now - window_seconds

        with self.lock:
            timestamps = self.requests[key]

            while timestamps and timestamps[0] <= window_start:
                timestamps.popleft()

            if len(timestamps) >= limit:
                return False

            timestamps.append(now)
            return True
    def reset(self):
        """Clear all stored request timestamps."""
        with self.lock:
            self.requests.clear()