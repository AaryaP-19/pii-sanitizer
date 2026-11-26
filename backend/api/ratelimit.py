"""Per-key rate limiting: a rolling one-minute window, held in process.

Single-process by design — it matches how this service is deployed today. Swap
the backing store for Redis if the API is ever run multi-worker.
"""

import threading
import time
from collections import defaultdict, deque
from dataclasses import dataclass
from typing import Deque, Dict

WINDOW_SECONDS = 60.0


@dataclass
class RateLimitState:
    """What the caller needs to build headers or a 429 body."""

    allowed: bool
    limit: int
    remaining: int
    retry_after: int


class RateLimiter:
    """Counts requests per key inside a rolling window."""

    def __init__(self, window_seconds: float = WINDOW_SECONDS):
        self._window = window_seconds
        self._hits: Dict[str, Deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def check(self, key_id: str, limit: int) -> RateLimitState:
        """Record a request and say whether it is within the key's limit."""
        now = time.monotonic()
        cutoff = now - self._window

        with self._lock:
            hits = self._hits[key_id]
            while hits and hits[0] <= cutoff:
                hits.popleft()

            if len(hits) >= limit:
                retry_after = max(1, int(self._window - (now - hits[0])) + 1)
                return RateLimitState(
                    allowed=False, limit=limit, remaining=0, retry_after=retry_after
                )

            hits.append(now)
            return RateLimitState(
                allowed=True,
                limit=limit,
                remaining=max(0, limit - len(hits)),
                retry_after=0,
            )

    def reset(self, key_id: str = None) -> None:
        """Clear counters — used by tests and by key rotation."""
        with self._lock:
            if key_id is None:
                self._hits.clear()
            else:
                self._hits.pop(key_id, None)


#: Process-wide limiter used by the FastAPI dependency.
limiter = RateLimiter()
