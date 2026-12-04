"""
SafeNet-AI rate limiting

A small in-memory sliding-window limiter. State lives in this process,
so on Vercel each function instance counts separately and the limits
are approximate. Strict limits need a shared store (Postgres, Redis).
"""

import threading
import time
from collections import deque


_lock = threading.Lock()
_hits = {}
_last_sweep = 0.0


def allow(bucket, key, limit, window_seconds):
    """
    Record one hit for (bucket, key). Returns (allowed, retry_after_seconds).
    """

    global _last_sweep

    now = time.monotonic()
    cutoff = now - window_seconds

    with _lock:
        hits = _hits.setdefault((bucket, key), deque())

        while hits and hits[0] <= cutoff:
            hits.popleft()

        if len(hits) >= limit:
            return False, max(1, int(hits[0] + window_seconds - now) + 1)

        hits.append(now)

        # Drop idle keys now and then so memory stays bounded
        if now - _last_sweep > 300:
            _last_sweep = now
            for k in [k for k, v in _hits.items() if not v or v[-1] <= now - 3600]:
                del _hits[k]

    return True, 0


def reset():
    """Clear all counters (tests)."""
    with _lock:
        _hits.clear()
