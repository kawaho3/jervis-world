"""Shared Batch 01 primitives: CloudEvents 1.0, circuit breaker, rate limiter."""

from __future__ import annotations

import json
import threading
import time
import uuid
from collections import deque
from datetime import datetime, timezone
from typing import Any


class Batch01ConflictError(Exception):
    """Raised on idempotency payload mismatch or optimistic lock version conflict."""


class Batch01ValidationError(Exception):
    """Raised on domain validation failure (400)."""


def canonical_json(data: Any) -> str:
    """Serialize data deterministically for SHA-256 hashing."""
    return json.dumps(data, sort_keys=True, separators=(",", ":"))


def build_cloudevent(
    *,
    event_type: str,
    source: str,
    tenant_id: str,
    data: dict[str, Any],
) -> dict[str, Any]:
    """Construct a CloudEvents 1.0 compliant event envelope."""
    return {
        "specversion": "1.0",
        "id": f"evt_{uuid.uuid4().hex}",
        "source": source,
        "type": event_type,
        "datacontenttype": "application/json",
        "time": datetime.now(timezone.utc).isoformat(),
        "tenantid": tenant_id,
        "data": data,
    }


class SlidingWindowCircuitBreaker:
    """Per-tenant sliding-window circuit breaker (5 failures within 30 seconds)."""

    def __init__(
        self,
        *,
        failure_threshold: int = 5,
        window_seconds: float = 30.0,
    ) -> None:
        self._threshold = failure_threshold
        self._window = window_seconds
        self._lock = threading.RLock()
        self._failures: dict[str, deque[float]] = {}

    def _prune(self, tenant_id: str, now: float) -> deque[float]:
        q = self._failures.setdefault(tenant_id, deque())
        cutoff = now - self._window
        while q and q[0] < cutoff:
            q.popleft()
        return q

    def record_failure(self, tenant_id: str) -> None:
        now = time.monotonic()
        with self._lock:
            q = self._prune(tenant_id, now)
            q.append(now)

    def record_success(self, tenant_id: str) -> None:
        with self._lock:
            self._failures.pop(tenant_id, None)

    def is_open(self, tenant_id: str) -> bool:
        now = time.monotonic()
        with self._lock:
            q = self._prune(tenant_id, now)
            return len(q) >= self._threshold

    def status(self, tenant_id: str) -> dict[str, Any]:
        now = time.monotonic()
        with self._lock:
            q = self._prune(tenant_id, now)
            return {
                "open": len(q) >= self._threshold,
                "recent_failures": len(q),
                "threshold": self._threshold,
                "window_seconds": self._window,
            }


class AdaptiveTokenBucketLimiter:
    """Per-tenant token-bucket rate limiter returning 429 on exhaustion."""

    def __init__(
        self,
        *,
        capacity: float = 60.0,
        refill_per_second: float = 2.0,
    ) -> None:
        self._capacity = capacity
        self._refill = refill_per_second
        self._lock = threading.RLock()
        self._buckets: dict[str, tuple[float, float]] = {}

    def allow(self, tenant_id: str, cost: float = 1.0) -> bool:
        now = time.monotonic()
        with self._lock:
            tokens, last = self._buckets.get(tenant_id, (self._capacity, now))
            elapsed = max(0.0, now - last)
            tokens = min(self._capacity, tokens + elapsed * self._refill)
            if tokens < cost:
                self._buckets[tenant_id] = (tokens, now)
                return False
            self._buckets[tenant_id] = (tokens - cost, now)
            return True
