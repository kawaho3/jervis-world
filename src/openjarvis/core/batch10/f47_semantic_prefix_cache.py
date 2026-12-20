"""R38-F47: Semantic Embedding & Prefix Cache.

Provides a tenant-isolated semantic embedding and prefix cache backed by SQLite
WAL storage. Computes tenant-salted SHA-256 cache keys, validates embedding
vectors (2..64 finite floats, non-zero norm) and TTL bounds [10, 86400], and
performs real cosine similarity lookup scoped strictly to the authenticated
tenant with expiration checks and atomic hit_count increments.
"""

from __future__ import annotations

import hashlib
import json
import math
import sqlite3
import threading
import time
import uuid
from typing import Any

from pydantic import BaseModel, Field

from openjarvis.core.batch1._shared import (
    AdaptiveTokenBucketLimiter,
    Batch01ConflictError,
    Batch01ValidationError,
    SlidingWindowCircuitBreaker,
    canonical_json,
)

EVENT_TYPE_F47 = "com.kestrel.r38.semantic_embedding_prefix_cache.v1"
MIN_TTL_SECONDS = 10
MAX_TTL_SECONDS = 86400
MIN_EMBEDDING_DIM = 2
MAX_EMBEDDING_DIM = 64
ALLOWED_CACHE_STATUSES: frozenset[str] = frozenset({"active", "stale", "evicted"})


class SemanticCacheEntryRequest(BaseModel):
    """Create or replay a tenant-scoped semantic prefix cache entry."""

    prefix: str = Field(..., min_length=1, max_length=20000)
    embedding: list[float] = Field(...)
    response_text: str = Field(..., min_length=1, max_length=50000)
    ttl_seconds: int = Field(default=300)
    metadata: dict[str, Any] = Field(default_factory=dict)


class SemanticCacheLookupRequest(BaseModel):
    """Lookup cached responses by cosine similarity within the caller tenant."""

    embedding: list[float] = Field(...)
    prefix: str | None = Field(default=None, max_length=20000)
    min_similarity: float = Field(default=0.85)


class SemanticCacheUpdateRequest(BaseModel):
    """Optimistic-lock update for a semantic cache entry."""

    expected_version: int = Field(..., ge=1)
    status: str = Field(..., min_length=2, max_length=32)
    response_text: str | None = Field(default=None, max_length=50000)
    ttl_seconds: int | None = Field(default=None)


def validate_ttl_seconds(ttl_seconds: int) -> int:
    """Validate that ttl_seconds is within [10, 86400]."""
    if isinstance(ttl_seconds, bool) or not isinstance(ttl_seconds, int):
        raise Batch01ValidationError("ttl_seconds must be an integer.")
    if ttl_seconds < MIN_TTL_SECONDS or ttl_seconds > MAX_TTL_SECONDS:
        raise Batch01ValidationError(
            f"ttl_seconds must be between {MIN_TTL_SECONDS} and {MAX_TTL_SECONDS}."
        )
    return ttl_seconds


def validate_embedding(embedding: list[float]) -> list[float]:
    """Validate embedding length (2..64), finiteness, and non-zero L2 norm."""
    if not isinstance(embedding, list):
        raise Batch01ValidationError("embedding must be a list of floats.")
    dim = len(embedding)
    if dim < MIN_EMBEDDING_DIM or dim > MAX_EMBEDDING_DIM:
        raise Batch01ValidationError(
            f"embedding dimension must be between {MIN_EMBEDDING_DIM} and "
            f"{MAX_EMBEDDING_DIM}."
        )
    cleaned: list[float] = []
    sum_sq = 0.0
    for val in embedding:
        if isinstance(val, bool) or not isinstance(val, (int, float)):
            raise Batch01ValidationError("embedding entries must be numbers.")
        fval = float(val)
        if not math.isfinite(fval):
            raise Batch01ValidationError("embedding entries must be finite floats.")
        cleaned.append(fval)
        sum_sq += fval * fval
    if sum_sq <= 0.0:
        raise Batch01ValidationError("embedding vector must have non-zero norm.")
    return cleaned


def compute_prefix_hash(prefix: str) -> str:
    """Compute SHA-256 hex digest for the normalized prompt prefix."""
    return hashlib.sha256(prefix.encode("utf-8")).hexdigest()


def compute_tenant_salted_key(
    *,
    tenant_id: str,
    prefix_hash: str,
    signing_secret: str = "",
) -> str:
    """Compute a tenant-salted SHA-256 cache key isolating tenants."""
    salt = hashlib.sha256(
        f"openjarvis-f47-salt:{signing_secret}:{tenant_id}".encode("utf-8")
    ).hexdigest()
    material = f"{tenant_id}:{salt}:{prefix_hash}".encode("utf-8")
    return hashlib.sha256(material).hexdigest()


def cosine_similarity(vec_a: list[float], vec_b: list[float]) -> float:
    """Compute cosine similarity between two non-zero vectors of equal dim."""
    if len(vec_a) != len(vec_b):
        raise Batch01ValidationError("embedding dimensions must match.")
    dot = 0.0
    norm_a_sq = 0.0
    norm_b_sq = 0.0
    for a, b in zip(vec_a, vec_b, strict=True):
        dot += a * b
        norm_a_sq += a * a
        norm_b_sq += b * b
    if norm_a_sq <= 0.0 or norm_b_sq <= 0.0:
        raise Batch01ValidationError("embedding vectors must have non-zero norm.")
    return dot / (math.sqrt(norm_a_sq) * math.sqrt(norm_b_sq))


class SemanticPrefixCacheRepository:
    """SQLite WAL-backed repository for R38-F47 semantic prefix cache."""

    def __init__(self, db_path: str) -> None:
        self._db_path = db_path
        self._lock = threading.RLock()
        self._degraded_tenants: set[str] = set()
        self.circuit_breaker = SlidingWindowCircuitBreaker()
        self.rate_limiter = AdaptiveTokenBucketLimiter()
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self._db_path, timeout=30.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        return conn

    def _init_schema(self) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS
                    jervis_world_semantic_cache_entries_f47 (
                        id TEXT PRIMARY KEY,
                        tenant_id TEXT NOT NULL,
                        idempotency_key TEXT NOT NULL,
                        tenant_salted_key TEXT NOT NULL,
                        prefix_hash TEXT NOT NULL,
                        embedding_json TEXT NOT NULL,
                        response_text TEXT NOT NULL,
                        ttl_seconds INTEGER NOT NULL,
                        expires_at DOUBLE PRECISION NOT NULL,
                        hit_count INTEGER NOT NULL DEFAULT 0,
                        status TEXT NOT NULL,
                        version INTEGER NOT NULL DEFAULT 1,
                        payload_json TEXT NOT NULL,
                        payload_hash TEXT NOT NULL,
                        audit_checksum TEXT NOT NULL,
                        degraded_fallback_used INTEGER NOT NULL DEFAULT 0,
                        created_at DOUBLE PRECISION NOT NULL,
                        updated_at DOUBLE PRECISION NOT NULL,
                        UNIQUE (tenant_id, idempotency_key)
                    )
                """
            )
            conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_f47_tenant_updated
                    ON jervis_world_semantic_cache_entries_f47
                        (tenant_id, updated_at)
                """
            )
            conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_f47_tenant_expires
                    ON jervis_world_semantic_cache_entries_f47
                        (tenant_id, status, expires_at)
                """
            )

    @staticmethod
    def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "tenant_id": row["tenant_id"],
            "idempotency_key": row["idempotency_key"],
            "tenant_salted_key": row["tenant_salted_key"],
            "prefix_hash": row["prefix_hash"],
            "embedding": json.loads(row["embedding_json"]),
            "response_text": row["response_text"],
            "ttl_seconds": int(row["ttl_seconds"]),
            "expires_at": float(row["expires_at"]),
            "hit_count": int(row["hit_count"]),
            "status": row["status"],
            "version": int(row["version"]),
            "payload": json.loads(row["payload_json"]),
            "payload_hash": row["payload_hash"],
            "audit_checksum": row["audit_checksum"],
            "degraded_fallback_used": bool(row["degraded_fallback_used"]),
            "created_at": float(row["created_at"]),
            "updated_at": float(row["updated_at"]),
        }

    def create(
        self,
        *,
        tenant_id: str,
        idempotency_key: str,
        payload: SemanticCacheEntryRequest,
        signing_secret: str = "",
    ) -> tuple[dict[str, Any], bool]:
        if not idempotency_key.strip():
            raise Batch01ValidationError("Idempotency-Key must not be empty.")
        if not payload.prefix.strip():
            raise Batch01ValidationError("prefix must not be empty.")
        if not payload.response_text.strip():
            raise Batch01ValidationError("response_text must not be empty.")

        ttl = validate_ttl_seconds(payload.ttl_seconds)
        embedding = validate_embedding(payload.embedding)
        payload_hash = hashlib.sha256(
            canonical_json(payload.model_dump()).encode("utf-8")
        ).hexdigest()

        with self._lock, self._connect() as conn:
            existing = conn.execute(
                "SELECT * FROM jervis_world_semantic_cache_entries_f47 "
                "WHERE tenant_id = ? AND idempotency_key = ?",
                (tenant_id, idempotency_key),
            ).fetchone()
            if existing is not None:
                if existing["payload_hash"] != payload_hash:
                    raise Batch01ConflictError(
                        "Idempotency-Key already used with a different payload."
                    )
                return self._row_to_dict(existing), False

            record_id = f"f47_{uuid.uuid4().hex[:16]}"
            prefix_hash = compute_prefix_hash(payload.prefix)
            tenant_salted_key = compute_tenant_salted_key(
                tenant_id=tenant_id,
                prefix_hash=prefix_hash,
                signing_secret=signing_secret,
            )
            now = time.time()
            expires_at = now + float(ttl)
            embedding_json = canonical_json(embedding)
            payload_json = canonical_json(payload.model_dump())
            audit_checksum = hashlib.sha256(
                f"{record_id}:{tenant_id}:{tenant_salted_key}:{payload_hash}".encode(
                    "utf-8"
                )
            ).hexdigest()
            degraded = 1 if self.circuit_breaker.is_open(tenant_id) else 0

            conn.execute(
                """
                INSERT INTO jervis_world_semantic_cache_entries_f47 (
                    id, tenant_id, idempotency_key, tenant_salted_key,
                    prefix_hash, embedding_json, response_text, ttl_seconds,
                    expires_at, hit_count, status, version, payload_json,
                    payload_hash, audit_checksum, degraded_fallback_used,
                    created_at, updated_at
                ) VALUES (
                    ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
                )
                """,
                (
                    record_id,
                    tenant_id,
                    idempotency_key,
                    tenant_salted_key,
                    prefix_hash,
                    embedding_json,
                    payload.response_text,
                    ttl,
                    expires_at,
                    0,
                    "active",
                    1,
                    payload_json,
                    payload_hash,
                    audit_checksum,
                    degraded,
                    now,
                    now,
                ),
            )
            row = conn.execute(
                "SELECT * FROM jervis_world_semantic_cache_entries_f47 WHERE id = ?",
                (record_id,),
            ).fetchone()
            assert row is not None
            return self._row_to_dict(row), True

    def lookup(
        self,
        *,
        tenant_id: str,
        payload: SemanticCacheLookupRequest,
        signing_secret: str = "",
    ) -> dict[str, Any]:
        query_vec = validate_embedding(payload.embedding)
        if (
            not math.isfinite(payload.min_similarity)
            or payload.min_similarity < 0.0
            or payload.min_similarity > 1.0
        ):
            raise Batch01ValidationError(
                "min_similarity must be a finite float in [0.0, 1.0]."
            )

        now = time.time()
        salted_filter: str | None = None
        if payload.prefix is not None and payload.prefix.strip():
            prefix_hash = compute_prefix_hash(payload.prefix)
            salted_filter = compute_tenant_salted_key(
                tenant_id=tenant_id,
                prefix_hash=prefix_hash,
                signing_secret=signing_secret,
            )

        with self._lock, self._connect() as conn:
            if salted_filter is not None:
                rows = conn.execute(
                    "SELECT * FROM jervis_world_semantic_cache_entries_f47 "
                    "WHERE tenant_id = ? AND status = 'active' "
                    "AND expires_at > ? AND tenant_salted_key = ?",
                    (tenant_id, now, salted_filter),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM jervis_world_semantic_cache_entries_f47 "
                    "WHERE tenant_id = ? AND status = 'active' "
                    "AND expires_at > ?",
                    (tenant_id, now),
                ).fetchall()

            best_row: sqlite3.Row | None = None
            best_sim = -1.0
            for row in rows:
                candidate = json.loads(row["embedding_json"])
                if len(candidate) != len(query_vec):
                    continue
                sim = cosine_similarity(query_vec, candidate)
                if sim > best_sim:
                    best_sim = sim
                    best_row = row

            if best_row is None or best_sim < payload.min_similarity:
                return {
                    "hit": False,
                    "similarity": round(max(0.0, best_sim), 6)
                    if best_row is not None
                    else 0.0,
                    "response_text": None,
                    "item": None,
                }

            conn.execute(
                "UPDATE jervis_world_semantic_cache_entries_f47 "
                "SET hit_count = hit_count + 1, updated_at = ? "
                "WHERE id = ? AND tenant_id = ?",
                (now, best_row["id"], tenant_id),
            )
            updated = conn.execute(
                "SELECT * FROM jervis_world_semantic_cache_entries_f47 "
                "WHERE id = ? AND tenant_id = ?",
                (best_row["id"], tenant_id),
            ).fetchone()
            assert updated is not None
            record = self._row_to_dict(updated)
            return {
                "hit": True,
                "similarity": round(best_sim, 6),
                "response_text": record["response_text"],
                "item": record,
            }

    def list_by_tenant(self, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
        safe_limit = max(1, min(limit, 200))
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM jervis_world_semantic_cache_entries_f47 "
                "WHERE tenant_id = ? ORDER BY updated_at DESC LIMIT ?",
                (tenant_id, safe_limit),
            ).fetchall()
        return [self._row_to_dict(r) for r in rows]

    def get_by_id(self, item_id: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM jervis_world_semantic_cache_entries_f47 WHERE id = ?",
                (item_id,),
            ).fetchone()
        return self._row_to_dict(row) if row is not None else None

    def update(
        self,
        *,
        item_id: str,
        tenant_id: str,
        payload: SemanticCacheUpdateRequest,
    ) -> dict[str, Any] | None:
        if payload.status not in ALLOWED_CACHE_STATUSES:
            raise Batch01ValidationError(
                f"Invalid status '{payload.status}'. "
                f"Allowed: {sorted(ALLOWED_CACHE_STATUSES)}."
            )
        new_ttl: int | None = None
        if payload.ttl_seconds is not None:
            new_ttl = validate_ttl_seconds(payload.ttl_seconds)
        if payload.response_text is not None and not payload.response_text.strip():
            raise Batch01ValidationError("response_text must not be empty.")

        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM jervis_world_semantic_cache_entries_f47 WHERE id = ?",
                (item_id,),
            ).fetchone()
            if row is None:
                return None
            if row["tenant_id"] != tenant_id:
                raise PermissionError("Cross-tenant update denied")
            if int(row["version"]) != payload.expected_version:
                raise Batch01ConflictError(
                    f"Version conflict: expected {payload.expected_version}, "
                    f"actual {row['version']}."
                )
            now = time.time()
            new_version = int(row["version"]) + 1
            ttl_val = new_ttl if new_ttl is not None else int(row["ttl_seconds"])
            expires_at = (
                now + float(new_ttl)
                if new_ttl is not None
                else float(row["expires_at"])
            )
            response_text = (
                payload.response_text
                if payload.response_text is not None
                else row["response_text"]
            )
            new_checksum = hashlib.sha256(
                f"{item_id}:{tenant_id}:{new_version}:{payload.status}".encode("utf-8")
            ).hexdigest()
            conn.execute(
                "UPDATE jervis_world_semantic_cache_entries_f47 "
                "SET status = ?, response_text = ?, ttl_seconds = ?, "
                "expires_at = ?, version = ?, audit_checksum = ?, "
                "updated_at = ? "
                "WHERE id = ? AND version = ?",
                (
                    payload.status,
                    response_text,
                    ttl_val,
                    expires_at,
                    new_version,
                    new_checksum,
                    now,
                    item_id,
                    payload.expected_version,
                ),
            )
            updated = conn.execute(
                "SELECT * FROM jervis_world_semantic_cache_entries_f47 WHERE id = ?",
                (item_id,),
            ).fetchone()
            assert updated is not None
            return self._row_to_dict(updated)

    def delete(self, *, item_id: str, tenant_id: str) -> bool | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT tenant_id FROM jervis_world_semantic_cache_entries_f47 "
                "WHERE id = ?",
                (item_id,),
            ).fetchone()
            if row is None:
                return None
            if row["tenant_id"] != tenant_id:
                return False
            conn.execute(
                "DELETE FROM jervis_world_semantic_cache_entries_f47 WHERE id = ?",
                (item_id,),
            )
            return True
