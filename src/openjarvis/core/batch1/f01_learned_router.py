"""R38-F01: Learned Multi-Provider AI Model Router (SQLite WAL + Circuit Breaker)."""

from __future__ import annotations

import hmac
import threading
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field

from openjarvis.core.batch1._shared import (
    Batch01ConflictError,
    Batch01ValidationError,
    SlidingWindowCircuitBreaker,
    canonical_json,
)
from openjarvis.core.platform_auth import sha256_hex
from openjarvis.core.platform_database import (
    RepositoryDatabase,
    Transaction,
    database_for,
)

EVENT_TYPE_F01 = "com.kestrel.r38.learned_multi_provider_ai_model_router.v1"
ENTITY_F01 = "jervis_world_core_f01_state_f01"

# Only route to supported pairs. Historical rows can contain operator-edited
# model names; those are not evidence for a configured provider/model pair.
_BALANCED_MODELS = {
    "llama-3.1-8b-instruct": "local-vllm",
    "claude-3-7-sonnet": "anthropic",
    "gemini-2.5-flash": "google",
}
_LEARNING_WINDOW = 200


_SCHEMA_SQL = f"""
CREATE TABLE IF NOT EXISTS {ENTITY_F01} (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    query TEXT NOT NULL,
    selected_provider TEXT NOT NULL,
    selected_model TEXT NOT NULL,
    complexity_score DOUBLE PRECISION NOT NULL,
    status TEXT NOT NULL,
    version INTEGER NOT NULL DEFAULT 1,
    payload_json TEXT NOT NULL,
    payload_hash TEXT NOT NULL,
    audit_checksum TEXT NOT NULL,
    degraded_fallback_used INTEGER NOT NULL DEFAULT 0,
    created_at DOUBLE PRECISION NOT NULL,
    updated_at DOUBLE PRECISION NOT NULL,
    UNIQUE (tenant_id, idempotency_key)
);
CREATE INDEX IF NOT EXISTS idx_f01_tenant_updated
    ON {ENTITY_F01} (tenant_id, updated_at);
CREATE TABLE IF NOT EXISTS jw_f01_dispatches (
    tenant_id TEXT NOT NULL,
    route_id TEXT NOT NULL,
    outcome TEXT NOT NULL,
    elapsed_ms DOUBLE PRECISION,
    PRIMARY KEY (tenant_id, route_id)
);
CREATE TABLE IF NOT EXISTS jw_f01_retired_keys (
    tenant_id TEXT NOT NULL,
    key_hash TEXT NOT NULL,
    PRIMARY KEY (tenant_id, key_hash)
);

"""


class RouteCreateRequest(BaseModel):
    """Input payload for routing a query across AI providers."""

    model_config = ConfigDict(extra="forbid")

    query: str = Field(min_length=1, max_length=16384)
    priority: Literal["cost", "balanced", "quality"] = "balanced"
    max_latency_ms: int = Field(default=5000, ge=50, le=120000)
    allow_offline_fallback: bool = True
    local_only: bool = Field(default=False, strict=True)


class RouteUpdateRequest(BaseModel):
    """Optimistic-lock update payload for a persisted route decision."""

    model_config = ConfigDict(extra="forbid")

    expected_version: int = Field(ge=1)
    status: Literal["ROUTED", "COMPLETED", "DEGRADED", "ARCHIVED"]
    selected_model: Optional[str] = Field(default=None, min_length=1, max_length=128)


def score_and_select_model(
    query: str,
    *,
    priority: str,
    degraded: bool = False,
) -> tuple[str, str, float]:
    """Deterministic complexity classifier & multi-provider selector."""
    tokens = query.split()
    code_markers = sum(
        1 for kw in ("def ", "class ", "SELECT ", "```", "async ", "=>") if kw in query
    )
    score = min(1.0, round(len(tokens) / 80.0 + code_markers * 0.25, 4))
    if degraded:
        return ("local-ollama", "qwen2.5:7b-instruct", score)
    if priority == "cost" or score < 0.30:
        return ("local-vllm", "llama-3.1-8b-instruct", score)
    if priority == "quality" or score >= 0.65:
        return ("anthropic", "claude-3-7-sonnet", score)
    return ("google", "gemini-2.5-flash", score)


@dataclass(frozen=True)
class _Outcome:
    query: str
    model: str
    outcome: str
    feedback: float | None = None


@dataclass(frozen=True)
class _TenantOutcomes:
    samples: list[_Outcome]

    def list_traces(self) -> list[_Outcome]:
        return self.samples


class _BalancedSelector:
    """Load the learner before entering a write transaction.

    Importing the learning package can initialize training dependencies. A
    worker waiting for those imports must not block schema setup on a peer.
    Each decision gets a fresh policy so learned state stays tenant-local.
    """

    def __init__(self) -> None:
        from openjarvis.learning.routing._utils import classify_query
        from openjarvis.learning.routing.learned_router import LearnedRouterPolicy

        self.classify_query = classify_query
        self.policy = LearnedRouterPolicy()

    def select(self, conn: Transaction, tenant_id: str, query: str) -> str | None:
        """Select from this tenant's recent, explicitly recorded outcomes."""
        rows = conn.execute(
            "SELECT query, selected_model, selected_provider, status "
            f"FROM {ENTITY_F01} "
            "WHERE tenant_id = ? AND status IN ('COMPLETED', 'DEGRADED') "
            "AND degraded_fallback_used = 0 ORDER BY updated_at DESC, id DESC LIMIT ?",
            (tenant_id, _LEARNING_WINDOW),
        ).fetchall()
        if not rows:
            return None
        category = self.classify_query(query)
        samples = [
            _Outcome(
                str(row["query"]),
                str(row["selected_model"]),
                "success" if row["status"] == "COMPLETED" else "failure",
            )
            for row in rows
            if _BALANCED_MODELS.get(row["selected_model"]) == row["selected_provider"]
            and self.classify_query(row["query"]) == category
        ]
        policy = self.policy
        if len(samples) < policy.min_samples:
            return None

        # The batch learner requires enough samples per candidate. Discard
        # candidates with a majority of failed outcomes before ranking.
        eligible_models = set()
        for model in _BALANCED_MODELS:
            outcomes = [sample.outcome for sample in samples if sample.model == model]
            if len(outcomes) >= policy.min_samples and (
                outcomes.count("success") * 2 >= len(outcomes)
            ):
                eligible_models.add(model)
        if not eligible_models:
            return None
        policy.update(
            _TenantOutcomes([s for s in samples if s.model in eligible_models])
        )
        return policy.policy_map.get(category)


class LearnedRouterRepository:
    """Transactional repository for R38-F01 route decisions."""

    def __init__(self, db_path: RepositoryDatabase | Path | str | None = None) -> None:
        self._db = database_for(db_path)
        self._lock = threading.RLock()
        self.breaker = SlidingWindowCircuitBreaker(
            failure_threshold=5,
            window_seconds=30.0,
        )
        self._degraded_tenants: set[str] = set()
        with self._db.transaction("platform:schema") as conn:
            conn.executescript(_SCHEMA_SQL)

    def set_tenant_degraded(self, tenant_id: str, degraded: bool) -> None:
        with self._lock:
            if degraded:
                self._degraded_tenants.add(tenant_id)
            else:
                self._degraded_tenants.discard(tenant_id)

    def is_tenant_degraded(self, tenant_id: str) -> bool:
        with self._lock:
            return tenant_id in self._degraded_tenants or self.breaker.is_open(
                tenant_id
            )

    @staticmethod
    def _circuit_open(conn: Transaction, tenant: str) -> bool:
        rows = conn.execute(
            f"SELECT d.outcome FROM {ENTITY_F01} r "
            "JOIN jw_f01_dispatches d ON d.tenant_id=r.tenant_id AND d.route_id=r.id "
            "WHERE r.tenant_id=? AND r.updated_at>=? AND r.degraded_fallback_used=0 "
            "AND d.outcome IN ('COMPLETED','UNCERTAIN') "
            "ORDER BY r.updated_at DESC, r.id DESC LIMIT 5",
            (tenant, time.time() - 30),
        ).fetchall()
        return len(rows) == 5 and all(row["outcome"] == "UNCERTAIN" for row in rows)

    def create(
        self,
        *,
        tenant_id: str,
        idempotency_key: str,
        payload: RouteCreateRequest,
    ) -> tuple[dict[str, Any], bool]:
        if not idempotency_key.strip():
            raise Batch01ValidationError("Idempotency-Key header is required.")
        payload_dict = payload.model_dump(mode="json")
        # Existing keys were hashed before the locality option was introduced.
        if not payload.local_only:
            payload_dict.pop("local_only")
        payload_json = canonical_json(payload_dict)
        payload_hash = sha256_hex(payload_json)
        selector = (
            _BalancedSelector()
            if payload.priority == "balanced" and not payload.local_only
            else None
        )

        with self._db.transaction(f"f01:{tenant_id}") as conn:
            existing = conn.execute(
                f"SELECT * FROM {ENTITY_F01} "
                "WHERE tenant_id = ? AND idempotency_key = ?",
                (tenant_id, idempotency_key),
            ).fetchone()
            if existing is not None:
                if not hmac.compare_digest(str(existing["payload_hash"]), payload_hash):
                    raise Batch01ConflictError(
                        "Idempotency-Key already used with a different payload."
                    )
                return dict(existing), False

            if (
                conn.execute(
                    "SELECT 1 FROM jw_f01_retired_keys "
                    "WHERE tenant_id=? AND key_hash=?",
                    (tenant_id, sha256_hex(idempotency_key)),
                ).fetchone()
                is not None
            ):
                raise Batch01ConflictError("This key belongs to a deleted dispatch.")

            # A worker restart must not reset the circuit. Only actual failed
            # primary dispatches count, never manual edits or local fallbacks.
            degraded = self.is_tenant_degraded(tenant_id) or self._circuit_open(
                conn, tenant_id
            )
            if degraded and not payload.allow_offline_fallback:
                raise Batch01ValidationError(
                    "OWN04_PROVIDER_UNAVAILABLE: offline fallback disabled."
                )
            provider, model, score = score_and_select_model(
                payload.query,
                priority="cost" if payload.local_only else payload.priority,
                degraded=degraded,
            )
            if not degraded and selector is not None:
                learned_model = selector.select(conn, tenant_id, payload.query)
                if learned_model:
                    provider, model = _BALANCED_MODELS[learned_model], learned_model
            now = time.time()
            rec_id = f"f01_{uuid.uuid4().hex}"
            status = "DEGRADED" if degraded else "ROUTED"
            checksum = sha256_hex(
                f"{rec_id}:{tenant_id}:{payload_hash}:{provider}:{model}:1"
            )
            conn.execute(
                f"""
                INSERT INTO {ENTITY_F01}
                    (id, tenant_id, idempotency_key, query,
                     selected_provider, selected_model, complexity_score,
                     status, version, payload_json, payload_hash,
                     audit_checksum, degraded_fallback_used,
                     created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?)
                """,
                (
                    rec_id,
                    tenant_id,
                    idempotency_key,
                    payload.query,
                    provider,
                    model,
                    score,
                    status,
                    payload_json,
                    payload_hash,
                    checksum,
                    1 if degraded else 0,
                    now,
                    now,
                ),
            )
            row = conn.execute(
                f"SELECT * FROM {ENTITY_F01} WHERE id = ?",
                (rec_id,),
            ).fetchone()
            return dict(row), True

    def get_by_id(self, item_id: str) -> Optional[dict[str, Any]]:
        with self._db.transaction() as conn:
            row = conn.execute(
                f"SELECT * FROM {ENTITY_F01} WHERE id = ?",
                (item_id,),
            ).fetchone()
            return dict(row) if row is not None else None

    def list_by_tenant(self, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
        with self._db.transaction() as conn:
            rows = conn.execute(
                f"SELECT * FROM {ENTITY_F01} WHERE tenant_id = ? "
                "ORDER BY updated_at DESC LIMIT ?",
                (tenant_id, limit),
            ).fetchall()
            return [dict(r) for r in rows]

    def update(
        self,
        *,
        item_id: str,
        tenant_id: str,
        payload: RouteUpdateRequest,
    ) -> Optional[dict[str, Any]]:
        with self._db.transaction(f"f01:{tenant_id}") as conn:
            existing = conn.execute(
                f"SELECT * FROM {ENTITY_F01} WHERE id = ?",
                (item_id,),
            ).fetchone()
            if existing is None:
                return None
            if str(existing["tenant_id"]) != tenant_id:
                raise PermissionError("Cross-tenant update forbidden.")
            if existing["status"] in {"DISPATCHING", "UNCERTAIN"}:
                raise Batch01ConflictError("Dispatch has no confirmed outcome")
            current_ver = int(existing["version"])
            if current_ver != payload.expected_version:
                raise Batch01ConflictError(
                    f"Version mismatch: expected {payload.expected_version}, "
                    f"actual {current_ver}."
                )
            next_ver = current_ver + 1
            model = payload.selected_model or str(existing["selected_model"])
            now = time.time()
            checksum = sha256_hex(
                f"{existing['audit_checksum']}:{payload.status}:{model}:{next_ver}"
            )
            conn.execute(
                f"""
                UPDATE {ENTITY_F01}
                SET status = ?, selected_model = ?, version = ?,
                    audit_checksum = ?, updated_at = ?
                WHERE id = ? AND tenant_id = ? AND version = ?
                """,
                (
                    payload.status,
                    model,
                    next_ver,
                    checksum,
                    now,
                    item_id,
                    tenant_id,
                    current_ver,
                ),
            )
            row = conn.execute(
                f"SELECT * FROM {ENTITY_F01} WHERE id = ?",
                (item_id,),
            ).fetchone()
            return dict(row) if row is not None else None

    def delete(self, *, item_id: str, tenant_id: str) -> Optional[bool]:
        with self._db.transaction(f"f01:{tenant_id}") as conn:
            existing = conn.execute(
                f"SELECT tenant_id,status,idempotency_key FROM {ENTITY_F01} WHERE id=?",
                (item_id,),
            ).fetchone()
            if existing is None:
                return None
            if str(existing["tenant_id"]) != tenant_id:
                return False
            if existing["status"] in {"DISPATCHING", "UNCERTAIN"}:
                raise Batch01ConflictError("Dispatch has no confirmed outcome")
            # Retain only a digest of the key if this route reached a provider.
            # Recording the key and deleting the route must commit together.
            conn.execute(
                "INSERT INTO jw_f01_retired_keys (tenant_id,key_hash) "
                "SELECT ?,? FROM jw_f01_dispatches WHERE tenant_id=? AND route_id=? "
                "ON CONFLICT (tenant_id,key_hash) DO NOTHING",
                (
                    tenant_id,
                    sha256_hex(str(existing["idempotency_key"])),
                    tenant_id,
                    item_id,
                ),
            )
            conn.execute(
                f"DELETE FROM {ENTITY_F01} WHERE id = ? AND tenant_id = ?",
                (item_id, tenant_id),
            )
            return True

    def unresolved_dispatches(
        self, tenant_id: str, *, after: str, limit: int
    ) -> dict[str, Any]:
        """List in-flight or uncertain requests without replaying provider calls."""
        with self._db.transaction() as conn:
            rows = conn.execute(
                "SELECT d.route_id, r.idempotency_key AS request_key, "
                "d.outcome AS status, "
                "r.selected_provider AS provider, r.selected_model AS model, "
                "d.elapsed_ms, r.updated_at FROM jw_f01_dispatches d "
                f"JOIN {ENTITY_F01} r ON r.id=d.route_id AND r.tenant_id=d.tenant_id "
                "WHERE d.tenant_id=? AND d.route_id>? "
                "AND d.outcome IN ('DISPATCHING','UNCERTAIN') "
                "ORDER BY d.route_id LIMIT ?",
                (tenant_id, after, limit + 1),
            ).fetchall()
        return {
            "items": [dict(row) for row in rows[:limit]],
            "next_cursor": rows[limit - 1]["route_id"] if len(rows) > limit else None,
        }

    def dispatch_transition(
        self,
        tenant: str,
        item: str,
        version: int,
        status: str,
        elapsed: float | None = None,
    ) -> None:
        """Persist a one-shot claim before sending. Never repeat uncertain work."""
        with self._db.transaction(f"f01:{tenant}") as conn:
            row = conn.execute(
                f"SELECT * FROM {ENTITY_F01} WHERE tenant_id=? AND id=?", (tenant, item)
            ).fetchone()
            if row is None or row["version"] != version:
                raise Batch01ConflictError("Decision changed")
            if status == "DISPATCHING":
                offline = (
                    row["status"] == "DEGRADED"
                    and row["degraded_fallback_used"] == 1
                    and row["selected_provider"] == "local-ollama"
                )
                if row["status"] != "ROUTED" and not offline:
                    raise Batch01ConflictError("Decision is not ready")
                claim = conn.execute(
                    "INSERT INTO jw_f01_dispatches (tenant_id,route_id,outcome) "
                    "VALUES (?,?,?) ON CONFLICT (tenant_id,route_id) DO NOTHING",
                    (tenant, item, status),
                )
                if claim.rowcount != 1:
                    raise Batch01ConflictError("Already dispatched")
            else:
                if row["status"] != "DISPATCHING" or status not in {
                    "COMPLETED",
                    "DEGRADED",
                    "UNCERTAIN",
                }:
                    raise Batch01ConflictError("No active dispatch")
                # Only an active dispatcher supplies its measured duration.
                # Orphan reconciliation must still wait for the entire grace period.
                if status == "UNCERTAIN" and elapsed is None:
                    payload = RouteCreateRequest.model_validate_json(
                        row["payload_json"]
                    )
                    deadline = row["updated_at"] + payload.max_latency_ms / 1000 + 30
                    if time.time() < deadline:
                        raise Batch01ConflictError("Dispatch deadline has not elapsed")
                change = conn.execute(
                    "UPDATE jw_f01_dispatches SET outcome=?,elapsed_ms=? "
                    "WHERE tenant_id=? AND route_id=? AND outcome='DISPATCHING'",
                    (status, elapsed, tenant, item),
                )
                if change.rowcount != 1:
                    raise Batch01ConflictError("Dispatch claim does not match")
            digest = sha256_hex(
                canonical_json([row["audit_checksum"], status, version + 1, elapsed])
            )
            conn.execute(
                f"UPDATE {ENTITY_F01} SET status=?,version=?,"
                "audit_checksum=?,updated_at=? WHERE tenant_id=? AND id=?",
                (status, version + 1, digest, time.time(), tenant, item),
            )
