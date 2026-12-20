"""FastAPI routes for R38-F53 (Batch Async Queue — 50% Cost Saver).

Mounts identical endpoints on both the primary and alias prefixes:
- Primary: ``/api/v2/jervis_world/batch-async-queue-cost-saver``
- Alias:   ``/api/v2/jervis_world/batch-async-queue``

Authentication is strictly enforced via ``PlatformAuthGuard`` on every data
route. Raw ``x-tenant-id`` / ``x-actor-*`` headers are never trusted for
authorization or tenant scoping. All auth and error responses include
``Cache-Control: no-store``.
"""

from __future__ import annotations

import json
import uuid
from typing import Any, AsyncIterator, Mapping, Optional

from fastapi import APIRouter, HTTPException, Query, Request
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field

from openjarvis.core.batch11.f53_batch_async_queue import (
    BATCH_ELIGIBLE_PROVIDERS,
    EVENT_TYPE_F53,
    FEATURE_ID,
    FEATURE_NAME,
    MIN_BATCH_SLA_MINUTES,
    TABLE_NAME,
    BatchAsyncQueueStore,
    BatchQueueError,
    build_cloud_event,
)
from openjarvis.core.platform_auth import (
    AuthPrincipal,
    PlatformAuthError,
    PlatformAuthGuard,
    SQLiteAuthRepository,
    load_validated_signing_secret,
)

PRIMARY_PREFIX = "/api/v2/jervis_world/batch-async-queue-cost-saver"
ALIAS_PREFIX = "/api/v2/jervis_world/batch-async-queue"
_NO_STORE = {"Cache-Control": "no-store"}


class BatchJobCreateRequest(BaseModel):
    """Request body for enqueueing a batch async job."""

    provider: str = Field(..., min_length=1, max_length=128)
    urgency: str = Field(default="normal", min_length=1, max_length=32)
    sla_minutes: int = Field(default=60, ge=0)
    sync_cost_usd: float = Field(default=0.0, ge=0.0)
    payload: Any = Field(default_factory=dict)
    idempotency_key: Optional[str] = Field(default=None, max_length=256)
    metadata: Optional[dict[str, Any]] = Field(default=None)
    degraded_fallback_used: bool = Field(default=False)


class BatchJobUpdateRequest(BaseModel):
    """Request body for updating a batch async job."""

    urgency: Optional[str] = Field(default=None, min_length=1, max_length=32)
    sla_minutes: Optional[int] = Field(default=None, ge=0)
    status: Optional[str] = Field(default=None, min_length=1, max_length=32)
    payload: Optional[Any] = Field(default=None)
    metadata: Optional[dict[str, Any]] = Field(default=None)
    expected_version: Optional[int] = Field(default=None, ge=1)


def _raise_http(status_code: int, code: str, message: str) -> None:
    """Raise an HTTPException with Cache-Control: no-store header."""
    raise HTTPException(
        status_code=status_code,
        detail={"code": code, "message": message},
        headers=_NO_STORE,
    )


def _auth_guard(request: Request) -> PlatformAuthGuard:
    """Resolve the PlatformAuthGuard attached to ``app.state``."""
    guard = getattr(request.app.state, "platform_auth_guard", None)
    if isinstance(guard, PlatformAuthGuard):
        return guard
    secret = load_validated_signing_secret()
    repo = getattr(request.app.state, "platform_auth_repo", None)
    if not isinstance(repo, SQLiteAuthRepository):
        repo = SQLiteAuthRepository()
        request.app.state.platform_auth_repo = repo
    guard = PlatformAuthGuard(repo, signing_secret=secret)
    request.app.state.platform_auth_guard = guard
    return guard


def _store(request: Request) -> BatchAsyncQueueStore:
    """Resolve the BatchAsyncQueueStore attached to ``app.state``."""
    existing = getattr(request.app.state, "batch11_f53_store", None)
    if isinstance(existing, BatchAsyncQueueStore):
        return existing
    guard = _auth_guard(request)
    created = BatchAsyncQueueStore(
        db_path=guard.repo.db_path,
        signing_secret=guard.signing_secret,
    )
    request.app.state.batch11_f53_store = created
    return created


def _authenticate(request: Request, required_role: str) -> AuthPrincipal:
    """Authenticate strictly via PlatformAuthGuard, returning verified principal."""
    try:
        return _auth_guard(request).authenticate_request(
            request, required_role=required_role
        )
    except PlatformAuthError as exc:
        raise HTTPException(
            status_code=exc.status_code,
            detail={"code": exc.code, "message": exc.message},
            headers=_NO_STORE,
        ) from exc
    except ValueError as exc:
        raise HTTPException(
            status_code=500,
            detail={"code": "AUTH_MISCONFIGURED", "message": str(exc)},
            headers=_NO_STORE,
        ) from exc


def _resolve_idempotency_key(request: Request, body: BatchJobCreateRequest) -> str:
    """Resolve idempotency key from header or request body."""
    header_key = request.headers.get("idempotency-key", "").strip()
    if header_key:
        return header_key
    if body.idempotency_key and body.idempotency_key.strip():
        return body.idempotency_key.strip()
    return f"idem_{uuid.uuid4().hex}"


def _format_sse(event_name: str, data: Mapping[str, Any]) -> str:
    """Format a single Server-Sent Events frame."""
    encoded = json.dumps(data, separators=(",", ":"), default=str)
    return f"event: {event_name}\ndata: {encoded}\n\n"


def _build_prefixed_router(prefix: str) -> APIRouter:
    """Build an APIRouter with all R38-F53 endpoints under ``prefix``."""
    sub = APIRouter(prefix=prefix, tags=[FEATURE_ID])

    @sub.get("/health")
    async def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "feature_id": FEATURE_ID,
            "feature_name": FEATURE_NAME,
            "table": TABLE_NAME,
            "event_type": EVENT_TYPE_F53,
            "eligible_providers": sorted(BATCH_ELIGIBLE_PROVIDERS),
            "min_batch_sla_minutes": MIN_BATCH_SLA_MINUTES,
        }

    @sub.get("")
    @sub.get("/items")
    async def list_items(
        request: Request,
        status: Optional[str] = Query(default=None),
        provider: Optional[str] = Query(default=None),
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
    ) -> dict[str, Any]:
        principal = _authenticate(request, "reader")
        try:
            items = _store(request).list_jobs(
                tenant_id=principal.tenant_id,
                status=status,
                provider=provider,
                limit=limit,
                offset=offset,
            )
        except BatchQueueError as exc:
            _raise_http(exc.status_code, exc.code, exc.message)
        return {
            "feature_id": FEATURE_ID,
            "tenant_id": principal.tenant_id,
            "count": len(items),
            "items": items,
        }

    @sub.post("")
    @sub.post("/execute")
    async def create_or_execute(
        request: Request,
        body: BatchJobCreateRequest,
    ) -> dict[str, Any]:
        principal = _authenticate(request, "writer")
        idem_key = _resolve_idempotency_key(request, body)
        try:
            item, replay = _store(request).enqueue(
                tenant_id=principal.tenant_id,
                actor_id=principal.actor_id,
                idempotency_key=idem_key,
                provider=body.provider,
                urgency=body.urgency,
                sla_minutes=body.sla_minutes,
                sync_cost_usd=body.sync_cost_usd,
                payload=body.payload,
                metadata=body.metadata,
                degraded_fallback_used=body.degraded_fallback_used,
            )
        except BatchQueueError as exc:
            _raise_http(exc.status_code, exc.code, exc.message)
        event = build_cloud_event(
            item=item,
            action="enqueued_replay" if replay else "enqueued",
            actor_id=principal.actor_id,
        )
        return {
            "feature_id": FEATURE_ID,
            "idempotent_replay": replay,
            "item": item,
            "event": event,
        }

    @sub.post("/stream")
    async def stream_execute(
        request: Request,
        body: BatchJobCreateRequest,
    ) -> StreamingResponse:
        principal = _authenticate(request, "writer")
        idem_key = _resolve_idempotency_key(request, body)
        try:
            item, replay = _store(request).enqueue(
                tenant_id=principal.tenant_id,
                actor_id=principal.actor_id,
                idempotency_key=idem_key,
                provider=body.provider,
                urgency=body.urgency,
                sla_minutes=body.sla_minutes,
                sync_cost_usd=body.sync_cost_usd,
                payload=body.payload,
                metadata=body.metadata,
                degraded_fallback_used=body.degraded_fallback_used,
            )
        except BatchQueueError as exc:
            _raise_http(exc.status_code, exc.code, exc.message)
        event = build_cloud_event(
            item=item,
            action="enqueued_replay" if replay else "enqueued",
            actor_id=principal.actor_id,
        )

        async def _events() -> AsyncIterator[str]:
            yield _format_sse(
                "accepted",
                {
                    "feature_id": FEATURE_ID,
                    "job_id": item["id"],
                    "status": item["status"],
                    "auto_promoted_sync": item["auto_promoted_sync"],
                    "savings_pct": item["savings_pct"],
                    "idempotent_replay": replay,
                },
            )
            yield _format_sse("cloudevent", event)
            yield _format_sse(
                "done",
                {"job_id": item["id"], "status": item["status"]},
            )

        return StreamingResponse(
            _events(),
            media_type="text/event-stream",
            headers=_NO_STORE,
        )

    @sub.get("/items/{item_id}")
    @sub.get("/{item_id}")
    async def get_item(item_id: str, request: Request) -> dict[str, Any]:
        principal = _authenticate(request, "reader")
        try:
            item = _store(request).get_job(
                tenant_id=principal.tenant_id,
                item_id=item_id,
            )
        except BatchQueueError as exc:
            _raise_http(exc.status_code, exc.code, exc.message)
        return {"feature_id": FEATURE_ID, "item": item}

    @sub.put("/items/{item_id}")
    @sub.put("/{item_id}")
    async def update_item(
        item_id: str,
        request: Request,
        body: BatchJobUpdateRequest,
    ) -> dict[str, Any]:
        principal = _authenticate(request, "writer")
        try:
            item = _store(request).update_job(
                tenant_id=principal.tenant_id,
                actor_id=principal.actor_id,
                item_id=item_id,
                urgency=body.urgency,
                sla_minutes=body.sla_minutes,
                status=body.status,
                payload=body.payload,
                metadata=body.metadata,
                expected_version=body.expected_version,
            )
        except BatchQueueError as exc:
            _raise_http(exc.status_code, exc.code, exc.message)
        event = build_cloud_event(
            item=item,
            action="updated",
            actor_id=principal.actor_id,
        )
        return {"feature_id": FEATURE_ID, "item": item, "event": event}

    @sub.delete("/items/{item_id}")
    @sub.delete("/{item_id}")
    async def delete_item(item_id: str, request: Request) -> dict[str, Any]:
        principal = _authenticate(request, "admin")
        try:
            deleted = _store(request).delete_job(
                tenant_id=principal.tenant_id,
                item_id=item_id,
            )
        except BatchQueueError as exc:
            _raise_http(exc.status_code, exc.code, exc.message)
        event = build_cloud_event(
            item=deleted,
            action="deleted",
            actor_id=principal.actor_id,
        )
        return {
            "feature_id": FEATURE_ID,
            "deleted": True,
            "item": deleted,
            "event": event,
        }

    return sub


primary_router = _build_prefixed_router(PRIMARY_PREFIX)
alias_router = _build_prefixed_router(ALIAS_PREFIX)

router = APIRouter()
router.include_router(primary_router)
router.include_router(alias_router)

__all__ = [
    "ALIAS_PREFIX",
    "PRIMARY_PREFIX",
    "alias_router",
    "primary_router",
    "router",
]
