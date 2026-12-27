"""FastAPI routes for R38-F41: Rust/FastAPI Ultra-Low-Latency Core."""

from __future__ import annotations

import json
import os
from collections.abc import AsyncIterator
from typing import Any

from fastapi import APIRouter, HTTPException, Request, Response
from fastapi.responses import StreamingResponse

from openjarvis.core.batch1._shared import (
    Batch01ConflictError,
    Batch01ValidationError,
    build_cloudevent,
)
from openjarvis.core.batch9.f41_low_latency_core import (
    EVENT_TYPE_F41,
    FEATURE_ID,
    MAX_P99_PROXY_OVERHEAD_MS,
    LowLatencyCoreRepository,
    LowLatencyRouteCreateRequest,
    LowLatencyRouteUpdateRequest,
)
from openjarvis.core.platform_auth import (
    AuthPrincipal,
    PlatformAuthError,
    PlatformAuthGuard,
    SQLiteAuthRepository,
    resolve_platform_db_path,
)

ROUTE_PREFIX = "/api/v2/jervis_world/rust-fastapi-ultra-low-latency-core"
ALIAS_PREFIX = "/api/v2/jervis_world/low-latency-core"


def _auth_guard(request: Request) -> PlatformAuthGuard:
    guard = getattr(request.app.state, "platform_auth_guard", None)
    if guard is not None:
        return guard
    db_path = (
        getattr(request.app.state, "platform_db_path", None)
        or resolve_platform_db_path()
    )
    auth_repo = SQLiteAuthRepository(db_path)
    secret = os.environ.get("OPENJARVIS_SIGNING_SECRET")
    try:
        guard = PlatformAuthGuard(auth_repo, signing_secret=secret)
    except ValueError as exc:
        raise PlatformAuthError(401, "AUTH_UNCONFIGURED", str(exc)) from exc
    request.app.state.platform_auth_guard = guard
    return guard


def _repo(request: Request) -> LowLatencyCoreRepository:
    repo = getattr(request.app.state, "batch9_f41_repo", None)
    if repo is not None:
        return repo
    db_path = (
        getattr(request.app.state, "platform_db_path", None)
        or resolve_platform_db_path()
    )
    repo = LowLatencyCoreRepository(db_path)
    request.app.state.batch9_f41_repo = repo
    return repo


def _authenticate(request: Request, required_role: str = "reader") -> AuthPrincipal:
    try:
        return _auth_guard(request).authenticate_request(
            request, required_role=required_role
        )
    except PlatformAuthError as exc:
        raise HTTPException(
            status_code=exc.status_code,
            detail={"code": exc.code, "message": exc.message},
            headers={"Cache-Control": "no-store"},
        ) from exc


def _enforce_rate_limit(repo: LowLatencyCoreRepository, tenant_id: str) -> None:
    if not repo.rate_limiter.allow(tenant_id):
        raise HTTPException(
            status_code=429,
            detail={
                "code": "RATE_LIMITED",
                "message": "Tenant token-bucket rate limit exceeded.",
            },
            headers={"Cache-Control": "no-store"},
        )


def _build_subrouter(prefix: str) -> APIRouter:
    sub = APIRouter(prefix=prefix, tags=["batch9-f41-low-latency-core"])

    @sub.get("/health")
    def health(request: Request) -> dict[str, Any]:
        repo = _repo(request)
        return {
            "status": "ok",
            "feature": FEATURE_ID,
            "p99_overhead_sla_ms": MAX_P99_PROXY_OVERHEAD_MS,
            "degraded_tenants": len(repo._degraded_tenants),
        }

    @sub.get("")
    @sub.get("/items")
    def list_items(request: Request, limit: int = 50) -> dict[str, Any]:
        principal = _authenticate(request, required_role="reader")
        repo = _repo(request)
        _enforce_rate_limit(repo, principal.tenant_id)
        items = repo.list_by_tenant(principal.tenant_id, limit=limit)
        return {"items": items, "count": len(items)}

    @sub.post("", status_code=201)
    @sub.post("/execute", status_code=201)
    def create_item(
        payload: LowLatencyRouteCreateRequest,
        request: Request,
        response: Response,
    ) -> dict[str, Any]:
        principal = _authenticate(request, required_role="writer")
        repo = _repo(request)
        _enforce_rate_limit(repo, principal.tenant_id)
        idem = request.headers.get("Idempotency-Key", "").strip()
        if not idem:
            raise HTTPException(
                status_code=400,
                detail={
                    "code": "MISSING_IDEMPOTENCY_KEY",
                    "message": "Idempotency-Key header is required.",
                },
                headers={"Cache-Control": "no-store"},
            )
        try:
            record, created = repo.create(
                tenant_id=principal.tenant_id,
                idempotency_key=idem,
                payload=payload,
            )
        except Batch01ConflictError as exc:
            raise HTTPException(
                status_code=409,
                detail={"code": "IDEMPOTENCY_CONFLICT", "message": str(exc)},
                headers={"Cache-Control": "no-store"},
            ) from exc
        except Batch01ValidationError as exc:
            raise HTTPException(
                status_code=400,
                detail={"code": "VALIDATION_ERROR", "message": str(exc)},
                headers={"Cache-Control": "no-store"},
            ) from exc

        response.status_code = 201 if created else 200
        envelope = build_cloudevent(
            event_type=EVENT_TYPE_F41,
            source=ROUTE_PREFIX,
            tenant_id=principal.tenant_id,
            data={
                "id": record["id"],
                "created": created,
                "protocol": record["protocol"],
                "sla_met": record["sla_met"],
                "zero_payload_log": record["zero_payload_log"],
            },
        )
        return {"created": created, "item": record, "event": envelope}

    @sub.post("/stream")
    async def stream_route(
        payload: LowLatencyRouteCreateRequest,
        request: Request,
    ) -> StreamingResponse:
        principal = _authenticate(request, required_role="writer")
        repo = _repo(request)
        _enforce_rate_limit(repo, principal.tenant_id)
        idem = request.headers.get("Idempotency-Key", "").strip() or "stream-auto"
        try:
            record, created = repo.create(
                tenant_id=principal.tenant_id,
                idempotency_key=idem,
                payload=payload,
            )
        except Batch01ConflictError as exc:
            raise HTTPException(
                status_code=409,
                detail={"code": "IDEMPOTENCY_CONFLICT", "message": str(exc)},
                headers={"Cache-Control": "no-store"},
            ) from exc
        except Batch01ValidationError as exc:
            raise HTTPException(
                status_code=400,
                detail={"code": "VALIDATION_ERROR", "message": str(exc)},
                headers={"Cache-Control": "no-store"},
            ) from exc

        envelope = build_cloudevent(
            event_type=EVENT_TYPE_F41,
            source=ROUTE_PREFIX,
            tenant_id=principal.tenant_id,
            data={
                "id": record["id"],
                "created": created,
                "protocol": record["protocol"],
                "sla_met": record["sla_met"],
            },
        )

        async def _events() -> AsyncIterator[str]:
            started = json.dumps(
                {
                    "feature": FEATURE_ID,
                    "protocol": record["protocol"],
                    "zero_payload_log": record["zero_payload_log"],
                }
            )
            yield f"event: started\ndata: {started}\n\n"
            yield f"event: completed\ndata: {json.dumps(record)}\n\n"
            yield f"event: cloudevent\ndata: {json.dumps(envelope)}\n\n"

        return StreamingResponse(_events(), media_type="text/event-stream")

    @sub.get("/items/{item_id}")
    @sub.get("/{item_id}")
    def get_item(item_id: str, request: Request) -> dict[str, Any]:
        principal = _authenticate(request, required_role="reader")
        item = _repo(request).get_by_id(item_id)
        if item is None:
            raise HTTPException(
                status_code=404,
                detail={
                    "code": "NOT_FOUND",
                    "message": "Low-latency route not found",
                },
                headers={"Cache-Control": "no-store"},
            )
        if item["tenant_id"] != principal.tenant_id:
            raise HTTPException(
                status_code=403,
                detail={
                    "code": "FORBIDDEN_TENANT",
                    "message": "Cross-tenant access denied",
                },
                headers={"Cache-Control": "no-store"},
            )
        return {"item": item}

    @sub.put("/items/{item_id}")
    @sub.put("/{item_id}")
    def update_item(
        item_id: str,
        payload: LowLatencyRouteUpdateRequest,
        request: Request,
    ) -> dict[str, Any]:
        principal = _authenticate(request, required_role="writer")
        try:
            updated = _repo(request).update(
                item_id=item_id,
                tenant_id=principal.tenant_id,
                payload=payload,
            )
        except PermissionError as exc:
            raise HTTPException(
                status_code=403,
                detail={"code": "FORBIDDEN_TENANT", "message": str(exc)},
                headers={"Cache-Control": "no-store"},
            ) from exc
        except Batch01ConflictError as exc:
            raise HTTPException(
                status_code=409,
                detail={"code": "VERSION_CONFLICT", "message": str(exc)},
                headers={"Cache-Control": "no-store"},
            ) from exc
        except Batch01ValidationError as exc:
            raise HTTPException(
                status_code=400,
                detail={"code": "VALIDATION_ERROR", "message": str(exc)},
                headers={"Cache-Control": "no-store"},
            ) from exc
        if updated is None:
            raise HTTPException(
                status_code=404,
                detail={
                    "code": "NOT_FOUND",
                    "message": "Low-latency route not found",
                },
                headers={"Cache-Control": "no-store"},
            )
        return {"item": updated}

    @sub.delete("/items/{item_id}")
    @sub.delete("/{item_id}")
    def delete_item(item_id: str, request: Request) -> dict[str, Any]:
        principal = _authenticate(request, required_role="writer")
        deleted = _repo(request).delete(item_id=item_id, tenant_id=principal.tenant_id)
        if deleted is None:
            raise HTTPException(
                status_code=404,
                detail={
                    "code": "NOT_FOUND",
                    "message": "Low-latency route not found",
                },
                headers={"Cache-Control": "no-store"},
            )
        if deleted is False:
            raise HTTPException(
                status_code=403,
                detail={
                    "code": "FORBIDDEN_TENANT",
                    "message": "Cross-tenant delete denied",
                },
                headers={"Cache-Control": "no-store"},
            )
        return {"deleted": True, "id": item_id}

    return sub


router = APIRouter()
router.include_router(_build_subrouter(ROUTE_PREFIX))
router.include_router(_build_subrouter(ALIAS_PREFIX))
