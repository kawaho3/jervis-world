"""FastAPI routes for R38-F77: Multi-Region Active-Active Control Sync."""

from __future__ import annotations

import json
import os
from typing import Any, AsyncIterator

from fastapi import APIRouter, HTTPException, Request, Response
from fastapi.responses import StreamingResponse

from openjarvis.core.batch1._shared import (
    Batch01ConflictError,
    Batch01ValidationError,
    build_cloudevent,
)
from openjarvis.core.batch16.f77_multiregion_control_sync import (
    EVENT_TYPE_F77,
    MultiRegionControlSyncRepository,
    MultiRegionSyncRequest,
    MultiRegionSyncUpdateRequest,
)
from openjarvis.core.platform_auth import (
    AuthPrincipal,
    PlatformAuthError,
    PlatformAuthGuard,
    SQLiteAuthRepository,
    resolve_platform_db_path,
)

ROUTE_PREFIX = "/api/v2/jervis_world/multi-region-active-active-control-sync"
ALIAS_PREFIX = "/api/v2/jervis_world/multiregion-sync"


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


def _repo(request: Request) -> MultiRegionControlSyncRepository:
    repo = getattr(request.app.state, "batch16_f77_repo", None)
    if repo is not None:
        return repo
    db_path = (
        getattr(request.app.state, "platform_db_path", None)
        or resolve_platform_db_path()
    )
    repo = MultiRegionControlSyncRepository(db_path)
    request.app.state.batch16_f77_repo = repo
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


def _enforce_rate_limit(repo: MultiRegionControlSyncRepository, tenant_id: str) -> None:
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
    sub = APIRouter(prefix=prefix, tags=["batch16-f77-multiregion-sync"])

    @sub.get("/health")
    def health(request: Request) -> dict[str, Any]:
        repo = _repo(request)
        return {
            "status": "ok",
            "feature": "R38-F77",
            "active_active_sync": True,
            "degraded_tenants": len(repo._degraded_tenants),
        }

    @sub.get("/stream")
    async def stream_sync_events(
        request: Request, limit: int = 20
    ) -> StreamingResponse:
        principal = _authenticate(request, required_role="reader")
        repo = _repo(request)
        _enforce_rate_limit(repo, principal.tenant_id)
        items = repo.list_by_tenant(principal.tenant_id, limit=limit)

        async def _events() -> AsyncIterator[str]:
            yield f"event: started\ndata: {json.dumps({'feature': 'R38-F77'})}\n\n"
            for item in items:
                envelope = build_cloudevent(
                    event_type=EVENT_TYPE_F77,
                    source=ROUTE_PREFIX,
                    tenant_id=principal.tenant_id,
                    data=item,
                )
                yield f"event: sync\ndata: {json.dumps(envelope)}\n\n"
            yield (f"event: completed\ndata: {json.dumps({'count': len(items)})}\n\n")

        return StreamingResponse(
            _events(),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-store"},
        )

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
        payload: MultiRegionSyncRequest,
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
            event_type=EVENT_TYPE_F77,
            source=ROUTE_PREFIX,
            tenant_id=principal.tenant_id,
            data={"id": record["id"], "created": created},
        )
        return {"created": created, "item": record, "event": envelope}

    @sub.get("/{record_id}")
    def get_item(record_id: str, request: Request) -> dict[str, Any]:
        principal = _authenticate(request, required_role="reader")
        repo = _repo(request)
        _enforce_rate_limit(repo, principal.tenant_id)
        record = repo.get(principal.tenant_id, record_id)
        if record is None:
            raise HTTPException(
                status_code=404,
                detail={"code": "NOT_FOUND", "message": "Record not found."},
                headers={"Cache-Control": "no-store"},
            )
        return {"item": record}

    @sub.patch("/{record_id}")
    def update_item(
        record_id: str,
        payload: MultiRegionSyncUpdateRequest,
        request: Request,
    ) -> dict[str, Any]:
        principal = _authenticate(request, required_role="writer")
        repo = _repo(request)
        _enforce_rate_limit(repo, principal.tenant_id)
        try:
            updated = repo.update(principal.tenant_id, record_id, payload)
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
                detail={"code": "NOT_FOUND", "message": "Record not found."},
                headers={"Cache-Control": "no-store"},
            )
        return {"item": updated}

    @sub.delete("/{record_id}")
    def delete_item(record_id: str, request: Request) -> dict[str, Any]:
        principal = _authenticate(request, required_role="admin")
        repo = _repo(request)
        _enforce_rate_limit(repo, principal.tenant_id)
        deleted = repo.delete(principal.tenant_id, record_id)
        if not deleted:
            raise HTTPException(
                status_code=404,
                detail={"code": "NOT_FOUND", "message": "Record not found."},
                headers={"Cache-Control": "no-store"},
            )
        return {"deleted": True, "id": record_id}

    return sub


router = APIRouter()
router.include_router(_build_subrouter(ROUTE_PREFIX))
router.include_router(_build_subrouter(ALIAS_PREFIX))
