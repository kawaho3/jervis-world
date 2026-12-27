"""FastAPI routes for R38-F10: R38 Unified AI Router & DLP Guardrails."""

from __future__ import annotations

import json
import os
from typing import Any, AsyncIterator
from uuid import uuid4

from fastapi import APIRouter, HTTPException, Query, Request, Response
from fastapi.responses import StreamingResponse

from openjarvis.core.batch1._shared import (
    Batch01ConflictError,
    Batch01ValidationError,
    build_cloudevent,
)
from openjarvis.core.batch2.f10_unified_router_dlp import (
    EVENT_TYPE_F10,
    UnifiedRouterDLPCreateRequest,
    UnifiedRouterDLPRepository,
    UnifiedRouterDLPUpdateRequest,
)
from openjarvis.core.platform_auth import (
    AuthPrincipal,
    PlatformAuthError,
    PlatformAuthGuard,
    SQLiteAuthRepository,
    resolve_platform_db_path,
)
from openjarvis.server.platform_routes import feature_repository

ROUTE_PREFIX = "/api/v2/jervis_world/r38-unified-ai-router-dlp-guardrails"
ALIAS_PREFIX = "/api/v2/jervis_world/unified-router-dlp"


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


def _repo(request: Request) -> UnifiedRouterDLPRepository:
    return feature_repository(request, "batch2_f10_repo", UnifiedRouterDLPRepository)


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


def _build_subrouter(prefix: str) -> APIRouter:
    sub = APIRouter(prefix=prefix, tags=["batch2-f10-unified-router-dlp"])

    @sub.get("/health")
    def health(request: Request) -> dict[str, Any]:
        _repo(request)
        return {"status": "ok", "feature": "R38-F10", "pareto_dlp": True}

    @sub.get("")
    @sub.get("/items")
    def list_items(
        request: Request, limit: int = Query(50, ge=1, le=200)
    ) -> dict[str, Any]:
        principal = _authenticate(request, required_role="reader")
        items = _repo(request).list_by_tenant(principal.tenant_id, limit=limit)
        return {"items": items, "count": len(items)}

    @sub.post("", status_code=201)
    @sub.post("/execute", status_code=201)
    def create_item(
        payload: UnifiedRouterDLPCreateRequest,
        request: Request,
        response: Response,
    ) -> dict[str, Any]:
        principal = _authenticate(request, required_role="writer")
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
            record, created = _repo(request).create(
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
            event_type=EVENT_TYPE_F10,
            source=ROUTE_PREFIX,
            tenant_id=principal.tenant_id,
            data={
                "id": record["id"],
                "created": created,
                "selected_model": record["selected_model"],
                "dlp_verdict": record["dlp_verdict"],
            },
        )
        return {"created": created, "item": record, "event": envelope}

    @sub.post("/stream")
    def stream_unified(
        payload: UnifiedRouterDLPCreateRequest,
        request: Request,
    ) -> StreamingResponse:
        principal = _authenticate(request, required_role="writer")
        idem = (
            request.headers.get("Idempotency-Key", "").strip()
            or f"stream-{uuid4().hex}"
        )
        try:
            record, _ = _repo(request).create(
                tenant_id=principal.tenant_id,
                idempotency_key=idem,
                payload=payload,
            )
        except Batch01ConflictError as exc:
            raise HTTPException(
                409, detail=str(exc), headers={"Cache-Control": "no-store"}
            ) from exc
        except Batch01ValidationError as exc:
            raise HTTPException(
                400, detail=str(exc), headers={"Cache-Control": "no-store"}
            ) from exc

        async def _events() -> AsyncIterator[str]:
            yield f"event: started\ndata: {json.dumps({'feature': 'R38-F10'})}\n\n"
            yield f"event: completed\ndata: {json.dumps(record)}\n\n"

        return StreamingResponse(_events(), media_type="text/event-stream")

    @sub.get("/items/{item_id}")
    @sub.get("/{item_id}")
    def get_item(item_id: str, request: Request) -> dict[str, Any]:
        principal = _authenticate(request, required_role="reader")
        item = _repo(request).get_by_id(item_id)
        if item is None:
            raise HTTPException(
                status_code=404,
                detail={"code": "NOT_FOUND", "message": "Routing trace not found"},
            )
        if item["tenant_id"] != principal.tenant_id:
            raise HTTPException(
                status_code=403,
                detail={
                    "code": "FORBIDDEN_TENANT",
                    "message": "Cross-tenant access denied",
                },
            )
        return {"item": item}

    @sub.put("/items/{item_id}")
    @sub.put("/{item_id}")
    def update_item(
        item_id: str,
        payload: UnifiedRouterDLPUpdateRequest,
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
            ) from exc
        except Batch01ConflictError as exc:
            raise HTTPException(
                status_code=409,
                detail={"code": "VERSION_CONFLICT", "message": str(exc)},
            ) from exc
        if updated is None:
            raise HTTPException(
                status_code=404,
                detail={"code": "NOT_FOUND", "message": "Routing trace not found"},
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
                detail={"code": "NOT_FOUND", "message": "Routing trace not found"},
            )
        if deleted is False:
            raise HTTPException(
                status_code=403,
                detail={
                    "code": "FORBIDDEN_TENANT",
                    "message": "Cross-tenant delete denied",
                },
            )
        return {"deleted": True, "id": item_id}

    return sub


router = APIRouter()
router.include_router(_build_subrouter(ROUTE_PREFIX))
router.include_router(_build_subrouter(ALIAS_PREFIX))
