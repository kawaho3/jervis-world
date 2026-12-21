"""FastAPI routes for R38-F09: R22 Authzed ReBAC & Tenant Isolation."""

from __future__ import annotations

import hmac
import json
import os
from typing import Any, AsyncIterator

from fastapi import APIRouter, HTTPException, Request, Response
from fastapi.responses import StreamingResponse

from openjarvis.core.batch1._shared import (
    AdaptiveTokenBucketLimiter,
    Batch01ConflictError,
    Batch01ValidationError,
    build_cloudevent,
)
from openjarvis.core.batch2.f09_rebac_isolation import (
    EVENT_TYPE_F09,
    ReBACIsolationRepository,
    ReBACTupleCreateRequest,
    ReBACTupleUpdateRequest,
)
from openjarvis.core.platform_auth import (
    AuthPrincipal,
    PlatformAuthError,
    PlatformAuthGuard,
    SQLiteAuthRepository,
    resolve_platform_db_path,
)

ROUTE_PREFIX = "/api/v2/jervis_world/r22-authzed-rebac-tenant-isolation"
ALIAS_PREFIX = "/api/v2/jervis_world/rebac-isolation"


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


def _repo(request: Request) -> ReBACIsolationRepository:
    repo = getattr(request.app.state, "batch2_f09_repo", None)
    if repo is not None:
        return repo
    db_path = (
        getattr(request.app.state, "platform_db_path", None)
        or resolve_platform_db_path()
    )
    repo = ReBACIsolationRepository(db_path)
    request.app.state.batch2_f09_repo = repo
    return repo


def _limiter(request: Request) -> AdaptiveTokenBucketLimiter:
    limiter = getattr(request.app.state, "batch2_f09_limiter", None)
    if limiter is not None:
        return limiter
    limiter = AdaptiveTokenBucketLimiter(capacity=60.0, refill_per_second=2.0)
    request.app.state.batch2_f09_limiter = limiter
    return limiter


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


def _enforce_rate_limit(request: Request, tenant_id: str) -> None:
    if not _limiter(request).allow(tenant_id):
        raise HTTPException(
            status_code=429,
            detail={
                "code": "RATE_LIMITED",
                "message": "Per-tenant rate limit exceeded.",
            },
            headers={"Cache-Control": "no-store"},
        )


def _build_subrouter(prefix: str) -> APIRouter:
    sub = APIRouter(prefix=prefix, tags=["batch2-f09-rebac-isolation"])

    @sub.get("/health")
    def health(request: Request) -> dict[str, Any]:
        _repo(request)
        return {
            "status": "ok",
            "feature": "R38-F09",
            "rebac_enabled": True,
            "rate_limiter": "adaptive_token_bucket",
        }

    @sub.get("")
    def list_items(request: Request, limit: int = 50) -> dict[str, Any]:
        principal = _authenticate(request, required_role="reader")
        _enforce_rate_limit(request, principal.tenant_id)
        items = _repo(request).list_by_tenant(principal.tenant_id, limit=limit)
        return {"items": items, "count": len(items)}

    @sub.post("", status_code=201)
    def create_item(
        payload: ReBACTupleCreateRequest,
        request: Request,
        response: Response,
    ) -> dict[str, Any]:
        principal = _authenticate(request, required_role="writer")
        _enforce_rate_limit(request, principal.tenant_id)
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
            event_type=EVENT_TYPE_F09,
            source=ROUTE_PREFIX,
            tenant_id=principal.tenant_id,
            data={
                "id": record["id"],
                "created": created,
                "subject": record["subject"],
                "relation": record["relation"],
                "resource": record["resource"],
                "decision": record["decision"],
            },
        )
        return {"created": created, "item": record, "event": envelope}

    @sub.post("/stream")
    async def stream_rebac(
        payload: ReBACTupleCreateRequest,
        request: Request,
    ) -> StreamingResponse:
        principal = _authenticate(request, required_role="writer")
        _enforce_rate_limit(request, principal.tenant_id)
        idem = request.headers.get("Idempotency-Key", "").strip() or "stream-auto"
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

        envelope = build_cloudevent(
            event_type=EVENT_TYPE_F09,
            source=ROUTE_PREFIX,
            tenant_id=principal.tenant_id,
            data={
                "id": record["id"],
                "created": created,
                "decision": record["decision"],
            },
        )

        async def _events() -> AsyncIterator[str]:
            yield f"event: started\ndata: {json.dumps({'feature': 'R38-F09'})}\n\n"
            yield (
                "event: completed\n"
                f"data: {json.dumps({'item': record, 'event': envelope})}\n\n"
            )

        return StreamingResponse(_events(), media_type="text/event-stream")

    @sub.get("/{item_id}")
    def get_item(item_id: str, request: Request) -> dict[str, Any]:
        principal = _authenticate(request, required_role="reader")
        _enforce_rate_limit(request, principal.tenant_id)
        item = _repo(request).get_by_id(item_id)
        if item is None:
            raise HTTPException(
                status_code=404,
                detail={"code": "NOT_FOUND", "message": "ReBAC tuple not found."},
                headers={"Cache-Control": "no-store"},
            )
        if not hmac.compare_digest(str(item["tenant_id"]), principal.tenant_id):
            raise HTTPException(
                status_code=403,
                detail={
                    "code": "FORBIDDEN_TENANT",
                    "message": "Cross-tenant access denied.",
                },
                headers={"Cache-Control": "no-store"},
            )
        return {"item": item}

    @sub.put("/{item_id}")
    def update_item(
        item_id: str,
        payload: ReBACTupleUpdateRequest,
        request: Request,
    ) -> dict[str, Any]:
        principal = _authenticate(request, required_role="writer")
        _enforce_rate_limit(request, principal.tenant_id)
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

        if updated is None:
            raise HTTPException(
                status_code=404,
                detail={"code": "NOT_FOUND", "message": "ReBAC tuple not found."},
                headers={"Cache-Control": "no-store"},
            )
        return {"item": updated}

    @sub.delete("/{item_id}")
    def delete_item(item_id: str, request: Request) -> dict[str, Any]:
        principal = _authenticate(request, required_role="writer")
        _enforce_rate_limit(request, principal.tenant_id)
        deleted = _repo(request).delete(item_id=item_id, tenant_id=principal.tenant_id)
        if deleted is None:
            raise HTTPException(
                status_code=404,
                detail={"code": "NOT_FOUND", "message": "ReBAC tuple not found."},
                headers={"Cache-Control": "no-store"},
            )
        if deleted is False:
            raise HTTPException(
                status_code=403,
                detail={
                    "code": "FORBIDDEN_TENANT",
                    "message": "Cross-tenant delete denied.",
                },
                headers={"Cache-Control": "no-store"},
            )
        return {"deleted": True, "id": item_id}

    return sub


router = APIRouter()
router.include_router(_build_subrouter(ROUTE_PREFIX))
router.include_router(_build_subrouter(ALIAS_PREFIX))
