"""FastAPI routes for R38-F58: Provider Circuit Breaker & Auto-Failover."""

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
from openjarvis.core.batch12.f58_provider_circuit_failover import (
    EVENT_TYPE_F58,
    ProbeRequest,
    ProviderCircuitFailoverRepository,
    ProviderFailoverRequest,
    ProviderFailoverUpdateRequest,
)
from openjarvis.core.platform_auth import (
    AuthPrincipal,
    PlatformAuthError,
    PlatformAuthGuard,
    SQLiteAuthRepository,
    resolve_platform_db_path,
)
from openjarvis.server.platform_routes import feature_repository

ROUTE_PREFIX = "/api/v2/jervis_world/provider-circuit-breaker-auto-failover"
ALIAS_PREFIX = "/api/v2/jervis_world/provider-failover"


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


def _repo(request: Request) -> ProviderCircuitFailoverRepository:
    return feature_repository(
        request, "batch12_f58_repo", ProviderCircuitFailoverRepository
    )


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


def _enforce_rate_limit(
    repo: ProviderCircuitFailoverRepository, tenant_id: str
) -> None:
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
    sub = APIRouter(prefix=prefix, tags=["batch12-f58-provider-failover"])

    @sub.get("/health")
    def health(request: Request) -> dict[str, Any]:
        return {
            "status": "ok",
            "feature": "R38-F58",
            "failover_sla_ms": 200,
        }

    @sub.post("/breaker/probes", status_code=201)
    def probe(payload: ProbeRequest, request: Request, response: Response):
        principal = _authenticate(request, required_role="writer")
        repo = _repo(request)
        _enforce_rate_limit(repo, principal.tenant_id)
        response.headers["Cache-Control"] = "no-store"
        try:
            return repo.claim_probe(principal.tenant_id, payload.provider)
        except Batch01ConflictError as exc:
            raise HTTPException(409, detail=str(exc)) from exc

    @sub.get("/breaker/state")
    def breaker_state(request: Request) -> dict[str, bool]:
        principal = _authenticate(request)
        return {"degraded": _repo(request).is_degraded(principal.tenant_id)}

    @sub.get("")
    @sub.get("/items")
    def list_items(
        request: Request, limit: int = Query(50, ge=1, le=200)
    ) -> dict[str, Any]:
        principal = _authenticate(request, required_role="reader")
        repo = _repo(request)
        _enforce_rate_limit(repo, principal.tenant_id)
        items = repo.list_by_tenant(principal.tenant_id, limit=limit)
        return {"items": items, "count": len(items)}

    @sub.post("", status_code=201)
    @sub.post("/execute", status_code=201)
    def create_item(
        payload: ProviderFailoverRequest,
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
            event_type=EVENT_TYPE_F58,
            source=ROUTE_PREFIX,
            tenant_id=principal.tenant_id,
            data={"id": record["id"], "created": created},
        )
        return {"created": created, "item": record, "event": envelope}

    @sub.post("/stream")
    def stream_failover(
        payload: ProviderFailoverRequest, request: Request
    ) -> StreamingResponse:
        principal = _authenticate(request, required_role="writer")
        repo = _repo(request)
        _enforce_rate_limit(repo, principal.tenant_id)
        idem = (
            request.headers.get("Idempotency-Key", "").strip()
            or f"stream-{uuid4().hex}"
        )
        try:
            record, _ = repo.create(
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

        async def _events() -> AsyncIterator[str]:
            yield f"event: started\ndata: {json.dumps({'feature': 'R38-F58'})}\n\n"
            yield f"event: completed\ndata: {json.dumps(record)}\n\n"

        return StreamingResponse(_events(), media_type="text/event-stream")

    @sub.get("/{record_id}")
    def get_item(record_id: str, request: Request) -> dict[str, Any]:
        principal = _authenticate(request, required_role="reader")
        item = _repo(request).get(record_id, tenant_id=principal.tenant_id)
        if item is None:
            raise HTTPException(
                status_code=404,
                detail={
                    "code": "NOT_FOUND",
                    "message": "Failover record not found",
                },
                headers={"Cache-Control": "no-store"},
            )
        return {"item": item}

    @sub.patch("/{record_id}")
    def update_item(
        record_id: str, payload: ProviderFailoverUpdateRequest, request: Request
    ) -> dict[str, Any]:
        principal = _authenticate(request, required_role="writer")
        try:
            updated = _repo(request).update(
                item_id=record_id,
                tenant_id=principal.tenant_id,
                payload=payload,
            )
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
                    "message": "Failover record not found",
                },
                headers={"Cache-Control": "no-store"},
            )
        return {"item": updated}

    @sub.delete("/{record_id}")
    def delete_item(record_id: str, request: Request) -> dict[str, Any]:
        principal = _authenticate(request, required_role="writer")
        deleted = _repo(request).delete(
            item_id=record_id, tenant_id=principal.tenant_id
        )
        if not deleted:
            raise HTTPException(
                status_code=404,
                detail={
                    "code": "NOT_FOUND",
                    "message": "Failover record not found",
                },
                headers={"Cache-Control": "no-store"},
            )
        return {"deleted": True, "id": record_id}

    return sub


router = APIRouter()
router.include_router(_build_subrouter(ROUTE_PREFIX))
router.include_router(_build_subrouter(ALIAS_PREFIX))
