"""FastAPI routes for R38-F13: R03 CloudEvents & Durable Workflow Bridge."""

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
from openjarvis.core.batch3.f13_workflow_bridge import (
    EVENT_TYPE_F13,
    WorkflowBridgeCreateRequest,
    WorkflowBridgePollRequest,
    WorkflowBridgeRepository,
    WorkflowBridgeUpdateRequest,
    sign_cloudevent,
)
from openjarvis.core.platform_auth import (
    AuthPrincipal,
    PlatformAuthError,
    PlatformAuthGuard,
    SQLiteAuthRepository,
    resolve_platform_db_path,
)

ROUTE_PREFIX = "/api/v2/jervis_world/r03-cloudevents-durable-workflow-bridge"
ALIAS_PREFIX = "/api/v2/jervis_world/workflow-bridge"

_NO_STORE = {"Cache-Control": "no-store"}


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


def _repo(request: Request) -> WorkflowBridgeRepository:
    repo = getattr(request.app.state, "batch3_f13_repo", None)
    if repo is not None:
        return repo
    db_path = (
        getattr(request.app.state, "platform_db_path", None)
        or resolve_platform_db_path()
    )
    repo = WorkflowBridgeRepository(db_path)
    request.app.state.batch3_f13_repo = repo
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
            headers=_NO_STORE,
        ) from exc


def _enforce_rate_limit(repo: WorkflowBridgeRepository, tenant_id: str) -> None:
    if not repo.limiter.allow(tenant_id):
        raise HTTPException(
            status_code=429,
            detail={
                "code": "RATE_LIMIT_EXCEEDED",
                "message": "Per-tenant rate limit exceeded.",
            },
            headers=_NO_STORE,
        )


def _signing_secret(request: Request) -> str:
    return _auth_guard(request).signing_secret


def _build_subrouter(prefix: str) -> APIRouter:
    sub = APIRouter(prefix=prefix, tags=["batch3-f13-workflow-bridge"])

    @sub.get("/health")
    def health(request: Request) -> dict[str, Any]:
        repo = _repo(request)
        return {
            "status": "ok",
            "feature": "R38-F13",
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
        payload: WorkflowBridgeCreateRequest,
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
                headers=_NO_STORE,
            )
        signing_key = _signing_secret(request)
        try:
            record, created = repo.create(
                tenant_id=principal.tenant_id,
                idempotency_key=idem,
                payload=payload,
                signing_key=signing_key,
            )
        except Batch01ConflictError as exc:
            raise HTTPException(
                status_code=409,
                detail={"code": "IDEMPOTENCY_CONFLICT", "message": str(exc)},
                headers=_NO_STORE,
            ) from exc
        except Batch01ValidationError as exc:
            raise HTTPException(
                status_code=400,
                detail={"code": "VALIDATION_ERROR", "message": str(exc)},
                headers=_NO_STORE,
            ) from exc

        response.status_code = 201 if created else 200
        envelope = json.loads(record["cloudevent_json"])
        return {
            "created": created,
            "item": record,
            "event": envelope,
            "hmac_signature": record["hmac_signature"],
        }

    @sub.post("/poll")
    def poll_outbox(
        payload: WorkflowBridgePollRequest,
        request: Request,
    ) -> dict[str, Any]:
        principal = _authenticate(request, required_role="writer")
        repo = _repo(request)
        _enforce_rate_limit(repo, principal.tenant_id)
        signing_key = _signing_secret(request)
        result = repo.poll_pending(
            tenant_id=principal.tenant_id,
            signing_key=signing_key,
            limit=payload.limit,
            outcome=payload.outcome,
            item_ids=payload.item_ids,
        )
        return result

    @sub.post("/stream")
    async def stream_outbox(
        payload: WorkflowBridgeCreateRequest,
        request: Request,
    ) -> StreamingResponse:
        principal = _authenticate(request, required_role="writer")
        repo = _repo(request)
        _enforce_rate_limit(repo, principal.tenant_id)
        idem = request.headers.get("Idempotency-Key", "").strip() or "stream-auto"
        signing_key = _signing_secret(request)
        try:
            record, created = repo.create(
                tenant_id=principal.tenant_id,
                idempotency_key=idem,
                payload=payload,
                signing_key=signing_key,
            )
        except Batch01ConflictError as exc:
            raise HTTPException(
                status_code=409,
                detail={"code": "IDEMPOTENCY_CONFLICT", "message": str(exc)},
                headers=_NO_STORE,
            ) from exc
        except Batch01ValidationError as exc:
            raise HTTPException(
                status_code=400,
                detail={"code": "VALIDATION_ERROR", "message": str(exc)},
                headers=_NO_STORE,
            ) from exc

        started_event = build_cloudevent(
            event_type=EVENT_TYPE_F13,
            source=ROUTE_PREFIX,
            tenant_id=principal.tenant_id,
            data={"feature": "R38-F13", "id": record["id"], "created": created},
        )
        started_sig = sign_cloudevent(started_event, signing_key)

        async def _events() -> AsyncIterator[str]:
            yield (
                "event: started\n"
                "data: "
                + json.dumps(
                    {
                        "feature": "R38-F13",
                        "event": started_event,
                        "hmac_signature": started_sig,
                    }
                )
                + "\n\n"
            )
            yield f"event: completed\ndata: {json.dumps(record)}\n\n"

        return StreamingResponse(_events(), media_type="text/event-stream")

    @sub.get("/items/{item_id}")
    @sub.get("/{item_id}")
    def get_item(item_id: str, request: Request) -> dict[str, Any]:
        principal = _authenticate(request, required_role="reader")
        repo = _repo(request)
        _enforce_rate_limit(repo, principal.tenant_id)
        item = repo.get_by_id(item_id)
        if item is None:
            raise HTTPException(
                status_code=404,
                detail={"code": "NOT_FOUND", "message": "Outbox record not found"},
                headers=_NO_STORE,
            )
        if item["tenant_id"] != principal.tenant_id:
            raise HTTPException(
                status_code=403,
                detail={
                    "code": "FORBIDDEN_TENANT",
                    "message": "Cross-tenant access denied",
                },
                headers=_NO_STORE,
            )
        return {"item": item}

    @sub.put("/items/{item_id}")
    @sub.put("/{item_id}")
    def update_item(
        item_id: str,
        payload: WorkflowBridgeUpdateRequest,
        request: Request,
    ) -> dict[str, Any]:
        principal = _authenticate(request, required_role="writer")
        repo = _repo(request)
        _enforce_rate_limit(repo, principal.tenant_id)
        try:
            updated = repo.update(
                item_id=item_id,
                tenant_id=principal.tenant_id,
                payload=payload,
            )
        except PermissionError as exc:
            raise HTTPException(
                status_code=403,
                detail={"code": "FORBIDDEN_TENANT", "message": str(exc)},
                headers=_NO_STORE,
            ) from exc
        except Batch01ConflictError as exc:
            raise HTTPException(
                status_code=409,
                detail={"code": "VERSION_CONFLICT", "message": str(exc)},
                headers=_NO_STORE,
            ) from exc
        except Batch01ValidationError as exc:
            raise HTTPException(
                status_code=400,
                detail={"code": "INVALID_TRANSITION", "message": str(exc)},
                headers=_NO_STORE,
            ) from exc
        if updated is None:
            raise HTTPException(
                status_code=404,
                detail={"code": "NOT_FOUND", "message": "Outbox record not found"},
                headers=_NO_STORE,
            )
        return {"item": updated}

    @sub.delete("/items/{item_id}")
    @sub.delete("/{item_id}")
    def delete_item(item_id: str, request: Request) -> dict[str, Any]:
        principal = _authenticate(request, required_role="writer")
        repo = _repo(request)
        _enforce_rate_limit(repo, principal.tenant_id)
        deleted = repo.delete(item_id=item_id, tenant_id=principal.tenant_id)
        if deleted is None:
            raise HTTPException(
                status_code=404,
                detail={"code": "NOT_FOUND", "message": "Outbox record not found"},
                headers=_NO_STORE,
            )
        if deleted is False:
            raise HTTPException(
                status_code=403,
                detail={
                    "code": "FORBIDDEN_TENANT",
                    "message": "Cross-tenant delete denied",
                },
                headers=_NO_STORE,
            )
        return {"deleted": True, "id": item_id}

    return sub


router = APIRouter()
router.include_router(_build_subrouter(ROUTE_PREFIX))
router.include_router(_build_subrouter(ALIAS_PREFIX))
