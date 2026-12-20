"""FastAPI routes for R38-F07: OpenAI-Compatible Proxy & OTel Tracing."""

from __future__ import annotations

import hmac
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
from openjarvis.core.batch2.f07_openai_proxy import (
    EVENT_TYPE_F07,
    OpenAIProxyCreateRequest,
    OpenAIProxyRepository,
    OpenAIProxyUpdateRequest,
    build_openai_completion_response,
)
from openjarvis.core.platform_auth import (
    AuthPrincipal,
    PlatformAuthError,
    PlatformAuthGuard,
    SQLiteAuthRepository,
    resolve_platform_db_path,
)

ROUTE_PREFIX = "/api/v2/jervis_world/openai-compatible-proxy-otel-tracing"
ALIAS_PREFIX = "/api/v2/jervis_world/openai-proxy"

_NO_STORE_HEADERS = {"Cache-Control": "no-store"}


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


def _repo(request: Request) -> OpenAIProxyRepository:
    repo = getattr(request.app.state, "batch2_f07_repo", None)
    if repo is not None:
        return repo
    db_path = (
        getattr(request.app.state, "platform_db_path", None)
        or resolve_platform_db_path()
    )
    repo = OpenAIProxyRepository(db_path)
    request.app.state.batch2_f07_repo = repo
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
            headers=_NO_STORE_HEADERS,
        ) from exc


def _build_subrouter(prefix: str) -> APIRouter:
    sub = APIRouter(prefix=prefix, tags=["batch2-f07-openai-proxy"])

    @sub.get("/health")
    def health(request: Request) -> dict[str, Any]:
        repo = _repo(request)
        return {
            "status": "ok",
            "feature": "R38-F07",
            "degraded_tenants": len(repo._degraded_tenants),
        }

    @sub.get("")
    def list_items(request: Request, limit: int = 50) -> dict[str, Any]:
        principal = _authenticate(request, required_role="reader")
        items = _repo(request).list_by_tenant(principal.tenant_id, limit=limit)
        return {"items": items, "count": len(items)}

    @sub.post("", status_code=201)
    def create_item(
        payload: OpenAIProxyCreateRequest,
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
                headers=_NO_STORE_HEADERS,
            )
        header_tp = request.headers.get("traceparent")
        try:
            record, created = _repo(request).create(
                tenant_id=principal.tenant_id,
                idempotency_key=idem,
                payload=payload,
                header_traceparent=header_tp,
            )
        except Batch01ConflictError as exc:
            raise HTTPException(
                status_code=409,
                detail={"code": "IDEMPOTENCY_CONFLICT", "message": str(exc)},
                headers=_NO_STORE_HEADERS,
            ) from exc
        except Batch01ValidationError as exc:
            raise HTTPException(
                status_code=400,
                detail={"code": "VALIDATION_ERROR", "message": str(exc)},
                headers=_NO_STORE_HEADERS,
            ) from exc

        completion = build_openai_completion_response(record)
        response.status_code = 201 if created else 200
        response.headers["traceparent"] = completion["traceparent"]
        envelope = build_cloudevent(
            event_type=EVENT_TYPE_F07,
            source=ROUTE_PREFIX,
            tenant_id=principal.tenant_id,
            data={
                "id": record["id"],
                "created": created,
                "model": record["model"],
                "trace_id": record["trace_id"],
                "span_id": record["span_id"],
                "status": record["status"],
            },
        )
        return {
            "created": created,
            "item": record,
            "completion": completion,
            "event": envelope,
        }

    @sub.post("/stream")
    async def stream_completion(
        payload: OpenAIProxyCreateRequest,
        request: Request,
    ) -> StreamingResponse:
        principal = _authenticate(request, required_role="writer")
        idem = request.headers.get("Idempotency-Key", "").strip() or "stream-auto"
        header_tp = request.headers.get("traceparent")
        try:
            record, _ = _repo(request).create(
                tenant_id=principal.tenant_id,
                idempotency_key=idem,
                payload=payload,
                header_traceparent=header_tp,
            )
        except Batch01ConflictError as exc:
            raise HTTPException(
                status_code=409,
                detail={"code": "IDEMPOTENCY_CONFLICT", "message": str(exc)},
                headers=_NO_STORE_HEADERS,
            ) from exc
        except Batch01ValidationError as exc:
            raise HTTPException(
                status_code=400,
                detail={"code": "VALIDATION_ERROR", "message": str(exc)},
                headers=_NO_STORE_HEADERS,
            ) from exc

        completion = build_openai_completion_response(record)

        async def _events() -> AsyncIterator[str]:
            started = json.dumps({"feature": "R38-F07", "trace_id": record["trace_id"]})
            yield f"event: started\ndata: {started}\n\n"
            delta = {
                "id": completion["id"],
                "object": "chat.completion.chunk",
                "model": record["model"],
                "choices": completion["choices"],
            }
            yield f"event: delta\ndata: {json.dumps(delta)}\n\n"
            yield f"event: completed\ndata: {json.dumps(record)}\n\n"

        return StreamingResponse(
            _events(),
            media_type="text/event-stream",
            headers={"traceparent": completion["traceparent"]},
        )

    @sub.get("/{item_id}")
    def get_item(item_id: str, request: Request) -> dict[str, Any]:
        principal = _authenticate(request, required_role="reader")
        item = _repo(request).get_by_id(item_id)
        if item is None:
            raise HTTPException(
                status_code=404,
                detail={"code": "NOT_FOUND", "message": "Proxy record not found"},
                headers=_NO_STORE_HEADERS,
            )
        if not hmac.compare_digest(str(item["tenant_id"]), principal.tenant_id):
            raise HTTPException(
                status_code=403,
                detail={
                    "code": "FORBIDDEN_TENANT",
                    "message": "Cross-tenant access denied",
                },
                headers=_NO_STORE_HEADERS,
            )
        return {"item": item}

    @sub.put("/{item_id}")
    def update_item(
        item_id: str,
        payload: OpenAIProxyUpdateRequest,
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
                headers=_NO_STORE_HEADERS,
            ) from exc
        except Batch01ConflictError as exc:
            raise HTTPException(
                status_code=409,
                detail={"code": "VERSION_CONFLICT", "message": str(exc)},
                headers=_NO_STORE_HEADERS,
            ) from exc

        if updated is None:
            raise HTTPException(
                status_code=404,
                detail={"code": "NOT_FOUND", "message": "Proxy record not found"},
                headers=_NO_STORE_HEADERS,
            )
        return {"item": updated}

    @sub.delete("/{item_id}")
    def delete_item(item_id: str, request: Request) -> dict[str, Any]:
        principal = _authenticate(request, required_role="writer")
        deleted = _repo(request).delete(item_id=item_id, tenant_id=principal.tenant_id)
        if deleted is None:
            raise HTTPException(
                status_code=404,
                detail={"code": "NOT_FOUND", "message": "Proxy record not found"},
                headers=_NO_STORE_HEADERS,
            )
        if deleted is False:
            raise HTTPException(
                status_code=403,
                detail={
                    "code": "FORBIDDEN_TENANT",
                    "message": "Cross-tenant delete denied",
                },
                headers=_NO_STORE_HEADERS,
            )
        return {"deleted": True, "id": item_id}

    return sub


router = APIRouter()
router.include_router(_build_subrouter(ROUTE_PREFIX))
router.include_router(_build_subrouter(ALIAS_PREFIX))
