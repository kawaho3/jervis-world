"""FastAPI routes for R38-F01: Learned Multi-Provider AI Model Router."""

from __future__ import annotations

import asyncio
import json
import os
import time
from contextlib import aclosing
from typing import Any, AsyncIterator
from uuid import uuid4

import httpx
from fastapi import APIRouter, HTTPException, Query, Request, Response
from fastapi.responses import StreamingResponse

from openjarvis.core.batch1._shared import (
    Batch01ConflictError,
    Batch01ValidationError,
    build_cloudevent,
)
from openjarvis.core.batch1.f01_learned_router import (
    EVENT_TYPE_F01,
    LearnedRouterRepository,
    RouteCreateRequest,
    RouteUpdateRequest,
)
from openjarvis.core.platform_auth import (
    AuthPrincipal,
    PlatformAuthError,
    PlatformAuthGuard,
    SQLiteAuthRepository,
    resolve_platform_db_path,
)
from openjarvis.core.types import Message, Role
from openjarvis.server.platform_routes import feature_repository

ROUTE_PREFIX = "/api/v2/jervis_world/learned-multi-provider-ai-model-router"
ALIAS_PREFIX = "/api/v2/jervis_world/model-router"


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


def _repo(request: Request) -> LearnedRouterRepository:
    return feature_repository(request, "batch1_f01_repo", LearnedRouterRepository)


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


def _create_decision(
    request: Request, tenant_id: str, idem: str, payload: RouteCreateRequest
) -> tuple[dict[str, Any], bool]:
    try:
        return _repo(request).create(
            tenant_id=tenant_id,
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


def _local_endpoint(engine: Any, provider: str) -> bool:
    """Match the configured engine and its actual HTTP origin before claiming."""
    if (
        provider not in {"vllm", "ollama"}
        or getattr(engine, "engine_id", None) != provider
    ):
        return False
    host = getattr(engine, "_host", None)
    if not isinstance(host, str):
        return False
    try:
        origin = httpx.URL(host)
    except httpx.InvalidURL:
        return False
    return (
        origin.scheme in {"http", "https"}
        and origin.host in {"127.0.0.1", "::1", "localhost"}
        and not origin.userinfo
    )


def _build_subrouter(prefix: str) -> APIRouter:
    sub = APIRouter(prefix=prefix, tags=["batch1-f01-model-router"])

    @sub.get("/dispatch/unresolved")
    def unresolved(
        request: Request,
        response: Response,
        after: str = Query("", max_length=128),
        limit: int = Query(50, ge=1, le=200),
    ) -> dict[str, Any]:
        principal = _authenticate(request, "writer")
        response.headers["Cache-Control"] = "no-store"
        return _repo(request).unresolved_dispatches(
            principal.tenant_id, after=after, limit=limit
        )

    @sub.post("/{item_id}/dispatch/reconcile")
    def reconcile(item_id: str, request: Request):
        """Quarantine an abandoned request. Never replay a possible provider charge."""
        principal = _authenticate(request, "writer")
        repo = _repo(request)
        row = repo.get_by_id(item_id)
        if row is None or row["tenant_id"] != principal.tenant_id:
            raise HTTPException(404, "Unknown route")
        if row["status"] != "UNCERTAIN":
            try:
                repo.dispatch_transition(
                    principal.tenant_id, item_id, row["version"], "UNCERTAIN"
                )
            except Batch01ConflictError as exc:
                raise HTTPException(409, detail=str(exc)) from exc
        return {"route_id": item_id, "status": "UNCERTAIN"}

    @sub.post("/{item_id}/dispatch")
    async def dispatch(item_id: str, request: Request):
        principal = await asyncio.to_thread(_authenticate, request, "writer")
        repo = await asyncio.to_thread(_repo, request)
        row = await asyncio.to_thread(repo.get_by_id, item_id)
        if row is None or row["tenant_id"] != principal.tenant_id:
            raise HTTPException(404, "Unknown route")
        state = request.app.state
        engine = getattr(state, "engine", None)
        provider = {"local-vllm": "vllm", "local-ollama": "ollama"}.get(
            row["selected_provider"], row["selected_provider"]
        )
        if (
            engine is None
            or getattr(state, "model", None) != row["selected_model"]
            or getattr(state, "engine_name", None) != provider
        ):
            raise HTTPException(503, "Selected provider and model are not configured")
        payload = RouteCreateRequest.model_validate_json(row["payload_json"])
        if (
            payload.local_only or row["degraded_fallback_used"]
        ) and not _local_endpoint(engine, provider):
            raise HTTPException(503, "A local inference endpoint is required")
        args = (principal.tenant_id, item_id)
        try:
            await asyncio.to_thread(
                repo.dispatch_transition, *args, row["version"], "DISPATCHING"
            )
        except Batch01ConflictError as exc:
            raise HTTPException(409, detail=str(exc)) from exc
        started = time.monotonic()
        # The provider may have accepted a billable request before a timeout,
        # disconnect or incomplete reply. Only a complete response is settled.
        outcome = "UNCERTAIN"
        try:
            content = []
            async with asyncio.timeout(payload.max_latency_ms / 1000):
                async with aclosing(
                    engine.stream(
                        [Message(role=Role.USER, content=payload.query)],
                        model=row["selected_model"],
                        max_tokens=1024,
                    )
                ) as stream:
                    async for part in stream:
                        content.append(part)
            if not any(content):
                raise HTTPException(502, "Provider returned no text")
            answer = "".join(content)
            outcome = "COMPLETED"
            return {
                "route_id": item_id,
                "content": answer,
                "model": row["selected_model"],
            }
        except TimeoutError as exc:
            raise HTTPException(504, "Provider timed out") from exc
        except HTTPException:
            raise
        except Exception as exc:
            raise HTTPException(502, "Provider failed") from exc
        finally:
            elapsed = (time.monotonic() - started) * 1000
            await asyncio.shield(
                asyncio.to_thread(
                    repo.dispatch_transition,
                    *args,
                    row["version"] + 1,
                    outcome,
                    elapsed,
                )
            )

    @sub.get("/health")
    def health(request: Request) -> dict[str, Any]:
        repo = _repo(request)
        return {
            "status": "ok",
            "feature": "R38-F01",
            "degraded_tenants": len(repo._degraded_tenants),
        }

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
        payload: RouteCreateRequest,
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
        record, created = _create_decision(request, principal.tenant_id, idem, payload)

        response.status_code = 201 if created else 200
        envelope = build_cloudevent(
            event_type=EVENT_TYPE_F01,
            source=ROUTE_PREFIX,
            tenant_id=principal.tenant_id,
            data={
                "id": record["id"],
                "created": created,
                "selected_provider": record["selected_provider"],
                "selected_model": record["selected_model"],
            },
        )
        return {"created": created, "item": record, "event": envelope}

    @sub.post("/stream")
    def stream_route(
        payload: RouteCreateRequest,
        request: Request,
    ) -> StreamingResponse:
        principal = _authenticate(request, required_role="writer")
        idem = request.headers.get("Idempotency-Key", "").strip()
        if not idem:
            idem = f"stream-{uuid4().hex}"
        record, _ = _create_decision(request, principal.tenant_id, idem, payload)

        async def _events() -> AsyncIterator[str]:
            yield f"event: started\ndata: {json.dumps({'feature': 'R38-F01'})}\n\n"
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
                detail={"code": "NOT_FOUND", "message": "Route decision not found"},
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
    @sub.patch("/items/{item_id}")
    def update_item(
        item_id: str,
        payload: RouteUpdateRequest,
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
                detail={"code": "NOT_FOUND", "message": "Route decision not found"},
            )
        return {"item": updated}

    @sub.delete("/items/{item_id}")
    @sub.delete("/{item_id}")
    def delete_item(item_id: str, request: Request) -> dict[str, Any]:
        principal = _authenticate(request, required_role="writer")
        try:
            deleted = _repo(request).delete(
                item_id=item_id, tenant_id=principal.tenant_id
            )
        except Batch01ConflictError as exc:
            raise HTTPException(409, detail=str(exc)) from exc
        if deleted is None:
            raise HTTPException(
                status_code=404,
                detail={"code": "NOT_FOUND", "message": "Route decision not found"},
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
