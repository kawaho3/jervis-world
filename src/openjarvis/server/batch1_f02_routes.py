"""FastAPI routes for R38-F02: Centralized MCP Gateway & Tool Scanner."""

from __future__ import annotations

import json
import sqlite3
import uuid
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Query, Request
from fastapi.responses import JSONResponse, StreamingResponse
from pydantic import ValidationError

from openjarvis.core.batch1.f02_mcp_gateway import (
    EVENT_TOPIC,
    OFFLINE_FALLBACK_CODE,
    MCPGatewayRepository,
    MCPToolScanRequest,
    MCPToolScanUpdateRequest,
    ProviderUnavailableError,
    TenantCircuitBreaker,
    UnsafeServerURLError,
    VersionConflictError,
    build_cloudevent,
    build_offline_fallback_scan,
    canonical_json,
    scan_mcp_tool,
    validate_server_url,
)
from openjarvis.core.platform_auth import (
    PlatformAuthError,
    PlatformAuthGuard,
    SQLiteAuthRepository,
    resolve_platform_db_path,
)

PRIMARY_PREFIX = "/api/v2/jervis_world/centralized-mcp-gateway-tool-scanner"
ALIAS_PREFIX = "/api/v2/jervis_world/mcp-gateway"

_NO_STORE_HEADERS = {"Cache-Control": "no-store"}
_default_breaker = TenantCircuitBreaker(failure_threshold=5, window_seconds=30.0)


def _error_response(
    status_code: int,
    detail: str,
    *,
    code: str | None = None,
) -> JSONResponse:
    """Return a fail-closed JSON error response with Cache-Control: no-store."""
    body: dict[str, Any] = {"detail": detail}
    if code:
        body["code"] = code
    return JSONResponse(
        status_code=status_code,
        content=body,
        headers=dict(_NO_STORE_HEADERS),
    )


def _get_repository(request: Request) -> MCPGatewayRepository:
    """Resolve the SQLite WAL repository from app state or platform DB path."""
    repo = getattr(request.app.state, "mcp_gateway_repository", None)
    if isinstance(repo, MCPGatewayRepository):
        return repo
    db_path = getattr(request.app.state, "mcp_gateway_db_path", None)
    if db_path is None:
        db_path = resolve_platform_db_path()
    return MCPGatewayRepository(Path(db_path))


def _get_breaker(request: Request) -> TenantCircuitBreaker:
    """Resolve the per-tenant sliding-window circuit breaker."""
    breaker = getattr(request.app.state, "mcp_gateway_circuit_breaker", None)
    if isinstance(breaker, TenantCircuitBreaker):
        return breaker
    return _default_breaker


def _build_default_auth_guard(db_path: Path | None = None) -> PlatformAuthGuard:
    """Construct a PlatformAuthGuard backed by SQLiteAuthRepository."""
    resolved = db_path if db_path is not None else resolve_platform_db_path()
    return PlatformAuthGuard(SQLiteAuthRepository(resolved))


def _authenticate(request: Request) -> tuple[str, str] | JSONResponse:
    """Authenticate caller strictly via app.state.platform_auth_guard.

    Never reads spoofable identity or role headers. Fails closed with HTTP 401
    when the guard is missing or credentials fail verification.
    """
    guard = getattr(request.app.state, "platform_auth_guard", None)
    if not isinstance(guard, PlatformAuthGuard):
        return _error_response(
            401,
            "Authentication guard is not configured",
            code="AUTH_UNCONFIGURED",
        )
    try:
        principal = guard.authenticate_request(request)
    except PlatformAuthError as exc:
        status_code = int(getattr(exc, "status_code", 401) or 401)
        return _error_response(status_code, str(exc), code="AUTH_FAILED")

    tenant_id = getattr(principal, "tenant_id", None)
    actor_id = getattr(principal, "actor_id", "")
    if not tenant_id or not isinstance(tenant_id, str):
        return _error_response(
            401,
            "Authenticated principal missing tenant_id",
            code="AUTH_INVALID_PRINCIPAL",
        )
    return tenant_id, str(actor_id)


def _execute_scan(
    *,
    tenant_id: str,
    payload: MCPToolScanRequest,
    breaker: TenantCircuitBreaker,
) -> dict[str, Any]:
    """Validate URL, enforce circuit breaker, and run deterministic scan."""
    safe_url = validate_server_url(payload.server_url)
    normalized = payload.model_copy(update={"server_url": safe_url})

    if not breaker.allow_request(tenant_id):
        if not normalized.allow_offline_fallback:
            raise ProviderUnavailableError(
                f"Circuit breaker OPEN for tenant '{tenant_id}'"
            )
        result = build_offline_fallback_scan(
            tenant_id,
            normalized,
            reason="Circuit breaker OPEN; executed deterministic offline scan",
        )
    else:
        result = scan_mcp_tool(tenant_id, normalized)
        breaker.record_success(tenant_id)

    payload_dump = normalized.model_dump(by_alias=True)
    payload_dump["findings"] = result.findings
    if result.code:
        payload_dump["code"] = result.code
    if result.fallback_reason:
        payload_dump["fallback_reason"] = result.fallback_reason

    return {
        "tenant_id": tenant_id,
        "tool_name": normalized.tool_name,
        "server_url": safe_url,
        "scan_status": result.scan_status,
        "risk_score": result.risk_score,
        "status": "ACTIVE",
        "version": 1,
        "payload": payload_dump,
        "payload_json": canonical_json(payload_dump),
        "payload_hash": result.payload_hash,
        "audit_checksum": result.audit_checksum,
        "degraded_fallback_used": result.degraded_fallback_used,
        "code": result.code,
        "findings": result.findings,
    }


def _format_record_response(
    record: dict[str, Any],
    *,
    event: dict[str, Any] | None = None,
    replayed: bool = False,
) -> dict[str, Any]:
    """Format a persisted scan record for API responses."""
    payload = record.get("payload") or {}
    response: dict[str, Any] = {
        "id": record["id"],
        "tenant_id": record["tenant_id"],
        "idempotency_key": record["idempotency_key"],
        "tool_name": record["tool_name"],
        "server_url": record["server_url"],
        "scan_status": record["scan_status"],
        "risk_score": record["risk_score"],
        "status": record["status"],
        "version": record["version"],
        "payload": payload,
        "payload_hash": record["payload_hash"],
        "audit_checksum": record["audit_checksum"],
        "degraded_fallback_used": record["degraded_fallback_used"],
        "created_at": record["created_at"],
        "updated_at": record["updated_at"],
        "replayed": replayed,
    }
    if payload.get("code"):
        response["code"] = payload["code"]
    elif record.get("degraded_fallback_used"):
        response["code"] = OFFLINE_FALLBACK_CODE
    if event is not None:
        response["event"] = event
    return response


def _register_routes(target: APIRouter) -> None:
    """Attach all R38-F02 endpoints to the provided prefixed APIRouter."""

    @target.get("/health")
    async def health(request: Request) -> JSONResponse:
        auth = _authenticate(request)
        if isinstance(auth, JSONResponse):
            return auth
        tenant_id, _actor_id = auth
        repo = _get_repository(request)
        breaker = _get_breaker(request)
        db_ok = repo.health_check()
        return JSONResponse(
            status_code=200 if db_ok else 503,
            content={
                "status": "ok" if db_ok else "degraded",
                "topic": EVENT_TOPIC,
                "db_ok": db_ok,
                "circuit_state": breaker.state(tenant_id),
                "tenant_failures": breaker.failure_count(tenant_id),
            },
            headers=dict(_NO_STORE_HEADERS) if not db_ok else None,
        )

    @target.post("")
    async def create_tool_scan(request: Request) -> JSONResponse:
        auth = _authenticate(request)
        if isinstance(auth, JSONResponse):
            return auth
        tenant_id, actor_id = auth

        try:
            raw_body = await request.json()
        except Exception:
            return _error_response(400, "Invalid JSON request body")

        try:
            payload = MCPToolScanRequest.model_validate(raw_body)
        except ValidationError as exc:
            return JSONResponse(
                status_code=422,
                content={"detail": exc.errors()},
                headers=dict(_NO_STORE_HEADERS),
            )

        repo = _get_repository(request)
        breaker = _get_breaker(request)
        idempotency_key = request.headers.get("Idempotency-Key", "").strip() or str(
            uuid.uuid4()
        )

        existing = repo.get_by_idempotency_key(tenant_id, idempotency_key)
        if existing is not None:
            event = build_cloudevent(
                tenant_id=tenant_id,
                subject=existing["id"],
                data={
                    "id": existing["id"],
                    "tool_name": existing["tool_name"],
                    "scan_status": existing["scan_status"],
                    "replayed": True,
                },
            )
            return JSONResponse(
                status_code=200,
                content=_format_record_response(existing, event=event, replayed=True),
            )

        try:
            scan_doc = _execute_scan(
                tenant_id=tenant_id,
                payload=payload,
                breaker=breaker,
            )
        except UnsafeServerURLError as exc:
            return _error_response(400, str(exc), code="UNSAFE_SERVER_URL")
        except ProviderUnavailableError as exc:
            return _error_response(503, str(exc), code=OFFLINE_FALLBACK_CODE)

        scan_doc["idempotency_key"] = idempotency_key
        scan_doc["payload"]["actor_id"] = actor_id
        scan_doc["payload_json"] = canonical_json(scan_doc["payload"])

        try:
            created = repo.create(scan_doc)
        except sqlite3.IntegrityError:
            raced = repo.get_by_idempotency_key(tenant_id, idempotency_key)
            if raced is None:
                return _error_response(409, "Duplicate idempotency key conflict")
            event = build_cloudevent(
                tenant_id=tenant_id,
                subject=raced["id"],
                data={
                    "id": raced["id"],
                    "tool_name": raced["tool_name"],
                    "scan_status": raced["scan_status"],
                    "replayed": True,
                },
            )
            return JSONResponse(
                status_code=200,
                content=_format_record_response(raced, event=event, replayed=True),
            )

        event = build_cloudevent(
            tenant_id=tenant_id,
            subject=created["id"],
            data={
                "id": created["id"],
                "tool_name": created["tool_name"],
                "scan_status": created["scan_status"],
                "risk_score": created["risk_score"],
                "degraded_fallback_used": created["degraded_fallback_used"],
            },
        )
        return JSONResponse(
            status_code=201,
            content=_format_record_response(created, event=event, replayed=False),
        )

    @target.get("")
    async def list_tool_scans(
        request: Request,
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
    ) -> JSONResponse:
        auth = _authenticate(request)
        if isinstance(auth, JSONResponse):
            return auth
        tenant_id, _actor_id = auth
        repo = _get_repository(request)
        rows = repo.list_by_tenant(tenant_id, limit=limit, offset=offset)
        return JSONResponse(
            status_code=200,
            content={
                "items": [_format_record_response(row) for row in rows],
                "count": len(rows),
                "limit": limit,
                "offset": offset,
            },
        )

    @target.post("/stream")
    async def stream_tool_scan(request: Request):
        auth = _authenticate(request)
        if isinstance(auth, JSONResponse):
            return auth
        tenant_id, actor_id = auth

        try:
            raw_body = await request.json()
        except Exception:
            return _error_response(400, "Invalid JSON request body")

        try:
            payload = MCPToolScanRequest.model_validate(raw_body)
        except ValidationError as exc:
            return JSONResponse(
                status_code=422,
                content={"detail": exc.errors()},
                headers=dict(_NO_STORE_HEADERS),
            )

        breaker = _get_breaker(request)
        try:
            scan_doc = _execute_scan(
                tenant_id=tenant_id,
                payload=payload,
                breaker=breaker,
            )
        except UnsafeServerURLError as exc:
            return _error_response(400, str(exc), code="UNSAFE_SERVER_URL")
        except ProviderUnavailableError as exc:
            return _error_response(503, str(exc), code=OFFLINE_FALLBACK_CODE)

        scan_id = str(uuid.uuid4())
        scan_doc["id"] = scan_id
        scan_doc["idempotency_key"] = (
            request.headers.get("Idempotency-Key", "").strip() or f"stream-{scan_id}"
        )
        scan_doc["payload"]["actor_id"] = actor_id
        scan_doc["payload_json"] = canonical_json(scan_doc["payload"])

        repo = _get_repository(request)
        try:
            stored = repo.create(scan_doc)
        except sqlite3.IntegrityError:
            stored = repo.get_by_idempotency_key(tenant_id, scan_doc["idempotency_key"])
            if stored is None:
                return _error_response(409, "Duplicate idempotency key conflict")

        async def _event_stream() -> AsyncIterator[str]:
            started = build_cloudevent(
                tenant_id=tenant_id,
                subject=stored["id"],
                data={
                    "phase": "started",
                    "tool_name": stored["tool_name"],
                    "server_url": stored["server_url"],
                },
            )
            yield f"data: {json.dumps(started)}\n\n"

            completed = build_cloudevent(
                tenant_id=tenant_id,
                subject=stored["id"],
                data={
                    "phase": "completed",
                    **_format_record_response(stored),
                },
            )
            yield f"data: {json.dumps(completed)}\n\n"

        return StreamingResponse(
            _event_stream(),
            media_type="text/event-stream",
            headers=dict(_NO_STORE_HEADERS),
        )

    @target.get("/{item_id}")
    async def get_tool_scan(request: Request, item_id: str) -> JSONResponse:
        auth = _authenticate(request)
        if isinstance(auth, JSONResponse):
            return auth
        tenant_id, _actor_id = auth
        repo = _get_repository(request)
        row = repo.get_by_id(tenant_id, item_id)
        if row is None:
            return _error_response(404, "Scan record not found")
        return JSONResponse(status_code=200, content=_format_record_response(row))

    @target.put("/{item_id}")
    async def update_tool_scan(request: Request, item_id: str) -> JSONResponse:
        auth = _authenticate(request)
        if isinstance(auth, JSONResponse):
            return auth
        tenant_id, _actor_id = auth

        try:
            raw_body = await request.json()
        except Exception:
            return _error_response(400, "Invalid JSON request body")

        try:
            update = MCPToolScanUpdateRequest.model_validate(raw_body)
        except ValidationError as exc:
            return JSONResponse(
                status_code=422,
                content={"detail": exc.errors()},
                headers=dict(_NO_STORE_HEADERS),
            )

        repo = _get_repository(request)
        existing = repo.get_by_id(tenant_id, item_id)
        if existing is None:
            return _error_response(404, "Scan record not found")

        updates: dict[str, Any] = {"status": update.status}
        if update.capabilities is not None:
            existing_payload = dict(existing.get("payload") or {})
            scan_req = MCPToolScanRequest(
                tool_name=existing["tool_name"],
                server_url=existing["server_url"],
                schema_json=existing_payload.get("schema_json", {}),
                capabilities=update.capabilities,
                allow_offline_fallback=existing_payload.get(
                    "allow_offline_fallback", True
                ),
            )
            rescan = scan_mcp_tool(
                tenant_id,
                scan_req,
                degraded_fallback_used=existing["degraded_fallback_used"],
            )
            existing_payload["capabilities"] = scan_req.capabilities
            existing_payload["findings"] = rescan.findings
            updates.update(
                {
                    "scan_status": rescan.scan_status,
                    "risk_score": rescan.risk_score,
                    "payload_json": canonical_json(existing_payload),
                    "payload_hash": rescan.payload_hash,
                    "audit_checksum": rescan.audit_checksum,
                }
            )

        try:
            updated = repo.update_with_version(
                tenant_id,
                item_id,
                update.expected_version,
                updates,
            )
        except VersionConflictError as exc:
            return _error_response(409, str(exc), code="VERSION_CONFLICT")

        if updated is None:
            return _error_response(404, "Scan record not found")
        return JSONResponse(status_code=200, content=_format_record_response(updated))

    @target.delete("/{item_id}")
    async def delete_tool_scan(request: Request, item_id: str) -> JSONResponse:
        auth = _authenticate(request)
        if isinstance(auth, JSONResponse):
            return auth
        tenant_id, _actor_id = auth
        repo = _get_repository(request)
        deleted = repo.delete(tenant_id, item_id)
        if not deleted:
            return _error_response(404, "Scan record not found")
        return JSONResponse(status_code=200, content={"deleted": True, "id": item_id})


_primary_router = APIRouter(prefix=PRIMARY_PREFIX, tags=["r38-f02-mcp-gateway"])
_alias_router = APIRouter(prefix=ALIAS_PREFIX, tags=["r38-f02-mcp-gateway"])
_register_routes(_primary_router)
_register_routes(_alias_router)

router = APIRouter()
router.include_router(_primary_router)
router.include_router(_alias_router)

__all__ = [
    "ALIAS_PREFIX",
    "PRIMARY_PREFIX",
    "_build_default_auth_guard",
    "router",
]
