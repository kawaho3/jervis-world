"""FastAPI routes for R38-F03: Real-Time Prompt-Injection & DLP Guard."""

from __future__ import annotations

import json
import uuid
from typing import Any, AsyncIterator, Dict, Tuple

from fastapi import APIRouter, Query, Request
from fastapi.responses import JSONResponse, StreamingResponse

from openjarvis.core.batch1.f03_dlp_guard import (
    EVENT_TOPIC,
    TABLE_NAME,
    DLPGuardRepository,
    DLPInspectRequest,
    DLPInspectUpdateRequest,
    VersionConflictError,
    build_cloudevent,
    scan_content,
    sha256_hex,
)
from openjarvis.core.platform_auth import (
    PlatformAuthError,
    PlatformAuthGuard,
    SQLiteAuthRepository,
)
from openjarvis.server.platform_routes import feature_repository

PRIMARY_PREFIX = "/api/v2/jervis_world/real-time-prompt-injection-dlp-guard"
ALIAS_PREFIX = "/api/v2/jervis_world/dlp-guard"

_NO_STORE_HEADERS = {"Cache-Control": "no-store"}


def _error_response(status_code: int, detail: str) -> JSONResponse:
    return JSONResponse(
        status_code=status_code,
        content={"detail": detail},
        headers=_NO_STORE_HEADERS,
    )


def _get_repository(request: Request) -> DLPGuardRepository:
    return feature_repository(request, "f03_dlp_repository", DLPGuardRepository)


def _authenticate(request: Request) -> Tuple[Any | None, JSONResponse | None]:
    guard = getattr(request.app.state, "platform_auth_guard", None)
    if guard is None or not isinstance(guard, PlatformAuthGuard):
        return None, _error_response(401, "Authentication guard not configured")
    try:
        principal = guard.authenticate_request(
            request, required_role="reader" if request.method == "GET" else "writer"
        )
    except PlatformAuthError as exc:
        status_code = getattr(exc, "status_code", 401)
        return None, _error_response(int(status_code), str(exc))
    if principal is None or not getattr(principal, "tenant_id", None):
        return None, _error_response(401, "Missing or invalid credentials")
    return principal, None


def _derive_idempotency_key(request: Request, body: DLPInspectRequest) -> str:
    raw = request.headers.get("idempotency-key", "").strip()
    if raw:
        return raw
    return f"auto-{sha256_hex(f'{body.direction}:{body.policy_mode}:{body.text}')}"


def _build_route_handlers(sub_router: APIRouter) -> None:
    @sub_router.get("/health")
    def health() -> Dict[str, Any]:
        return {
            "status": "ok",
            "feature": "R38-F03",
            "table": TABLE_NAME,
            "event_topic": EVENT_TOPIC,
        }

    @sub_router.post("")
    def inspect_payload(
        body: DLPInspectRequest,
        request: Request,
    ) -> JSONResponse:
        principal, err = _authenticate(request)
        if err is not None:
            return err

        repo = _get_repository(request)
        idempotency_key = _derive_idempotency_key(request, body)
        scan_result = scan_content(
            body.text,
            direction=body.direction,
            redact=True,
            policy_mode=body.policy_mode,
        )
        if len(idempotency_key) > 256:
            return _error_response(400, "Idempotency key exceeds 256 characters")
        try:
            record, created = repo.create(
                tenant_id=principal.tenant_id,
                idempotency_key=idempotency_key,
                direction=body.direction,
                scan_result=scan_result,
                payload=body.model_dump(mode="json"),
                status="blocked" if scan_result.verdict == "BLOCK" else "completed",
            )
        except VersionConflictError as exc:
            return _error_response(409, str(exc))
        event = build_cloudevent(
            tenant_id=principal.tenant_id,
            subject=record["id"],
            lamport_clock=record["lamport_clock"],
            data={
                "id": record["id"],
                "direction": record["direction"],
                "verdict": record["verdict"],
                "status": record["status"],
                "version": record["version"],
                "audit_checksum": record["audit_checksum"],
                "finding_count": len(record["findings"]),
            },
        )
        status_code = 201 if created else 200
        return JSONResponse(
            status_code=status_code,
            content={"record": record, "created": created, "cloudevent": event},
        )

    @sub_router.get("")
    def list_inspections(
        request: Request,
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
    ) -> JSONResponse:
        principal, err = _authenticate(request)
        if err is not None:
            return err

        repo = _get_repository(request)
        items = repo.list_by_tenant(
            principal.tenant_id,
            limit=limit,
            offset=offset,
        )
        return JSONResponse(
            status_code=200,
            content={"items": items, "count": len(items)},
        )

    @sub_router.post("/stream")
    def stream_inspection(
        body: DLPInspectRequest,
        request: Request,
    ) -> Any:
        principal, err = _authenticate(request)
        if err is not None:
            return err

        repo = _get_repository(request)
        idempotency_key = request.headers.get("idempotency-key", "").strip()
        if not idempotency_key:
            idempotency_key = f"stream-{uuid.uuid4()}"
        scan_result = scan_content(
            body.text,
            direction=body.direction,
            redact=True,
            policy_mode=body.policy_mode,
        )
        if len(idempotency_key) > 256:
            return _error_response(400, "Idempotency key exceeds 256 characters")
        try:
            record, _ = repo.create(
                tenant_id=principal.tenant_id,
                idempotency_key=idempotency_key,
                direction=body.direction,
                scan_result=scan_result,
                payload=body.model_dump(mode="json"),
                status="blocked" if scan_result.verdict == "BLOCK" else "completed",
            )
        except VersionConflictError as exc:
            return _error_response(409, str(exc))
        event = build_cloudevent(
            tenant_id=principal.tenant_id,
            subject=record["id"],
            lamport_clock=record["lamport_clock"],
            data={
                "record": record,
                "verdict": record["verdict"],
                "finding_count": len(record["findings"]),
            },
        )

        async def _event_generator() -> AsyncIterator[str]:
            payload_str = json.dumps(event, sort_keys=True)
            yield f"event: {EVENT_TOPIC}\ndata: {payload_str}\n\n"

        return StreamingResponse(
            _event_generator(),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-store"},
        )

    @sub_router.get("/{item_id}")
    def get_inspection(item_id: str, request: Request) -> JSONResponse:
        principal, err = _authenticate(request)
        if err is not None:
            return err

        repo = _get_repository(request)
        record = repo.get_by_id(principal.tenant_id, item_id)
        if record is None:
            return _error_response(404, "Inspection record not found")
        return JSONResponse(status_code=200, content={"record": record})

    @sub_router.put("/{item_id}")
    def update_inspection(
        item_id: str,
        body: DLPInspectUpdateRequest,
        request: Request,
    ) -> JSONResponse:
        principal, err = _authenticate(request)
        if err is not None:
            return err

        repo = _get_repository(request)
        try:
            updated = repo.update_with_version(
                principal.tenant_id,
                item_id,
                expected_version=body.expected_version,
                status=body.status,
                verdict=body.verdict,
            )
        except VersionConflictError as exc:
            return _error_response(409, str(exc))

        if updated is None:
            return _error_response(404, "Inspection record not found")
        event = build_cloudevent(
            tenant_id=principal.tenant_id,
            subject=updated["id"],
            lamport_clock=updated["lamport_clock"],
            data={
                "id": updated["id"],
                "verdict": updated["verdict"],
                "status": updated["status"],
                "version": updated["version"],
                "audit_checksum": updated["audit_checksum"],
            },
        )
        return JSONResponse(
            status_code=200,
            content={"record": updated, "cloudevent": event},
        )

    @sub_router.delete("/{item_id}")
    def delete_inspection(item_id: str, request: Request) -> JSONResponse:
        principal, err = _authenticate(request)
        if err is not None:
            return err

        repo = _get_repository(request)
        deleted = repo.delete(principal.tenant_id, item_id)
        if not deleted:
            return _error_response(404, "Inspection record not found")
        return JSONResponse(
            status_code=200,
            content={"deleted": True, "id": item_id},
        )


def create_f03_router() -> APIRouter:
    """Create a router mounting both primary and alias prefixes for R38-F03."""
    combined = APIRouter()
    primary = APIRouter(prefix=PRIMARY_PREFIX, tags=["r38-f03-dlp-guard"])
    alias = APIRouter(prefix=ALIAS_PREFIX, tags=["r38-f03-dlp-guard"])
    _build_route_handlers(primary)
    _build_route_handlers(alias)
    combined.include_router(primary)
    combined.include_router(alias)
    return combined


router = create_f03_router()

__all__ = [
    "ALIAS_PREFIX",
    "PRIMARY_PREFIX",
    "SQLiteAuthRepository",
    "create_f03_router",
    "router",
]
