"""FastAPI routes for R38-F19: Zero-Friction Importer & Interactive Templates."""

from __future__ import annotations

import json
import os
import uuid
from typing import Any, AsyncIterator

from fastapi import APIRouter, HTTPException, Query, Request, Response
from fastapi.responses import StreamingResponse
from opentelemetry.trace import StatusCode

from openjarvis.core.batch1._shared import (
    Batch01ConflictError,
    Batch01ValidationError,
    build_cloudevent,
)
from openjarvis.core.batch4._f19_knowledge import KnowledgeIndexUnavailable
from openjarvis.core.batch4.f19_onboarding_importer import (
    EVENT_TYPE_F19,
    TEMPLATE_SCHEMAS,
    OnboardingCreateRequest,
    OnboardingImporterRepository,
    OnboardingUpdateRequest,
)
from openjarvis.core.platform_auth import (
    AuthPrincipal,
    PlatformAuthError,
    PlatformAuthGuard,
    SQLiteAuthRepository,
    resolve_platform_db_path,
)
from openjarvis.server._f19_tracing import importer_span

ROUTE_PREFIX = "/api/v2/jervis_world/zero-friction-importer-interactive-templates"
ALIAS_PREFIX = "/api/v2/jervis_world/onboarding-importer"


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


def _repo(request: Request) -> OnboardingImporterRepository:
    repo = getattr(request.app.state, "batch4_f19_repo", None)
    if repo is not None:
        return repo
    db_path = (
        getattr(request.app.state, "platform_db_path", None)
        or resolve_platform_db_path()
    )
    repo = OnboardingImporterRepository(db_path)
    request.app.state.batch4_f19_repo = repo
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


def _enforce_rate_limit(
    repo: OnboardingImporterRepository,
    tenant_id: str,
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


def _index_unavailable() -> HTTPException:
    return HTTPException(
        status_code=503,
        detail={
            "code": "KNOWLEDGE_INDEX_UNAVAILABLE",
            "message": "Knowledge index unavailable. Retry this operation.",
        },
        headers={"Cache-Control": "no-store"},
    )


def _build_subrouter(prefix: str) -> APIRouter:
    sub = APIRouter(prefix=prefix, tags=["batch4-f19-onboarding-importer"])

    @sub.get("/health")
    def health(request: Request) -> dict[str, Any]:
        repo = _repo(request)
        return {
            "status": "ok",
            "feature": "R38-F19",
            "templates": sorted(TEMPLATE_SCHEMAS),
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

    @sub.get("/recent-knowledge")
    def recent_knowledge(request: Request, response: Response) -> dict[str, Any]:
        principal = _authenticate(request)
        repo = _repo(request)
        _enforce_rate_limit(repo, principal.tenant_id)
        response.headers["Cache-Control"] = "no-store"
        return {"items": repo.list_searchable_imports(principal.tenant_id)}

    @sub.post("", status_code=201)
    @sub.post("/execute", status_code=201)
    def create_item(
        payload: OnboardingCreateRequest,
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
            event_type=EVENT_TYPE_F19,
            source=ROUTE_PREFIX,
            tenant_id=principal.tenant_id,
            data={
                "id": record["id"],
                "created": created,
                "template_id": record["template_id"],
                "onboarding_step": record["onboarding_step"],
                "progress_pct": record["progress_pct"],
                "imported_count": record["imported_count"],
            },
        )
        return {"created": created, "item": record, "event": envelope}

    @sub.post("/stream")
    def stream_onboarding(
        payload: OnboardingCreateRequest,
        request: Request,
    ) -> StreamingResponse:
        principal = _authenticate(request, required_role="writer")
        repo = _repo(request)
        _enforce_rate_limit(repo, principal.tenant_id)
        idem = (
            request.headers.get("Idempotency-Key", "").strip()
            or f"stream:{uuid.uuid4().hex}"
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
            start_data = json.dumps(
                {
                    "feature": "R38-F19",
                    "template_id": record["template_id"],
                }
            )
            yield f"event: started\ndata: {start_data}\n\n"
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
                detail={"code": "NOT_FOUND", "message": "Onboarding item not found"},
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

    @sub.get("/{item_id}/knowledge")
    def search_knowledge(
        item_id: str,
        request: Request,
        response: Response,
        q: str = Query(min_length=1, max_length=240),
    ) -> dict[str, Any]:
        record = get_item(item_id, request)["item"]
        if (
            record["onboarding_step"] != "IMPORTED"
            or record["status"] == "archived"
            or not record["indexed_knowledge_count"]
        ):
            raise HTTPException(
                status_code=404,
                detail={"code": "NOT_INDEXED", "message": "No approved knowledge."},
                headers={"Cache-Control": "no-store"},
            )
        repo = _repo(request)
        with importer_span(request, "search") as span:
            search_mode = "indexed"
            try:
                rows = repo.knowledge.search(record["tenant_id"], item_id, q)
            except KnowledgeIndexUnavailable:
                _enforce_rate_limit(repo, record["tenant_id"])
                try:
                    rows = repo.knowledge.search_reviewed_snapshot(
                        item_id,
                        record["payload"]["records"],
                        q,
                    )
                except KnowledgeIndexUnavailable as exc:
                    raise _index_unavailable() from exc
                search_mode = "reviewed_snapshot"
            span.set_attribute("importer.search.mode", search_mode)
            span.set_attribute("importer.search.result_count", len(rows))
            response.headers["Cache-Control"] = "no-store"
            return {"items": rows, "search_mode": search_mode}

    @sub.put("/items/{item_id}")
    @sub.put("/{item_id}")
    def update_item(
        item_id: str,
        payload: OnboardingUpdateRequest,
        request: Request,
    ) -> dict[str, Any]:
        principal = _authenticate(request, required_role="writer")
        try:
            with importer_span(request, "transition") as span:
                updated = _repo(request).update(
                    item_id=item_id,
                    tenant_id=principal.tenant_id,
                    payload=payload,
                )
                if updated is not None:
                    span.set_attribute(
                        "importer.transition.state",
                        updated["onboarding_step"],
                    )
                else:
                    span.set_status(StatusCode.ERROR)
        except KnowledgeIndexUnavailable as exc:
            raise _index_unavailable() from exc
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
                detail={"code": "NOT_FOUND", "message": "Onboarding item not found"},
                headers={"Cache-Control": "no-store"},
            )
        return {"item": updated}

    @sub.delete("/items/{item_id}")
    @sub.delete("/{item_id}")
    def delete_item(item_id: str, request: Request) -> dict[str, Any]:
        principal = _authenticate(request, required_role="writer")
        try:
            deleted = _repo(request).delete(
                item_id=item_id,
                tenant_id=principal.tenant_id,
            )
        except KnowledgeIndexUnavailable as exc:
            raise _index_unavailable() from exc
        if deleted is None:
            raise HTTPException(
                status_code=404,
                detail={"code": "NOT_FOUND", "message": "Onboarding item not found"},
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
