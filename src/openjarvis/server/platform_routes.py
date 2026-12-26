"""Register optional feature modules and own their shared resources."""

from __future__ import annotations

import asyncio
import importlib
from contextlib import asynccontextmanager

from fastapi import APIRouter, Depends, FastAPI, HTTPException, Request

from openjarvis.core.platform_auth import (
    PlatformAuthError,
    PlatformAuthGuard,
    SQLiteAuthRepository,
    load_validated_signing_secret,
)


def _control_access(feature: int):
    """Share limits across aliases and workers, including newly added routes."""

    async def check(request: Request) -> None:
        state = request.app.state
        guard = getattr(state, "platform_auth_guard", None)
        if guard is None:
            raise HTTPException(503, "Platform authentication has not started")
        role = "reader" if request.method in {"GET", "HEAD", "OPTIONS"} else "writer"
        try:
            principal = await asyncio.to_thread(
                guard.authenticate_request, request, required_role=role
            )
        except PlatformAuthError as exc:
            raise HTTPException(
                status_code=exc.status_code,
                detail={"code": exc.code, "message": exc.message},
                headers={"Cache-Control": "no-store"},
            ) from exc
        store = getattr(state, "platform_store", None)
        scope = f"F{feature:02d}"
        if store is None:
            # Embedded ASGI hosts can supply a guard and persistent path without
            # running lifespan. Use the same SQL bucket and close this engine.
            from openjarvis.server.platform_store import PlatformStore

            path = getattr(state, "platform_db_path", None)
            if not path:
                raise HTTPException(503, "Platform storage has not started")
            store = PlatformStore(path=path)
            try:
                await store.migrate()
                allowed = await store.allow(principal.tenant_id, scope)
            finally:
                await store.close()
        else:
            allowed = await store.allow(principal.tenant_id, scope)
        if not allowed:
            raise HTTPException(
                status_code=429,
                detail={"code": "RATE_LIMITED", "message": "Tenant quota exhausted."},
                headers={"Cache-Control": "no-store", "Retry-After": "1"},
            )

    return check


def install_platform(app: FastAPI) -> None:
    """Allow absent features, but surface broken imports and invalid exports."""
    routers = []
    for feature in range(1, 81):
        batch = (feature - 1) // 5 + 1
        name = f"openjarvis.server.batch{batch}_f{feature:02d}_routes"
        try:
            module = importlib.import_module(name)
        except ModuleNotFoundError as exc:
            if exc.name != name:
                raise
            continue
        router = getattr(module, "router", None)
        if not isinstance(router, APIRouter):
            raise TypeError(f"{name} must export an APIRouter named router")
        routers.append((feature, router))

    if not routers:
        return

    @asynccontextmanager
    async def lifespan(application: FastAPI):
        from openjarvis.server.platform_store import PlatformStore

        secret = load_validated_signing_secret()
        state = application.state
        path = getattr(state, "platform_db_path", None)
        store = PlatformStore(path=path)
        try:
            await store.migrate()
            await store.prune()
            auth = SQLiteAuthRepository(path)
            try:
                state.platform_store = store
                state.platform_auth_guard = PlatformAuthGuard(
                    auth, signing_secret=secret
                )
                yield
            finally:
                auth.close()
                del state.platform_auth_guard
                del state.platform_store
        finally:
            await store.close()

    features = APIRouter(lifespan=lifespan)
    for feature, router in routers:
        features.include_router(
            router, dependencies=[Depends(_control_access(feature))]
        )
    app.include_router(features)
