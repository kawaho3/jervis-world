"""Register optional feature modules and own their shared resources."""

from __future__ import annotations

import importlib
from contextlib import asynccontextmanager

from fastapi import APIRouter, FastAPI

from openjarvis.core.platform_auth import (
    PlatformAuthGuard,
    SQLiteAuthRepository,
    load_validated_signing_secret,
)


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
        routers.append(router)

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
    for router in routers:
        features.include_router(router)
    app.include_router(features)
