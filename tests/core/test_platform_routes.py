"""Check optional feature discovery and the actual HTTP authentication boundary."""

import sys
from types import ModuleType

import pytest
from fastapi import APIRouter, FastAPI, Request
from fastapi.testclient import TestClient

from openjarvis.core.platform_auth import (
    PlatformAuthError,
    PlatformAuthGuard,
    SQLiteAuthRepository,
)
from openjarvis.server.auth_middleware import AuthMiddleware
from openjarvis.server.platform_routes import install_platform

NAME = "openjarvis.server.batch16_f80_routes"


@pytest.mark.parametrize("protected", [True, False])
def test_mount_with_scoped_auth_and_replay(monkeypatch, tmp_path, protected):
    monkeypatch.delenv("DATABASE_URL", raising=False)
    monkeypatch.setenv("OPENJARVIS_SIGNING_SECRET", "s" * 40)
    path = tmp_path / "auth.db"
    repo = SQLiteAuthRepository(path)
    key = repo.create_api_key(tenant_id="a", actor_id="user")
    repo.close()
    router = APIRouter()

    @router.post("/api/v2/jervis_world/contract")
    async def contract(request: Request):
        state = request.app.state
        try:
            user = state.platform_auth_guard.authenticate_request(
                request, required_role="writer"
            )
        except PlatformAuthError as exc:
            return exc.to_response()

        async def write(conn):
            return {"tenant": user.tenant_id}

        return await state.platform_store.once(
            user.tenant_id, "contract", "one", {}, write
        )

    @router.get("/api/v2/jervis_world/alias")
    async def alias():
        return {"ok": True}

    module = ModuleType(NAME)
    module.router = router
    monkeypatch.setitem(sys.modules, NAME, module)
    app = FastAPI()
    app.state.platform_db_path = path
    install_platform(app)
    if protected:
        app.add_middleware(AuthMiddleware, api_key="outer")
    with TestClient(app) as client:
        if protected:
            denied = client.post(
                "/api/v2/jervis_world/contract", headers={"X-API-Key": key}
            )
            assert denied.status_code == 401
            client.headers["Authorization"] = "Bearer outer"
        assert client.post("/api/v2/jervis_world/contract").status_code == 401
        assert (
            client.post(
                "/api/v2/jervis_world/contract", headers=[("X-API-Key", key)] * 2
            ).status_code
            == 401
        )
        for _ in range(2):
            assert client.post(
                "/api/v2/jervis_world/contract", headers={"X-API-Key": key}
            ).json() == {"tenant": "a"}
        # Deplete the same feature bucket through a separate SQL connection.
        import sqlite3

        with sqlite3.connect(path) as db:
            cursor = db.execute(
                "UPDATE jw_coordination SET payload=? WHERE tenant=? "
                "AND feature=? AND kind='bucket'",
                ('{"tokens":0,"last":9999999999}', "a", "F80"),
            )
            assert cursor.rowcount == 1
        db.close()
        limited = client.get("/api/v2/jervis_world/alias", headers={"X-API-Key": key})
        assert limited.status_code == 429
        assert limited.headers["Retry-After"] == "1"
        assert limited.headers["Cache-Control"] == "no-store"
    assert not hasattr(app.state, "platform_store")


def test_invalid_export_and_nested_import_fail_closed(monkeypatch):
    monkeypatch.setitem(sys.modules, NAME, ModuleType(NAME))
    with pytest.raises(TypeError, match="APIRouter"):
        install_platform(FastAPI())
    import importlib

    original = importlib.import_module

    def load(name, *args, **kwargs):
        if name == NAME:
            raise ModuleNotFoundError("dependency unavailable", name="required_extra")
        return original(name, *args, **kwargs)

    monkeypatch.setattr(importlib, "import_module", load)
    with pytest.raises(ModuleNotFoundError, match="dependency unavailable"):
        install_platform(FastAPI())


def test_startup_failure_releases_managed_services(monkeypatch, tmp_path):
    from openjarvis.core.config import JarvisConfig
    from openjarvis.server.app import create_app

    stopped = []

    class Service:
        def stop(self):
            stopped.append("memory")

    module = ModuleType(NAME)
    module.router = APIRouter()
    monkeypatch.setitem(sys.modules, NAME, module)
    monkeypatch.delenv("OPENJARVIS_SIGNING_SECRET", raising=False)
    monkeypatch.setenv("OPENJARVIS_PLATFORM_DB", str(tmp_path / "never.db"))
    config = JarvisConfig()
    config.analytics.enabled = False
    config.traces.enabled = False
    app = create_app(None, "local", config=config, memory_service=Service())
    with pytest.raises(ValueError, match="OPENJARVIS_SIGNING_SECRET"):
        with TestClient(app):
            pytest.fail("Missing signing secret must block startup")
    assert stopped == ["memory"]
    assert app.state._managed_runtime_stopping
    assert not (tmp_path / "never.db").exists()


def test_embedded_host_enforces_roles_and_persistent_limit(monkeypatch, tmp_path):
    import sqlite3

    monkeypatch.delenv("DATABASE_URL", raising=False)
    module = ModuleType(NAME)
    module.router = APIRouter()

    @module.router.api_route("/contract", methods=["GET", "POST"])
    async def collection():
        return {"items": []}

    monkeypatch.setitem(sys.modules, NAME, module)
    app = FastAPI()
    install_platform(app)
    client = TestClient(app)
    path = tmp_path / "store.db"
    repo = SQLiteAuthRepository(path)
    try:
        assert client.get("/contract").status_code == 503
        app.state.platform_auth_guard = PlatformAuthGuard(repo, signing_secret="k" * 40)
        key = repo.create_api_key(tenant_id="a", actor_id="user", roles=["reader"])
        client.headers["X-API-Key"] = key
        assert client.get("/contract").status_code == 503
        app.state.platform_db_path = path
        assert client.post("/contract").status_code == 403
        assert client.get("/contract").status_code == 200
        with sqlite3.connect(path) as db:
            result = db.execute(
                "UPDATE jw_coordination SET payload=? WHERE tenant='a' "
                "AND feature='F80' AND kind='bucket'",
                ('{"tokens":0,"last":9999999999}',),
            )
            assert result.rowcount == 1
        db.close()
        assert client.get("/contract").status_code == 429
        repo.revoke_api_key(key)
        assert client.get("/contract").status_code == 401
    finally:
        client.close()
        repo.close()
