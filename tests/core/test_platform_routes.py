"""Check optional feature discovery and the actual HTTP authentication boundary."""

import sys
from types import ModuleType

import pytest
from fastapi import APIRouter, FastAPI, Request
from fastapi.testclient import TestClient

from openjarvis.core.platform_auth import PlatformAuthError, SQLiteAuthRepository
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
