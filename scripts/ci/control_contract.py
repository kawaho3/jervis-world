"""Rehearse all 80 frontend list contracts against an assembled backend."""

from __future__ import annotations

import os
import re
import secrets
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from fastapi import FastAPI
from fastapi.testclient import TestClient

from openjarvis.core.platform_auth import SQLiteAuthRepository
from openjarvis.server.auth_middleware import AuthMiddleware
from openjarvis.server.platform_routes import install_platform


def endpoints(pages: Path) -> list[str]:
    urls = []
    for batch in range(1, 17):
        page = "ProductionControl" if batch == 1 else f"Batch{batch:02}Control"
        source = (pages / f"{page}Page.tsx").read_text(encoding="utf-8")
        routes = re.findall(
            r"""endpoint:\s*['"](/api/v2/jervis_world/[^'"]+)['"]""", source
        )
        if len(routes) != 5:
            raise ValueError(f"{page} has {len(routes)} feature endpoints, expected 5")
        urls.extend(routes)
    if len(set(urls)) != 80:
        raise ValueError("Control pages contain duplicate feature endpoints")
    return urls


def verify(pages: Path) -> None:
    routes = endpoints(pages)
    with TemporaryDirectory() as root, patch.dict(os.environ):
        db = Path(root) / "tenant.sqlite3"
        os.environ.pop("DATABASE_URL", None)
        os.environ["OPENJARVIS_PLATFORM_DB"] = str(db)
        os.environ["OPENJARVIS_SIGNING_SECRET"] = secrets.token_urlsafe(48)
        app = FastAPI()
        app.state.platform_db_path = db
        auth = SQLiteAuthRepository(db)
        try:
            key = auth.create_api_key(
                tenant_id="a", actor_id="reader", roles=["reader"]
            )
        finally:
            auth.close()
        install_platform(app)
        outer = secrets.token_urlsafe(32)
        app.add_middleware(AuthMiddleware, api_key=outer)
        server = {"Authorization": f"Bearer {outer}"}
        with TestClient(app, follow_redirects=False) as client:
            for route in routes:
                for headers, expected in (
                    ({"X-API-Key": key}, 401),
                    (server, 401),
                    ({**server, "X-API-Key": key}, 200),
                ):
                    response = client.get(route, headers=headers)
                    if response.status_code != expected:
                        raise RuntimeError(
                            f"{route} expected {expected}, got {response.status_code}"
                        )
                    if expected == 200:
                        result = response.json()
                        if not isinstance(result, list) and not (
                            isinstance(result, dict)
                            and any(
                                isinstance(result.get(k), list)
                                for k in ("items", "data", "records", "results")
                            )
                        ):
                            raise ValueError(f"Missing list in response from {route}")
    print("80 control collections passed all 240 credential and response checks")


if __name__ == "__main__":
    verify(Path(__file__).resolve().parents[2] / "frontend" / "src" / "pages")
