"""Local F01 browser test for an assembly including the #21 router and editor."""

import os
import secrets
import socket
import threading
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

import uvicorn
from control_server import ControlServer
from fastapi import FastAPI
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from playwright.sync_api import expect, sync_playwright

from openjarvis.core.platform_auth import SQLiteAuthRepository
from openjarvis.server.auth_middleware import AuthMiddleware
from openjarvis.server.platform_routes import install_platform

ROUTE = "/api/v2/jervis_world/learned-multi-provider-ai-model-router"


def run():
    with TemporaryDirectory() as tmp, patch.dict(os.environ), socket.socket() as sock:
        root = Path(tmp)
        os.environ.pop("DATABASE_URL", None)
        os.environ["OPENJARVIS_PLATFORM_DB"] = str(root / "platform.db")
        os.environ["OPENJARVIS_SIGNING_SECRET"] = secrets.token_urlsafe(48)
        os.environ["OPENJARVIS_HOME"] = str(root)
        auth = SQLiteAuthRepository()
        key = auth.create_api_key(tenant_id="org1", actor_id="member")
        second = auth.create_api_key(tenant_id="org2", actor_id="member")
        server_key = secrets.token_urlsafe(40)
        static = Path("src/openjarvis/server/static").resolve()
        app = FastAPI()
        install_platform(app)
        app.add_middleware(AuthMiddleware, api_key=server_key)

        @app.get("/production-control")
        def shell():
            return FileResponse(static / "index.html")

        app.mount("/", StaticFiles(directory=static, html=True))
        sock.bind(("127.0.0.1", 0))
        base = f"http://127.0.0.1:{sock.getsockname()[1]}"
        server = ControlServer(uvicorn.Config(app, log_level="error", lifespan="on"))
        runner = threading.Thread(
            target=server.run, kwargs={"sockets": [sock]}, daemon=True
        )
        runner.start()
        try:
            server.wait_until_ready()
            with sync_playwright() as pw:
                browser = pw.chromium.launch(
                    executable_path=os.environ.get("CHROMIUM_PATH")
                )
                try:
                    context = browser.new_context(service_workers="block")
                    context.route(
                        "**/*",
                        lambda route: (
                            route.continue_()
                            if route.request.url.startswith(base + "/")
                            else route.abort()
                        ),
                    )
                    page = context.new_page()
                    page.set_default_timeout(13000)
                    page.on(
                        "pageerror",
                        lambda error: print("browser error", str(error)[:130]),
                    )
                    page.on(
                        "response",
                        lambda response: (
                            print(
                                response.request.method,
                                response.url[len(base) :],
                                response.status,
                                flush=True,
                            )
                            if response.url.startswith(base + ROUTE)
                            else None
                        ),
                    )
                    page.goto(base + "/production-control")
                    page.evaluate(
                        "(k) => localStorage.setItem('openjarvis-settings',"
                        " JSON.stringify({apiKey:k}))",
                        server_key,
                    )
                    page.reload()
                    token = page.get_by_placeholder("Paste API key or Bearer token")
                    token.fill(key)

                    def btn(name):
                        return page.get_by_role("button", name=name, exact=True)

                    expect(page.get_by_text("Healthy", exact=True)).to_be_visible()
                    btn("New Record").click()
                    name = "Tenant browser decision"
                    page.get_by_label("Query", exact=True).fill(name)
                    with page.expect_response(
                        lambda r: r.url == base + ROUTE and r.request.method == "POST"
                    ) as created:
                        btn("Create Record").click()
                    response = created.value
                    assert response.status == 201, response.status
                    item = response.json()["item"]
                    url = base + ROUTE + "/" + item["id"]
                    edit = btn("Edit " + name)
                    expect(edit).to_be_visible()
                    edit.click()
                    headers = {
                        "Authorization": "Bearer " + server_key,
                        "X-API-Key": key,
                    }
                    denied = context.request.get(
                        url, headers={**headers, "X-API-Key": second}
                    )
                    assert denied.status == 403, denied.status
                    updated = context.request.put(
                        url,
                        headers=headers,
                        data={
                            "expected_version": item["version"],
                            "status": "DEGRADED",
                        },
                    )
                    assert updated.status == 200, updated.status
                    page.get_by_label("Routing outcome").select_option("COMPLETED")
                    btn("Save Changes").click()
                    expect(btn("Reload Latest")).to_be_visible()
                    btn("Reload Latest").click()
                    expect(page.get_by_text("DEGRADED", exact=True)).to_be_visible()
                    edit.click()
                    page.get_by_label("Routing outcome").select_option("COMPLETED")
                    with page.expect_response(
                        lambda r: r.url == url and r.request.method == "PUT"
                    ) as saved:
                        btn("Save Changes").click()
                    assert saved.value.status == 200
                    page.reload()
                    token.fill(key)
                    expect(edit).to_be_visible()
                    assert (
                        context.request.get(url, headers=headers).json()["item"][
                            "status"
                        ]
                        == "COMPLETED"
                    )
                    auth.revoke_api_key(key)
                    btn("Refresh").click()
                    expect(
                        page.get_by_text("HTTP 401", exact=False).first
                    ).to_be_visible()
                    expect(edit).to_have_count(0)
                    print(
                        "PASS: create, deny tenant, stale write, reload, "
                        "retry, persistence and revocation"
                    )
                finally:
                    browser.close()
        finally:
            auth.close()
            server.should_exit = True
            runner.join(timeout=10)
            if runner.is_alive():
                raise RuntimeError("server failed to stop")


if __name__ == "__main__":
    run()
