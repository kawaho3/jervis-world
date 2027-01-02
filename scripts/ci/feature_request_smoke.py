"""Exercise installed request editors against real local storage and ASGI."""

import json
import os
import secrets
import socket
import sys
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


def run(numbers):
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

        @app.get("/batch-{index}-control")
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
                    for number in numbers:
                        print(f"Testing F{number:02d}", flush=True)
                        batch = (number - 1) // 5 + 1
                        path = (
                            "/production-control"
                            if batch == 1
                            else f"/batch-{batch:02d}-control"
                        )
                        page.goto(base + path)
                        page.evaluate(
                            "(k) => localStorage.setItem('openjarvis-settings',"
                            " JSON.stringify({apiKey:k}))",
                            server_key,
                        )
                        page.reload()
                        page.locator("input[type=password]").first.fill(key)
                        if batch == 12:
                            page.locator("input[type=password]").first.press("Enter")
                        tab = page.locator(f"#tab-R38-F{number:02d}")
                        if number == 2:
                            # Initial health and list requests both use the shared
                            # credential and tenant quota. Confirm they have completed
                            # before opening the editor on this new server.
                            endpoint = (
                                base + "/api/v2/jervis_world/"
                                "centralized-mcp-gateway-tool-scanner"
                            )
                            with (
                                page.expect_response(endpoint) as listing,
                                page.expect_response(endpoint + "/health") as health,
                            ):
                                tab.click()
                            assert health.value.status == 200
                            assert health.value.json()["db_ok"] is True
                            assert listing.value.status == 200
                            assert isinstance(listing.value.json()["items"], list)
                        else:
                            tab.click()
                        if batch in (1, 2):
                            page.get_by_role(
                                "button", name="New Record", exact=True
                            ).click()
                        editor = page.get_by_role(
                            "textbox", name="Request JSON", exact=True
                        )
                        expect(editor).to_be_visible()
                        if number == 2:
                            # Validate the real form and SSRF guard without depending
                            # on DNS for the documentation-only example hostname.
                            payload = json.loads(editor.input_value())
                            payload["server_url"] = "https://1.1.1.1/mcp"
                            editor.fill(json.dumps(payload))
                            editor.blur()
                            expect(editor).to_have_value(json.dumps(payload))
                        with page.expect_response(
                            lambda r: (
                                r.request.method == "POST"
                                and "/api/v2/jervis_world/" in r.url
                            )
                        ) as result:
                            page.get_by_role(
                                "button", name="Create record", exact=True
                            ).click()
                        response = result.value
                        assert response.status == 201, (
                            number,
                            response.status,
                            response.text()[:180],
                        )
                        if number == 2:
                            assert response.url == endpoint
                            assert response.request.post_data_json == payload
                        data = response.json()
                        item = (
                            data if number == 2 else data.get("item") or data["record"]
                        )
                        url = response.url + "/" + item["id"]
                        other = context.request.get(
                            url,
                            headers={
                                "Authorization": "Bearer " + server_key,
                                "X-API-Key": second,
                            },
                        )
                        assert other.status in (403, 404)
                        if number == 2:
                            # A different tenant must also be unable to mutate it.
                            denied = context.request.put(
                                url,
                                data={"status": "QUARANTINED", "expected_version": 1},
                                headers={
                                    "Authorization": "Bearer " + server_key,
                                    "X-API-Key": second,
                                },
                            )
                            assert denied.status in (403, 404)
                        page.locator('button[aria-label^="Edit "]').first.click()
                        with page.expect_response(
                            lambda r: (
                                r.request.method in ("PUT", "PATCH") and r.url == url
                            )
                        ) as update:
                            page.get_by_role(
                                "button", name="Save changes", exact=True
                            ).click()
                        assert update.value.status == 200, (
                            number,
                            update.value.status,
                            update.value.text()[:180],
                        )
                        refreshed = context.request.get(
                            url,
                            headers={
                                "Authorization": "Bearer " + server_key,
                                "X-API-Key": key,
                            },
                        )
                        saved = refreshed.json()
                        updated = (
                            saved
                            if number == 2
                            else saved.get("item") or saved["record"]
                        )
                        assert updated["version"] == 2
                        if number == 2:
                            assert updated["status"] == "QUARANTINED"
                            assert updated["id"] == item["id"]
                        print(
                            f"F{number:02d} passed write and isolation checks",
                            flush=True,
                        )
                finally:
                    browser.close()
        finally:
            auth.close()
            server.should_exit = True
            runner.join(timeout=10)
            if runner.is_alive():
                # Retain the failing Playwright assertion instead of replacing
                # it with a secondary shutdown error.
                failure = sys.exception()
                if failure is None:
                    raise RuntimeError("server failed to stop")
                failure.add_note("Control server also failed to stop")


if __name__ == "__main__":
    if len(sys.argv) < 2:
        raise SystemExit("Pass installed feature numbers as arguments")
    run([int(arg) for arg in sys.argv[1:]])
