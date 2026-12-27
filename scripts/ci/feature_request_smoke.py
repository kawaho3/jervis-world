"""Exercise installed request editors against real local storage and ASGI."""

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


def check_budget_recovery(page, context, url, server_key, key, second):
    headers = {"Authorization": "Bearer " + server_key, "X-API-Key": key}
    reservations = url + "/reservations"
    for ref in ("charge", "cancel"):
        result = context.request.post(
            reservations + "/reserve",
            headers={**headers, "Idempotency-Key": ref},
            data={"tokens": 40},
        )
        assert result.status == 200
    denied = context.request.get(
        reservations + "/pending", headers={**headers, "X-API-Key": second}
    )
    assert denied.status == 404
    page.get_by_role("button", name="View holds").click()
    panel = page.get_by_role("region", name="Budget reservations")
    expect(panel.get_by_text("1 used · 80 held · 219 unreserved")).to_be_visible()
    for count, label in ((18, "Settle usage"), (0, "Release unused hold")):
        panel.get_by_role("button", name="Reconcile").first.click()
        field = panel.get_by_label("Measured tokens")
        field.fill("41")
        expect(panel.get_by_role("alert")).to_be_visible()
        field.fill(str(count))
        confirm = panel.get_by_label("I verified usage with the provider")
        button = panel.get_by_role("button", name=label)
        expect(button).to_be_disabled()
        confirm.check()
        with page.expect_response(
            lambda r: r.request.method == "POST" and r.url == reservations + "/settle"
        ) as result:
            button.click()
        assert result.value.status == 200
        expect(
            panel.get_by_text(
                "19 used · 40 held · 241 unreserved"
                if count
                else "19 used · 0 held · 281 unreserved"
            )
        ).to_be_visible()
    expect(panel.get_by_text("No outstanding holds on this page.")).to_be_visible()
    page.get_by_role("button", name="Close holds").click()
    page.get_by_role("button", name="View holds").click()
    expect(panel.get_by_text("19 used · 0 held · 281 unreserved")).to_be_visible()
    check = context.request.get(url, headers=headers)
    assert check.status == 200
    assert check.json()["item"]["consumed_tokens"] == 19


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
                        page.locator(f"#tab-R38-F{number:02d}").click()
                        if batch in (1, 2):
                            page.get_by_role(
                                "button", name="New Record", exact=True
                            ).click()
                        editor = page.get_by_role(
                            "textbox", name="Request JSON", exact=True
                        )
                        expect(editor).to_be_visible()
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
                        data = response.json()
                        item = data.get("item") or data["record"]
                        url = response.url + "/" + item["id"]
                        other = context.request.get(
                            url,
                            headers={
                                "Authorization": "Bearer " + server_key,
                                "X-API-Key": second,
                            },
                        )
                        assert other.status in (403, 404)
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
                        assert (saved.get("item") or saved["record"])["version"] == 2
                        if number == 4:
                            check_budget_recovery(
                                page, context, url, server_key, key, second
                            )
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
                raise RuntimeError("server failed to stop")


if __name__ == "__main__":
    if len(sys.argv) < 2:
        raise SystemExit("Pass installed feature numbers as arguments")
    run([int(arg) for arg in sys.argv[1:]])
