"""Exercise every production control deep link against a built SPA."""

import os
import sys

from playwright.sync_api import expect, sync_playwright


def smoke(url: str) -> None:
    errors = []
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(
            executable_path=os.environ.get("CHROMIUM_PATH")
        )
        try:
            page = browser.new_page()
            page.on("pageerror", lambda error: errors.append(str(error)))
            page.goto(url)
            menu = page.get_by_role("combobox", name="Production controls")
            for batch in range(1, 17):
                path = (
                    "/production-control"
                    if batch == 1
                    else f"/batch-{batch:02}-control"
                )
                menu.select_option(path)
                expect(page).to_have_url(url + path)
                expect(page.locator("h1").first).to_be_visible()
                page.reload()
                expect(menu).to_have_value(path)
                expect(page.locator("h1").first).to_be_visible()
            if errors:
                raise RuntimeError(errors)
            print("16 control routes and 16 direct reloads passed")
        finally:
            browser.close()


if __name__ == "__main__":
    smoke(sys.argv[1].rstrip("/"))
