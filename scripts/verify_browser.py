"""Hosted-only real Chromium workflow. Local browser verification is done separately."""

import json
import os
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

if os.environ.get("CI") != "true":
    raise SystemExit("Hosted CI only; use a local browser for QA.")

from playwright.sync_api import expect, sync_playwright

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / ".runtime/browser-artifacts"
OUT.mkdir(parents=True, exist_ok=True)
base = "http://127.0.0.1:18918"
log = (OUT / "server.log").open("wb")
child = subprocess.Popen(
    [
        sys.executable,
        "run.py",
        "--workspace",
        str(OUT / "workspace"),
        "--port",
        "18918",
        "--owned",
    ],
    cwd=ROOT,
    stdin=subprocess.PIPE,
    stdout=log,
    stderr=subprocess.STDOUT,
)
try:
    expiry = time.monotonic() + 30
    while True:
        try:
            with urllib.request.urlopen(base + "/api/catalog", timeout=1) as response:
                assert response.status == 200
            break
        except (OSError, AssertionError):
            if child.poll() is not None or time.monotonic() >= expiry:
                raise RuntimeError("Owned workbench did not start")
            time.sleep(0.1)
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch()
        context = browser.new_context(
            viewport={"width": 1440, "height": 1000},
            record_video_dir=str(OUT / "recording"),
        )
        page = context.new_page()
        errors = []
        page.on("pageerror", lambda error: errors.append(str(error)))
        page.goto(base)
        page.get_by_role("button", name="New study", exact=True).click()
        dialog = page.get_by_role("dialog", name="New study", exact=True)
        dialog.get_by_label("Study name", exact=True).fill(
            "Hosted / altered tag and retry"
        )
        dialog.get_by_role("button", name="Run study", exact=True).click()
        expect(page.locator("#study-status")).to_have_text("completed", timeout=30000)
        expect(page.locator("#wire-status")).to_have_text("Authentication failed")
        expect(page.locator("#delivery-label")).to_have_text("Delivery 4 of 258")
        expect(page.locator("#message-index")).to_have_text("4 of 257")
        expect(page.locator("#plaintext-state")).to_have_text("None")
        page.evaluate("document.fonts.ready")
        page.screenshot(path=str(OUT / "rejected.png"), full_page=True)
        page.get_by_role("button", name="Next", exact=True).click()
        expect(page.locator("#wire-status")).to_have_text("Authenticated")
        expect(page.locator("#plaintext-text")).to_contain_text("Beauty is truth")
        page.get_by_role("button", name="Go sends · Rust opens", exact=True).click()
        expect(page.locator("#receiver-name")).to_have_text("Rust")
        page.get_by_role("button", name="Inspect setup", exact=True).click()
        expect(
            page.get_by_role("dialog", name="Setup bytes", exact=True)
        ).to_contain_text("Clamped form")
        page.get_by_role("dialog", name="Setup bytes", exact=True).get_by_role(
            "button", name="Close", exact=True
        ).click()
        with page.expect_download() as download:
            page.get_by_role("link", name="Export study", exact=True).click()
        download.value.save_as(str(OUT / "study.json"))
        subprocess.run(
            [
                sys.executable,
                "scripts/verify_study.py",
                str(OUT / "study.json"),
                "--report",
                str(OUT / "oracle.json"),
            ],
            cwd=ROOT,
            check=True,
            timeout=30,
        )
        page.get_by_role("button", name="Show checks", exact=True).click()
        expect(page.locator("#events")).to_contain_text("completed")
        page.screenshot(path=str(OUT / "recovered-message.png"), full_page=True)
        page.get_by_role("button", name="Source", exact=True).click()
        expect(
            page.get_by_role("dialog", name="Source & scope", exact=True)
        ).to_contain_text("Eight of 128")
        page.get_by_role("dialog", name="Source & scope", exact=True).get_by_role(
            "button", name="Close", exact=True
        ).click()
        page.set_viewport_size({"width": 390, "height": 844})
        page.evaluate("window.scrollTo(0,0)")
        page.wait_for_timeout(250)
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
        geometry = page.locator("#overview").evaluate("""element => {
            const box = element.getBoundingClientRect();
            return {left: box.left, right: box.right, ticks: [...element.children].map(tick => {
                const r = tick.getBoundingClientRect();
                return {left: r.left, right: r.right, width: r.width};
            })};
        }""")
        assert len(geometry["ticks"]) == 258
        assert all(
            tick["width"] > 0
            and tick["left"] >= geometry["left"]
            and tick["right"] <= geometry["right"] + 0.5
            for tick in geometry["ticks"]
        )
        page.locator("#cursor").focus()
        page.locator("#cursor").press("End")
        expect(page.locator("#cursor-label")).to_have_text("258 of 258")
        selected = page.locator("#overview .selected").bounding_box()
        assert selected["x"] + selected["width"] + 4 <= geometry["right"] + 0.5
        page.locator("#cursor").press("Home")
        expect(page.locator("#cursor-label")).to_have_text("1 of 258")
        selected = page.locator("#overview .selected").bounding_box()
        assert selected["x"] - 4 >= geometry["left"] - 0.5
        assert page.evaluate(
            "document.fonts.check('16px Syne') && document.fonts.check('14px \"Victor Mono\"')"
        )
        body = page.locator("body").inner_text()
        assert "Â" not in body and "â€™" not in body
        page.screenshot(path=str(OUT / "mobile.png"), full_page=True)
        page.get_by_role("link", name="Legacy", exact=True).click()
        expect(page.locator("#execute")).to_be_visible()
        assert not errors, errors
        (OUT / "result.json").write_text(
            json.dumps(
                {
                    "schema": 1,
                    "status": "passed",
                    "page_errors": errors,
                    "desktop": [1440, 1000],
                    "mobile": [390, 844],
                    "actual_workflow": "Created native study, inspected rejection/retry, switched direction, checked erratum setup bytes, downloaded and independently verified report, inspected execution/source and dark legacy page",
                    "recording": "Automated hosted Chromium workflow, not manual development history or real secret handling",
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
            newline="\n",
        )
        context.close()
        browser.close()
finally:
    child.stdin.close()
    try:
        child.wait(timeout=5)
    except subprocess.TimeoutExpired:
        child.kill()
        child.wait(timeout=5)
    log.close()
