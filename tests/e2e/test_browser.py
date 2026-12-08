"""End-to-end browser tests with Playwright (a real Chromium drives the web app).

They walk the same path a user (or the committee) does: splash screen -> login ->
dashboard -> attack an edge -> the AI agent contains it -> security scan -> report.

Optional: skipped unless Playwright is installed.
    pip install playwright && python -m playwright install chromium
    pytest tests/e2e -v
Set AEGIS_CHROMIUM=/path/to/chrome to use an existing browser binary.
"""
from __future__ import annotations

import os
import socket
import threading
import time

import pytest

sync_api = pytest.importorskip("playwright.sync_api")

from tests.topology import ADMIN, VIEWER, build_topology  # noqa: E402

pytestmark = pytest.mark.e2e


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture(scope="module")
def server():
    import uvicorn

    topo = build_topology(edge_timeout=0.5)
    port = _free_port()
    srv = uvicorn.Server(uvicorn.Config(topo.gateway, host="127.0.0.1", port=port, log_level="warning"))
    t = threading.Thread(target=srv.run, daemon=True)
    t.start()
    for _ in range(100):
        if srv.started:
            break
        time.sleep(0.05)
    yield f"http://127.0.0.1:{port}", topo
    srv.should_exit = True
    t.join(5)


@pytest.fixture(scope="module")
def browser():
    with sync_api.sync_playwright() as p:
        try:
            b = p.chromium.launch(executable_path=os.environ.get("AEGIS_CHROMIUM") or None)
        except Exception as exc:  # browser binaries not installed
            pytest.skip(f"Chromium not available: {exc}")
        yield b
        b.close()


@pytest.fixture
def page(browser):
    ctx = browser.new_context(viewport={"width": 1366, "height": 860})
    pg = ctx.new_page()
    errors: list[str] = []
    pg.on("pageerror", lambda e: errors.append(str(e)))
    pg.errors = errors
    yield pg
    ctx.close()


def login(page, base, who=ADMIN):
    page.goto(f"{base}/login")
    page.fill("#u", who[0])
    page.fill("#p", who[1])
    page.click("#go")
    page.wait_for_url(f"{base}/")
    page.wait_for_selector("#user-name:not(:text('…'))")


def test_splash_then_login_then_dashboard(server, page):
    base, _ = server
    page.goto(base + "/")
    page.wait_for_url("**/welcome")
    page.wait_for_selector("#count:has-text('20'), #count:has-text('19')")  # 20-second countdown
    assert page.locator(".person").count() == 3  # student, university, supervisor
    page.click("#skip")
    page.wait_for_url("**/login")
    page.fill("#u", ADMIN[0])
    page.fill("#p", "wrong-password")
    page.click("#go")
    page.wait_for_selector("#err:not(:empty)")
    page.fill("#p", ADMIN[1])
    page.click("#go")
    page.wait_for_url(base + "/")
    page.wait_for_selector("#tiles .tile")
    assert page.locator("#user-name").inner_text() != "…"
    assert not page.errors, page.errors


def test_agent_contains_attack_seen_in_browser(server, page):
    base, topo = server
    login(page, base)
    r = page.request.post(f"{base}/aegis/lab/edge/edge-a", data={"tamper": "inject_script"},
                          headers={"origin": base})
    assert r.ok
    for _ in range(3):
        assert page.request.get(f"{base}/fetch").headers["x-aegis-verified"] == "true"
    page.request.post(f"{base}/aegis/agent/tick", headers={"origin": base})
    page.click("button[data-view=agent]")
    page.wait_for_selector("#agent-incidents details.incident")
    assert "edge-a" in page.locator("#agent-incidents").inner_text()
    page.fill("#chat-input", "هل هناك هجمات؟")
    page.press("#chat-input", "Enter")
    page.wait_for_selector(".msg.agent .bubble:has-text('inc-')")
    page.request.post(f"{base}/aegis/lab/reset", headers={"origin": base})
    assert not page.errors, page.errors


def test_security_scan_page(server, page):
    base, _ = server
    login(page, base)
    page.click("button[data-view=scan]")
    page.click("#btn-scan")
    page.wait_for_selector(".ring b")
    assert page.locator(".ring b").inner_text() == "100"
    assert not page.errors, page.errors


def test_viewer_sees_no_admin_controls(server, page):
    base, _ = server
    login(page, base, VIEWER)
    assert page.locator("body.is-viewer").count() == 1
    page.click("button[data-view=scan]")
    assert not page.locator("#btn-scan").is_visible()


def test_language_switch_and_report(server, page):
    base, _ = server
    login(page, base)
    page.click("#btn-lang")
    assert page.locator("html").get_attribute("dir") in ("ltr", "rtl")
    page.goto(f"{base}/report")
    page.wait_for_selector(".cover h1")
    assert page.locator("h2").count() >= 8
    assert not page.errors, page.errors
