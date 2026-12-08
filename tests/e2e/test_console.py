"""Browser end-to-end tests against a RUNNING platform (docker compose or run_local.py).

    AEGIS_E2E_URL=http://127.0.0.1:8080 AEGIS_E2E_PASSWORD=$(cat data/initial_admin_password.txt) \
        python3 -m pytest tests/e2e -v
Skipped when Playwright or the URL/password are not available.
"""
import os
import re

import pytest

pw = pytest.importorskip("playwright.sync_api")
URL = os.environ.get("AEGIS_E2E_URL", "")
PASSWORD = os.environ.get("AEGIS_E2E_PASSWORD", "")
pytestmark = [pytest.mark.e2e, pytest.mark.skipif(not (URL and PASSWORD), reason="set AEGIS_E2E_URL and AEGIS_E2E_PASSWORD")]


@pytest.fixture(scope="module")
def page():
    with pw.sync_playwright() as p:
        exe = os.environ.get("AEGIS_E2E_CHROMIUM")  # optional: use a system Chromium
        b = p.chromium.launch(executable_path=exe) if exe else p.chromium.launch()
        pg = b.new_page(viewport={"width": 1440, "height": 900})
        yield pg
        b.close()


def login(page):
    page.goto(URL + "/login")
    page.locator("input").first.fill("admin")
    page.locator("input[type=password]").fill(PASSWORD.split()[-1])
    page.keyboard.press("Enter")
    page.wait_for_url(re.compile(r"/$"), timeout=10000)


def test_splash_shows_project_identity(page):
    page.goto(URL + "/welcome")
    pw.expect(page.get_by_text("AEGIS").first).to_be_visible()
    pw.expect(page.get_by_text(re.compile("Skip|تخطٍّ"))).to_be_visible()


def test_bad_login_is_rejected(page):
    page.goto(URL + "/login")
    page.locator("input").first.fill("admin")
    page.locator("input[type=password]").fill("definitely-wrong-1")
    page.keyboard.press("Enter")
    pw.expect(page).to_have_url(re.compile("/login"))


def test_dashboard_and_cluster(page):
    login(page)
    pw.expect(page.get_by_text("HAProxy").first).to_be_visible()
    page.goto(URL + "/cluster")
    for n in ("gw-1", "gw-2", "gw-3"):
        pw.expect(page.get_by_text(n).first).to_be_visible()


def test_every_page_renders_without_errors(page):
    errors = []
    page.on("pageerror", lambda e: errors.append(str(e)))
    for path in ("/", "/cluster", "/orgs", "/networks", "/apps", "/scanner", "/waf", "/threats", "/incidents",
                 "/agent", "/cdn", "/log", "/experiments", "/reports", "/defense", "/users", "/audit", "/account", "/about"):
        page.goto(URL + path)
        page.wait_for_timeout(600)
        assert page.locator("h1").count() >= 1, path
    assert not errors, errors


def test_agent_answers(page):
    page.goto(URL + "/agent")
    page.locator("form input").fill("gateway status")
    page.keyboard.press("Enter")
    pw.expect(page.get_by_text(re.compile("gw-1 .*(healthy|سليمة)")).first).to_be_visible(timeout=15000)
