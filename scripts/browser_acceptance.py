"""Disposable Chromium acceptance of the existing approval flow and new records.
Run with playwright installed and a configured local FORGE URL/token fixture.
"""
import json
import os
from pathlib import Path
from playwright.sync_api import sync_playwright, expect

URL="http://127.0.0.1:18083"
TOKENS=json.loads(Path(os.environ["FORGE_BROWSER_FIXTURE"]).read_text())
OUT=Path(os.environ["FORGE_BROWSER_EVIDENCE"])
OUT.mkdir(parents=True,exist_ok=True)


def login(page,role):
    page.locator("#token").fill(TOKENS[role])
    page.get_by_role("button",name="Connect",exact=True).click()
    expect(page.locator("#workspace")).to_be_visible()
    expect(page.locator("#identity")).to_contain_text(role)


def disconnect(page):
    page.locator("#disconnect").click()
    expect(page.locator("#signin")).to_be_visible()
    expect(page.locator("#workspace")).to_be_hidden()
    expect(page.locator("#identity")).to_have_text("Signed out")
    expect(page.locator("#signin-notice")).to_contain_text("Disconnected")
    expect(page.locator("#token")).to_have_value("")
    expect(page.locator("#password")).to_have_value("")
    expect(page.locator("#plans")).to_be_empty()
    expect(page.locator("#connect")).to_be_enabled()
    page.reload()
    expect(page.locator("#signin")).to_be_visible()
    expect(page.locator("#workspace")).to_be_hidden()


def stepup(page):
    page.locator("#password").fill(TOKENS["password"])
    page.locator("#step").get_by_role("button").click()
    expect(page.locator("#notice")).to_contain_text("Step-up verified")


def main():
    results=[]
    with sync_playwright() as p:
        browser=p.chromium.launch(executable_path=os.getenv("FORGE_CHROMIUM","/usr/bin/chromium"),args=["--no-sandbox"])
        page=browser.new_page(viewport={"width":1440,"height":900})
        errors=[]
        page.on("pageerror",lambda error:errors.append(str(error)))
        page.goto(URL)
        login(page,"operator")
        page.get_by_role("button",name="Governed records",exact=True).click()
        page.locator("#final-kind").select_option("finding")
        page.locator("#final-name").fill("browser-finding")
        page.locator("#final-data").fill(json.dumps({"owner":"platform","control":"AC-2","severity":"high","state":"open","evidence":[]}))
        page.locator("#final-submit").get_by_role("button").click()
        expect(page.locator("#plans")).to_contain_text("operations.finding · pending")
        page.reload()
        expect(page.locator("#workspace")).to_be_visible()
        expect(page.locator("#identity")).to_contain_text("operator")
        page.locator("#add-account").click()
        login(page,"approver")
        expect(page.locator("#proposal")).to_be_hidden()
        expect(page.locator("#proposal-permission")).to_contain_text("Approver access")
        expect(page.locator("#plans").get_by_role("button",name="execute",exact=True)).to_have_count(0)
        stepup(page)
        page.locator("#plans").get_by_role("button",name="approve",exact=True).click()
        expect(page.locator("#plans")).to_contain_text("operations.finding · approved")
        page.reload()
        expect(page.locator("#workspace")).to_be_visible()
        expect(page.locator("#identity")).to_contain_text("approver")
        page.locator("#account-switch").select_option(label="operator · operator")
        expect(page.locator("#workspace")).to_be_visible()
        expect(page.locator("#identity")).to_contain_text("operator")
        expect(page.locator("#proposal")).to_be_visible()
        expect(page.locator("#notice")).to_be_empty()
        stepup(page)
        page.locator("#plans").get_by_role("button",name="execute",exact=True).click()
        expect(page.locator("#plans")).to_contain_text("operations.finding · executed")
        page.get_by_role("button",name="Governed records",exact=True).click()
        page.locator("#final-filter").select_option("finding")
        expect(page.locator("#final-records")).to_contain_text("browser-finding")
        for width in (390,820,1440):
            page.set_viewport_size({"width":width,"height":900})
            assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth"), f"Horizontal overflow at {width}"
            expect(page.locator("#final-records")).to_contain_text("browser-finding")
            page.screenshot(path=str(OUT/f"workspace-{width}.png"),full_page=True)
            results.append({"width":width,"overflow":False,"approval_flow":"passed"})
        # Exercise every feature's registry navigation in the real browser.
        features=page.locator("#nav details button")
        if features.count()!=50:
            raise AssertionError("Expected all 50 feature navigation controls")
        for index in range(50):
            button=features.nth(index)
            button.evaluate("(b)=>b.closest('details').open=true")
            button.click()
            expect(page.locator("#feature article")).to_have_count(5)
        page.get_by_role("button",name="Infrastructure execution",exact=True).click()
        for action in ("provider.review","github.dispatch","github.cancel","azure.run","argo.sync","billing.discover","container.optimize"):
            page.locator("#infra-action").select_option(action)
            assert isinstance(json.loads(page.locator("#infra-params").input_value()),dict)
        page.locator("#infra-action").select_option("provider.review")
        page.locator("#infra-params").fill(json.dumps({"profile":"not-authorized"}))
        page.locator("#infra-submit").get_by_role("button").click()
        expect(page.locator("#notice")).to_contain_text("No approved scoped provider profile")
        disconnect(page)
        login(page,"other")
        page.get_by_role("button",name="Governed records",exact=True).click()
        page.locator("#final-filter").select_option("finding")
        expect(page.locator("#final-records")).to_contain_text("No approved records")
        expect(page.locator("#final-submit")).to_be_hidden()
        disconnect(page)
        assert not errors, errors
        browser.close()
    print(json.dumps({"chromium":results,"session_refresh_and_account_switch":True,"cross_tenant_record_hidden":True,"features_navigated":50,"new_job_controls_checked":7,"unauthorized_provider_denied":True,"page_errors":errors},indent=2))


if __name__=="__main__":
    main()
