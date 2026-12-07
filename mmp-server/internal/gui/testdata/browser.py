# SPDX-License-Identifier: AGPL-3.0-only
# Repository: https://github.com/OldNGrumpy/ManageMyPrem
#
# Headless Chromium run of the GUI for TestBrowser (browser_test.go): a CDP virtual authenticator holds the test
# user's ES256 credential; the script signs in, opens every main page (a screenshot each), approves a job in the
# browser, creates a job through the form, writes a task in the builder up to its signing request, searches the logs with
# htmx and signs in with the fake OIDC provider. Any console error or CSP violation fails
# the run. Usage: python3 -I browser.py CONF.json
import json
import sys

from playwright.sync_api import sync_playwright

conf = json.load(open(sys.argv[1]))
base, shots = conf["base"], conf["shots"]
problems = []


def shot(page, name):
    page.screenshot(path=f"{shots}/{name}.png", full_page=True)
    print("screenshot", name)


with sync_playwright() as p:
    browser = p.chromium.launch()
    ctx = browser.new_context(viewport={"width": 1440, "height": 900})
    page = ctx.new_page()
    page.on("console", lambda m: problems.append(f"console {m.type}: {m.text}") if m.type in ("error", "warning") else None)
    page.on("pageerror", lambda e: problems.append(f"page error: {e}"))
    cdp = ctx.new_cdp_session(page)
    cdp.send("WebAuthn.enable")
    aid = cdp.send("WebAuthn.addVirtualAuthenticator", {"options": {
        "protocol": "ctap2", "transport": "usb", "hasResidentKey": False, "hasUserVerification": True,
        "isUserVerified": True, "automaticPresenceSimulation": True}})["authenticatorId"]
    cdp.send("WebAuthn.addCredential", {"authenticatorId": aid, "credential": {
        "credentialId": conf["credential_id"], "isResidentCredential": False, "rpId": conf["rp_id"],
        "privateKey": conf["private_key"], "signCount": 10}})

    # Signed out: a page redirects to the sign-in page.
    page.goto(base + "/devices")
    assert page.url.startswith(base + "/login"), page.url
    shot(page, "01-sign-in")
    page.fill("input[name=user]", conf["user"])
    page.click("#login-form button[type=submit]")
    page.wait_for_url(base + "/devices", timeout=15000)
    page.goto(base + "/")
    page.wait_for_selector("text=pending approvals")
    shot(page, "02-dashboard")

    for name, path in [("03-devices", "/devices"), ("04-device", "/devices/" + conf["device"]), ("05-jobs", "/jobs"),
                       ("06-approvals", "/approvals"), ("08-rollouts", "/rollouts"), ("09-schedules", "/schedules"),
                       ("10-standing", "/standing/" + conf["standing"]), ("11-catalog", "/catalog"), ("12-trust", "/trust"),
                       ("14-alerts", "/alerts"), ("15-audit", "/audit"), ("16-users", "/users"), ("17-enrollment", "/enrollment"),
                       ("18-about", "/about")]:
        resp = page.goto(base + path)
        assert resp.status == 200, (path, resp.status)
        shot(page, name)

    # A browser approval of the waiting change job (simple-mode POLICY allows it from this origin).
    page.goto(base + "/approvals/" + conf["approve_job"])
    page.wait_for_selector("#approve-button")
    shot(page, "07a-review")
    page.click("#approve-button")
    page.wait_for_function("() => /approvals complete|Not approved/.test(document.getElementById('approve-msg').textContent)", timeout=20000)
    msg = page.inner_text("#approve-msg")
    print("approval:", msg)
    assert "approvals complete" in msg, msg
    shot(page, "07b-approved")

    # Logs with htmx: the result table is swapped in, the URL follows.
    page.goto(base + "/logs")
    page.fill("input[name=text]", "ops-test")
    page.click("form.filters button[type=submit]")
    page.wait_for_selector("#results td:has-text('token=***')", timeout=10000)
    print("logs url:", page.url, "htmx:", page.evaluate("typeof htmx"))
    assert "text=ops-test" in page.url, page.url
    assert page.locator("#results").inner_text().count("ops-test") == 2
    shot(page, "13-logs")

    # Layout: every checkbox shares a row with its text (bounding boxes overlap vertically) and sits left of it, on
    # the job form (devices, outside-window) and the rollout form (devices, urgent).
    def check_rows(path):
        page.goto(base + path)
        rows = page.locator("label.pick, label.check")
        n = rows.count()
        assert n >= 3, (path, n)
        for i in range(n):
            row = rows.nth(i)
            cb = row.locator("input[type=checkbox]").bounding_box()
            tx = row.locator("span").first.bounding_box()
            assert cb and tx, (path, i)
            overlap = min(cb["y"] + cb["height"], tx["y"] + tx["height"]) - max(cb["y"], tx["y"])
            assert overlap > 0, f"{path} row {i}: checkbox {cb} and text {tx} aren't on one line"
            assert cb["x"] + cb["width"] <= tx["x"], f"{path} row {i}: the checkbox isn't left of its text"
            assert abs((cb["y"] + cb["height"] / 2) - (tx["y"] + tx["height"] / 2)) < 6, f"{path} row {i}: not centred"
        print("layout ok:", path, n, "rows")
    check_rows("/jobs/new")
    check_rows("/rollouts/new")

    # Zebra striping: neighbouring data rows differ, and so do neighbouring device rows.
    def bg(loc):
        return loc.evaluate("e => getComputedStyle(e).backgroundColor")
    page.goto(base + "/jobs")
    assert bg(page.locator("table tr:nth-child(2) > td").first) != bg(page.locator("table tr:nth-child(3) > td").first), "no table stripes"
    page.goto(base + "/jobs/new")
    assert bg(page.locator("label.pick").nth(0)) != bg(page.locator("label.pick").nth(1)), "no picker stripes"

    # Names first: times are shown in the browser's time zone, with UTC (marked as UTC) on hover.
    page.goto(base + "/jobs")
    t0 = page.locator("table.jobs time.t").first
    assert t0.get_attribute("data-local") == "1", "times aren't converted to local time"
    assert "UTC" not in t0.inner_text(), t0.inner_text()
    t0.hover()
    tip = t0.evaluate("e => getComputedStyle(e, '::after').content")
    assert tip.startswith('"UTC'), tip
    print("time:", t0.inner_text(), "| hover:", tip)
    shot(page, "05d-jobs-utc-hover")
    assert "Times are in your browser" in page.inner_text("#tznote")
    # IDs are short chips with the whole ID behind Copy.
    chip = page.locator("table.jobs .idchip").first
    assert len(chip.locator("button.copy").get_attribute("data-copy")) == 36
    assert "…" in chip.inner_text()

    # A labelled job through the form: the preview follows the label, the list shows it, the label is marked unsigned.
    page.goto(base + "/jobs/new?device=" + conf["job_device"])
    page.select_option("select[name=task]", conf["task"])
    assert page.inner_text("#listed-as").endswith(" on ubuntu-host"), page.inner_text("#listed-as")
    page.fill("input[name=label]", "Check uptime before the upgrade")
    assert page.inner_text("#listed-as") == "Check uptime before the upgrade"
    page.fill("input[name=not_before]", "2031-01-15T02:00")
    assert page.inner_text("#nb-text").startswith("UTC "), page.inner_text("#nb-text")
    assert len(page.input_value("input[name=not_before_utc]")) == 17
    shot(page, "05e-job-new-label")
    page.fill("input[name=not_before]", "")
    page.click("form.stack button[type=submit]")
    page.wait_for_selector(".flash, .error", timeout=10000)
    assert "job created" in page.inner_text(".flash"), page.inner_text("main")
    assert page.inner_text("h1") == "Check uptime before the upgrade"
    assert "not signed" in page.inner_text(".titlebar .unsigned")
    shot(page, "05f-job-labelled")
    page.goto(base + "/jobs")
    assert page.locator("table.jobs a.strong:has-text('Check uptime before the upgrade')").count() == 1
    # N382: several devices make a batch, which has its own page with its jobs and the cancel; the request can
    # also be cancelled on the Approvals page.
    page.goto(base + "/jobs/new")
    page.select_option("select[name=task]", conf["batch_task"])
    page.fill("input[name=label]", "Scan both Windows hosts")
    for host in ("WS2025-HOST", "WIN11-HOST"):
        page.locator("label.pick", has_text=host).locator("input[name=device]").check()
    assert page.inner_text("#listed-as") == "Scan both Windows hosts"
    page.click("form.stack button[type=submit]")
    page.wait_for_selector(".flash, .error", timeout=10000)
    assert "/batches/" in page.url and "batch of" in page.inner_text(".flash"), page.inner_text("main")
    assert page.inner_text("h1") == "Scan both Windows hosts"
    assert page.locator("form[action$='/cancel'] button.danger").count() == 1
    shot(page, "05g-batch")
    batch_url = page.url.split("?")[0]
    page.goto(base + "/approvals")
    card = page.locator("article.req", has_text="Scan both Windows hosts")
    assert card.count() == 1 and "not signed" in card.inner_text()
    card.locator("details.cancel summary").click()
    shot(page, "06b-approvals-cancel")
    page.once("dialog", lambda d: d.accept())
    card.locator("details.cancel input[name=reason]").fill("browser test")
    card.locator("details.cancel button.danger").click()
    page.wait_for_selector(".flash, .error", timeout=10000)
    assert page.url.startswith(base + "/approvals") and "cancelled" in page.inner_text(".flash"), page.inner_text("main")
    page.goto(batch_url)
    assert "nothing left to cancel" in page.inner_text("main")

    # Search by name and by label; a whole ID goes straight to its page.
    page.goto(base + "/search?q=uptime")
    assert page.locator("table.hits a:has-text('Check uptime before the upgrade')").count() == 1
    assert page.locator("table.hits td.kind:has-text('Rollout')").count() == 1
    shot(page, "21-search")
    page.goto(base + "/search?q=" + conf["device"])
    assert page.url == base + "/devices/" + conf["device"], page.url
    page.goto(base + "/rollouts")
    page.click("table a.strong")
    page.wait_for_selector("h2:has-text('Rings')")
    shot(page, "08b-rollout")
    page.goto(base + "/schedules")
    shot(page, "09-schedules")
    page.goto(base + "/standing")
    shot(page, "10b-standing-list")

    # A job through the form.
    page.goto(base + "/jobs/new?device=" + conf["job_device"])
    page.check("label.pick:has-text('rhel-host') input")
    shot(page, "05c-job-new")
    page.uncheck("label.pick:has-text('rhel-host') input")
    page.select_option("select[name=task]", conf["task"])
    page.click("form.stack button[type=submit]")
    page.wait_for_selector(".flash, .error", timeout=10000)
    print("job form:", page.url, page.inner_text(".flash, .error"))
    assert "job created" in page.inner_text(".flash")
    shot(page, "05b-job-created")

    # The builder: a task written in the form, the summary, the signing request (ada signed in a moment ago, so no
    # step-up). The kind select switches the limit fields in place (mmp.js); the task ID is suggested from the name.
    page.goto(base + "/catalog")
    page.click("text=New task")
    page.wait_for_selector("#task-form")
    page.fill("#name", "List a folder (Windows)")
    assert page.input_value("#task_id") == "list.a.folder.windows", page.input_value("#task_id")
    page.fill("#task_id", "lab.win.listdir")
    page.fill("#body", "$p = $MMP.params.path\nGet-ChildItem -LiteralPath $p | ForEach-Object { $_.Name }\n")
    page.click("button[name=add_param]")
    page.wait_for_selector("#p0_name")
    page.fill("#p0_name", "path")
    assert page.is_visible("#p0_maxlen") and not page.is_visible("#p0_min")
    page.select_option("#p0_kind", "number")
    assert page.is_visible("#p0_min") and not page.is_visible("#p0_maxlen")
    page.select_option("#p0_kind", "winpath")
    page.fill("#p0_default", "C:\\")
    shot(page, "22-task-draft")
    page.click("button[name=do][value=request]")
    page.wait_for_url("**/confirm")
    assert "a Windows path" in page.inner_text("main") and "Get-ChildItem" in page.inner_text("pre")
    shot(page, "23-task-confirm")
    page.click("text=Create signing request")
    page.wait_for_url("**/catalog/requests/**")
    assert "mmp-sign sign --key KEY lab.win.listdir-1.0.0.mmpreq" in page.inner_text("pre.cmd")
    with page.expect_download() as dl:
        page.click("text=Download lab.win.listdir-1.0.0.mmpreq")
    assert dl.value.suggested_filename == "lab.win.listdir-1.0.0.mmpreq", dl.value.suggested_filename
    shot(page, "24-signing-request")
    page.goto(base + "/catalog")
    assert page.locator("td:has-text('Waiting for signature')").count() == 1
    shot(page, "11b-catalog-drafts")

    # Builder step 3 (N385): a new version of a task two schedules use. The summary page ticks the schedule that can
    # move and greys out the one whose standing approval lists only the old digest, with the reason.
    page.goto(base + "/catalog/" + conf["batch_task"])
    page.click("text=New version from this")
    page.wait_for_selector("#task-form")
    page.click("button[name=do][value=request]")
    page.wait_for_url("**/confirm")
    box = page.locator("section.replbox")
    assert "leaves the catalog" in box.inner_text()
    assert page.is_checked("label.check:has-text('windows-wua-scan ') input[name=move]")
    assert page.is_disabled("label.check.off:has-text('win11-scan-pinned') input[name=move]")
    assert "lists only the old version" in box.inner_text(), box.inner_text()
    shot(page, "23b-task-confirm-replace")

    # The hostile log text is shown as text, never run.
    page.goto(base + "/logs?text=not+markup")
    assert page.locator("#results td:has-text('<script>alert')").count() == 1

    # Slice 11b: OIDC sign-in in a fresh context. The provider (another site) redirects back; the callback page
    # continues same-site so the SameSite=Strict session cookie is sent; alice is admin through her group.
    ctx2 = browser.new_context(viewport={"width": 1440, "height": 900})
    p2 = ctx2.new_page()
    p2.on("console", lambda m: problems.append(f"console {m.type}: {m.text}") if m.type in ("error", "warning") else None)
    p2.on("pageerror", lambda e: problems.append(f"page error: {e}"))
    p2.goto(base + "/devices")
    assert p2.url.startswith(base + "/login"), p2.url
    shot(p2, "01b-sign-in-oidc")
    p2.click("a[data-provider=kc]")
    p2.wait_for_url(base + "/devices", timeout=15000)
    assert "alice (kc)" in p2.inner_text("header"), p2.inner_text("header")
    print("oidc sign-in:", p2.url, p2.inner_text("header .who").strip())
    resp = p2.goto(base + "/access")
    assert resp.status == 200, resp.status
    assert p2.locator("td:has-text('mmp-admins')").count() >= 1
    shot(p2, "19-roles")
    # Step-up (N335, N336): alice's sign-in is 10 minutes old, so New code on Users leads to the step-up page, which
    # goes on to the provider by itself; the provider (another site) sends her back to the waiting action.
    p2.goto(base + "/users")
    before = len(problems)
    p2.click("tr:has-text('alice (kc)') form button[type=submit]")
    p2.wait_for_url(base + "/resume/*", timeout=15000)
    # The step-up page answers 403 on purpose (the action was refused); Chromium logs that one status as a console
    # error. Anything else stays a problem.
    expected = [m for m in problems[before:] if "status of 403" in m]
    assert len(expected) == 1, problems[before:]
    problems.remove(expected[0])
    # N336: the refused New code waits on /resume; one click finishes it.
    assert "registration code (purpose" in p2.inner_text("main"), p2.inner_text("main")
    shot(p2, "20a-stepup-resume")
    p2.click("main form button[type=submit]")
    p2.wait_for_selector("text=shown only now", timeout=10000)
    print("oidc step-up: code shown after the provider's fresh sign-in")
    shot(p2, "20-stepup-code")
    # Sign out: the MMP session ends and the page continues to the provider's end_session_endpoint, which sends the
    # browser back to the sign-in page (RP-initiated logout).
    p2.click("header .who button[type=submit]")
    p2.wait_for_url(base + "/login?state=*", timeout=15000)
    print("oidc sign-out:", p2.url.split("?")[0])
    resp = p2.goto(base + "/devices")
    assert p2.url.startswith(base + "/login"), p2.url
    ctx2.close()

    browser.close()

if problems:
    print("\n".join(problems))
    sys.exit(1)
print("browser run ok")
