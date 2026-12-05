"""End-user test cases MT-01..MT-16, executed in Chromium (steps scripted for repeatability)."""
import json, sys, zipfile, io
from playwright.sync_api import sync_playwright

BASE, USER, PW, ZIP, OUT = sys.argv[1:6]
results = []

def record(tid, title, ok, observed):
    results.append({"id": tid, "title": title, "result": "Pass" if ok else "Fail", "observed": observed})
    print(tid, "PASS" if ok else "FAIL", "-", observed)

def toast(page):
    page.wait_for_selector(".toast.show", timeout=15000)
    return page.inner_text("#toast")

with sync_playwright() as p:
    b = p.chromium.launch()
    # MT-01 login
    anon = b.new_context()
    r = anon.new_page().goto(BASE + "/")
    ctx = b.new_context(http_credentials={"username": USER, "password": PW}, viewport={"width": 1440, "height": 900}, accept_downloads=True)
    page = ctx.new_page()
    r2 = page.goto(BASE + "/")
    page.wait_for_selector(".tabs")
    record("MT-01", "Access requires login", r.status == 401 and r2.status == 200,
           f"without credentials HTTP {r.status}; with credentials HTTP {r2.status}, New-scan page shown")

    # MT-02 demo project scan
    page.get_by_role("tab", name="Demo projects").click()
    page.locator(".sample", has_text="flask_shop").get_by_role("button").click()
    page.wait_for_selector(".finding")
    n = page.locator(".finding").count()
    crit = page.locator(".stat.critical .n").inner_text()
    record("MT-02", "Scan a demo project", n >= 10 and int(crit) > 0, f"{n} findings listed, {crit} critical")
    flask_url = page.url

    # MT-03 paste scan
    page.goto(BASE + "/#/")
    page.get_by_role("tab", name="Paste code").click()
    page.get_by_role("button", name="Scan code").click()
    page.wait_for_selector(".finding")
    titles = page.locator(".finding .title").all_inner_texts()
    record("MT-03", "Scan pasted Python code", any("SQL injection" in t for t in titles), f"findings: {', '.join(t.split(' CWE')[0] for t in titles)}")

    # MT-08 finding details
    card = page.locator(".finding", has_text="SQL injection").first
    card.locator(".head").click()
    body = card.inner_text()
    ok = all(s in body for s in ("Data flow", "How to fix", "Triage")) and card.locator(".code .ln.hit").count() >= 1
    record("MT-08", "Read details of a finding", ok, "code excerpt with highlighted line, data-flow steps, fix recommendation and triage buttons visible")

    # MT-09 triage false positive, persists after reload
    card.locator("input[type=text]").fill("Test data, value comes from a fixed list")
    card.get_by_role("button", name="False positive").click()
    msg = toast(page)
    page.reload(); page.wait_for_selector(".finding")
    status = page.locator(".finding", has_text="SQL injection").first.locator(".status").inner_text()
    record("MT-09", "Mark a finding as false positive", "false positive" in msg.lower() and status == "False positive",
           f"message \"{msg}\"; after reload status shows \"{status}\"")

    # MT-04 empty paste
    page.goto(BASE + "/#/")
    page.get_by_role("tab", name="Paste code").click()
    page.fill("textarea", "")
    before = len(ctx.request.get(BASE + "/api/scans").json())
    page.get_by_role("button", name="Scan code").click()
    msg = toast(page)
    after = len(ctx.request.get(BASE + "/api/scans").json())
    record("MT-04", "Reject empty input", "Paste some code" in msg and before == after, f"message \"{msg}\"; no scan created")

    # MT-05 upload zip
    page.get_by_role("tab", name="Upload files").click()
    page.set_input_files("input[type=file]", ZIP)
    page.get_by_role("button", name="Upload and scan").click()
    page.wait_for_selector(".finding")
    meta = page.locator(".hero .muted.small").inner_text()
    expected = len([n for n in zipfile.ZipFile(ZIP).namelist() if not n.endswith("/")])
    record("MT-05", "Upload a ZIP archive", f"{expected} files" in meta, f"result page: {meta.split(' · AI')[0]}")

    # MT-06 upload binary
    page.goto(BASE + "/#/")
    page.get_by_role("tab", name="Upload files").click()
    page.set_input_files("input[type=file]", files=[{"name": "logo.bin", "mimeType": "application/octet-stream", "buffer": b"\x00\x01\x02\x03" * 50}])
    page.get_by_role("button", name="Upload and scan").click()
    msg = toast(page)
    record("MT-06", "Reject a binary file", "not a text file" in msg, f"message \"{msg}\"")

    # MT-07 invalid GitHub URL
    page.get_by_role("tab", name="GitHub").click()
    page.fill("input[type=url]", "https://gitlab.com/group/project")
    page.get_by_role("button", name="Fetch and scan").click()
    msg = toast(page)
    record("MT-07", "Reject a non-GitHub URL", "github.com" in msg, f"message \"{msg}\"")

    # MT-16 public GitHub repository
    page.goto(BASE + "/#/")
    page.get_by_role("tab", name="GitHub").click()
    page.fill("input[type=url]", "https://github.com/pallets/markupsafe")
    page.get_by_role("button", name="Fetch and scan").click()
    try:
        page.wait_for_url("**/#/scans/*", timeout=90000)
        page.wait_for_selector(".hero h1")
        meta = page.locator(".hero .muted.small").inner_text()
        record("MT-16", "Scan a public GitHub repository", True, f"{page.locator('.hero h1').inner_text()}: {meta.split(' · AI')[0]}")
    except Exception as exc:
        record("MT-16", "Scan a public GitHub repository", False, f"no result: {page.inner_text('#toast') or exc}")

    # MT-10 filter
    page.goto(flask_url); page.wait_for_selector(".finding")
    page.select_option(".filters select >> nth=0", "critical")
    sev = set(page.locator(".finding .badge").all_inner_texts())
    record("MT-10", "Filter findings by severity", sev == {"CRITICAL"} or sev == {"critical"}, f"badges shown after filter: {sorted(sev)}")

    # MT-11 SARIF download
    with page.expect_download() as d:
        page.get_by_role("link", name="SARIF").click()
    path = d.value.path()
    data = json.load(open(path))
    record("MT-11", "Download SARIF report", data.get("version") == "2.1.0" and len(data["runs"][0]["results"]) > 0,
           f"file {d.value.suggested_filename}, SARIF {data.get('version')}, {len(data['runs'][0]['results'])} results")

    # MT-12 history
    page.goto(BASE + "/#/scans"); page.wait_for_selector("tr.click")
    rows = page.locator("tr.click").count()
    page.locator("tr.click", has_text="flask_shop").first.click()
    page.wait_for_selector(".finding")
    record("MT-12", "Open a scan from the history", rows >= 4 and "flask_shop" in page.locator(".hero h1").inner_text(), f"{rows} scans listed; selected scan opened")

    # MT-13 delete scan with confirmation
    page.goto(BASE + "/#/scans"); page.wait_for_selector("tr.click")
    page.locator("tr.click", has_text="Pasted").first.click(); page.wait_for_selector(".finding")
    page.once("dialog", lambda dlg: dlg.accept())
    page.get_by_role("button", name="Delete").click()
    page.wait_for_url("**/#/scans"); page.wait_for_selector("tr.click")
    left = page.locator("tr.click", has_text="Pasted").count()
    record("MT-13", "Delete a scan after confirmation", rows - 1 == page.locator("tr.click").count() and left == 0, f"confirmation dialog accepted; {page.locator('tr.click').count()} scans remain")

    # MT-14 rules page shows learned precision
    page.goto(BASE + "/#/rules"); page.wait_for_selector("table")
    row = page.locator("tr", has_text="SQL injection").first.inner_text()
    record("MT-14", "Feedback visible on rules page", "1 FP" in row, f"SQL injection row: {row.split(chr(10))[-1].strip()}")

    # MT-15 mobile layout
    m = b.new_context(http_credentials={"username": USER, "password": PW}, viewport={"width": 390, "height": 844})
    mp = m.new_page(); mp.goto(flask_url); mp.wait_for_selector(".finding")
    overflow = mp.evaluate("document.documentElement.scrollWidth - window.innerWidth")
    record("MT-15", "Use on a smartphone-sized screen", overflow <= 0, f"horizontal overflow {overflow}px at 390px width")
    b.close()

results.sort(key=lambda r: int(r["id"][3:]))
json.dump(results, open(OUT, "w"), indent=2)
print(sum(r["result"] == "Pass" for r in results), "of", len(results), "passed")
