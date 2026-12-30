#!/usr/bin/env python3
"""
Playwright Chromium Subpath Audit for DataExit Kit Zero-Install Browser Workbench (`docs/`).

Serves `docs/` under a realistic GitHub Pages subpath (`/dataexit-eu-act/`) on 127.0.0.1 and verifies:
  1. All 4 pages (`index.html`, `privacy.html`, `terms.html`, `refund.html`) load at 1440x900 & 390x844
     with 0 console errors, 0 page errors, 0 failed network responses, 0 external network requests,
     and 0px horizontal overflow.
  2. All 3 interactive presets update live KPIs (`€10,800.00`, `€2,450.00`, `100 / 100 PASS`).
  3. Live XSS probe injected into contract inputs and rendered in both the interactive DOM and the
     downloaded Printable HTML report executes ZERO scripts (`window.__xss === undefined`, 0 dialogs).
  4. All 3 client-side downloads (`.md`, `.json`, `.html`) produce valid non-empty files.
"""

from __future__ import annotations

import functools
import http.server
import json
import os
import socketserver
import struct
import sys
import tempfile
import threading
import urllib.request
from pathlib import Path
from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parent.parent
DOCS_DIR = ROOT / "docs"
SUBPATH = "/dataexit-eu-act"

VIEWPORTS = [
    ("desktop-1440x900", {"width": 1440, "height": 900}),
    ("mobile-390x844", {"width": 390, "height": 844}),
]

PAGES = ["index.html", "privacy.html", "terms.html", "refund.html"]


class SubpathHandler(http.server.SimpleHTTPRequestHandler):
    def translate_path(self, path: str) -> str:
        clean = path.split("?", 1)[0].split("#", 1)[0]
        if clean == SUBPATH or clean == SUBPATH + "/":
            rel = "index.html"
        elif clean.startswith(SUBPATH + "/"):
            rel = clean[len(SUBPATH) + 1 :]
        else:
            # Force 404 for any accidental root-relative path leak (e.g. /styles.css)
            return str(DOCS_DIR / "__subpath_violation_404__")
        return str((DOCS_DIR / rel).resolve())

    def log_message(self, format: str, *args) -> None:
        return


def _launch_browser(p):
    candidates = [
        {"headless": True},
        {"headless": True, "channel": "chrome"},
        {"headless": True, "channel": "msedge"},
    ]
    ms_pw = Path(os.environ.get("LOCALAPPDATA", "")) / "ms-playwright"
    if ms_pw.is_dir():
        for exe in sorted(ms_pw.glob("chromium-*/chrome-win*/chrome.exe"), reverse=True):
            candidates.append({"headless": True, "executable_path": str(exe)})
    for kwargs in candidates:
        try:
            return p.chromium.launch(**kwargs)
        except Exception:
            continue
    raise RuntimeError("No Chromium/Chrome/Edge executable available for Playwright")


def start_subpath_server():
    handler = functools.partial(SubpathHandler, directory=str(DOCS_DIR))
    httpd = socketserver.TCPServer(("127.0.0.1", 0), handler)
    port = httpd.server_address[1]
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    return httpd, port


def run_audit() -> dict:
    httpd, port = start_subpath_server()
    base_url = f"http://127.0.0.1:{port}{SUBPATH}"
    results = {"subpathBaseUrl": base_url, "pageChecks": [], "interactive": {}, "xssProbe": {}}

    try:
        with sync_playwright() as p:
            browser = _launch_browser(p)
            try:
                # 1. Audit all 4 pages at 1440x900 and 390x844
                for page_name in PAGES:
                    url = f"{base_url}/{page_name}"
                    for vp_name, vp_size in VIEWPORTS:
                        context = browser.new_context(viewport=vp_size)
                        page = context.new_page()
                        console_errors: list[str] = []
                        page_errors: list[str] = []
                        failed_requests: list[str] = []
                        external_requests: list[str] = []
                        dialogs: list[str] = []

                        page.on(
                            "console",
                            lambda msg: console_errors.append(f"{msg.type}: {msg.text}")
                            if msg.type == "error"
                            else None,
                        )
                        page.on("pageerror", lambda err: page_errors.append(str(err)))
                        page.on("dialog", lambda dlg: (dialogs.append(dlg.message), dlg.dismiss()))
                        page.on(
                            "request",
                            lambda req: external_requests.append(req.url)
                            if not (
                                req.url.startswith(f"http://127.0.0.1:{port}/")
                                or req.url.startswith("data:")
                                or req.url.startswith("blob:")
                            )
                            else None,
                        )
                        page.on(
                            "response",
                            lambda resp: failed_requests.append(f"{resp.status} {resp.url}")
                            if resp.status >= 400
                            else None,
                        )

                        page.goto(url, wait_until="networkidle")
                        metrics = page.evaluate(
                            """() => {
                              const docEl = document.documentElement;
                              const body = document.body;
                              const h1 = document.querySelector('h1');
                              return {
                                innerWidth: window.innerWidth,
                                docScrollWidth: docEl.scrollWidth,
                                bodyScrollWidth: body.scrollWidth,
                                overflowPx: Math.max(docEl.scrollWidth, body.scrollWidth) - window.innerWidth,
                                h1Visible: Boolean(h1 && h1.getBoundingClientRect().height > 0),
                                xssFlag: typeof window.__xss === 'undefined',
                              };
                            }"""
                        )
                        context.close()

                        entry = {
                            "page": page_name,
                            "viewport": vp_name,
                            "consoleErrors": console_errors,
                            "pageErrors": page_errors,
                            "failedRequests": failed_requests,
                            "externalRequests": external_requests,
                            "dialogs": dialogs,
                            "overflowPx": metrics["overflowPx"],
                            "h1Visible": metrics["h1Visible"],
                            "xssUndefined": metrics["xssFlag"],
                        }
                        results["pageChecks"].append(entry)

                        if (
                            console_errors
                            or page_errors
                            or failed_requests
                            or external_requests
                            or dialogs
                            or metrics["overflowPx"] > 0
                            or not metrics["h1Visible"]
                            or not metrics["xssFlag"]
                        ):
                            raise AssertionError(f"Page audit failed for {page_name} @ {vp_name}: {json.dumps(entry)}")

                # 2. Interactive Preset Checks + Live XSS Probe + Downloads on Desktop
                with tempfile.TemporaryDirectory(prefix="dataexit-dl-") as tmp_dir:
                    context = browser.new_context(viewport={"width": 1440, "height": 900}, accept_downloads=True)
                    page = context.new_page()
                    console_errors = []
                    page_errors = []
                    dialogs = []
                    page.on(
                        "console",
                        lambda msg: console_errors.append(f"{msg.type}: {msg.text}")
                        if msg.type == "error"
                        else None,
                    )
                    page.on("pageerror", lambda err: page_errors.append(str(err)))
                    page.on("dialog", lambda dlg: (dialogs.append(dlg.message), dlg.dismiss()))

                    page.goto(f"{base_url}/index.html", wait_until="networkidle")

                    # Default Preset A check
                    og_meta = page.evaluate(
                        """() => ({
                          ogImage: document.querySelector('meta[property="og:image"]')?.getAttribute('content') || '',
                          twitterCard: document.querySelector('meta[name="twitter:card"]')?.getAttribute('content') || '',
                          twitterImage: document.querySelector('meta[name="twitter:image"]')?.getAttribute('content') || '',
                          suiteLinks: Array.from(document.querySelectorAll('.suite-strip a[href]')).map((a) => ({
                            href: a.getAttribute('href'),
                            target: a.getAttribute('target') || '',
                            rel: a.getAttribute('rel') || '',
                          })),
                        })"""
                    )
                    assert og_meta["ogImage"] == "https://ngrey9.github.io/dataexit-eu-act/og-card.png", f"og:image mismatch {og_meta}"
                    assert og_meta["twitterCard"] == "summary_large_image", f"twitter:card mismatch {og_meta}"
                    assert og_meta["twitterImage"] == "https://ngrey9.github.io/dataexit-eu-act/og-card.png", f"twitter:image mismatch {og_meta}"
                    suite_hrefs = {item["href"] for item in og_meta["suiteLinks"]}
                    for req_href in (
                        "https://ngrey9.github.io/veristack-studio/",
                        "https://ngrey9.github.io/veristack-studio/#mcp-bundle",
                        "https://ngrey9.github.io/burnclamp/",
                        "https://ngrey9.github.io/pinfence/",
                        "https://ngrey9.github.io/hookguard/",
                        "https://ngrey9.github.io/rowfence/",
                    ):
                        assert req_href in suite_hrefs, f"Footer missing {req_href}"
                    for item in og_meta["suiteLinks"]:
                        assert item["target"] == "_blank" and "noopener" in item["rel"] and "noreferrer" in item["rel"], f"Unsafe suite link {item}"

                    with urllib.request.urlopen(f"{base_url}/og-card.png") as r:
                        assert r.status == 200
                        png_bytes = r.read()
                        assert png_bytes[:8] == b"\x89PNG\r\n\x1a\n"
                        assert struct.unpack(">II", png_bytes[16:24]) == (1200, 630)
                    for seo_file, needle in [
                        ("llms.txt", "io.github.NGrey9/dataexit-eu-act"),
                        ("robots.txt", "Sitemap: https://ngrey9.github.io/dataexit-eu-act/sitemap.xml"),
                        ("sitemap.xml", "<loc>https://ngrey9.github.io/dataexit-eu-act/llms.txt</loc>"),
                    ]:
                        with urllib.request.urlopen(f"{base_url}/{seo_file}") as r:
                            assert r.status == 200
                            assert needle in r.read().decode("utf-8"), f"{seo_file} missing {needle}"

                    reclaim_a = page.locator("#kpi-reclaim").inner_text()
                    score_a = page.locator("#kpi-score").inner_text()
                    assert reclaim_a == "€10,800.00", f"Expected €10,800.00 for Preset A, got {reclaim_a}"
                    assert score_a == "15 / 100", f"Expected 15 / 100 for Preset A, got {score_a}"

                    # Click Preset B
                    page.click("#preset-saas")
                    reclaim_b = page.locator("#kpi-reclaim").inner_text()
                    assert reclaim_b == "€2,450.00", f"Expected €2,450.00 for Preset B, got {reclaim_b}"

                    # Click Preset C
                    page.click("#preset-compliant")
                    reclaim_c = page.locator("#kpi-reclaim").inner_text()
                    score_c = page.locator("#kpi-score").inner_text()
                    status_c = page.locator("#status-pill").inner_text()
                    assert reclaim_c == "€0.00", f"Expected €0.00 for Preset C, got {reclaim_c}"
                    assert score_c == "100 / 100", f"Expected 100 / 100 for Preset C, got {score_c}"
                    assert status_c == "COMPLIANT", f"Expected COMPLIANT for Preset C, got {status_c}"

                    # Switch back to Preset A and test boundary date 2027-01-11 vs 2027-01-12
                    page.click("#preset-hyperscaler")
                    page.fill("#f-audit-date", "2027-01-11")
                    page.click("#btn-run-audit")
                    reclaim_pre = page.locator("#kpi-reclaim").inner_text()
                    assert reclaim_pre == "€9,600.00", f"Expected €9,600.00 on 2027-01-11, got {reclaim_pre}"

                    # Reset to 2027-01-12 and run XSS probe across multiple fields
                    xss_vector = '<img src=x onerror="window.__xss=1"><script>window.__xss=2</script>'
                    page.fill("#f-audit-date", "2027-01-12")
                    page.fill("#f-customer-name", f"Nordwerk {xss_vector}")
                    page.fill("#f-provider-name", f"CloudCorp {xss_vector}")
                    page.fill("#f-notes", f"Audit {xss_vector}")
                    page.click("#btn-run-audit")

                    xss_workbench_undefined = page.evaluate("() => typeof window.__xss === 'undefined'")
                    assert xss_workbench_undefined, "XSS executed in workbench DOM!"

                    # Test all 3 direct client-side downloads (.md, .json, .html)
                    downloaded = {}
                    for btn_id, key in [
                        ("#btn-download-notice", "notice_md"),
                        ("#btn-download-json", "report_json"),
                        ("#btn-download-html", "report_html"),
                    ]:
                        with page.expect_download() as dl_info:
                            page.click(btn_id)
                        dl = dl_info.value
                        dest = Path(tmp_dir) / dl.suggested_filename
                        dl.save_as(str(dest))
                        downloaded[key] = {"filename": dl.suggested_filename, "bytes": dest.stat().st_size, "path": dest}
                        assert dest.stat().st_size > 200, f"Download {key} unexpectedly small"

                    # Open the downloaded Printable HTML (containing the XSS payload!) in a new Chromium page
                    html_page = context.new_page()
                    html_dialogs: list[str] = []
                    html_errors: list[str] = []
                    html_page.on("dialog", lambda dlg: (html_dialogs.append(dlg.message), dlg.dismiss()))
                    html_page.on("pageerror", lambda err: html_errors.append(str(err)))
                    html_page.goto(downloaded["report_html"]["path"].as_uri(), wait_until="load")
                    xss_printable_undefined = html_page.evaluate(
                        "() => typeof window.__xss === 'undefined' && document.querySelectorAll('script').length === 0"
                    )
                    assert xss_printable_undefined, "XSS executed or <script> tag present in Printable HTML report!"
                    assert not html_dialogs and not html_errors, f"Printable HTML had dialogs/errors: {html_dialogs} {html_errors}"

                    results["interactive"] = {
                        "presetA": {"reclaim": reclaim_a, "score": score_a},
                        "presetB": {"reclaim": reclaim_b},
                        "presetC": {"reclaim": reclaim_c, "score": score_c, "status": status_c},
                        "boundary2027Jan11Reclaim": reclaim_pre,
                        "downloads": {k: {"filename": v["filename"], "bytes": v["bytes"]} for k, v in downloaded.items()},
                    }
                    results["xssProbe"] = {
                        "workbenchWindowXssUndefined": xss_workbench_undefined,
                        "printableHtmlWindowXssUndefined": xss_printable_undefined,
                        "dialogs": dialogs,
                        "consoleErrors": console_errors,
                        "pageErrors": page_errors,
                    }

                    if console_errors or page_errors or dialogs:
                        raise AssertionError(f"Interactive/XSS session had errors: {results['xssProbe']}")

                    context.close()
            finally:
                browser.close()
    finally:
        httpd.shutdown()
        httpd.server_close()

    return results


def main() -> int:
    report = run_audit()
    print(json.dumps({"status": "PASS", **report}, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
