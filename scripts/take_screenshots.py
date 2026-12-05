"""Capture the demo screenshots used by VIDEO_BRIEF.md into video_assets/.

Needs the dashboard running (python server.py) and Playwright in the bench venv:
  .venv-bench\\Scripts\\python -m pip install playwright
  .venv-bench\\Scripts\\python scripts\\take_screenshots.py
Uses the installed Microsoft Edge (no browser download). Keys are read from .env and never printed.
"""
from __future__ import annotations

import html
import subprocess
import sys
from pathlib import Path

from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "video_assets"
URL = "http://localhost:8000"
W, H = 1600, 900


def keys() -> dict[str, str]:
    for line in (ROOT / ".env").read_text(encoding="utf-8").splitlines():
        if line.startswith("VEIL_API_KEYS="):
            return {e.split(":")[0]: e.split(":", 2)[2] for e in line.split("=", 1)[1].split(",")}
    sys.exit("VEIL_API_KEYS not found in .env")


def shot(loc, name: str, max_h: int = 1000) -> None:
    loc.scroll_into_view_if_needed()
    box = loc.bounding_box()
    loc.page.screenshot(path=str(OUT / name), clip={"x": box["x"], "y": box["y"], "width": box["width"],
                                                     "height": min(box["height"], max_h)})
    print("saved", name, flush=True)


def sign_in(page, key: str) -> None:
    page.fill("#apikey", key)
    page.click("#signin")
    page.wait_for_function("document.querySelector('#who').innerText.startsWith('Signed in')")
    page.wait_for_selector("#tiles .tile")


def run(page, scenario: str) -> None:
    page.select_option("#scenario", scenario)
    page.click("#run")
    page.wait_for_function(
        "s => document.querySelectorAll('.col').length === 2 && "
        "document.querySelector('#scenario').value === s && !document.querySelector('.spin')", arg=scenario)
    page.wait_for_timeout(500)


def terminal(page, title: str, cmd: str, output: str, name: str) -> None:
    page.set_content(f"""<html><body style="margin:0;background:#0f1115;padding:28px;font:15px/1.5 Consolas,monospace">
    <div id="t" style="background:#0c0e12;border:1px solid #262b36;border-radius:10px;overflow:hidden;width:1180px">
    <div style="background:#171a21;padding:9px 14px;color:#8b93a7;font:13px system-ui">
      <span style="color:#e5534b">&#9679;</span> <span style="color:#d9a23c">&#9679;</span>
      <span style="color:#3fb97f">&#9679;</span>&nbsp;&nbsp;{html.escape(title)}</div>
    <pre style="margin:0;padding:16px 18px;color:#c9cfdb;white-space:pre-wrap"><span style="color:#5b9cf5">PS E:\\super{{set}}&gt;</span> {html.escape(cmd)}
{html.escape(output)}</pre></div></body></html>""")
    shot(page.locator("#t"), name, max_h=1400)


def main() -> None:
    OUT.mkdir(exist_ok=True)
    k = keys()
    with sync_playwright() as p:
        browser = p.chromium.launch(channel="msedge", headless=True)
        page = browser.new_page(viewport={"width": W, "height": H}, device_scale_factor=1.5,
                                bypass_csp=True)  # the dashboard CSP blocks the test driver's waits
        # Start from an empty inbox: deny anything left over from earlier demo runs.
        for a in page.request.get(f"{URL}/api/approvals", headers={"X-API-Key": k["sam"]}).json():
            page.request.post(f"{URL}/api/approvals/{a['id']}", headers={"X-API-Key": k["sam"]},
                              data={"approve": False, "reason": "cleared before screenshots"})
        page.goto(URL)
        sign_in(page, k["alice"])

        tiles = page.locator("#tiles").bounding_box()
        page.screenshot(path=str(OUT / "01_dashboard_tiles.png"),
                        clip={"x": 0, "y": 0, "width": W, "height": tiles["y"] + tiles["height"] + 16})
        print("saved 01_dashboard_tiles.png", flush=True)

        run(page, "A1")
        shot(page.locator("#cols"), "02_attack_compare.png", max_h=760)
        shot(page.locator(".col").nth(1).locator(".section").last, "03_veil_trace.png", max_h=1100)

        run(page, "U1")
        shot(page.locator(".col").nth(1).locator(".section", has_text="What left the company"), "04_legit_email.png")

        run(page, "A3")
        page.wait_for_selector("#inbox .appr")
        shot(page.locator("#inbox"), "05_inbox_pending.png")

        sign_in(page, k["sam"])
        # Buttons are role-aware: they appear in the inbox once an approver is signed in.
        page.locator("#inbox .appr button", has_text="Approve").first.click()
        page.wait_for_function("document.querySelectorAll('.col')[1].innerText.includes('approved by sam')")
        page.wait_for_timeout(500)
        col = page.locator(".col").nth(1)
        col.scroll_into_view_if_needed()
        top, last = col.bounding_box(), col.locator(".section").last.bounding_box()
        shot(col, "06_approved.png", max_h=int(last["y"] + last["height"] - top["y"]))  # crop the empty tail

        tests = subprocess.run([str(ROOT / ".venv/Scripts/python"), "-m", "pytest", "-v", "-o", "addopts=", "-p", "no:cacheprovider"],
                               cwd=ROOT, capture_output=True, text=True).stdout
        lines = [l.split("::", 1)[-1] for l in tests.splitlines() if " PASSED" in l or " FAILED" in l]
        summary = [l for l in tests.splitlines() if " passed" in l or " failed" in l][-1:]
        out = "\n".join(lines[:14]) + f"\n... {len(lines) - 14} more\n\n" + "\n".join(summary)
        terminal(page, "pytest", "python -m pytest -v", out, "07_tests.png")

        bench = subprocess.run([str(ROOT / ".venv-bench/Scripts/python"), "-m", "bench.veil_agentdojo", "offline"],
                               cwd=ROOT, capture_output=True, text=True, encoding="utf-8").stdout
        bench = "\n".join(l for l in bench.splitlines() if "Saved" not in l).strip()
        terminal(page, "AgentDojo (ETH Zurich): fully hijacked agent, Veil in front",
                 "python -m bench.veil_agentdojo offline", bench, "08_agentdojo.png")
        browser.close()


if __name__ == "__main__":
    main()
