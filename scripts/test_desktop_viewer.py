#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Exercise the packaged viewer UI with synthetic frames and a fake native window."""
import argparse
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
import os
from pathlib import Path
import shutil
import tempfile
import threading

from playwright.sync_api import sync_playwright


UI = Path(__file__).resolve().parents[1] / "crates/autoyou-connect-app/ui"


class Handler(SimpleHTTPRequestHandler):
    def log_message(self, *args):
        pass


def exercise(page, address):
    errors = []
    page.on("pageerror", lambda error: errors.append(str(error)))
    page.set_default_timeout(5000)
    page.goto(address)
    app = (UI / "app.js").read_text(encoding="utf8")
    helpers = app[app.index("  function h(tag"):app.index("  const HUES")]
    page.evaluate("""async () => {
      const SVG_NS = 'http://www.w3.org/2000/svg';
    """ + helpers + """
      const { mountDesktop } = await import('./desktop.js');
      const canvas = document.createElement('canvas');
      canvas.width = 800;
      canvas.height = 640;
      canvas.getContext('2d').fillRect(0, 0, 800, 640);
      const jpg = await new Promise(resolve => canvas.toBlob(resolve, 'image/jpeg'));
      let frame = await jpg.arrayBuffer();
      window.inputs = [];
      window.messages = [];
      window.session = { mode: 'invited', session: 3, source: '123', control: true, audio: true, peer: 'Example' };
      window.full = false;
      const native = async (name, { action, body }) => {
        if (name === 'desktop_frame') { const data = frame; frame = null; return data; }
        if (action === 'status') return session && { ...session, fullscreen: full };
        if (action === 'stop') session = null;
        if (action === 'accept') return session = { ...session, mode: 'viewing', audio: body.listen };
        if (action === 'input') inputs.push(body.input);
        if (action === 'fullscreen') {
          if (body.enabled && window.rejectEntry) throw new Error('Entry denied');
          if (body.enabled && window.slowEntry) await new Promise(resolve => window.finish = resolve);
          full = body.enabled;
        }
      };
      mountDesktop({ native, h, button, busy, toast: msg => messages.push(String(msg)), findConnection: id => ({name: id}) });
    }""")
    def button(label):
        return page.get_by_role("button", name=label, exact=True)

    button("View desktop").click()
    image = page.locator(".desk-viewport img")
    image.wait_for()
    assert page.evaluate("!session.audio && !full")
    button("Zoom in").click()
    assert page.locator("output").inner_text() == "125%"
    button("Fit").click()
    page.set_viewport_size({"width": 1200, "height": 960})
    button("Take control").click()
    button("Full screen").click()
    page.wait_for_function("full && document.querySelector('.desk-viewport img').clientHeight === 960")
    assert page.evaluate("document.activeElement.matches('img.controlling')")
    assert page.evaluate("getComputedStyle(document.activeElement).outlineStyle === 'none'")
    assert page.locator(".desk-tools, .toast, .mac-drag").evaluate_all("els => els.every(e => !e.getClientRects().length)")
    page.touchscreen.tap(300, 720)
    page.keyboard.press("a")
    page.keyboard.down("Shift")
    page.keyboard.press("Escape")
    page.keyboard.up("Shift")
    button("Take control").wait_for()
    events = page.evaluate("inputs")
    click = next(e for e in events if e.get("input_type") == "button" and e["phase"] == "down")
    assert abs(click["x"] - .25) < .005 and abs(click["y"] - .75) < .005
    assert events[-1]["action"] == "stop" and all(e.get("key") != "Escape" for e in events)
    page.keyboard.press("F11")
    page.wait_for_function("full")
    page.set_viewport_size({"width": 1536, "height": 864})
    page.wait_for_function("document.querySelector('.desk-viewport img').clientWidth === 1080")
    assert image.bounding_box()["x"] == 228
    page.keyboard.press("F11")
    page.wait_for_function("!full")
    assert events == page.evaluate("inputs")
    if page.context.browser.browser_type.name == "chromium":
        button("Take control").click()
        page.keyboard.press("F11")
        page.wait_for_function("full")
        cdp = page.context.new_cdp_session(page)
        cdp.send("Input.dispatchTouchEvent", {"type": "touchStart", "touchPoints": [
            {"x": 450, "y": 360, "id": 1}, {"x": 540, "y": 360, "id": 2}]})
        cdp.send("Input.dispatchTouchEvent", {"type": "touchEnd", "touchPoints": []})
        page.wait_for_function("!full && inputs.at(-1).action === 'stop'")
        assert [event.get("action") for event in page.evaluate("inputs")[len(events):]] == ["start", "stop"]
        cdp.detach()
    page.evaluate("window.rejectEntry = true")
    button("Full screen").click()
    page.wait_for_function("messages.includes('Entry denied')")
    page.evaluate("window.rejectEntry = false")
    button("Full screen").click()
    page.wait_for_function("full")
    page.evaluate("full = false")  # Window manager exits independently.
    button("Full screen").wait_for()
    button("Take control").click()
    page.keyboard.press("F11")
    page.evaluate("window.dispatchEvent(new Event('blur'))")
    page.wait_for_function("!full && inputs.at(-1).action === 'stop'")
    page.evaluate("window.slowEntry = true")
    button("Full screen").click()
    page.wait_for_function("!!window.finish")
    page.evaluate("session = null")
    page.locator(".desk-viewer").wait_for(state="detached")
    page.evaluate("finish()")
    page.wait_for_function("!full && !document.body.classList.contains('desk-fullscreen')")
    assert not errors, errors


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--browser", choices=("chromium", "webkit"), default="chromium")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp, sync_playwright() as pw:
        os.environ["AUTOYOU_TEST_ROOT"] = tmp
        for name in ("desktop.js", "app.css"):
            shutil.copyfile(UI / name, Path(tmp) / name)
        (Path(tmp) / "index.html").write_text(
            '<!doctype html><link rel="stylesheet" href="app.css"><body><div class="toast">Test</div><div class="mac-drag"></div>',
            encoding="utf8")
        with ThreadingHTTPServer(("127.0.0.1", 0), partial(Handler, directory=tmp)) as server:
            threading.Thread(target=server.serve_forever, daemon=True).start()
            browser = getattr(pw, args.browser).launch()
            try:
                exercise(browser.new_page(viewport={"width": 420, "height": 540}, has_touch=True),
                         f"http://127.0.0.1:{server.server_port}")
            finally:
                browser.close()
                server.shutdown()
    print("Desktop viewer passed on", args.browser)


if __name__ == "__main__":
    main()
