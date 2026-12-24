from __future__ import annotations

import argparse
from datetime import datetime, timezone
from http.server import ThreadingHTTPServer
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time

from jinja2 import Environment, FileSystemLoader, select_autoescape

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT.parent / "qa"))
from design_browser_audit import CDP, FixtureHandler, get_json, ns, wait_port, wait_until  # noqa: E402


INSTRUMENTATION = r"""
(() => {
  const nativeRequest = window.requestAnimationFrame.bind(window);
  const nativeCancel = window.cancelAnimationFrame.bind(window);
  const pending = new Set();
  const observers = {ResizeObserver: 0, IntersectionObserver: 0, MutationObserver: 0};
  let requests = 0;
  let peak = 0;
  window.requestAnimationFrame = callback => {
    requests += 1;
    const id = nativeRequest(timestamp => {
      pending.delete(id);
      callback(timestamp);
    });
    pending.add(id);
    peak = Math.max(peak, pending.size);
    return id;
  };
  window.cancelAnimationFrame = id => {
    pending.delete(id);
    return nativeCancel(id);
  };
  for (const name of Object.keys(observers)) {
    const Native = window[name];
    if (!Native) continue;
    window[name] = class extends Native {
      constructor(...args) {
        super(...args);
        observers[name] += 1;
      }
    };
  }
  window.__domReadyAt = 0;
  document.addEventListener('DOMContentLoaded', () => { window.__domReadyAt = performance.now(); }, {once: true});
  window.__uiAnimationMetrics = () => ({pending: pending.size, peak, requests, observers: {...observers}});
})();
"""


def render_welcome(destination: Path) -> None:
    environment = Environment(loader=FileSystemLoader(ROOT / "auditledger/templates"), autoescape=select_autoescape())
    environment.globals.update(url_for=lambda endpoint, path: "/static" + path)
    user = ns({"username": "qa-design", "server_admin": True, "must_change_password": False, "csrf": "qa-design-csrf"})
    run = ns({
        "id": "run-qa", "project_id": "qa-project", "project_name": "QA Mission Control",
        "label": "QA live scan", "status": "running", "created_at": datetime.now(timezone.utc),
    })
    project = ns({"id": "qa-project", "name": "QA Mission Control", "training": False, "role": "administrator"})
    destination.mkdir(parents=True, exist_ok=True)
    destination.joinpath("welcome.html").write_text(environment.get_template("home.html").render({
        "request": ns({"url": {"path": "/welcome"}}), "user": user, "assembly": True,
        "project": None, "projects": [project], "runs": [run], "project_error": "",
        "role_names": {"administrator": "Администратор"}, "labels": {"running": "Выполняется"},
    }), encoding="utf-8")


def move_pointer(cdp: CDP) -> None:
    point = cdp.evaluate("(()=>{const r=document.querySelector('.portal-hero').getBoundingClientRect();return {x:r.x+r.width*.75,y:r.y+r.height*.4};})()")
    cdp.call("Input.dispatchMouseEvent", {"type": "mouseMoved", **point})


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--evidence", type=Path, required=True)
    parser.add_argument("--chrome", type=Path, required=True)
    args = parser.parse_args()
    output = args.output.resolve()
    evidence = args.evidence.resolve()
    render_welcome(output)
    checks = {}
    diagnostics = {}
    console_errors = []

    class Server(ThreadingHTTPServer):
        def handle_error(self, request, client_address):
            if sys.exc_info()[0] is ConnectionResetError:
                return
            super().handle_error(request, client_address)

    class Handler(FixtureHandler):
        def __init__(self, *handler_args, **kwargs):
            super().__init__(*handler_args, directory=str(ROOT.parent), **kwargs)

        def do_GET(self):
            route = self.path.split("?", 1)[0]
            if route == "/welcome.html":
                self.path = "/" + str(output.relative_to(ROOT.parent)).replace(os.sep, "/") + self.path
            elif route.startswith("/static/"):
                self.path = "/AuditLedger/auditledger/static" + self.path[len("/static"):]
            super().do_GET()

    server = Server(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    with tempfile.TemporaryDirectory(prefix="ui-animation-chrome-", dir=ROOT / "evidence", ignore_cleanup_errors=True) as temporary:
        profile = Path(temporary)
        log = output.joinpath("chrome-stderr.log").open("wb")
        process = subprocess.Popen([
            str(args.chrome), "--headless=new", "--remote-debugging-port=0", f"--user-data-dir={profile}",
            "--no-first-run", "--no-default-browser-check", "--use-gl=angle", "--use-angle=swiftshader",
            "--enable-unsafe-swiftshader", "about:blank",
        ], stdout=subprocess.DEVNULL, stderr=log)
        cdp = None
        try:
            port = wait_port(profile)
            targets = []
            for _ in range(100):
                targets = get_json(port, "/json/list")
                if targets:
                    break
                time.sleep(.05)
            target = next(item for item in targets if item["type"] == "page")
            cdp = CDP(target["webSocketDebuggerUrl"])
            for method in ("Page.enable", "Runtime.enable", "Log.enable", "Network.enable"):
                cdp.call(method)
            cdp.call("Emulation.setDeviceMetricsOverride", {"width": 1440, "height": 1000, "deviceScaleFactor": 1, "mobile": False})
            cdp.call("Page.addScriptToEvaluateOnNewDocument", {"source": INSTRUMENTATION})
            base = f"http://127.0.0.1:{server.server_port}"

            cdp.call("Network.setBlockedURLs", {"urls": ["*supernova.wasm"]})
            cdp.call("Page.navigate", {"url": base + "/welcome.html"})
            checks["welcome_connected"] = wait_until(cdp, "document.documentElement.classList.contains('assembling') && document.getElementById('welcome-continue')?.hidden===false")
            diagnostics["welcome_timing"] = cdp.evaluate("({now:performance.now(),domReady:window.__domReadyAt})")
            cdp.evaluate("window.__tabPrevented=null; window.addEventListener('keydown', event => {if(event.key==='Tab') window.__tabPrevented=event.defaultPrevented;})")
            cdp.evaluate("document.getElementById('welcome-continue').focus()")
            cdp.key("Tab", "Tab", 9)
            diagnostics["after_tab"] = cdp.evaluate("({now:performance.now(),domReady:window.__domReadyAt,prevented:window.__tabPrevented,assembling:document.documentElement.classList.contains('assembling'),active:document.activeElement.id,hidden:document.getElementById('welcome-continue').hidden,path:location.pathname})")
            checks["tab_preserves_assembly"] = cdp.evaluate("window.__tabPrevented===false && document.documentElement.classList.contains('assembling')")
            cdp.evaluate("document.getElementById('welcome-continue').focus()")
            diagnostics["before_enter"] = cdp.evaluate("({active:document.activeElement.id,hidden:document.getElementById('welcome-continue').hidden})")
            cdp.key("Enter", "Enter", 13)
            checks["continue_focus_and_url"] = wait_until(cdp, "!document.documentElement.classList.contains('assembling') && document.getElementById('welcome-continue').hidden && document.activeElement.id==='available-projects' && location.pathname==='/'")
            diagnostics["after_enter"] = cdp.evaluate("({assembling:document.documentElement.classList.contains('assembling'),active:document.activeElement.id,hidden:document.getElementById('welcome-continue').hidden,path:location.pathname})")
            checks["single_sentinel_and_star"] = cdp.evaluate("document.querySelectorAll('[data-sentinel]').length===1 && document.querySelectorAll('[data-supernova]').length===1")
            cdp.call("Network.setBlockedURLs", {"urls": []})
            cdp.call("Page.navigate", {"url": base + "/welcome.html"})
            checks["live_scenes"] = wait_until(cdp, "document.querySelector('[data-supernova]')?.dataset.supernovaRunning==='true' && document.documentElement.dataset.motionRunning==='true'", timeout=15)
            observers = cdp.evaluate("window.__uiAnimationMetrics().observers")
            checks["no_duplicate_observers"] = observers == {"ResizeObserver": 1, "IntersectionObserver": 0, "MutationObserver": 1}

            move_pointer(cdp)
            checks["pointer_parallax_active"] = wait_until(cdp, "document.querySelector('.portal-camera').style.getPropertyValue('--camera-x')!==''")
            cdp.click("[data-motion-toggle]")
            checks["global_pause"] = wait_until(cdp, "document.querySelector('[data-supernova]').dataset.supernovaRunning==='false' && document.documentElement.dataset.motionRunning==='false' && document.querySelector('.portal-camera').style.getPropertyValue('--camera-x')==='' && window.__uiAnimationMetrics().pending===0")
            move_pointer(cdp)
            time.sleep(.2)
            checks["paused_pointer_has_no_raf"] = cdp.evaluate("document.querySelector('.portal-camera').style.getPropertyValue('--camera-x')==='' && window.__uiAnimationMetrics().pending===0")
            cdp.click("[data-motion-toggle]")
            wait_until(cdp, "document.querySelector('[data-supernova]').dataset.supernovaRunning==='true' && document.documentElement.dataset.motionRunning==='true'")
            move_pointer(cdp)
            checks["resume_pointer"] = wait_until(cdp, "document.querySelector('.portal-camera').style.getPropertyValue('--camera-x')!==''")
            time.sleep(.4)
            metrics = cdp.evaluate("window.__uiAnimationMetrics()")
            checks["bounded_raf"] = metrics["pending"] <= 3 and metrics["peak"] <= 3
            checks["observer_count_stable"] = metrics["observers"] == observers

            cdp.call("Emulation.setEmulatedMedia", {"features": [{"name": "prefers-reduced-motion", "value": "reduce"}]})
            cdp.call("Page.navigate", {"url": base + "/welcome.html"})
            checks["reduced_welcome"] = wait_until(cdp, "document.getElementById('welcome-continue')?.hidden===true && !document.documentElement.classList.contains('assembling') && document.querySelector('[data-supernova]').dataset.supernovaRunning==='false' && window.__uiAnimationMetrics().pending===0")
            for event in cdp.events:
                if event.get("method") == "Runtime.exceptionThrown":
                    console_errors.append(event["params"]["exceptionDetails"].get("text"))
                if event.get("method") == "Log.entryAdded" and event["params"]["entry"].get("level") == "error":
                    console_errors.append(event["params"]["entry"].get("text"))
            checks["no_console_errors"] = not console_errors
        finally:
            if cdp:
                cdp.close()
            process.terminate()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
            log.close()
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)
    payload = {
        "fixture_only": True,
        "checks": checks,
        "passed": sum(value is True for value in checks.values()),
        "failed": sum(value is not True for value in checks.values()),
        "console_errors": console_errors,
        "diagnostics": diagnostics,
        "scope": "Rendered welcome template and production modules in isolated headless Chrome; no live UI or database.",
    }
    evidence.parent.mkdir(parents=True, exist_ok=True)
    evidence.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({"passed": payload["passed"], "failed": payload["failed"], "checks": checks}, ensure_ascii=False))
    raise SystemExit(1 if payload["failed"] else 0)


if __name__ == "__main__":
    main()
