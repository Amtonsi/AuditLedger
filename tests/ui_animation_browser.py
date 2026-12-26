from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
from http.server import ThreadingHTTPServer
from io import BytesIO
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time
from urllib.parse import unquote

from jinja2 import Environment, FileSystemLoader, select_autoescape

ROOT = Path(__file__).resolve().parents[1]
QA_DIR = Path(os.environ.get("AUDITLEDGER_QA_DIR") or ROOT.parent / "qa").resolve()
QA_HELPER = QA_DIR / "design_browser_audit.py"
if not QA_HELPER.is_file():
    raise SystemExit("Set AUDITLEDGER_QA_DIR to the directory containing design_browser_audit.py")
sys.path.insert(0, str(QA_DIR))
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


PROJECT = "/projects/qa-project"
INVENTORY = PROJECT + "/network/managed-inventory"
TASKS = PROJECT + "/tasks"


def render_pages(destination: Path) -> dict[str, bytes]:
    environment = Environment(loader=FileSystemLoader(ROOT / "auditledger/templates"), autoescape=select_autoescape())
    environment.globals.update(url_for=lambda endpoint, path: "/static" + path)
    user = ns({"username": "qa-design", "server_admin": True, "must_change_password": False, "csrf": "qa-design-csrf"})
    run = ns({
        "id": "run-qa", "project_id": "qa-project", "project_name": "QA Mission Control",
        "label": "QA live scan", "status": "running", "created_at": datetime(2026, 1, 1, tzinfo=timezone.utc),
    })
    project = ns({"id": "qa-project", "name": "QA Mission Control", "training": False, "role": "administrator"})
    destination.mkdir(parents=True, exist_ok=True)
    row = ns({"id": "qa-report", "hostname": "qa-node", "asset": "192.0.2.10",
              "platform": "windows", "captured_at": run.created_at})
    nodes = [
        ns({"id": f"node-{i}", "x": x, "y": 60, "degree": 1, "new": False, "collector": False,
            "address": f"192.0.2.{i}", "role": "server"})
        for i, x in ((1, 168), (2, 392))
    ]
    edge = ns({"a": "node-1", "b": "node-2", "path": "M186 60H374", "observations": []})
    group = ns({"nodes": nodes, "edges": [edge], "width": 560, "height": 150, "zones": []})
    graph = ns({"nodes": nodes, "edges": [edge], "groups": [group]})
    pages = {}
    for path, template in (("/welcome.html", "home"), ("/", "home"), (PROJECT, "project"), (INVENTORY, "managed_inventory")):
        welcome = path == "/welcome.html"
        data = environment.get_template(template + ".html").render(
            request=ns({"url": {"path": "/welcome" if welcome else path}}), user=user, assembly=welcome,
            project=None if template == "home" else project, projects=[project], runs=[run], project_error="",
            role=project.role, role_names={"administrator": "Администратор"}, labels={"running": "Выполняется"},
            graph=graph, source_labels={}, device_labels={"server": "Сервер"},
            counters=ns({"active": 1, "deadlines": 0, "imported": 0}),
            assets=[], sources=[], rows=[row], selected=None, snapshot_sort="recent",
        ).encode("utf-8")
        destination.joinpath("welcome.html" if welcome else template + ".html").write_bytes(data)
        pages[path] = data
    pages[TASKS] = environment.get_template("tasks.html").render(
        request=ns({"url": {"path": TASKS}}), user=user, project=project, role=project.role,
        can_manage=True, tasks=[], draft={}, inventory_options={}, inventory_groups={}, audit_accounts={}, modes={},
        operation_labels={"running": "Выполняется", "completed": "Завершено"},
        runs=[dict(id="long", name="П" * 120, status="running", created_at=run.created_at),
              dict(id="empty", name="Снимки офиса", status="completed", empty_collection=True,
                   created_at=run.created_at, finished_at=run.created_at)],
    ).encode("utf-8")
    # Keep enough content after the last section to exercise anchor positioning
    # without the document's bottom edge limiting how far Chrome can scroll.
    report = dict(os="Windows", warnings=["windows_oval_incomplete"], audit={"sections": {"hardware": {}}},
                  software_coverage={"registry": {"status": "complete", "records": 16}},
                  software=[dict(name=f"Program {i}", kind="application", evidence=[]) for i in range(16)])
    pages["/snapshot.html"] = environment.get_template("managed_inventory.html").render(
        request=ns({"url": {"path": INVENTORY}}), user=user, project=project, role=project.role,
        selected=dict(vars(row), address=row.asset, report=report), rows=[row], snapshot_sort="recent",
        managed_native_exports=False, report_encryption_required=lambda: False,
        audit_coverage_rows=[dict(label="Оборудование", observations=["WMI"], status="Собрано")],
        software_groups={"application": "Программы"}, software_sources={"registry": "Общесистемный реестр"},
        software_coverage_labels={"complete": "Собрано"},
    ).encode("utf-8")
    pages["/login.html"] = environment.get_template("login.html").render(
        request=ns({"url": {"path": "/"}}), user=None, message="",
    ).encode("utf-8")
    return pages


def move_pointer(cdp: CDP) -> None:
    point = cdp.evaluate("(()=>{const r=document.querySelector('.portal-hero').getBoundingClientRect();return {x:r.x+r.width*.75,y:r.y+r.height*.4};})()")
    cdp.call("Input.dispatchMouseEvent", {"type": "mouseMoved", **point})


def fixture_routes(output: Path) -> dict[str, bytes]:
    # Freeze the bytes for this run. No request path is ever used to open a file.
    static = (ROOT / "auditledger/static").resolve(strict=True)
    if not static.is_relative_to(ROOT):
        raise ValueError("Static directory points outside the project")
    routes = {}
    for path in static.rglob("*"):
        if path.is_file() and path.resolve().is_relative_to(static):
            routes["/static/" + path.relative_to(static).as_posix()] = path.read_bytes()
    routes.update(render_pages(output))
    return routes


def fixture_handler(routes: dict[str, bytes], served: set[str]) -> type[FixtureHandler]:
    signed_out = threading.Event()

    class Handler(FixtureHandler):
        protocol_version = "HTTP/1.1"

        def do_POST(self):
            # The real sign-out flow returns 303 to the same "/" as the authenticated workspace.
            expected = b"csrf=qa-design-csrf"
            if (self.path != "/logout" or self.headers.get("Content-Length") != str(len(expected))
                    or self.rfile.read(len(expected)) != expected):
                self.send_error(400)
                return
            signed_out.set()
            self.send_response(303)
            self.send_header("Location", "/")
            self.send_header("Content-Length", "0")
            self.end_headers()

        def send_head(self):
            # SimpleHTTPRequestHandler uses this for both GET and HEAD.
            route = unquote(self.path.partition("?")[0])
            if route == "/" and (signed_out.is_set() or self.path == "/?session=expired"):
                route = "/login.html"
                signed_out.clear()
            content = routes.get(route)
            if content is None:
                self.send_error(404)
                return None
            self.send_response(200)
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Type", self.guess_type(route) if route.startswith("/static/") else "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(content)))
            self.end_headers()
            if self.command == "GET":
                served.add(route)
            return BytesIO(content)

    return Handler


TRANSITIONS = r"""
window.__reveal = {ready:false, finished:false, parts:[]};
addEventListener("pageswap", e => sessionStorage.setItem("qaSwap", JSON.stringify({
  path: location.pathname, offered: !!e.viewTransition
})));
addEventListener("pagereveal", ({viewTransition: vt}) => {
  const probe = window.__reveal;
  probe.previous = JSON.parse(sessionStorage.getItem("qaSwap"));
  if (!vt) { probe.finished=true; return; }
  vt.ready.then(() => {
    probe.ready=true;
    // A root snapshot includes the scrollbar. Only named surfaces should move.
    probe.overflow = Math.max(0, document.documentElement.scrollWidth-document.documentElement.clientWidth);
    probe.root = getComputedStyle(document.documentElement).viewTransitionName;
    probe.parts=document.getAnimations().filter(a => a.effect?.pseudoElement && a.effect.getComputedTiming().duration > 0)
      .map(a => a.effect.pseudoElement).filter(p => p.includes("project-content"));
  }, e => { probe.skipped=e.name; });
  vt.finished.then(() => { probe.finished=true; });
});
"""

PLATES = r"""
(() => {
  const plate=document.querySelector('.instrument'), style=getComputedStyle(plate);
  const layers=[...plate.children], boxes=layers.map(n => n.getBoundingClientRect());
  return {preserved:style.transformStyle==='preserve-3d', pose:style.transform,
    z:layers.map(n => new DOMMatrix(getComputedStyle(n).transform).m43),
    y:boxes.map(b => Math.round(b.y + b.height/2)), width:plate.offsetWidth,
    sweep:getComputedStyle(plate.querySelector('.instrument-sweep')).transform};
})()
"""


def page_ready(cdp: CDP, path: str, condition: str) -> bool:
    # CDP may answer from the departing document just as its context disappears.
    deadline = time.monotonic() + 10
    expression = f"location.pathname==='{path}' && document.readyState==='complete' && {condition}"
    while time.monotonic() < deadline:
        try:
            if cdp.evaluate(expression):
                return True
        except RuntimeError as error:
            if not any(text in str(error) for text in ("Cannot find context", "Execution context was destroyed")):
                raise
        time.sleep(.05)
    return False


def scriptless_state(cdp: CDP) -> dict:
    return cdp.evaluate("""({
        scriptingOff: matchMedia('(scripting: none)').matches,
        contentName: getComputedStyle(document.querySelector('main')).viewTransitionName,
        toggleHidden: document.querySelector('[data-motion-toggle]').getClientRects().length === 0,
        animations: ['.instrument-sweep', '.portal-plasma'].map(s => getComputedStyle(document.querySelector(s)).animationName)
    })""")


def check_compact_layout(cdp: CDP, mode: str, checks: dict) -> None:
    width = 390 if mode == "normal" else 320
    metrics = {"width": width, "height": 844, "deviceScaleFactor": 1, "mobile": False}
    cdp.call("Emulation.setDeviceMetricsOverride", metrics)
    try:
        visible = "s => document.querySelector(s)?.getClientRects().length > 0"
        compact = cdp.evaluate(f"""(() => {{
          const shown = {visible};
          return {{
            query: shown('#snapshot-query'), more: shown('#snapshot-filter-toggle'),
            subnet: shown('#snapshot-subnet'), order: shown('#snapshot-sort'),
            rowBottom: document.querySelector('#saved-snapshots tbody tr')?.getBoundingClientRect().bottom,
            wide: document.documentElement.scrollWidth > document.documentElement.clientWidth
          }};
        }})()""")
        base = compact["query"] and not compact["wide"]
        if mode == "no_js":
            checks["scriptless_mobile_filters"] = base and not compact["more"] and compact["subnet"] and compact["order"]
        else:
            checks["mobile_first_row_visible"] = (
                base and compact["more"] and not compact["subnet"] and not compact["order"]
                and 0 < compact["rowBottom"] <= metrics["height"]
            )
            cdp.evaluate("document.querySelector('#snapshot-filter-toggle').focus()")
            cdp.key("Enter", "Enter", 13)
            cdp.key("Tab", "Tab", 9)
            checks["mobile_filter_keyboard"] = cdp.evaluate("""(
                document.activeElement.id === 'snapshot-subnet' &&
                document.querySelector('#snapshot-filter-toggle').getAttribute('aria-expanded') === 'true' &&
                document.querySelector('#snapshot-sort').getClientRects().length > 0
            )""")
            cdp.click("#snapshot-filter-toggle")
            checks["mobile_filter_collapse"] = cdp.evaluate("!document.querySelector('#snapshot-options input').getClientRects().length")
    finally:
        cdp.call("Emulation.setDeviceMetricsOverride", dict(metrics, width=1440, height=1000))
    checks[mode + "_desktop_filters"] = cdp.evaluate("""(
        !document.querySelector('#snapshot-filter-toggle').getClientRects().length &&
        document.querySelector('#snapshot-subnet').getClientRects().length > 0 &&
        document.querySelector('#snapshot-sort').getClientRects().length > 0
    )""")


def check_task_history(cdp: CDP, base: str, checks: dict) -> None:
    cdp.call("Page.navigate", {"url": base + TASKS})
    if not page_ready(cdp, TASKS, "document.fonts.status === 'loaded' && !!document.querySelector('#task-history')"):
        checks["task_history_ready"] = False
        return
    metrics = {"width": 1440, "height": 1000, "deviceScaleFactor": 1, "mobile": False}
    try:
        for width in (320, 768, 1344):
            cdp.call("Emulation.setDeviceMetricsOverride", dict(metrics, width=width))
            checks[f"task_history_readable_{width}"] = cdp.evaluate("""(() => {
                const box = document.querySelector('.operations-history .scroll');
                const badges = [...box.querySelectorAll('td .status')];
                const rect = box.getBoundingClientRect();
                return document.documentElement.scrollWidth <= document.documentElement.clientWidth &&
                    badges.map(b => b.textContent.trim()).join('|') === 'Выполняется|Снимки не получены' &&
                    badges.every(b => {
                        const range = document.createRange();
                        range.selectNodeContents(b);
                        return range.getClientRects().length === 1;
                    }) && [...box.querySelectorAll('th')].every(th => {
                        box.scrollLeft += th.getBoundingClientRect().left - rect.left;
                        const cell = th.getBoundingClientRect();
                        return cell.left >= rect.left - 1 && cell.right <= rect.right + 1;
                    });
            })()""")
    finally:
        cdp.call("Emulation.setDeviceMetricsOverride", metrics)


def check_snapshot_links(cdp: CDP, base: str, checks: dict, diagnostics: dict) -> None:
    metrics = {"width": 1440, "height": 1000, "deviceScaleFactor": 1, "mobile": False}
    probes = diagnostics["snapshot_navigation"] = {}
    try:
        for width in (320, 1440):
            cdp.call("Emulation.setDeviceMetricsOverride", dict(metrics, width=width))
            # A fresh document starts with the audit disclosure closed at both widths.
            cdp.call("Page.navigate", {"url": base + f"/snapshot.html?width={width}"})
            ready = f"location.search === '?width={width}' && document.fonts.status === 'loaded' && !!document.querySelector('.snapshot-card')"
            if not page_ready(cdp, "/snapshot.html", ready):
                checks[f"snapshot_ready_{width}"] = False
                continue
            gaps = []
            sections = ("oval-heading", "coverage", "sources", "programs")
            for section in sections:
                key = f"snapshot_{section.replace('-', '_')}_{width}"
                anchor = "#snapshot-" + section
                cdp.click(f'.snapshot-sections a[href="{anchor}"]')
                if not wait_until(cdp, f"location.hash === '{anchor}' && document.querySelector(':target')?.getClientRects().length > 0"):
                    checks[key] = False
                    continue
                probe = probes[key] = cdp.evaluate("""(() => {
                    const target = document.querySelector(':target');
                    const heading = target.closest('details')?.querySelector('summary') || target;
                    const header = document.querySelector('.site').getBoundingClientRect();
                    const box = heading.getBoundingClientRect();
                    return {gap:box.top-header.bottom, bottom:box.bottom, height:innerHeight,
                            target:target.getBoundingClientRect().top};
                })()""")
                checks[key] = probe["gap"] >= 0 and max(probe["bottom"], probe["target"]) < probe["height"]
                gaps.append(probe["gap"])
            checks[f"snapshot_headings_aligned_{width}"] = len(gaps) == len(sections) and max(gaps) - min(gaps) <= 1
    finally:
        cdp.call("Emulation.setDeviceMetricsOverride", metrics)


def check_sign_out(cdp: CDP, base: str, checks: dict, diagnostics: dict, phases: dict) -> None:
    for reason in ("logout", "session_expired"):
        phases[len(cdp.events)] = reason
        if reason == "logout":
            cdp.click('form[action="/logout"] button')
        else:
            cdp.call("Page.navigate", {"url": base + PROJECT})
            if not page_ready(cdp, PROJECT, "window.__reveal?.finished"):
                checks[reason] = False
                return
            cdp.evaluate("location.replace('/?session=expired')")
        login = "window.__reveal?.finished && !!document.querySelector('#login-title')"
        checks[reason] = page_ready(cdp, "/", login)
        if checks[reason]:
            probe = cdp.evaluate("window.__reveal")
            diagnostics["navigation"][reason] = probe
            origin = INVENTORY if reason == "logout" else PROJECT
            checks[reason] = (not probe["ready"] and not probe["parts"]
                              and (probe.get("previous") or {}).get("path") == origin)


def check_workspace(cdp: CDP, base: str, checks: dict, diagnostics: dict, phases: dict) -> None:
    # Browser animation events also cover the interval before a page is ready
    # and remain observable with page scripts disabled.
    cdp.call("Animation.enable")
    cdp.call("Page.addScriptToEvaluateOnNewDocument", {"source": TRANSITIONS})
    probes = diagnostics["navigation"] = {}
    animations = diagnostics["transition_animations"] = {}
    for mode in ("normal", "paused", "reduced", "no_js"):
        media = "reduce" if mode == "reduced" else "no-preference"
        cdp.call("Emulation.setEmulatedMedia", {"features": [{"name": "prefers-reduced-motion", "value": media}]})
        if mode == "no_js":
            cdp.call("Emulation.setScriptExecutionDisabled", {"value": True})
            scriptless_start = len(cdp.events)
        phases[len(cdp.events)] = mode + "_home"
        cdp.call("Page.navigate", {"url": base + "/"})
        settled = ("!document.documentElement.hasAttribute('data-motion') && !document.activeViewTransition"
                   " && !document.getAnimations().some(a=>a.effect?.pseudoElement?.includes('view-transition'))"
                   if mode == "no_js" else "window.__reveal?.finished")
        if not page_ready(cdp, "/", settled + " && !!document.querySelector('.workspace-project-link')"):
            checks[mode + "_home"] = False
            continue
        if mode == "paused":
            cdp.click("[data-motion-toggle]")
        if mode == "no_js":
            probes["no_js_home"] = scriptless_state(cdp)
        else:
            cdp.call("Input.dispatchMouseEvent", {"type": "mouseMoved", "x": 1, "y": 1})
            time.sleep(.55)
            before = cdp.evaluate(PLATES)
            move_pointer(cdp)
            time.sleep(.6)
            after = cdp.evaluate(PLATES)
            probes[mode + "_plates"] = [before, after]
            if mode == "normal":
                lower, middle, upper = before["z"]
                checks["separated_3d_layers"] = (
                    before["preserved"] and before["width"] > 0
                    and min(middle - lower, upper - middle) > before["width"] * .05
                    and len(set(before["y"])) == 3
                )
                checks["active_plate_motion"] = before["sweep"] != after["sweep"] and before["z"] != after["z"]
            else:
                checks[mode + "_plates_still"] = before == after
        previous = "/"
        for name, path, link in (("project", PROJECT, ".workspace-project-link"),
                                 ("inventory", INVENTORY, '.workspace-rail-desktop a[href$="/managed-inventory"]')):
            key = mode + "_" + name
            start = len(cdp.events)
            phases[start] = key
            cdp.click(link)
            ready = settled + " && document.querySelector('.workspace-rail-desktop a[aria-current]')?.pathname===location.pathname"
            checks[key] = page_ready(cdp, path, ready)
            if not checks[key]:
                break
            animations[key] = sorted({
                animation for event in cdp.events[start:] if event["method"] == "Animation.animationStarted"
                if (animation := event["params"]["animation"]["name"]).startswith("-ua-view-transition-")
                or animation in ("show-project", "leave-project")
            })
            if mode == "no_js":
                probes[key] = scriptless_state(cdp)
            else:
                probe = probes[key] = cdp.evaluate("({...window.__reveal, motion:document.documentElement.dataset.motion})")
                source = probe.get("previous") or {}
                if mode == "normal":
                    expected = {"::view-transition-new(project-content)", "::view-transition-old(project-content)"}
                    correct = source.get("offered") and probe["ready"] and expected.issubset(probe["parts"])
                    checks[key + "_viewport"] = probe.get("overflow") == 0 and probe.get("root") == "none"
                else:
                    correct = probe["motion"] == "still" and not probe["ready"] and not probe["parts"]
                checks[key] = source.get("path") == previous and bool(correct)
            if mode in ("normal", "no_js") and path == INVENTORY:
                check_compact_layout(cdp, mode, checks)
            previous = path
        if mode == "normal" and checks.get("normal_inventory"):
            check_sign_out(cdp, base, checks, diagnostics, phases)
        if mode == "paused":
            cdp.click("[data-motion-toggle]")
    checks["no_js_without_transitions"] = all(
        animations.get("normal_" + page) and animations.get("no_js_" + page) == []
        for page in ("project", "inventory")
    ) and all(probes.get(key, {}).get("contentName") == "none" for key in ("no_js_home", "no_js_project", "no_js_inventory"))
    diagnostics["scriptless_motion"] = [
        event["params"]["animation"]["name"] for event in cdp.events[scriptless_start:]
        if event["method"] == "Animation.animationStarted"
        and event["params"]["animation"]["name"] in ("instrument-read", "supernova-spin")
    ]
    checks["no_js_static_controls_and_layers"] = not diagnostics["scriptless_motion"] and all(
        state.get("scriptingOff") and state.get("toggleHidden") and state.get("animations") == ["none", "none"]
        for state in (probes.get(key, {}) for key in ("no_js_home", "no_js_project", "no_js_inventory"))
    )


def console_diagnostics(events: list, phases: dict, base: str, routes: dict) -> list[dict]:
    # Attribute late exceptions to the document which created the context.
    # Only fixture paths are retained, without query strings or external URLs.
    errors, contexts = [], {}
    phase, document = "startup", "about:blank"
    for index, event in enumerate(events):
        phase = phases.get(index, phase)
        method, params = event.get("method"), event.get("params", {})
        if method == "Page.frameNavigated" and "parentId" not in params["frame"]:
            path = params["frame"]["url"].removeprefix(base).partition("?")[0].partition("#")[0]
            document = path if path in routes else "other"
        elif method == "Runtime.executionContextCreated":
            contexts[params["context"]["id"]] = (phase, document)
        elif method == "Runtime.exceptionThrown":
            error = params["exceptionDetails"]
            origin, path = contexts.get(error.get("executionContextId"), (phase, document))
            message = error.get("exception", {}).get("description") or error.get("text", "Unknown exception")
            errors.append({"phase": origin, "path": path, "message": message.partition("\n")[0]})
        elif method == "Log.entryAdded" and params["entry"].get("level") == "error":
            errors.append({"phase": phase, "path": document, "message": params["entry"].get("text")})
    return errors


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--evidence", type=Path, required=True)
    parser.add_argument("--chrome", type=Path, required=True)
    args = parser.parse_args()
    output = args.output.resolve()
    evidence = args.evidence.resolve()
    routes = fixture_routes(output)
    served = set()
    source_sha256 = {
        "tests/ui_animation_browser.py": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        "design_browser_audit.py": hashlib.sha256(QA_HELPER.read_bytes()).hexdigest(),
    }
    checks = {}
    diagnostics = {}
    phases = {}

    class Server(ThreadingHTTPServer):
        request_queue_size = 64

        def handle_error(self, request, client_address):
            if sys.exc_info()[0] is ConnectionResetError:
                return
            super().handle_error(request, client_address)

    server = Server(("127.0.0.1", 0), fixture_handler(routes, served))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    with tempfile.TemporaryDirectory(prefix="ui-animation-chrome-", ignore_cleanup_errors=True) as temporary:
        profile = Path(temporary)
        log = output.joinpath("chrome-stderr.log").open("wb")
        process = subprocess.Popen([
            str(args.chrome), "--headless=new", "--remote-debugging-port=0", f"--user-data-dir={profile}",
            "--disable-background-networking", "--disable-component-update", "--disable-sync",
            "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1",
            "--proxy-server=http://127.0.0.1:1", "--proxy-bypass-list=127.0.0.1",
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
            # CDP considers the first matching pattern. Keep the fixture origin
            # available for both scenarios, and never fetch third-party resources.
            local_only = [
                {"urlPattern": base + "/*", "block": False},
                {"urlPattern": "*://*:*/*", "block": True},
            ]

            cdp.call("Network.setBlockedURLs", {
                "urlPatterns": [{"urlPattern": base + "/static/supernova.wasm", "block": True}, *local_only],
                "urls": ["*supernova.wasm"],
            })
            phases[len(cdp.events)] = "welcome_fallback"
            cdp.call("Page.navigate", {"url": base + "/welcome.html"})
            checks["welcome_connected"] = wait_until(cdp, "document.documentElement?.classList.contains('assembling') && document.getElementById('welcome-continue')?.hidden===false")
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
            cdp.call("Network.setBlockedURLs", {"urlPatterns": local_only, "urls": []})
            phases[len(cdp.events)] = "welcome_live"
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
            phases[len(cdp.events)] = "welcome_reduced"
            cdp.call("Page.navigate", {"url": base + "/welcome.html"})
            checks["reduced_welcome"] = wait_until(cdp, "document.getElementById('welcome-continue')?.hidden===true && !document.documentElement.classList.contains('assembling') && document.querySelector('[data-supernova]').dataset.supernovaRunning==='false' && window.__uiAnimationMetrics().pending===0")
            phases[len(cdp.events)] = "task_history"
            check_task_history(cdp, base, checks)
            phases[len(cdp.events)] = "snapshot_navigation"
            check_snapshot_links(cdp, base, checks, diagnostics)
            check_workspace(cdp, base, checks, diagnostics, phases)
            outside_fixture = {
                event["params"]["requestId"] for event in cdp.events
                if event.get("method") == "Network.requestWillBeSent"
                and not event["params"]["request"]["url"].startswith(base + "/")
            }
            diagnostics["blocked_non_fixture_requests"] = sum(
                1 for event in cdp.events if event.get("method") == "Network.loadingFailed"
                and event["params"].get("blockedReason") == "inspector"
                and event["params"]["requestId"] in outside_fixture
            )
            diagnostics["console"] = console_diagnostics(cdp.events, phases, base, routes)
            console_errors = [e["message"] for e in diagnostics["console"]]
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
        "source_sha256": source_sha256,
        "served_sha256": {route: hashlib.sha256(routes[route]).hexdigest() for route in sorted(served)},
        "checks": checks,
        "passed": sum(value is True for value in checks.values()),
        "failed": sum(value is not True for value in checks.values()),
        "console_errors": console_errors,
        "diagnostics": diagnostics,
        "scope": "Synthetic welcome, home, project, task history and inventory pages in isolated headless Chrome; no live UI or database.",
    }
    evidence.parent.mkdir(parents=True, exist_ok=True)
    evidence.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({"passed": payload["passed"], "failed": payload["failed"], "checks": checks}, ensure_ascii=False))
    raise SystemExit(1 if payload["failed"] else 0)


if __name__ == "__main__":
    main()
