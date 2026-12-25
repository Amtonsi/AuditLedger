from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import shutil
import subprocess
import sys
import unittest


ROOT = Path(__file__).resolve().parents[1]
QA = ROOT / "scripts" / "acceptance"


def load_inventory_module():
    spec = importlib.util.spec_from_file_location("design_ui_inventory", QA / "design_ui_inventory.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


class DesignUiContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base = (ROOT / "auditledger/templates/base.html").read_text(encoding="utf-8")
        cls.sentinel_path = ROOT / "auditledger/templates/_sentinel.html"
        cls.sentinel = cls.sentinel_path.read_text(encoding="utf-8") if cls.sentinel_path.exists() else ""
        cls.motion_path = ROOT / "auditledger/static/sentinel.js"
        cls.motion = cls.motion_path.read_text(encoding="utf-8") if cls.motion_path.exists() else ""
        cls.supernova_path = ROOT / "auditledger/static/supernova.js"
        cls.supernova = cls.supernova_path.read_text(encoding="utf-8") if cls.supernova_path.exists() else ""
        cls.supernova_markup = (ROOT / "auditledger/templates/_supernova.html").read_text(encoding="utf-8")
        cls.app_css = (ROOT / "auditledger/static/app.css").read_text(encoding="utf-8")
        cls.workspace_css = (ROOT / "auditledger/static/workspace.css").read_text(encoding="utf-8")
        cls.home = (ROOT / "auditledger/templates/home.html").read_text(encoding="utf-8")
        cls.login_template = (ROOT / "auditledger/templates/login.html").read_text(encoding="utf-8")
        cls.workspace_template = (ROOT / "auditledger/templates/workspace.html").read_text(encoding="utf-8")

    def test_control_inventory_covers_every_static_control(self):
        module = load_inventory_module()
        controls = module.collect(ROOT / "auditledger/templates")
        self.assertGreaterEqual(len(list((ROOT / "auditledger/templates").glob("*.html"))), 44)
        self.assertTrue((ROOT / "auditledger/templates/_sentinel.html").is_file())
        self.assertGreaterEqual(len(controls) + sum(control["explicit_submit"] and control["tag"] == "button" for control in controls), 183)
        self.assertTrue(any(control["template"] == "base.html" and control["label"] == "Пауза" for control in controls))
        self.assertEqual(len({control["inventory_id"] for control in controls}), len(controls))
        for control in controls:
            self.assertIn(control["kind"], {"button", "summary", "submit"})
            self.assertGreater(control["line"], 0)
            self.assertTrue(control["template"].endswith(".html"))

    def test_mirror_button_accessible_names_match_the_visible_actions(self):
        from jinja2 import ChainableUndefined, DictLoader, Environment

        template = (ROOT / "auditledger/templates/settings.html").read_text(encoding="utf-8")
        env = Environment(loader=DictLoader({"workspace.html": "{% block workspace %}{% endblock %}"}),
                          autoescape=True, undefined=ChainableUndefined)
        rendered = env.from_string(template).render(
            state={"files": {}, "mirror": {"status": "packages", "directory": "example", "packages": [
                {"kind": "bdu"}, {"kind": "oval", "profile": "fixture"}, {"kind": "software"},
            ]}},
        )
        for action, title in (("Импортировать", "БДУ"), ("Импортировать", "OVAL fixture"),
                              ("Подготовить выпуск", "AuditLedger")):
            with self.subTest(title=title):
                expected = f'aria-label="{action} {title}">{action}</button>'
                self.assertTrue(expected in rendered, expected)

    def test_motion_toggle_is_global_and_accessible(self):
        self.assertIn('data-motion-toggle', self.base)
        self.assertIn('aria-pressed="false"', self.base)
        self.assertIn('aria-label="Приостановить симуляцию сети"', self.base)
        self.assertIn('data-motion-label', self.base)
        self.assertIn("path='/sentinel.js'", self.base)

    def test_supernova_has_wasm_webgl_scene_and_png_only_as_fallback(self):
        for marker in (
            'data-supernova',
            'data-supernova-running',
            'portal-canvas',
            'portal-plasma',
            'portal-photo',
            'supernova.png',
        ):
            self.assertIn(marker, self.supernova_markup)
        for marker in ('createPlasmaRenderer', 'supernova.wasm', 'is-rendered', 'is-live'):
            self.assertIn(marker, self.supernova)
        self.assertIn('renders_live_supernova_without_enabling_authentication', (ROOT / "server/src/web.rs").read_text(encoding="utf-8"))

    def test_missing_wasm_keeps_real_css_fallback_animation(self):
        self.assertIn('dataset.supernovaRunning = "css"', self.supernova)
        self.assertIn('dataset.supernovaState = "css"', self.supernova)

    def test_motion_controller_uses_persistent_pause_and_visibility(self):
        for marker in (
            'auditledger.motion.paused',
            'localStorage.getItem',
            'localStorage.setItem',
            'prefers-reduced-motion: reduce',
            'document.hidden',
            'visibilitychange',
            'cancelAnimationFrame',
            'requestAnimationFrame',
            'scanning',
            'live',
            'idle',
        ):
            self.assertIn(marker, self.motion)
        self.assertIn('match.addEventListener("change"', self.motion)
        self.assertIn('data-supernova', self.motion)
        for marker in ('cancelAnimationFrame', 'document.hidden', 'is-paused', 'is-rendered'):
            self.assertIn(marker, self.supernova)

    def test_mission_control_palette_and_engineering_grid(self):
        css = self.app_css + self.workspace_css
        for marker in ('#151515', '#fef1e8', '#d69900', '--grid-step: 12px', '--hairline: 1px'):
            self.assertIn(marker, css)
        self.assertIn('font-family: Inter', self.app_css)
        self.assertIn('ui-monospace', css)
        for forbidden in ('backdrop-filter', 'fade-up', 'marquee', 'cursor: none', '#bfaaff', '#a0ecfa', '--cyan: var(--cyan)'):
            self.assertNotIn(forbidden, css)

    def test_reduced_motion_disables_all_sentinel_animation(self):
        self.assertIn('@media (prefers-reduced-motion: reduce)', self.app_css)
        self.assertIn('.sentinel-canvas', self.app_css)
        self.assertIn('.portal-canvas', self.app_css)
        self.assertIn('.portal-plasma', self.app_css)
        self.assertIn('animation: none !important', self.app_css)
        self.assertIn('transition: none !important', self.app_css)

    def test_rust_templates_register_sentinel_partial(self):
        templates = (ROOT / "server/src/templates.rs").read_text(encoding="utf-8")
        self.assertIn('"_sentinel.html"', templates)
        self.assertIn('include_str!("../../auditledger/templates/_sentinel.html")', templates)

    def test_canvas_receives_renderer_item_not_dom_element(self):
        self.assertNotIn("render(item.element, state)", self.motion)
        self.assertIn("render(item, state)", self.motion)

    def test_home_renders_registered_sentinel(self):
        self.assertIn('{% include "_sentinel.html" %}', self.home)

    def test_login_and_project_render_registered_sentinel(self):
        self.assertIn('{% include "_sentinel.html" %}', self.login_template)
        self.assertIn('{% include "_sentinel.html" %}', self.workspace_template)

    def test_welcome_template_connects_assembly_and_accessible_continue(self):
        self.assertIn("{% if assembly %}", self.home)
        self.assertIn("path='/welcome.js'", self.home)
        self.assertIn('id="welcome-continue"', self.home)
        self.assertIn('type="button"', self.home)
        self.assertIn('id="available-projects" tabindex="-1"', self.home)

    @unittest.skipUnless(shutil.which("node"), "Node.js is required for UI animation behavior tests")
    def test_ui_animation_behavior(self):
        result = subprocess.run(
            [
                shutil.which("node"),
                "--test",
                str(ROOT / "tests/ui_animation.test.mjs"),
            ],
            cwd=ROOT,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=30,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
