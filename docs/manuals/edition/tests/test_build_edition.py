"""Регрессионные проверки автономного руководства AuditLedger."""

import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from collections import Counter
from pathlib import Path


ROOT = Path(__file__).resolve().parents[4]
MANUALS = ROOT / "docs" / "manuals"


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


BUILD = load_module("manual_build_for_tests", MANUALS / "build.py")
previous_build = sys.modules.get("build")
sys.modules["build"] = BUILD
try:
    EDITION = load_module("manual_edition_for_tests", MANUALS / "edition" / "build_edition.py")
finally:
    if previous_build is None:
        sys.modules.pop("build", None)
    else:
        sys.modules["build"] = previous_build


class IllustratedGuideTests(unittest.TestCase):
    def test_numbered_instructions_continue_after_a_figure(self):
        with tempfile.TemporaryDirectory() as directory_name:
            page = Path(directory_name) / "page.md"
            page.write_text("1. Open\n\n[[figure:snapshot]]\n\n2. Inspect\n3. Export\n\n- Check\n", encoding="utf8")
            rendered = EDITION.Renderer({}).blocks(page)
        self.assertIn("<ol><li>Open</li></ol>", rendered)
        self.assertIn('<ol start="2"><li>Inspect</li><li>Export</li></ol>', rendered)
        self.assertIn("<ul><li>Check</li></ul>", rendered)

    def test_chapter_embeds_actual_captures_for_the_snapshot_walkthrough(self):
        directory = MANUALS / "edition"
        chapters = [directory / name for name in ("04-operations.md", "04-snapshots.md")]
        png = ("endpoint-agents", "snapshot-current", "snapshot-history", "answer-transitions-111")
        required = png + ("snapshot", "program-evidence", "software-coverage", "audit-coverage", "oval", "export")
        for key in required:
            with self.subTest(key=key):
                tag = f"[[figure:{key}]]"
                self.assertEqual(sum(page.read_text(encoding="utf8").count(tag) for page in chapters), 1)
                with tempfile.TemporaryDirectory() as directory_name:
                    page = Path(directory_name) / "page.md"
                    page.write_text(tag, encoding="utf8")
                    rendered = EDITION.Renderer({}).blocks(page)
                ext, mime = ("png", "image/png") if key in png else ("jpg", "image/jpeg")
                image = (directory / "screenshots" / f"{key}.{ext}").read_bytes()
                self.assertIn(EDITION.data_url(image, mime), rendered)
                self.assertIn(EDITION.CAPTURES[key], rendered)


class SourceSelectionTests(unittest.TestCase):
    def test_tracked_production_sources_are_present_once_with_current_bytes(self):
        """Каждый отслеживаемый production-файл читается из рабочей копии ровно один раз."""
        tracked = subprocess.check_output(
            ["git", "ls-files", "-z", "--", *BUILD.SOURCE_ROOTS, *BUILD.ROOT_FILES],
            cwd=ROOT,
        ).decode("utf-8").split("\0")
        expected = {name for name in tracked if name and EDITION.selected(Path(name))}
        actual = list(EDITION.source_files(None))
        counts = Counter(name for name, _ in actual)
        actual_by_name = dict(actual)

        self.assertTrue(expected)
        self.assertEqual(expected - counts.keys(), set())
        self.assertTrue(all(counts[name] == 1 for name in expected))
        for name in expected:
            self.assertEqual(actual_by_name[name], (ROOT / name).read_bytes(), name)

    def test_csharp_is_text_and_binary_resource_is_separate(self):
        """C# попадает в листинг, а бинарный ресурс только в отдельный реестр."""
        with tempfile.TemporaryDirectory() as directory:
            inventory, links, sections = EDITION.source_listing(
                [
                    ("auditledger/WindowsAgentService.cs", "class Служба {}\n".encode()),
                    ("auditledger/static/image.png", b"\x89PNG\r\n\x1a\n\xff\x00"),
                ],
                Path(directory),
            )
            self.assertEqual(inventory[0]["kind"], "text")
            self.assertEqual(inventory[0]["lines"], 1)
            self.assertEqual(inventory[1]["kind"], "binary")
            self.assertNotIn("lines", inventory[1])
            self.assertIn("class Служба {}", "".join(sections))
            self.assertIn("auditledger/WindowsAgentService.cs", links)
            self.assertNotIn("auditledger/static/image.png", links)

    def test_duplicate_source_path_is_rejected(self):
        """Дубликат пути не должен молча попасть в ZIP и манифест дважды."""
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaisesRegex(ValueError, "Дубликат"):
                EDITION.source_listing(
                    [("auditledger/a.py", b"a = 1\n"), ("auditledger/a.py", b"a = 1\n")],
                    Path(directory),
                )

    def test_opaque_blobs_and_build_outputs_are_excluded(self):
        """Неизвестные blob и результаты сборки не входят даже в бинарный реестр."""
        for name in (
            "qa/blob/capture.blob",
            "qa/evidence/large.json",
            "output/payload.bin",
            "linux-agent/target/release/agent",
            "linux-agent/.tooling/cargo/config.json",
        ):
            with self.subTest(path=name):
                self.assertFalse(EDITION.selected(Path(name)))


class SafetyTests(unittest.TestCase):
    def test_real_private_key_is_rejected(self):
        """Настоящий PEM-блок запрещён независимо от имени исходника."""
        pem = (
            "-----BEGIN PRIVATE KEY-----\n"
            + "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo=\n"
            + "-----END PRIVATE KEY-----\n"
        ).encode()
        with self.assertRaisesRegex(ValueError, "секрет"):
            EDITION.safe_source("server/example.rs", pem)

    def test_private_key_parser_marker_is_not_a_secret(self):
        """Строковый маркер в коде разбора PEM не считается самим ключом."""
        source = 'let marker = "-----BEGIN PRIVATE KEY-----";\n'.encode()
        self.assertEqual(EDITION.safe_source("server/src/agent_tls.rs", source), source)

    def test_cloud_and_current_personal_path_are_rejected(self):
        """Путь рабочей машины не должен попасть в опубликованный листинг."""
        personal = str(Path.home() / "Documents" / "private.txt")
        cloud = "One" + "Drive"
        for value in ("C:\\Users\\name\\" + cloud + "\\private.txt", personal):
            with self.subTest(path=value):
                with self.assertRaisesRegex(ValueError, "личный путь"):
                    EDITION.safe_source("docs/example.md", value.encode())
    def test_cloud_product_name_is_not_a_personal_path(self):
        """Название облачного продукта в каталоге не является путём пользователя."""
        source = '"onedrive for windows": "microsoft onedrive"\n'.encode()
        self.assertEqual(EDITION.safe_source("auditledger/windows_audit.py", source), source)


class ContentTests(unittest.TestCase):
    def test_testing_chapter_uses_authoritative_document(self):
        """Раздел испытаний собирается из актуального docs/testing.md без второй копии."""
        self.assertEqual(EDITION.INCLUDES["testing"], ROOT / "docs" / "testing.md")
        chapter = (MANUALS / "edition" / "05-testing.md").read_text(encoding="utf-8")
        self.assertIn("[[include:testing]]", chapter)
        self.assertIn("[[tests]]", chapter)

    def test_project_version_is_final_1_1_1(self):
        """Метаданные выпуска не содержат prerelease-обозначения."""
        import tomllib

        version = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]["version"]
        self.assertEqual(version, "1.1.1")
        installation = (MANUALS / "edition" / "03-installation.md").read_text(encoding="utf-8")
        introduction = (MANUALS / "edition" / "01-introduction.md").read_text(encoding="utf-8")
        self.assertIn(f"AuditLedger-{version}-Windows-x64-Setup.exe", installation)
        self.assertIn(f"AuditLedger {version}", introduction)
        self.assertNotIn(f"candidate {version}", installation)
        self.assertNotIn("AuditLedger 0.1.2", introduction)


if __name__ == "__main__":
    unittest.main()
