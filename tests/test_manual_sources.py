"""Проверка включения нативных компонентов в листинг руководства."""

import hashlib
import importlib.util
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
MANUALS = ROOT / "docs" / "manuals"


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


BUILD = load_module("audit_manual_build", MANUALS / "build.py")
previous_build = sys.modules.get("build")
sys.modules["build"] = BUILD
try:
    EDITION = load_module("audit_manual_build_edition", MANUALS / "edition" / "build_edition.py")
finally:
    if previous_build is None:
        sys.modules.pop("build", None)
    else:
        sys.modules["build"] = previous_build


class ManualNavigationTests(unittest.TestCase):
    def test_chapters_keep_https_markdown_urls_and_resolve_offline_sections(self):
        import re

        source_links = {p.relative_to(ROOT).as_posix(): "#local-source"
                        for p in (ROOT / "docs").rglob("*.md")}
        external = "https://example.org/repository/page.md#example"
        self.assertIn(f'href="{external}"', BUILD.inline_markup(f"[reference]({external})", {}))
        menu, chapters = BUILD.build_chapters(source_links)
        ids = set(re.findall(r'id="([^"]+)"', chapters)) | {"listings", "license", "local-source"}
        anchors = set(re.findall(r'href="#([^"]+)"', menu + chapters))
        self.assertTrue(anchors)
        self.assertEqual(set(), anchors - ids)

    def test_markdown_chapter_links_also_work_in_the_offline_guide(self):
        """GitHub links use real headings, compiled chapters use their own local IDs."""
        import re

        headings = (MANUALS / "hardening.md").read_text(encoding="utf-8").splitlines()
        expected = {
            "hardening.md#" + line[3:].lower().replace(".", "").replace(" ", "-"):
            "#hardening-" + line[3:].split(".", 1)[0]
            for line in headings if line.startswith("## ")
        }
        expected["../../LICENSE"] = "#license"
        expected["index.md#исходники-руководства"] = "#listings"
        self.assertIn("## Исходники руководства", (MANUALS / "index.md").read_text(encoding="utf-8"))
        seen = []
        for name in ("administrator.md", "developer.md", "hardening.md"):
            body = (MANUALS / name).read_text(encoding="utf-8")
            for url in re.findall(r"\]\(([^)]+)\)", body):
                with self.subTest(file=name, url=url):
                    self.assertFalse(url.startswith(("#hardening-", "#listings", "#license")))
                    if url.startswith("hardening.md#") or url in expected:
                        self.assertIn(url, expected)
                        rendered = BUILD.inline_markup(f"[help]({url})", {})
                        self.assertIn(f'href="{expected[url]}"', rendered)
                        seen.append(expected[url])
        self.assertTrue({"#license", "#listings", "#hardening-2", "#hardening-4",
                         "#hardening-5", "#hardening-8", "#hardening-9"}.issubset(seen))


class ManualSourceSelectionTests(unittest.TestCase):
    def test_native_sources_reach_selection_and_source_index(self):
        """Оба селектора и реестр включают нативные исходники, но исключают target."""
        representatives = (
            "server/src/main.rs",
            "windows-agent/src/lib.rs",
            "linux-agent/src/main.rs",
        )
        selected_paths = {
            path.relative_to(ROOT).as_posix()
            for path in BUILD.source_paths()
        }

        for name in representatives:
            with self.subTest(source=name):
                self.assertTrue((ROOT / name).is_file())
                self.assertIn(name, selected_paths)
                self.assertTrue(EDITION.selected(Path(name)))

        for component in ("server", "windows-agent", "linux-agent"):
            with self.subTest(excluded=component):
                self.assertFalse(any(
                    name.startswith(f"{component}/target/")
                    for name in selected_paths
                ))
                self.assertFalse(EDITION.selected(
                    Path(component) / "target" / "release" / "agent"
                ))

        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            source = (
                (name, (ROOT / name).read_bytes())
                for name in representatives
            )
            inventory, _, _ = EDITION.source_listing(source, output)
            index = json.loads((output / "source-index.json").read_text(encoding="utf-8"))
            self.assertEqual(index, inventory)
            self.assertEqual(
                [item["path"] for item in index],
                list(representatives),
            )

    def test_new_component_and_nested_tests_are_discovered_automatically(self):
        """Новый компонент и его тесты не требуют правки ручного списка корней."""
        with tempfile.TemporaryDirectory(dir=ROOT) as directory:
            component = Path(directory)
            production = component / "src" / "new_module.py"
            test = component / "tests" / "test_new_module.py"
            production.parent.mkdir()
            test.parent.mkdir()
            production.write_text("# Новый production-модуль.\n", encoding="utf-8")
            test.write_text("# Проверка нового production-модуля.\n", encoding="utf-8")
            expected = {
                production.relative_to(ROOT).as_posix(),
                test.relative_to(ROOT).as_posix(),
            }

            actual = {name for name, _ in EDITION.source_files(None)}

            self.assertEqual(expected - actual, set())

    def test_private_profiles_and_captured_sessions_are_excluded(self):
        """Enrollment-файлы, owner.json и сохранённые сессии не попадают в снимок."""
        names = (
            "server/owner.json",
            "qa/enrollment/agent.json",
            "qa/enrollment/enrollment.json",
            "qa/credentials.json",
            "qa/cookies.json",
            "qa/csrf-token.json",
            "qa/.ENV",
        )
        for name in names:
            with self.subTest(path=name):
                self.assertFalse(EDITION.selected(Path(name)))

    def test_local_databases_and_sidecars_are_not_sources(self):
        for base in ("rtk/history.db", "qa/state.SQLITE", "cache/index.sqlite3"):
            for ending in ("", "-wal", "-shm", "-journal"):
                path = Path(base + ending)
                with self.subTest(name=path):
                    self.assertFalse(BUILD.source_selected(path))
                    self.assertFalse(EDITION.selected(path))
        for name in ("server/src/db.rs", "migrations/001.sql", "rtk/history.db.md"):
            with self.subTest(name=name):
                self.assertTrue(EDITION.selected(Path(name)))

    def test_literal_credentials_and_live_session_tokens_are_rejected(self):
        """Литеральные пароли, enrollment token, cookie и CSRF запрещены в листинге."""
        samples = (
            b'password = "real-' b'production-password-123456"\n',
            b'{"username": "qa", "password": "real-' b'production-password-123456"}\n',
            b'{"enrollment_token": "12345678' b'90abcdef1234567890abcdef"}\n',
            b'Set-Cookie: session=1234567890abcdef' b'1234567890abcdef; HttpOnly\n',
            b'{"csrf_token": "12345678' b'90abcdef1234567890abcdef"}\n',
        )
        for sample in samples:
            with self.subTest(sample=sample.split(b"=", 1)[0]):
                with self.assertRaisesRegex(ValueError, "секрет"):
                    EDITION.safe_source("qa/sanitized-input.json", sample)


def archive_path(relative):
    return EDITION.QA_EVIDENCE / Path(relative).relative_to("qa/evidence")


# The original reports are kept outside the repository. An explicitly configured
# archive must be complete even when the configured directory does not exist.
requires_archive = unittest.skipUnless(
    "AUDITLEDGER_QA_DIR" in os.environ or EDITION.QA_EVIDENCE.is_dir(),
    "Set AUDITLEDGER_QA_DIR to verify the private 1.0.0 acceptance archive",
)


class FinalQaPlaceholderTests(unittest.TestCase):
    EVIDENCE = {
        "A1": (
            "qa/evidence/a1-same-facts-20261224/final-verification.json",
            "64653b5db1336d898a6214f44b03cf0e5768d6e30f80634ba146f03495a1ab97",
        ),
        "WIN-SAME-STATE": (
            "qa/evidence/production-final-20261224/windows10-collection-final-status.json",
            "3da5a2eeb357acc2eb71c36ce08022941da47895391473115b03f2919b4941f2",
        ),
        "PARALLEL-SCHEDULER": (
            "qa/evidence/parallel-claim/live-two-running.json",
            "12d7e503d20d42af072b06142de5db5b26d88b56623d1b84c36b1679b096b73a",
        ),
        "WINRM": (
            "qa/evidence/winrm-production-remediation-20261224/summary.json",
            "00187e6735198561912f72c3e4a373e61a37a81d6ef1524adc6d91fd19ba93d6",
        ),
        "XP-LIMITATIONS": (
            "qa/evidence/windowsxp-import-verification-a797eee5.json",
            "6076cb9be670809e36e30930d26811eb1aca056177beb6b9196730014375feb8",
        ),
        "LINUX": (
            "qa/evidence/linux-agent-1.0.0-soak-recovery-summary.json",
            "af6d222123247d2066f096c81ca9b74d278633b89f968ec26fffffd05af8df35",
        ),
        "LINUX-DOWNGRADE": (
            "qa/evidence/linux-agent-1.0.0-soak-recovery-summary.json",
            "af6d222123247d2066f096c81ca9b74d278633b89f968ec26fffffd05af8df35",
        ),
        "UI-EVERY-CONTROL": (
            "qa/evidence/live-safe-ui-efdd5d89-20261224/evidence.json",
            "8e7dbcb23cca76bb6a3903270411a8a4c97bee18fca479c6fa0c83b03f4bc5e4",
        ),
        "MEMORY-SOAK": (
            "qa/evidence/memory-final-20261224/summary.json",
            "d671159f8b3d39399b958d52d7a57e422fe0945afaff1603089238461a358ced",
        ),
        "CLEAN-INSTALL": (
            "qa/evidence/clean-install-final-20261224/summary.json",
            "fcec5c4c8113835b1c98dd0848601f17db5a1cd5b4e98a02fe38f797f2d54403",
        ),
    }
    STATUSES = {
        "A1": "PASS",
        "WIN-SAME-STATE": "BLOCKED",
        "PARALLEL-SCHEDULER": "PASS",
        "WINRM": "PASS",
        "XP-LIMITATIONS": "PASS",
        "LINUX": "PASS",
        "LINUX-DOWNGRADE": "BLOCKED",
        "UI-EVERY-CONTROL": "BLOCKED",
        "MEMORY-SOAK": "PASS",
        "CLEAN-INSTALL": "BLOCKED",
    }
    RELATED_EVIDENCE = {
        "WIN-SAME-STATE": [
            (
                "qa/evidence/production-final-20261224/windows7-collection-final-status.json",
                "15e12036f535d365f1d159188670e77b104b62b07f5029da8f80f75666789e27",
            ),
        ],
    }

    def test_public_qa_evidence_matches_the_release_registry(self):
        directory = ROOT / "docs" / "qa-evidence"
        checksums = dict(
            (name, digest) for digest, name in (
                line.split("  ", 1) for line in (directory / "SHA256SUMS").read_text().splitlines()
            )
        )
        manifest = json.loads((directory / "manifest.json").read_bytes())
        rows = json.loads((MANUALS / "edition" / "final-qa.json").read_bytes())["checks"]
        registry = {row["id"]: row for row in rows}
        self.assertEqual(set(registry), set(self.STATUSES))
        self.assertCountEqual([entry["id"] for entry in manifest["entries"]], list(registry))
        self.assertEqual(set(checksums), {"manifest.json", *(e["file"] for e in manifest["entries"])})
        for name, expected in checksums.items():
            self.assertEqual(Path(name).name, name)
            self.assertEqual(hashlib.sha256((directory / name).read_bytes()).hexdigest(), expected)
        for entry in manifest["entries"]:
            code = entry["id"]
            with self.subTest(check=code):
                row = registry[code]
                self.assertEqual((row["evidence"], row["evidence_sha256"]), self.EVIDENCE[code])
                self.assertTrue(row["sanitized"])
                self.assertEqual(entry["sha256"], checksums[entry["file"]])
                report = json.loads((directory / entry["file"]).read_bytes())
                self.assertEqual(report["id"], code)
                self.assertEqual(row["status"], self.STATUSES[code])
                for item in (entry, report):
                    self.assertEqual(item["status"], row["status"])
                    self.assertEqual(item["source_evidence_sha256"], row["evidence_sha256"])

    def test_guide_builds_from_verified_public_reports_when_archive_is_absent(self):
        from unittest.mock import patch

        with tempfile.TemporaryDirectory() as folder, patch.object(EDITION, "QA_DIR_EXPLICIT", False), \
                patch.object(EDITION, "QA_EVIDENCE", Path(folder) / "absent"):
            rendered = EDITION.final_qa_sections()
            self.assertIn("Проверены опубликованные сводки", rendered)
            self.assertEqual(rendered.count("Скачать сводку проверки"), len(self.EVIDENCE))
            self.assertNotIn("qa/evidence/", rendered)
            EDITION.QA_DIR_EXPLICIT = True
            with self.assertRaises(ValueError):
                EDITION.final_qa_sections()

    def test_public_guide_rejects_inconsistent_registry_or_damaged_evidence(self):
        import shutil

        source = ROOT / "docs" / "qa-evidence"
        registry = json.loads((MANUALS / "edition" / "final-qa.json").read_bytes())
        with tempfile.TemporaryDirectory() as folder:
            directory = shutil.copytree(source, Path(folder) / "public")
            (directory / "a1.json").write_bytes(b"{}")
            with self.assertRaisesRegex(ValueError, "SHA-256"):
                EDITION.public_qa_reports(registry, directory)
        registry["checks"][0]["status"] = "FAIL"
        with self.assertRaisesRegex(ValueError, "registry"):
            EDITION.public_qa_reports(registry, source)

    @requires_archive
    def test_final_qa_statuses_paths_and_hashes_match_evidence(self):
        """Завершённые результаты ссылаются на точные evidence, остальные остаются PENDING."""
        source = MANUALS / "edition" / "final-qa.json"
        self.assertTrue(source.is_file(), "Нет реестра обязательных финальных QA-проверок")
        document = json.loads(source.read_text(encoding="utf-8"))
        rows = document["checks"]
        by_id = {row["id"]: row for row in rows}

        self.assertEqual(set(by_id), set(self.STATUSES))
        self.assertFalse(document["release_ready"])
        for code, status in self.STATUSES.items():
            with self.subTest(check=code):
                row = by_id[code]
                self.assertEqual(row["status"], status)
                if status == "PENDING":
                    self.assertIsNone(row["evidence"])
                    self.assertFalse(row["sanitized"])
                else:
                    path, digest = self.EVIDENCE[code]
                    self.assertEqual(row["evidence"], path)
                    self.assertEqual(row["evidence_sha256"], digest)
                    self.assertTrue(row["sanitized"])
                    evidence = archive_path(path)
                    self.assertTrue(evidence.is_file())
                    self.assertEqual(hashlib.sha256(evidence.read_bytes()).hexdigest(), digest)
                    related = [
                        (item["path"], item["sha256"])
                        for item in row.get("related_evidence", [])
                    ]
                    self.assertEqual(related, self.RELATED_EVIDENCE.get(code, []))
                    for related_path, related_digest in related:
                        related_file = archive_path(related_path)
                        self.assertTrue(related_file.is_file())
                        self.assertEqual(
                            hashlib.sha256(related_file.read_bytes()).hexdigest(),
                            related_digest,
                        )

        chapter = (MANUALS / "edition" / "05-testing.md").read_text(encoding="utf-8")
        self.assertIn("[[final-qa]]", chapter)
        rendered = EDITION.final_qa_sections(rows)
        self.assertNotIn("PENDING", rendered)
        self.assertIn(">PASS<", rendered)
        self.assertIn(">BLOCKED<", rendered)
        self.assertNotIn("GREEN", rendered)

    @requires_archive
    def test_completed_statuses_are_supported_by_evidence_content(self):
        """Фактические JSON подтверждают каждый PASS и отдельный Linux BLOCKED."""
        documents = {
            code: json.loads(archive_path(path).read_text(encoding="utf-8"))
            for code, (path, _) in self.EVIDENCE.items()
        }
        a1 = documents["A1"]
        self.assertTrue(a1["acceptance_success"])
        self.assertEqual(a1["remaining_scanoval_test_disagreements"], 1)
        self.assertEqual(
            a1["verified_reference_spec_conflict"]["test_id"],
            "oval:ru.altx-soft.win:tst:80343",
        )
        for case in a1["cases"]:
            self.assertEqual(case["definition_outcomes"]["rust_scanoval"], 0)

        same10 = documents["WIN-SAME-STATE"]
        same7 = json.loads(
            archive_path(self.RELATED_EVIDENCE["WIN-SAME-STATE"][0][0]).read_text(encoding="utf-8")
        )
        for document, disagreements, unknown, other in (
            (same10, 27950, 26823, 1475),
            (same7, 28194, 26962, 1476),
        ):
            self.assertFalse(document["success"])
            self.assertFalse(document["definition_parity"])
            self.assertEqual(document["issue_counts"]["status_disagreements"], disagreements)
            self.assertEqual(document["summary"]["snapshot_statuses"]["unknown"], unknown)
            self.assertEqual(document["summary"]["snapshot_statuses"]["other"], other)

        parallel = documents["PARALLEL-SCHEDULER"]
        self.assertTrue(parallel["both_running_observed"])
        self.assertEqual(len(parallel["operations"]), 2)
        self.assertTrue(all(row["final_status"] == "completed" for row in parallel["operations"]))
        self.assertEqual(documents["WINRM"]["overall_status"], "PASS")

        xp = documents["XP-LIMITATIONS"]
        self.assertTrue(xp["success"])
        self.assertEqual(xp["statuses"]["processes"], "partial")
        self.assertEqual(xp["msi"]["status"], "partial")
        self.assertEqual(xp["msi"]["errors"], 1)
        self.assertEqual(xp["scanoval_comparison"], "not_run_windows_xp")

        linux = documents["LINUX"]
        self.assertTrue(linux["checks"]["real_process_soak"])
        self.assertTrue(linux["checks"]["service_recovery"])
        self.assertTrue(linux["checks"]["inventory_and_snapshots"])
        self.assertEqual(
            linux["downgrade"]["status"],
            "blocked_not_applicable_missing_previous_installer",
        )
        self.assertFalse(linux["downgrade"]["downgrade_performed"])

        memory = documents["MEMORY-SOAK"]
        self.assertEqual(memory["verdict"], "PASS")
        self.assertEqual(memory["duration_seconds"], 129.39)
        self.assertEqual(memory["http"]["status_counts"], {"200": 801})
        self.assertEqual(memory["backend_queue_fix"]["observed_http_503"], 0)
        self.assertEqual(memory["http"]["transport_error_counts"], {})
        self.assertEqual(memory["database"]["idle_in_transaction_max"], 0)
        self.assertTrue(memory["cleanup"]["temporary_user_removed"])

        registry_row = next(
            row for row in json.loads(
                (MANUALS / "edition" / "final-qa.json").read_text(encoding="utf-8")
            )["checks"]
            if row["id"] == "MEMORY-SOAK"
        )
        self.assertIn("user_removed", registry_row["result"])
        self.assertTrue(registry_row["result"]["user_removed"])
        self.assertEqual(registry_row["result"]["transport_errors"], 0)

    def test_guide_distinguishes_archived_comparisons_from_release_acceptance(self):
        chapter = (MANUALS / "edition" / "05-testing.md").read_text(encoding="utf-8")
        summary = json.loads((ROOT / "docs/acceptance/scanoval-reconciliation.json").read_bytes())
        self.assertFalse(summary["same_state_proven"])
        self.assertEqual(len(summary["by_profile"]), 4)
        same = summary["total"]["same_facts"]
        independent = summary["total"]["independent_snapshot"]
        positive = independent["reference_true"]
        missing = positive["rows"] - positive["true"]
        self.assertEqual(missing, positive["false"] + positive["unknown"] + positive["not evaluated"])
        self.assertIn(f"**{missing} строках**", chapter)
        self.assertIn(f'{positive["false"]} ответов «нет»', chapter)
        self.assertIn(f'{positive["unknown"]} ответ `unknown`', chapter)
        for item in (same["definitions"], same["tests"], independent):
            counts = f'{item["matched"]:,} из {item["rows"]:,}'.replace(",", " ")
            self.assertIn(counts, chapter)
        for number in (independent["different"], independent["boolean_to_unknown"],
                       independent["unknown_by_reason"]["object_missing"]):
            self.assertIn(f"{number:,}".replace(",", " "), chapter)
        self.assertIn("`80343`", chapter)
        self.assertIn("не подтверждает равенство агентского и безагентского сбора", chapter)
        registry = json.loads((MANUALS / "edition" / "final-qa.json").read_bytes())
        self.assertEqual(registry["release"], "1.0.0")
        self.assertIn(f'прежнего комплекта {registry["release"]}', chapter)
        self.assertLess(chapter.index("Что стало с 86 строками"), chapter.index("[[final-qa]]"))

    def test_guide_explains_snapshot_order_and_incomplete_exports(self):
        renderer = EDITION.Renderer({})
        chapter = renderer.blocks(MANUALS / "edition" / "04-snapshots.md")
        for phrase in (
            "Время сбора и время сохранения", "100 наносекунд", "2026-01-02T10:00:00.000000100Z",
            "2026-01-02T10:00:00.000000200Z", "Пересчёт", "Не указано", "Вернуться на первую страницу",
            "Неполный отчёт Windows OVAL", "Заявленное число строк неизвестно",
            "Профиль", "исходный экземпляр", "выгрузке сравнения",
        ):
            self.assertIn(phrase, chapter)
        installation = (MANUALS / "edition" / "03-installation.md").read_text(encoding="utf-8")
        self.assertIn("053_inventory_snapshot_precision.sql", installation)
        self.assertIn("Для ранее сохранённых записей остаток равен нулю", installation)

    def test_readme_contains_current_parity_and_release_limitations(self):
        """README не смешивает candidate-результаты с фактическими ограничениями 1.0.0."""
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        for fragment in (
            "27 950",
            "28 194",
            "26 823",
            "26 962",
            "1 475",
            "1 476",
            "production parity не достигнуто",
            "UI/memory/clean install",
            "BLOCKED",
        ):
            self.assertIn(fragment, readme)
        self.assertNotIn("candidate 1.0.0", readme.lower())
        self.assertNotIn("333/0", readme)

    def test_final_qa_evidence_hash_is_verified(self):
        """Изменённый SHA-256 запрещает вывод результата по другому файлу."""
        row = {
            "id": "WINRM",
            "title": "WinRM",
            "status": "PASS",
            "evidence": "qa/evidence/sample.json",
            "evidence_sha256": "0" * 64,
            "sanitized": True,
            "note": "Проверка хеша.",
        }
        from unittest.mock import patch

        with tempfile.TemporaryDirectory() as folder, patch.object(EDITION, "QA_EVIDENCE", Path(folder)):
            (Path(folder) / "sample.json").write_text("{}", encoding="ascii")
            with self.assertRaisesRegex(ValueError, "SHA-256"):
                EDITION.final_qa_sections([row])

    def test_final_qa_pass_requires_sanitized_evidence(self):
        """Пустая ссылка на evidence не позволяет заявить финальный PASS."""
        render = getattr(EDITION, "final_qa_sections", None)
        self.assertIsNotNone(render)
        row = {
            "id": "A1",
            "title": "Финальная приёмка",
            "status": "PASS",
            "evidence": None,
            "sanitized": False,
        }
        with self.assertRaisesRegex(ValueError, "sanitized QA evidence"):
            render([row])


if __name__ == "__main__":
    unittest.main()
