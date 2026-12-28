import hashlib
import importlib.util
import sys
import tempfile
import tomllib
from pathlib import Path
from unittest import TestCase, main, mock


ROOT = Path(__file__).resolve().parents[1]
AGENT_PACKAGE = tomllib.loads((ROOT / "windows-agent" / "Cargo.toml").read_text(encoding="utf-8"))["package"]
AGENT_VERSION = AGENT_PACKAGE["version"]
SPEC = importlib.util.spec_from_file_location("native_agent_builder", ROOT / "installer" / "agents" / "build.py")
BUILDER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(BUILDER)


class NativeAgentBuilderTests(TestCase):
    def test_windows_agent_version_matches_its_own_lockfile(self):
        lock = tomllib.loads((ROOT / "windows-agent" / "Cargo.lock").read_text(encoding="utf-8"))
        entries = [item["version"] for item in lock["package"] if item["name"] == AGENT_PACKAGE["name"]]
        self.assertEqual(entries, [AGENT_VERSION])

    def test_agent_guide_has_consistent_version_labels(self):
        guide = (ROOT / "installer" / "agents" / "README.md").read_text(encoding="utf-8")
        for platform in ("windows", "linux"):
            with self.subTest(platform=platform):
                _, name = BUILDER.package_metadata(platform)
                self.assertIn(name, guide)

    def test_platform_metadata_uses_independent_manifests(self):
        with tempfile.TemporaryDirectory(prefix="agent-versions-") as directory:
            root = Path(directory)
            with mock.patch.object(BUILDER, "ROOT", root):
                for component, platform, version, suffix in (
                    ("windows-agent", "windows", "2.3.4", "Windows-Setup.exe"),
                    ("server", "linux", "1.4.0", "Linux-Setup.run"),
                ):
                    manifest = root / component / "Cargo.toml"
                    manifest.parent.mkdir()
                    manifest.write_text(f'[package]\nversion = "{version}"\n', encoding="utf-8")
                    with self.subTest(platform=platform):
                        self.assertEqual(
                            BUILDER.package_metadata(platform),
                            (version, f"AuditLedger-Agent-{version}-{suffix}"),
                        )

    def test_windows_only_build_does_not_require_linux_artifact(self):
        with self.subTest("windows-only release"):
            with tempfile.TemporaryDirectory(prefix="agent-builder-") as directory:
                root = Path(directory)
                output = root / "output"
                nsis = root / "makensis.exe"
                server = root / "auditledger-server.exe"
                nsis.touch()
                server.touch()

                def windows(staging, artifact, version, compiler, executable):
                    self.assertEqual(version, AGENT_VERSION)
                    self.assertEqual(compiler, nsis)
                    self.assertEqual(executable, server)
                    artifact.write_bytes(b"native-windows-agent")

                def linux(*arguments):
                    self.fail("Linux artifact must not be built for a Windows-only release")

                arguments = ["build.py", "--platform", "windows", "--output", str(output),
                             "--nsis", str(nsis), "--server", str(server)]
                with mock.patch.object(sys, "argv", arguments), \
                     mock.patch.object(BUILDER, "build_windows", side_effect=windows), \
                     mock.patch.object(BUILDER, "build_linux", side_effect=linux):
                    BUILDER.main()

                setup = output / f"AuditLedger-Agent-{AGENT_VERSION}-Windows-Setup.exe"
                self.assertEqual(setup.read_bytes(), b"native-windows-agent")
                self.assertFalse(list(output.glob("*-Linux-Setup.run")))
                checksums = (output / "SHA256SUMS.txt").read_text(encoding="ascii")
                self.assertIn(hashlib.sha256(setup.read_bytes()).hexdigest(), checksums)
                self.assertNotIn("Linux-Setup", checksums)


if __name__ == "__main__":
    main()
