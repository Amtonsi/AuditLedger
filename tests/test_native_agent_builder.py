import hashlib
import importlib.util
import sys
import tomllib
from pathlib import Path
from unittest import TestCase, main, mock


ROOT = Path(__file__).resolve().parents[1]
RELEASE_CONTRACT = ROOT / "server" / "Cargo.toml"
RELEASE_VERSION = tomllib.loads(RELEASE_CONTRACT.read_text(encoding="utf-8"))["package"]["version"]
SPEC = importlib.util.spec_from_file_location("native_agent_builder", ROOT / "installer" / "agents" / "build.py")
BUILDER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(BUILDER)


class NativeAgentBuilderTests(TestCase):
    def test_windows_only_build_does_not_require_linux_artifact(self):
        agent_manifest = tomllib.loads((ROOT / "windows-agent" / "Cargo.toml").read_text(encoding="utf-8"))
        self.assertEqual(agent_manifest["package"]["version"], RELEASE_VERSION)
        with self.subTest("windows-only release"):
            import tempfile
            with tempfile.TemporaryDirectory(dir=ROOT / "target", prefix="agent-builder-") as directory:
                root = Path(directory)
                output = root / "output"
                nsis = root / "makensis.exe"
                server = root / "auditledger-server.exe"
                nsis.touch()
                server.touch()

                def windows(staging, artifact, version, compiler, executable):
                    self.assertEqual(version, RELEASE_VERSION)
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

                setup = output / f"AuditLedger-Agent-{RELEASE_VERSION}-Windows-Setup.exe"
                self.assertEqual(setup.read_bytes(), b"native-windows-agent")
                self.assertFalse((output / f"AuditLedger-Agent-{RELEASE_VERSION}-Linux-Setup.run").exists())
                checksums = (output / "SHA256SUMS.txt").read_text(encoding="ascii")
                self.assertIn(hashlib.sha256(setup.read_bytes()).hexdigest(), checksums)
                self.assertNotIn("Linux-Setup", checksums)


if __name__ == "__main__":
    main()
