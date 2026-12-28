import base64
from io import BytesIO
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from zipfile import ZipFile

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding


ROOT = Path(__file__).resolve().parents[1]
INSTALLER = ROOT / "auditledger/install_endpoint_agent_linux.sh"
LAUNCHER = ROOT / "installer/agents/linux.sh"
BUILDER = ROOT / "installer/agents/build.py"
SERVER = ROOT / "target/x86_64-pc-windows-gnu/release/auditledger-server.exe"
ARCHIVE_MARKER = b"__AUDITLEDGER_AGENT_ARCHIVE__\n"


class LinuxNativeInstallerTests(unittest.TestCase):
    def setUp(self):
        self.installer = INSTALLER.read_text(encoding="utf-8")
        self.launcher = LAUNCHER.read_text(encoding="utf-8")

    def test_native_payload_has_no_python_dependency(self):
        for script in (self.installer, self.launcher):
            self.assertNotIn("python3", script)
            self.assertNotIn("endpoint_agent_linux.py", script)
            self.assertIn("auditledger-linux-agent", script)
        self.assertNotIn("ExecStart=python", self.installer)
        self.assertIn(
            "ExecStart=/opt/auditledger-agent/auditledger-linux-agent $address --state %d",
            self.installer,
        )

    def test_native_zip_payload_has_exact_linux_contract_without_python(self):
        from auditledger import endpoint_agents, managed_collectors

        executable = ROOT / "linux-agent/target/x86_64-unknown-linux-gnu/release/auditledger-linux-agent"
        ca_directory = ROOT / "server/tests/tls"
        self.assertTrue(executable.is_file())
        self.assertTrue(INSTALLER.is_file())
        self.assertTrue((ca_directory / "ca.pem").is_file())

        agent_id = "123e4567-e89b-12d3-a456-426614174000"
        credential = "A" * 43
        with patch.object(endpoint_agents.http_settings, "agent_fallback_port", return_value=9443), \
             patch.object(endpoint_agents.server_certificates, "directory", return_value=ca_directory):
            package = endpoint_agents.bundle(agent_id, credential, "linux.corp.example", "linux")
        with ZipFile(BytesIO(package)) as archive:
            self.assertEqual(set(archive.namelist()), {
                "auditledger-linux-agent",
                "linux_inventory.sh",
                "install_endpoint_agent_linux.sh",
                "agent.json",
                "README.txt",
            })
            self.assertFalse(any(name.endswith(".py") for name in archive.namelist()))
            native = archive.read("auditledger-linux-agent")
            self.assertEqual(native, executable.read_bytes())
            self.assertTrue(native.startswith(b"\x7fELF"))
            self.assertEqual(archive.read("linux_inventory.sh"), managed_collectors.LINUX.encode("utf-8"))
            installer = INSTALLER.read_bytes().replace(b"\r\n", b"\n")
            self.assertEqual(archive.read("install_endpoint_agent_linux.sh"), installer)
            self.assertNotIn(b"\r\n", archive.read("install_endpoint_agent_linux.sh"))
            self.assertNotIn(b"python", installer.lower())

            certificate = x509.load_pem_x509_certificate((ca_directory / "ca.pem").read_bytes())
            server_ca = base64.b64encode(certificate.public_bytes(Encoding.DER)).decode("ascii")
            self.assertEqual(json.loads(archive.read("agent.json")), {
                "id": agent_id,
                "credential": credential,
                "hostname": "linux.corp.example",
                "platform": "linux",
                "fallback_port": 9443,
                "server_ca": server_ca,
            })
            self.assertIn(b"install_endpoint_agent_linux.sh", archive.read("README.txt"))

    def test_native_validation_precedes_all_system_mutation(self):
        validation = self.installer.index('check-config "$1" --state "$source_dir"')
        self.assertLess(validation, self.installer.index("mkdir -m 0755"))
        self.assertLess(validation, self.installer.index("systemctl daemon-reload"))
        self.assertLess(validation, self.installer.index("systemctl enable --now"))

    def test_required_modes_and_atomic_staging(self):
        for mode, name in [
            ("0755", "auditledger-linux-agent"),
            ("0644", "linux_inventory.sh"),
            ("0600", "agent.json"),
        ]:
            self.assertIn(f"install -m {mode}", self.installer)
            self.assertIn(name, self.installer)
        self.assertIn("mkdir -m 0700", self.installer)
        self.assertIn("chmod 0644", self.installer)
        self.assertIn(".tmp", self.installer)
        self.assertIn("mv --", self.installer)
        for setting in [
            "DynamicUser=yes",
            "NoNewPrivileges=yes",
            "ProtectSystem=strict",
            "ProtectHome=yes",
            "LoadCredential=agent.json:/etc/auditledger-agent/agent.json",
        ]:
            self.assertIn(setting, self.installer)

    def test_rollback_covers_native_payload_profile_ca_and_service(self):
        rollback = self.installer.split("rollback() {", 1)[1].split("trap 'rollback' EXIT", 1)[0]
        for name in [
            "$app/auditledger-linux-agent",
            "$app/linux_inventory.sh",
            "$state/agent.json",
            "$state/ca.pem",
            "$service",
        ]:
            self.assertIn(name, rollback)
        self.assertIn(".tmp", rollback)
        for guard in ['[ -e "$app" ]', '[ -e "$state" ]', '[ -e "$service" ]']:
            self.assertIn(guard, self.installer)

    def test_launcher_extracts_and_cleans_native_filename(self):
        self.assertIn(
            "terms.txt install_endpoint_agent_linux.sh auditledger-linux-agent linux_inventory.sh",
            self.launcher,
        )
        cleanup = self.launcher.split("trap 'rm -f", 1)[1].split("EXIT", 1)[0]
        self.assertIn("$work/auditledger-linux-agent", cleanup)
        self.assertIn("$work/linux_inventory.sh", cleanup)
        self.assertIn("$work/install_endpoint_agent_linux.sh", cleanup)

    def test_installer_output_does_not_print_profile_secrets(self):
        for script in (self.installer, self.launcher):
            self.assertNotIn('cat "$source_dir/agent.json"', script)
            self.assertNotIn('cat "$profile"', script)
            self.assertNotIn('echo "$credential"', script)
            self.assertNotIn('printf \'%s\\n\' "$credential"', script)

    @unittest.skipUnless(shutil.which("sh"), "self-extracting launcher smoke")
    @unittest.skipUnless(SERVER.is_file(), "native agent payload exporter")
    def test_self_extracting_run_builds_and_shows_help(self):
        with TemporaryDirectory(prefix="auditledger-linux-run-") as temporary:
            output = Path(temporary) / "output"
            result = subprocess.run([
                sys.executable, str(BUILDER),
                "--output", str(output),
                "--nsis", str(SERVER),
                "--server", str(SERVER),
                "--platform", "linux",
            ], capture_output=True, timeout=60)
            self.assertEqual(result.returncode, 0, result.stderr.decode("utf-8", "replace"))
            artifacts = list(output.glob("*-Linux-Setup.run"))
            self.assertEqual(len(artifacts), 1)
            artifact = artifacts[0]

            help_result = subprocess.run(
                ["sh", str(artifact), "--help"], capture_output=True, timeout=10,
            )
            self.assertEqual(
                help_result.returncode, 0, help_result.stderr.decode("utf-8", "replace"),
            )
            self.assertIn("--accept-license", help_result.stdout.decode("utf-8"))

            header, payload = artifact.read_bytes().split(ARCHIVE_MARKER, 1)
            self.assertTrue(header.startswith(b"#!/bin/sh\n"))
            self.assertNotIn(b"\r\n", header)
            with tarfile.open(fileobj=BytesIO(payload), mode="r:gz") as archive:
                self.assertEqual(set(archive.getnames()), {
                    "terms.txt",
                    "install_endpoint_agent_linux.sh",
                    "auditledger-linux-agent",
                    "linux_inventory.sh",
                })
                native = archive.extractfile("auditledger-linux-agent").read()
                self.assertTrue(native.startswith(b"\x7fELF"))
                self.assertEqual(native, (
                    ROOT / "linux-agent/target/x86_64-unknown-linux-gnu/release/auditledger-linux-agent"
                ).read_bytes())
                installer = archive.extractfile("install_endpoint_agent_linux.sh").read()
                self.assertEqual(installer, INSTALLER.read_bytes().replace(b"\r\n", b"\n"))
                self.assertFalse(any(name.endswith(".py") for name in archive.getnames()))

    @unittest.skipUnless(shutil.which("sh"), "self-extracting launcher execution")
    def test_launcher_makes_non_executable_native_payload_runnable(self):
        self.assertIn('chmod 0755 -- "$work/auditledger-linux-agent"', self.launcher)
        with TemporaryDirectory(prefix="auditledger-linux-launcher-") as temporary:
            root = Path(temporary)
            fake_bin = root / "bin"
            fake_bin.mkdir()
            for name, output in [("id", "0"), ("uname", "Linux")]:
                command = fake_bin / name
                command.write_text(f"#!/bin/sh\nprintf '%s\\n' '{output}'\n", encoding="utf-8", newline="\n")
                command.chmod(0o755)

            marker = root / "native-invoked.txt"
            files = {
                "terms.txt": b"Synthetic test terms.\n",
                "install_endpoint_agent_linux.sh": (
                    b"#!/bin/sh\nset -eu\n"
                    b"\"$(dirname -- \"$0\")/auditledger-linux-agent\" check-config \"$1\"\n"
                ),
                "auditledger-linux-agent": (
                    b"#!/bin/sh\nset -eu\nprintf '%s\\n' \"$1\" > \"$AUDITLEDGER_TEST_MARKER\"\n"
                ),
                "linux_inventory.sh": b"# Synthetic test inventory.\n",
            }
            payload = BytesIO()
            with tarfile.open(fileobj=payload, mode="w:gz") as archive:
                for name, contents in files.items():
                    entry = tarfile.TarInfo(name)
                    entry.size = len(contents)
                    entry.mode = 0o600
                    archive.addfile(entry, BytesIO(contents))
            launcher = root / "agent.run"
            launcher.write_bytes(self.launcher.encode("utf-8") + payload.getvalue())
            (root / "agent.json").write_text("{}\n", encoding="utf-8")
            (root / "tmp").mkdir()
            environment = os.environ.copy()
            environment.update({
                "AUDITLEDGER_TEST_MARKER": str(marker),
                "TMPDIR": str(root / "tmp"),
            })
            result = subprocess.run([
                # Git for Windows prepends its own tools to the inherited PATH.
                # Select the temporary commands inside the shell, after it starts.
                "sh", "-c", 'PATH="$PWD/bin:$PATH" exec sh "$@"', "fixture",
                str(launcher), "--server", "192.0.2.1", "--accept-license",
            ], capture_output=True, timeout=15, env=environment, cwd=root)
            self.assertEqual(
                result.returncode, 0,
                (result.stdout + result.stderr).decode("utf-8", "replace"),
            )
            self.assertEqual(marker.read_text(encoding="utf-8"), "check-config\n")

    @unittest.skipUnless(shutil.which("sh"), "POSIX shell syntax check")
    def test_shell_syntax(self):
        for script in (INSTALLER, LAUNCHER):
            result = subprocess.run(["sh", "-n", str(script)], capture_output=True, timeout=10)
            self.assertEqual(result.returncode, 0, result.stderr.decode("utf-8", "replace"))


if __name__ == "__main__":
    unittest.main()
