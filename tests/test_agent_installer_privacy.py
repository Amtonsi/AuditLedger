"""Check a synthetic installer archive without running an agent or a server."""
from io import BytesIO
from pathlib import Path
import stat
import tarfile
import time
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest import TestCase, mock

from installer.agents import build


PAYLOAD = {
    "auditledger-linux-agent": b"\x7fELFfixture" + (
        f"auditledger-linux-agent [{build.package_metadata('linux')[0]}]".encode("ascii")
    ),
    "install_endpoint_agent_linux.sh": b"#!/bin/sh\nexit 0\n",
    "linux_inventory.sh": b"#!/bin/sh\nexit 0\n",
}


def cleanup_staging(temporary):
    """A deleted child can remain visible briefly on Windows (ERROR_DIR_NOT_EMPTY)."""
    for attempt in range(5):
        try:
            temporary.cleanup()
            return
        except OSError as error:
            if getattr(error, "winerror", None) != 145 or attempt == 4:
                raise
            time.sleep(0.05 * 2**attempt)


class InstallerCleanupTests(TestCase):
    def test_only_transient_directory_not_empty_is_retried(self):
        pending = OSError()
        pending.winerror = 145
        with mock.patch("time.sleep") as wait:
            temporary = mock.Mock()
            temporary.cleanup.side_effect = [pending, pending, None]
            cleanup_staging(temporary)
            self.assertEqual(temporary.cleanup.call_count, 3)
            self.assertEqual(wait.call_count, 2)

    def test_cleanup_still_reports_persistent_or_unrelated_errors(self):
        for code, attempts in ((145, 5), (5, 1), (None, 1)):
            with self.subTest(code=code), mock.patch("time.sleep") as wait:
                failure = OSError()
                failure.winerror = code
                temporary = mock.Mock()
                temporary.cleanup.side_effect = failure
                with self.assertRaises(OSError) as error:
                    cleanup_staging(temporary)
                self.assertIs(error.exception, failure)
                self.assertEqual(temporary.cleanup.call_count, attempts)
                self.assertEqual(wait.call_count, attempts - 1)


class AgentInstallerPrivacyTests(TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(cleanup_staging, temporary)
        self.root = Path(temporary.name)
        self.staging = self.root / "staging"
        self.output = self.root / "agent.run"

    def package(self, alter=None):
        def export(command, *, check):
            self.assertEqual(command, ["fixture-server", "agent-payload", self.staging, "linux"])
            self.assertTrue(check)
            self.staging.mkdir()
            for name, data in PAYLOAD.items():
                (self.staging / name).write_bytes(data)
            if alter:
                alter(self.staging)

        with mock.patch.object(build.subprocess, "run", side_effect=export):
            build.build_linux(self.staging, self.output, "fixture-server")

    def test_installer_contains_only_regular_files_without_builder_metadata(self):
        # Emulate POSIX account lookup on Windows without reading any actual accounts.
        users = SimpleNamespace(getpwuid=lambda uid: ("PRIVATE_ACCOUNT",))
        groups = SimpleNamespace(getgrgid=lambda gid: ("PRIVATE_GROUP",))
        with mock.patch.object(tarfile, "pwd", users, create=True), mock.patch.object(tarfile, "grp", groups, create=True):
            self.package()
        header, payload = self.output.read_bytes().split(b"__AUDITLEDGER_AGENT_ARCHIVE__\n", 1)
        self.assertTrue(header.startswith(b"#!/bin/sh\n"))
        self.assertEqual(payload[4:8], b"\0" * 4)  # gzip modification time
        with tarfile.open(fileobj=BytesIO(payload), mode="r:gz") as archive:
            self.assertCountEqual(archive.getnames(), [*PAYLOAD, "terms.txt"])
            for member in archive:
                self.assertTrue(member.isfile())
                self.assertEqual((member.uid, member.gid, member.uname, member.gname), (0, 0, "", ""))
                self.assertEqual(member.mtime, 0)
                self.assertEqual(member.mode, 0o644 if member.name == "terms.txt" else 0o755)
                self.assertFalse(member.linkname or member.pax_headers)
                content = archive.extractfile(member).read()
                if member.name == "terms.txt":
                    self.assertTrue(content.startswith(build.NOTICE.encode("utf-8")))
                else:
                    self.assertEqual(content, PAYLOAD[member.name])

    def reject(self, alter):
        with self.assertRaisesRegex(ValueError, "Linux agent payload") as error:
            self.package(alter)
        self.assertNotIn("PRIVATE", str(error.exception))
        self.assertNotIn(str(self.root), str(error.exception))
        self.assertFalse(self.output.exists())

    def test_unexpected_file_is_rejected_without_disclosing_its_name(self):
        self.reject(lambda directory: (directory / "PRIVATE.json").write_bytes(b"private"))

    def test_missing_script_is_rejected(self):
        self.reject(lambda directory: (directory / "linux_inventory.sh").unlink())

    def test_directory_under_expected_name_is_rejected(self):
        def alter(directory):
            path = directory / "linux_inventory.sh"
            path.unlink()
            path.mkdir()

        self.reject(alter)

    def test_hardlinked_binary_is_rejected(self):
        def alter(directory):
            (self.root / "PRIVATE").hardlink_to(directory / "auditledger-linux-agent")

        self.reject(alter)

    def test_preexisting_terms_are_never_overwritten(self):
        outside = self.root / "PRIVATE"
        outside.write_bytes(b"original")
        self.reject(lambda directory: (directory / "terms.txt").hardlink_to(outside))
        self.assertEqual(outside.read_bytes(), b"original")

    def test_symlink_to_regular_file_is_rejected(self):
        def alter(directory):
            path = directory / "linux_inventory.sh"
            target = self.root / "PRIVATE"
            path.rename(target)
            try:
                path.symlink_to(target)
            except OSError as error:
                if getattr(error, "winerror", None) != 1314:
                    raise
                # A standard Windows account may lack the symlink privilege.
                # Supply that file's link metadata without requesting elevation.
                target.rename(path)
                lstat = Path.lstat

                def link_status(entry):
                    return SimpleNamespace(st_mode=stat.S_IFLNK) if entry == path else lstat(entry)

                self.enterContext(mock.patch.object(Path, "lstat", link_status))

        self.reject(alter)
