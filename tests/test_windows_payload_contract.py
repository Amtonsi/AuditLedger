import hashlib
import importlib.util
import io
import json
from pathlib import Path
import tempfile
import time
from types import SimpleNamespace
from unittest import TestCase, main, mock
from zipfile import ZIP_DEFLATED, ZipFile

from auditledger import catalog
from auditledger.sources import bda, bdu


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("windows_installer_builder", ROOT / "installer" / "windows" / "build.py")
BUILD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(BUILD)


class WindowsPayloadContractTests(TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="windows-payload-contract-")
        self.root = Path(self.temporary.name)

    def tearDown(self):
        # Windows may finish deleting an extracted file after its parent was
        # enumerated. Retry only transient sharing / directory-not-empty errors.
        for attempt in range(5):
            try:
                self.temporary.cleanup()
                return
            except OSError as error:
                if getattr(error, "winerror", None) not in (5, 32, 145) or attempt == 4:
                    raise
                time.sleep(0.05 * (2 ** attempt))

    def test_stage_and_compile_require_the_same_utf8_script_as_the_server(self):
        source = (ROOT / "auditledger" / "windows_rpc.ps1").read_bytes()
        path = self.root / "auditledger" / "windows_rpc.ps1"
        with self.assertRaisesRegex(ValueError, "windows_rpc"):
            BUILD.check_windows_script(self.root)
        BUILD.stage_windows_script(self.root)
        self.assertTrue(path.read_bytes().startswith(b"\xef\xbb\xbf"))
        self.assertEqual(path.read_text(encoding="utf-8-sig"), source.decode("utf-8-sig").replace("\r\n", "\n"))
        BUILD.check_windows_script(self.root)
        for bad in [path.read_bytes()[3:], path.read_bytes() + b"extra", b"\xff"]:
            with self.subTest(size=len(bad)):
                path.write_bytes(bad)
                with self.assertRaisesRegex(ValueError, "windows_rpc"):
                    BUILD.check_windows_script(self.root)

    def test_release_paths_fail_before_starting_a_staged_process(self):
        for name in ("auditledger-server.exe", "audit-worker.exe", "audit_worker.dll"):
            (self.root / name).write_bytes(b"MZfixture")
        path = self.root / "audit_worker.dll"
        path.write_bytes(b"MZ\x00" + "C:\\Users\\Example Tester\\.cargo-home\\src\\file.rs".encode("utf-16-le"))
        with mock.patch.object(BUILD.subprocess, "run") as run:
            with self.assertRaisesRegex(ValueError, "audit_worker.dll") as caught:
                BUILD.check_payload_runtime(self.root)
            self.assertNotIn("Example Tester", str(caught.exception))
            run.assert_not_called()

    def test_server_packaging_rejects_a_stale_embedded_agent_before_execution(self):
        import tomllib

        for name in ("audit-worker.exe", "audit_worker.dll"):
            (self.root / name).write_bytes(b"MZfixture")
        server = self.root / "auditledger-server.exe"
        labels = {}
        for component in ("server", "windows-agent", "linux-agent"):
            with (ROOT / component / "Cargo.toml").open("rb") as manifest:
                package = tomllib.load(manifest)["package"]
            labels[component] = f"{package['name']} [{package['version']}]".encode("ascii")
        with mock.patch.object(BUILD.subprocess, "run") as run:
            for stale in labels:
                with self.subTest(stale=stale):
                    server.write_bytes(b"MZ" + b"\x00".join(
                        data if component != stale else data.split(b"[")[0] + b"[0.0.0]"
                        for component, data in labels.items()
                    ))
                    with self.assertRaisesRegex(ValueError, "version"):
                        BUILD.check_payload_runtime(self.root)
            run.assert_not_called()

    def test_path_check_covers_non_ascii_paths_mixed_slashes_and_rust_dependencies(self):
        from installer.build_paths import check_release_paths

        fixture = self.root / "fixture.exe"
        personal = r"D:\проект\Локальный профиль"
        shared = [personal, r"C:\Dev\Audit Workspace"]
        for location in [
            personal + r"\src\build.rs", "D:/проект/Локальный профиль/windows-agent/src/main.rs",
            r"C:\Dev\Audit Workspace\local.rs", r"c:\users\another builder\.cargo\registry\test.rs",
            "C:/Users/Build_User/X/.tooling/cargo/src/x.rs", r"C:\Users\Elsewhere\old\.cargo-home/registry/test.c",
            "/home/example/.cargo/registry/foo/src/main.rs", r"C:\Users\J\.rustup\toolchains\example",
            r"C:\Users\Сборщик\.cargo\source.rs", "/home/Пример/.cargo/registry/src.c",
            r"C:\Users\建置\.rustup\toolchains\src.c", r"D:\проект/Локальный профиль\build.rs",
        ]:
            for encoding in ("utf-8", "utf-16-le"):
                with self.subTest(encoding=encoding, location=location):
                    fixture.write_bytes(b"MZx" + location.encode(encoding) + b"\0example")
                    with self.assertRaisesRegex(ValueError, "fixture.exe"):
                        check_release_paths(fixture, roots=shared)
        fixture.write_bytes(b"MZ /_/cargo/registry/path.rs C:\\Users\\Public\\desktop.ini")
        check_release_paths(fixture, roots=shared)
        fixture.write_bytes(b"MZx" + "C:/Users/Example\0/.cargo/src.rs".encode("utf-16-le"))
        check_release_paths(fixture, roots=shared)

    def test_release_paths_include_external_build_and_temp_roots(self):
        from installer.build_paths import check_release_paths
        import os

        keys = ("AUDITLEDGER_TOOLCHAIN_ROOT", "CARGO_TARGET_DIR", "TMP", "TEMP", "TMPDIR")
        fixture = self.root / "output.dll"
        env = {name: str(self.root / name / "hidden") for name in keys}
        with mock.patch.dict(os.environ, env, clear=True), mock.patch("installer.build_paths.Path.home",
                                                                      return_value=self.root / "home"):
            for name, path in env.items():
                for encoding in ("utf-8", "utf-16-le"):
                    with self.subTest(name=name, encoding=encoding):
                        fixture.write_bytes(b"MZx" + str(Path(path) / "src" / "file.c").encode(encoding))
                        with self.assertRaisesRegex(ValueError, "output.dll"):
                            check_release_paths(fixture)

    def test_postgres_runtime_is_independent_of_builder_path(self):
        bindir = self.root / "postgres" / "bin"
        bindir.mkdir(parents=True)
        with mock.patch.dict(BUILD.os.environ, {"PATH": "unrelated-build-tools"}), \
                mock.patch.object(BUILD.subprocess, "run") as run:
            BUILD.check_postgres_runtime(self.root)
        self.assertEqual({call.args[0][0].name for call in run.call_args_list},
                         {"postgres.exe", "initdb.exe", "pg_ctl.exe", "psql.exe", "pg_dump.exe", "pg_restore.exe"})
        for call in run.call_args_list:
            self.assertEqual(call.args[0][1:], ["--version"])
            self.assertEqual(call.kwargs["cwd"], bindir)
            self.assertNotIn("unrelated-build-tools", call.kwargs["env"]["PATH"])
            self.assertTrue(call.kwargs["check"])

    def test_missing_postgres_dependency_stops_build(self):
        failure = BUILD.subprocess.CalledProcessError(-1073741515, ["initdb.exe", "--version"])
        with mock.patch.object(BUILD.subprocess, "run", side_effect=failure):
            with self.assertRaisesRegex(ValueError, "0xC0000135"):
                BUILD.check_postgres_runtime(self.root)

    def test_supplement_only_missing_postgres_dlls(self):
        bindir = self.root / "bin"
        bindir.mkdir()
        (bindir / "zlib1.dll").write_bytes(b"original")
        for name in ("zlib1.dll", "libintl-8.dll", "other.dll"):
            (self.root / name).write_bytes(b"supplement")
        BUILD.copy_postgres_runtime(self.root, bindir)
        self.assertEqual((bindir / "zlib1.dll").read_bytes(), b"original")
        self.assertEqual((bindir / "libintl-8.dll").read_bytes(), b"supplement")
        self.assertFalse((bindir / "other.dll").exists())

    def make_inputs(self, name):
        root = self.root / name
        root.mkdir()
        raw_bdu = io.BytesIO()
        with ZipFile(raw_bdu, "w", compression=ZIP_DEFLATED) as archive:
            archive.writestr("vul.xml", """<vulnerabilities count="1"><vul>
                <identifier>BDU:2024-00001</identifier><name>synthetic</name>
            </vul></vulnerabilities>""")
        catalog.write_package(root / "bdu.zip", "bdu", "complete",
                              [("vulxml.zip", bdu.URL, raw_bdu.getvalue())])
        software = json.dumps({
            "current_page": 1, "per_page": 20, "total": 1, "last_page": 1,
            "data": [{"id": "123e4567-e89b-42d3-a456-426614174000",
                      "code": "BDA:2024-0001", "title": "synthetic"}],
        }).encode()
        catalog.write_package(root / "bda.zip", "bda", "selection",
                              [("software-page-0001.json", bda.software_url(1), software)])
        inner = io.BytesIO()
        with ZipFile(inner, "w", compression=ZIP_DEFLATED) as archive:
            archive.writestr("cves/2024/0xxx/CVE-2024-0001.json", b"{}")
        cve_directory = root / "cve"
        cve_directory.mkdir()
        asset_name = "2024-01-01_all_CVEs_at_midnight.zip.zip"
        with ZipFile(cve_directory / "cve-baseline.zip", "w", compression=ZIP_DEFLATED) as archive:
            archive.writestr(asset_name, inner.getvalue())
        data = (cve_directory / "cve-baseline.zip").read_bytes()
        asset = {
            "asset": asset_name,
            "date": "2024-01-01",
            "sha256": hashlib.sha256(data).hexdigest(),
            "size": len(data),
            "url": "https://github.com/CVEProject/cvelistV5/releases/download/cve_2024-01-01_0000Z/" + asset_name,
        }
        (cve_directory / "cve-baseline.json").write_text(json.dumps(asset), encoding="utf-8")
        return SimpleNamespace(
            bdu=root / "bdu.zip", bda=root / "bda.zip", cve=cve_directory,
            bdu_raw=False, bdu_sha256=None, bda_sha256=None, cve_sha256=None,
            assets=root, oval=[], fstec_oval=None, fstec_oval_sha256=None,
        )

    def assert_rejected(self, source, minimums, message):
        args = self.make_inputs(f"{source}-{message.replace(' ', '-')}")
        with mock.patch.object(BUILD, "PRODUCTION_CATALOG_MINIMUMS", minimums, create=True):
            with self.assertRaisesRegex(ValueError, message):
                BUILD.copy_catalogs(args, args.assets / "staged")

    def test_rejects_synthetic_bdu_record_count_and_size(self):
        minimums = {"bdu": {"records": 100_000, "bytes": 1},
                    "bda": {"records": 1, "bytes": 1}, "cve": {"records": 1, "bytes": 1}}
        self.assert_rejected("bdu", minimums, "record count")
        minimums["bdu"] = {"records": 1, "bytes": 16 * 1024**2}
        self.assert_rejected("bdu", minimums, "size")

    def test_rejects_synthetic_bda_record_count_and_size(self):
        minimums = {"bdu": {"records": 1, "bytes": 1},
                    "bda": {"records": 2_500, "bytes": 1}, "cve": {"records": 1, "bytes": 1}}
        self.assert_rejected("bda", minimums, "record count")
        minimums["bda"] = {"records": 1, "bytes": 1024**2}
        self.assert_rejected("bda", minimums, "size")

    def test_rejects_synthetic_cve_record_count_and_size(self):
        minimums = {"bdu": {"records": 1, "bytes": 1}, "bda": {"records": 1, "bytes": 1},
                    "cve": {"records": 400_000, "bytes": 1}}
        self.assert_rejected("cve", minimums, "record count")
        minimums["cve"] = {"records": 1, "bytes": 512 * 1024**2}
        self.assert_rejected("cve", minimums, "size")

    def test_sha256_pin_mismatch_is_fail_closed(self):
        minimums = {source: {"records": 1, "bytes": 1} for source in ("bdu", "bda", "cve")}
        for source in ("bdu", "bda", "cve"):
            with self.subTest(source=source):
                args = self.make_inputs(f"{source}-wrong-sha256")
                setattr(args, f"{source}_sha256", "0" * 64)
                with mock.patch.object(BUILD, "PRODUCTION_CATALOG_MINIMUMS", minimums):
                    with self.assertRaisesRegex(ValueError, "SHA-256"):
                        BUILD.copy_catalogs(args, args.assets / "staged")

    def test_matching_sha256_pins_and_measurements_are_recorded(self):
        args = self.make_inputs("matching-sha256")
        for source, path in (("bdu", args.bdu), ("bda", args.bda),
                             ("cve", args.cve / "cve-baseline.zip")):
            setattr(args, f"{source}_sha256", BUILD.digest(path))
        minimums = {source: {"records": 1, "bytes": 1} for source in ("bdu", "bda", "cve")}
        with mock.patch.object(BUILD, "PRODUCTION_CATALOG_MINIMUMS", minimums):
            manifest = BUILD.copy_catalogs(args, args.assets / "staged")
        for source in ("bdu", "bda", "cve"):
            self.assertEqual(manifest["catalogs"][source]["records"], 1)
            self.assertEqual(manifest["catalogs"][source]["sha256"], getattr(args, f"{source}_sha256"))

    def test_compile_only_needs_only_staging_output_and_compiler(self):
        argv = ["build.py", "--compile-only", "--staging", "src", "--nsis", "makensis", "--output", "out"]
        with mock.patch.object(BUILD.sys, "argv", argv), mock.patch.object(BUILD, "stage") as stage, \
                mock.patch.object(BUILD, "compile_setup") as compile_setup:
            BUILD.main()
        stage.assert_not_called()
        compile_setup.assert_called_once()

    def test_stage_only_does_not_require_a_compiler(self):
        argv = ["build.py", "--stage-only"]
        for name in ("staging", "assets", "postgres", "pg-tools", "age", "server", "worker", "bdu", "bda", "cve"):
            argv.extend((f"--{name}", str(self.root / name)))
        with mock.patch.object(BUILD.sys, "argv", argv), mock.patch.object(BUILD, "stage") as stage, \
                mock.patch.object(BUILD, "compile_setup") as compile_setup:
            BUILD.main()
        stage.assert_called_once()
        compile_setup.assert_not_called()

    def test_rejects_no_op_or_unchecked_source_options(self):
        argv = ["build.py", "--compile-only"]
        for name in ("staging", "assets", "postgres", "pg-tools", "age", "server", "worker",
                     "bdu", "bda", "cve", "nsis", "output"):
            argv.extend((f"--{name}", str(self.root / name)))
        for extra in (["--stage-only"], ["--cve-sha256", "a" * 64], ["--bdu-raw"],
                      ["--oval", "example"], ["--guide", "new.html"]):
            with self.subTest(extra=extra), mock.patch.object(BUILD.sys, "argv", argv + extra), \
                    mock.patch.object(BUILD.sys, "stderr", io.StringIO()), \
                    mock.patch.object(BUILD, "compile_setup") as compile_setup:
                with self.assertRaises(SystemExit) as caught:
                    BUILD.main()
                self.assertEqual(caught.exception.code, 2)
                compile_setup.assert_not_called()

    def test_cli_rejects_malformed_catalog_sha256(self):
        required = ("staging", "assets", "postgres", "pg-tools", "age", "server", "worker",
                    "bdu", "bda", "cve", "nsis", "output")
        for source in ("bdu", "bda", "cve"):
            with self.subTest(source=source):
                argv = ["build.py"]
                for name in required:
                    argv.extend((f"--{name}", str(self.root / name)))
                argv.extend(("--stage-only", "--compile-only", f"--{source}-sha256", "not-a-hash"))
                errors = io.StringIO()
                with mock.patch.object(BUILD.sys, "argv", argv), mock.patch.object(BUILD.sys, "stderr", errors):
                    with self.assertRaises(SystemExit) as raised:
                        BUILD.main()
                self.assertEqual(raised.exception.code, 2)
                self.assertIn("Catalog SHA-256 options require 64 hexadecimal digits", errors.getvalue())

    def test_staged_catalogs_recheck_production_measurements(self):
        args = self.make_inputs("staged-production-minimums")
        destination = args.assets / "staged"
        minimums = {source: {"records": 1, "bytes": 1} for source in ("bdu", "bda", "cve")}
        with mock.patch.object(BUILD, "PRODUCTION_CATALOG_MINIMUMS", minimums):
            BUILD.copy_catalogs(args, destination)
            BUILD.check_staged_catalogs(destination)
        minimums["bdu"]["records"] = 2
        with mock.patch.object(BUILD, "PRODUCTION_CATALOG_MINIMUMS", minimums):
            with self.assertRaisesRegex(ValueError, "record count"):
                BUILD.check_staged_catalogs(destination)
        manifest_path = destination / "manifest.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        del manifest["catalogs"]
        manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "production measurements"):
            BUILD.check_staged_catalogs(destination)


if __name__ == "__main__":
    main()
