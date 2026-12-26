import os
from pathlib import Path
import unittest
import xml.etree.ElementTree as ET


ROOT = Path(__file__).resolve().parents[1]


class Windows7BuildContractTests(unittest.TestCase):
    def check_manifest(self, data):
        supported = ET.fromstring(data).iter("{urn:schemas-microsoft-com:compatibility.v1}supportedOS")
        ids = {item.attrib["Id"].lower() for item in supported}
        self.assertLessEqual({
            "{35138b9a-5d96-4fbd-8e2d-a2440225f93a}",  # Windows 7
            "{4a2f28e3-53b9-4441-ba9c-d69d4a4a6e38}",  # Windows 8
            "{1f676c76-80e1-4239-95bb-83d0f6d0da78}",  # Windows 8.1
            "{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}",  # Windows 10 and 11
        }, ids)

    def test_agent_declares_compatibility_without_requesting_elevation(self):
        source = (ROOT / "windows-agent/app.manifest").read_bytes()
        self.check_manifest(source)
        self.assertNotIn(b"requireAdministrator", source)
        self.assertNotIn(b"highestAvailable", source)

    @unittest.skipUnless(os.name == "nt", "Windows resources")
    def test_packaged_exe_embeds_the_process_compatibility_manifest(self):
        import ctypes
        from ctypes import wintypes as w

        dll = ctypes.WinDLL("kernel32", use_last_error=True)
        for name, result, params in (
            ("LoadLibraryExW", w.HMODULE, [w.LPCWSTR, w.HANDLE, w.DWORD]),
            ("FreeLibrary", w.BOOL, [w.HMODULE]),
            ("FindResourceW", w.HRSRC, [w.HMODULE, ctypes.c_void_p, ctypes.c_void_p]),
            ("SizeofResource", w.DWORD, [w.HMODULE, w.HRSRC]),
            ("LoadResource", w.HGLOBAL, [w.HMODULE, w.HRSRC]),
            ("LockResource", ctypes.c_void_p, [w.HGLOBAL]),
        ):
            fn = getattr(dll, name)
            fn.restype, fn.argtypes = result, params
        exe = ROOT / "windows-agent/target/release/auditledger-agent.exe"
        # Map only resources as data, without running the executable.
        module = dll.LoadLibraryExW(str(exe), None, 0x02 | 0x20)
        self.assertTrue(module, "Windows agent must be built before running package tests")
        try:
            resource = dll.FindResourceW(module, 1, 24)
            self.assertTrue(resource, "missing application manifest (RT_MANIFEST, ID 1)")
            size = dll.SizeofResource(module, resource)
            self.assertTrue(0 < size <= 131072)
            handle = dll.LoadResource(module, resource)
            self.assertTrue(handle)
            ptr = dll.LockResource(handle)
            self.assertTrue(ptr)
            self.check_manifest(ctypes.string_at(ptr, size))
        finally:
            dll.FreeLibrary(module)

    def test_agent_wrapper_applies_slim_errors_to_all_crate_dependencies(self):
        wrapper = (ROOT / "installer/agents/cargo-windows-agent.ps1").read_text(encoding="utf-8")
        self.assertIn("-SlimWindowsErrors", wrapper)
        self.assertLess(wrapper.index("Set-AuditLedgerBuildPaths"), wrapper.index("bin\\cargo.exe"))

    @unittest.skipUnless(os.name == "nt", "PowerShell on the Windows build host")
    def test_private_paths_use_both_separators_preserve_caller_flags_and_support_spaces(self):
        import json
        import shlex
        import subprocess

        powershell = r"""
$ErrorActionPreference = 'Stop'
. '.\installer\build-paths.ps1'
$env:CARGO_HOME = 'C:\Users\Test Author\Kit\cargo'
$env:CARGO_TARGET_DIR = 'C:\Users\Test Author\QA\target'
$env:USERPROFILE = 'C:\Users\Test Author'
$env:RUSTFLAGS = '--cfg previous'
$env:CFLAGS_x86_64_pc_windows_gnu = '-O2 -ID:\SDK\include'
$env:TARGET_CXXFLAGS = '-ID:\SDK2\include'
$env:CFLAGS = '-IC:\Global\include'
if ($env:CC_SHELL_ESCAPED_FLAGS -eq '1') {
    $env:CFLAGS_x86_64_pc_windows_gnu = "-O2 '-ID:\SDK\include'"
    $env:TARGET_CXXFLAGS = "'-ID:\SDK2\include'"
    $env:CFLAGS = "'-IC:\Global\include'"
}
Set-AuditLedgerBuildPaths -Repository "C:\Users\Test Author\QA\Sam's Code" -ToolchainRoot 'C:\Users\Test Author\Kit' -SlimWindowsErrors
[pscustomobject]@{
    rust=$env:CARGO_ENCODED_RUSTFLAGS.Split([char]31)
    flags=$env:CFLAGS_x86_64_pc_windows_gnu
    cpp=$env:TARGET_CXXFLAGS
    globalFlags=$env:CFLAGS
    quoted=$env:CC_SHELL_ESCAPED_FLAGS
} | ConvertTo-Json -Compress
"""
        for encoded, escaped in (("", ""), ("--cfg\x1fprevious", "1"), ("", "false")):
            with self.subTest(encoded=bool(encoded), escaped=escaped):
                env = dict(os.environ, CARGO_ENCODED_RUSTFLAGS=encoded, CC_SHELL_ESCAPED_FLAGS=escaped)
                output = subprocess.check_output(
                    ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", powershell],
                    cwd=ROOT, env=env, timeout=60,
                )
                data = json.loads(output)
                flags = data["rust"]
                self.assertEqual(flags[:4], ["--cfg", "previous", "--cfg", "windows_slim_errors"])
                self.assertEqual(data["quoted"], "1")
                cc = shlex.split(data["flags"])
                self.assertEqual(cc[:2], ["-O2", r"-ID:\SDK\include"])
                self.assertEqual(shlex.split(data["cpp"]), [r"-ID:\SDK2\include"])
                self.assertEqual(shlex.split(data["globalFlags"]), [r"-IC:\Global\include"])
                for sep in ("\\", "/"):
                    for path, tag in (("QA/Sam's Code", "source"), ("Kit/cargo", "cargo"), ("QA/target", "target")):
                        mapping = ("C:/Users/Test Author/" + path).replace("/", sep) + "=/_/" + tag
                        self.assertIn("--remap-path-prefix=" + mapping, flags)
                        self.assertIn("-ffile-prefix-map=" + mapping, cc)
                        parent = "C:/Users/Test Author".replace("/", sep) + "=/_/profile"
                        self.assertLess(flags.index("--remap-path-prefix=" + parent),
                                        flags.index("--remap-path-prefix=" + mapping))


class Windows7PECompatibilityTests(unittest.TestCase):
    def setUp(self):
        from types import SimpleNamespace as Row
        from scripts.acceptance.check_windows7_agent import check_compatibility

        self.check = check_compatibility
        self.directory = [Row(VirtualAddress=0) for _ in range(14)]
        self.header = Row(MajorSubsystemVersion=6, MinorSubsystemVersion=1, Magic=0x20B,
                          DATA_DIRECTORY=self.directory)
        self.image = Row(FILE_HEADER=Row(Machine=0x8664), OPTIONAL_HEADER=self.header,
                         DIRECTORY_ENTRY_IMPORT=[Row(dll=b"kernel32.dll", imports=[Row(name=b"GetVersion")])])
        self.late = Row(dll=b"normal.dll", imports=[Row(name=b"Example"), Row(name=None)])

    def test_reads_both_import_tables_and_requires_delayed_names(self):
        self.assertEqual(self.check(self.image)["functions"], 1)
        self.directory[13].VirtualAddress = 4096
        with self.assertRaisesRegex(ValueError, "delay imports"):
            self.check(self.image)
        self.image.DIRECTORY_ENTRY_DELAY_IMPORT = [self.late]
        self.assertEqual(self.check(self.image)["functions"], 3)
        self.late.imports[0].name = b"RoGetActivationFactory"
        with self.assertRaisesRegex(ValueError, "Runtime import"):
            self.check(self.image)
        self.late.dll = b"COMBASE.DLL"
        with self.assertRaisesRegex(ValueError, "Runtime library"):
            self.check(self.image)

    def test_rejects_newer_subsystem_missing_imports_and_other_architectures(self):
        self.header.MinorSubsystemVersion = 2
        with self.assertRaisesRegex(ValueError, "subsystem"):
            self.check(self.image)
        self.header.MinorSubsystemVersion = 1
        self.image.DIRECTORY_ENTRY_IMPORT = []
        with self.assertRaisesRegex(ValueError, "static imports"):
            self.check(self.image)
        self.image.FILE_HEADER.Machine = 0x14C
        with self.assertRaisesRegex(ValueError, "x64"):
            self.check(self.image)


if __name__ == "__main__":
    unittest.main()
