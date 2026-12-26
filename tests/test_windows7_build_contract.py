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
        self.assertIn("$env:RUSTFLAGS = (@($env:RUSTFLAGS, '--cfg windows_slim_errors') -join ' ').Trim()", wrapper)
        self.assertLess(wrapper.index("$env:RUSTFLAGS"), wrapper.index("bin\\cargo.exe"))


if __name__ == "__main__":
    unittest.main()
