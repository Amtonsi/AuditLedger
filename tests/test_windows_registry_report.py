"""The Python importer must preserve the same registry evidence as the native server."""

import json
import unittest

from auditledger import folder_snapshots
from auditledger.managed_inventory import windows_report


class WindowsRegistryReportTests(unittest.TestCase):
    root = r"HKEY_LOCAL_MACHINE\SOFTWARE\Example"
    name = root + "!Version"

    def normalize(self, facts):
        payload = {"platform": "windows", "os": "Windows", "registry_facts": facts}
        return windows_report(json.dumps(payload).encode())

    @staticmethod
    def value(kind="reg_sz", value="1.0", view="32_bit"):
        return {"windows_view": view, "status": "complete", "type": kind, "value": value}

    def test_unnamed_registry_value_preserves_empty_and_unexpanded_strings(self):
        facts = {
            self.root: [{"windows_view": "32_bit", "status": "complete"}],
            self.root + "!": [self.value(value=""), self.value("reg_expand_sz", r"%EXAMPLE%\App", "64_bit")],
        }
        self.assertEqual(self.normalize(facts)["registry_facts"], facts)

    def test_round_trip_keeps_distinct_views_and_only_supported_fields(self):
        row = self.value()
        missing = {"windows_view": "64_bit", "status": "absent"}
        present = {"windows_view": "64_bit", "status": "complete"}
        dword = self.value("reg_dword", "4294967295")
        expected = {self.name: [row, missing], self.root: [present], self.root + "!Number": [dword]}
        supplied = {**expected, self.name: [dict(row, ignored="do not retain"), row, missing]}
        report = self.normalize(supplied)
        self.assertEqual(report["registry_facts"], expected)
        self.assertEqual(self.normalize(report["registry_facts"])["registry_facts"], expected)

    def test_conflicts_stay_unavailable_even_if_last_row_is_valid(self):
        good = self.value()
        unknown = {"windows_view": "32_bit", "status": "unavailable"}
        other = self.value(view="64_bit")
        source = {self.name: [good, self.value(value="2"), other, good]}
        self.assertEqual(self.normalize(source)["registry_facts"], {self.name: [unknown, other]})

    def test_only_a_linked_file_continuation_can_inherit_omitted_facts(self):
        from auditledger.catalog import CatalogError

        host = {"platform": "windows", "os": "Microsoft Windows 10 Pro", "host": "EXAMPLE",
                "release": "10.0.19045", "build": "19045", "revision": 1,
                "architecture": "64-bit", "role": "workstation", "product_type": 1}
        stamp = "a" * 64
        cursor = {"version": 1, "stamp": stamp, "root": 0, "frames": [{"path": "C:\\", "after": "first.exe"}]}
        original = {self.name: [self.value()]}

        def parse(*, first=False, previous=None, extra=None):
            files = {"all_local_disks": True, "status": "partial" if first else "complete",
                     "roots": ["C:\\"], "files_seen": 1}
            inventory = {**host, "software_coverage": {"files": files},
                         "file_walk_progress": {"stamp": stamp, "resumed": not first,
                                                "next": cursor if first else None}, **(extra or {})}
            body = {"format": folder_snapshots.COLLECTOR, "platform": "windows", "sections": {},
                    "inventory": inventory, "file_walk_only": not first}
            return folder_snapshots.parse(json.dumps(body).encode(), "192.0.2.42", file_walk_scope="example",
                                          file_walk_previous=previous)

        base = parse(first=True, extra={"registry_facts": original})
        with self.assertRaises(CatalogError):
            parse()
        transferred = parse(previous=base)
        self.assertEqual(transferred["registry_facts"], original)
        self.assertIsNone(transferred["registry_facts_at"])
        for metadata, expected in [
            ({"facts_captured_at": "2026-01-01T00:00:00Z"}, "2026-01-01T00:00:00Z"),
            ({"facts_captured_at": "2026-01-01T00:00:00Z", "facts_time_source": "received"}, None),
            ({"facts_captured_at": "2026-01-01T00:00:00Z", "registry_facts_inherited": True}, None),
            ({"facts_captured_at": "2026-01-01T00:00:00Z", "registry_facts_inherited": True,
              "registry_facts_at": "2025-12-01T01:02:03+03:00"}, "2025-12-01T01:02:03+03:00"),
        ]:
            with self.subTest(metadata=metadata):
                self.assertEqual(parse(previous={**base, **metadata})["registry_facts_at"], expected)
        for data in (None, {}, {self.name: [{"windows_view": "32_bit", "status": "unavailable"}]},
                     {self.name: [self.value(value="2.0")]}):
            with self.subTest(latest=data):
                new = parse(previous=base, extra={"registry_facts": data})
                self.assertNotIn("registry_facts_inherited", new)
                self.assertEqual(new.get("registry_facts"), data or None)

    def test_invalid_values_do_not_claim_absence_or_presence(self):
        cases = [
            (self.name, self.value("reg_dword", "4294967296")),
            (self.name, self.value("reg_dword", "-1")),
            (self.name, self.value("reg_dword", "1_0")),
            (self.name, self.value("reg_dword", True)),
            (self.name, self.value("reg_binary")),
            (self.name, self.value(value="nul\0")),
            (self.name, self.value(value="Ж" * 16385)),
            (self.name, {"windows_view": "32_bit", "status": "complete"}),
            (self.name, {"windows_view": "32_bit", "status": "absent", "type": None}),
            (self.root, self.value()),
        ]
        for path, value in cases:
            with self.subTest(path=path, kind=value.get("type")):
                facts = self.normalize({path: [value]})["registry_facts"]
                self.assertEqual(facts[path], [{"windows_view": "32_bit", "status": "unavailable"}])

    def test_invalid_paths_unbounded_rows_and_unsupported_views_are_discarded(self):
        for invalid in (
            None, [], {}, {r"HKEY_CURRENT_USER\Example": [self.value()]},
            {"HKEY_LOCAL_MACHINE\\": [self.value()]}, {self.name + "\n": [self.value()]},
            {self.root + "Ж" * 1024: [self.value()]}, {self.name: [self.value()] * 9},
            {self.name: [None, {}, self.value(view="unsupported")]},
            {self.name + str(i): [self.value()] for i in range(4097)},
        ):
            with self.subTest(size=len(invalid) if invalid is not None else None):
                self.assertNotIn("registry_facts", self.normalize(invalid))
