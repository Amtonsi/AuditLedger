import json
import os
import unittest

from auditledger import windows_audit


@unittest.skipUnless(os.getenv("AUDIT_TEST_WINDOWS_RANGES"), "requires the built Rust library")
class WindowsNativeTests(unittest.TestCase):
    def test_native_ranges_match_python(self):
        installed = (10, 0, 19045, 4000)
        affected = {
            "product": windows_audit.WINDOWS_PRODUCT + " for x64-based Systems",
            "vendor": "Microsoft", "platforms": ["x64"],
        }
        base = {"version": "10.0.19045.0", "status": "affected"}
        groups = [
            [{**base, "lessThan": "10.0.19045.4000"}],
            [{**base, "lessThanOrEqual": "10.0.19045.4000"}],
            [{**base, "lessThan": "10.0.19046.4001"}],
            [{**base, "version": "10.0.19045.4000", "status": "unaffected"}],
            [{**base, "lessThan": "10.0.19045.5000", "changes": [
                {"at": "10.0.19045.4000", "status": "unaffected"},
                {"at": "10.0.19045.4700", "status": "affected"},
            ]}],
            [{**base, "lessThan": "10.0.19045.5000", "changes": [
                {"at": "10.0.19045.4000", "status": "unaffected"},
                {"at": "10.0.19045.4000", "status": "affected"},
            ]}],
            [{**base, "lessThan": "10.0.19045.5000", "changes": {}}],
            [{**base, "version": "10.00.19045.4000", "lessThanOrEqual": "10.0.19045.5000"}],
            [{**base, "version": "10.0.19045.4000\n"}],
            [{**base, "lessThanOrEqual": "10.0.19045.4000", "unused": "same range"}],
            [{**base, "lessThan": "10.0.19045.4000", "lessThanOrEqual": None}],
        ]
        expected = [list(windows_audit.windows_rules({**affected, "versions": rows}, installed, None))
                    for rows in groups]
        result = windows_audit.native_windows_rules(os.environ["AUDIT_TEST_WINDOWS_RANGES"], installed,
                                                    dict(enumerate(groups)))
        self.assertIsNotNone(result)
        self.assertEqual(list(result.values()), json.loads(json.dumps(expected)))
