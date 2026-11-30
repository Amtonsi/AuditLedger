import unittest

from auditledger import linux_cpe, managed_inventory


class LinuxCpeTests(unittest.TestCase):
    criteria = "cpe:2.3:o:canonical:ubuntu_linux:24.04:*:*:*:*:*:*:*"

    def test_only_literal_os_identity_and_leaf_are_accepted(self):
        self.assertEqual(linux_cpe.normalize('"cpe:/o:canonical:ubuntu_linux:24.04"'), self.criteria)
        self.assertIsNone(linux_cpe.normalize('cpe:/a:canonical:ubuntu_linux:24.04'))
        self.assertIsNone(linux_cpe.normalize('cpe:/o:canonical:ubuntu_linux:*'))
        entry = {"vulnerable": True, "criteria": self.criteria}
        doc = {"configurations": [{"nodes": [{"operator": "OR", "cpeMatch": [entry]}]}]}
        self.assertTrue(linux_cpe.matches(doc, self.criteria))
        self.assertFalse(linux_cpe.matches({**doc, "vulnStatus": "Rejected"}, self.criteria))
        entry["versionEndExcluding"] = "24.05"
        self.assertFalse(linux_cpe.matches(doc, self.criteria))
        entry.pop("versionEndExcluding")
        doc["configurations"][0]["nodes"].append({"operator": "OR", "cpeMatch": [entry]})
        self.assertFalse(linux_cpe.matches(doc, self.criteria))

    def test_linux_inventory_preserves_cpe_from_the_os_release_document(self):
        raw = (b'host\tedge\nos\tLinux\nrelease\t6.8\narchitecture\tx86_64\nmanager\tdpkg\n'
               b'ID\tubuntu\nVERSION_ID\t"24.04"\nCPE_NAME\t"cpe:/o:canonical:ubuntu_linux:24.04"\n')
        self.assertEqual(managed_inventory.linux_report(raw)["cpe"], self.criteria)
