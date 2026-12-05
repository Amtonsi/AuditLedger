import os
import subprocess
import unittest
from pathlib import Path
from unittest.mock import patch

from auditledger import collect


@unittest.skipUnless(os.name == "nt", "Windows PowerShell")
class WindowsCollectorTests(unittest.TestCase):
    def test_firewall_uses_system_powershell_without_systemroot_in_environment(self):
        result = subprocess.CompletedProcess([], 0, b'{"name":"Public","enabled":"True"}', b"")
        with (
            patch.dict(os.environ, {}, clear=True),
            patch.object(collect.subprocess, "run", return_value=result) as run,
        ):
            facts = collect.firewall()

        executable = Path(run.call_args.args[0][0])
        self.assertTrue(executable.is_absolute())
        self.assertEqual(executable.name.lower(), "powershell.exe")
        self.assertTrue(executable.is_file())
        self.assertEqual(facts["windows.firewall.public"], {"state": "observed", "value": True})
