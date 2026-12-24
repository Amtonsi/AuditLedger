from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[1]


class Windows7BuildContractTests(unittest.TestCase):
    def test_agent_wrapper_applies_slim_errors_to_all_crate_dependencies(self):
        wrapper = (ROOT / "installer/agents/cargo-windows-agent.ps1").read_text(encoding="utf-8")
        self.assertIn("$env:RUSTFLAGS = (@($env:RUSTFLAGS, '--cfg windows_slim_errors') -join ' ').Trim()", wrapper)
        self.assertLess(wrapper.index("$env:RUSTFLAGS"), wrapper.index("bin\\cargo.exe"))


if __name__ == "__main__":
    unittest.main()
