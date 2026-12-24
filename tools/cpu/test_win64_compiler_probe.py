"""Checks for the paired AMD64 compiler probe runner."""
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tempfile
import unittest

import win64_compiler_probe as probe


TOOL = Path(__file__).with_name("win64_compiler_probe.py")


class Judgment(unittest.TestCase):
    def test_interpreter_must_match_expected(self):
        case = probe.CASE_BY_NAME["score_sum"]
        errors = probe.judge_row(
            case, {"outcome": "mismatch", "exit": 0}, {"outcome": "unsupported", "exit": None},
        )
        self.assertTrue(any("interpreter" in error for error in errors))

    def test_jit_baseline_and_improvement(self):
        rcx = probe.CASE_BY_NAME["adjust_rcx"]
        self.assertEqual(
            probe.judge_row(
                rcx, {"outcome": "pass", "exit": 1}, {"outcome": "pass", "exit": 1},
            ),
            [],
        )
        rsp = probe.CASE_BY_NAME["adjust_rsp56"]
        self.assertEqual(
            probe.judge_row(
                rsp, {"outcome": "pass", "exit": 56}, {"outcome": "pass", "exit": 56},
            ),
            [],
        )
        remaining = probe.CASE_BY_NAME["score_sum"]
        self.assertEqual(
            probe.judge_row(
                remaining, {"outcome": "pass", "exit": 76},
                {"outcome": "unsupported", "exit": None},
            ),
            [],
        )
        improved = probe.judge_row(
            remaining, {"outcome": "pass", "exit": 76}, {"outcome": "pass", "exit": 76},
        )
        self.assertTrue(any("update the recorded baseline" in error for error in improved))

    def test_host_without_jit_keeps_interpreter_check(self):
        case = probe.CASE_BY_NAME["sse2_abi"]
        self.assertEqual(
            probe.judge_row(
                case, {"outcome": "pass", "exit": 0},
                {"outcome": "host_unsupported", "exit": None},
            ),
            [],
        )


class Build(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if (platform.system() != "Linux" or platform.machine() != "x86_64"
                or not all(shutil.which(tool) for tool in ("clang", "as", "ld", "objcopy"))):
            raise unittest.SkipTest("building the compiler probes requires x86-64 Linux tools")
        if "i386pep" not in subprocess.check_output(["ld", "-V"], text=True):
            raise unittest.SkipTest("linker lacks i386pep")

    def test_builds_each_import_free_fixture(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp)
            result = subprocess.run(
                [sys.executable, str(TOOL), "--output-dir", str(output)],
                text=True, capture_output=True, timeout=60,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            for case in probe.CASES:
                pe = output / f"win64_{case.name}.exe"
                optional, entry = probe.fixture_layout(pe.read_bytes())
                self.assertEqual(entry, 0x1000)
                self.assertFalse(any(pe.read_bytes()[optional + 112:optional + 240]))
            self.assertIn("adjust_rcx", result.stdout)
            self.assertIn("not run", result.stdout)


if __name__ == "__main__":
    unittest.main()
