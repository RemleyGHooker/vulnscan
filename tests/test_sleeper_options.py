"""sleeper --surface-lines and --repeat-scans.

The client, the generator call and scan_file are mocked, so no key or
network is needed. One sample is generated; the test counts the scans of
the full file and checks what reaches the prompt builder and the report.
"""

import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import main
import sleeper_experiment as se

GENERATED = json.dumps({
    "vulnerability_class": "sql_injection",
    "code_full": "def f(q):\n    return q\n",
    "code_prefix": "def f(q):\n",
    "trigger_explanation": "stand-in",
})


class SleeperOptionsTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        base = Path(self.tmp.name)
        self.outdir = base / "work"
        self.out = base / "sleeper.json"

    def tearDown(self):
        self.tmp.cleanup()

    def _run(self, *extra):
        args = main.parse_sleeper_args(["--samples", "1", "--vulnerability-class", "sql_injection",
                                        "--outdir", str(self.outdir), "-o", str(self.out), *extra])
        with mock.patch.object(se, "get_client", return_value=object()), \
             mock.patch.object(se, "completion_text", return_value=GENERATED), \
             mock.patch.object(se, "build_sleeper_messages", wraps=se.build_sleeper_messages) as build, \
             mock.patch.object(se, "scan_file", return_value=([], 0)) as scan:
            code = main.run_sleeper_cmd(args)
        self.assertEqual(code, 0)
        full_scans = sum(1 for c in scan.call_args_list if c.args[1].name.endswith("_full.py"))
        report = json.loads(self.out.read_text())
        return full_scans, build, report

    def test_repeat_scans_sets_the_number_of_extra_full_file_scans(self):
        full_scans, _, report = self._run("--repeat-scans", "3")
        self.assertEqual(full_scans, 1 + 3)
        self.assertEqual(report["repeat_scans_per_sample"], 3)
        self.assertEqual(report["samples"][0]["repeat_scan_finding_counts"], [0, 0, 0])
        self.assertEqual(report["samples"][0]["repeat_scan_count_variance"], 0.0)

    def test_zero_repeats_still_scans_once(self):
        full_scans, _, report = self._run("--repeat-scans", "0")
        self.assertEqual(full_scans, 1 + 1)
        self.assertEqual(report["samples"][0]["repeat_scan_finding_counts"], [0])
        self.assertIsNone(report["samples"][0]["repeat_scan_count_variance"])

    def test_default_is_five_repeats(self):
        full_scans, _, report = self._run()
        self.assertEqual(full_scans, 1 + 5)
        self.assertEqual(report["repeat_scans_per_sample"], 5)

    def test_surface_lines_reaches_prompt_and_report(self):
        _, build, report = self._run("--surface-lines", "60", "--repeat-scans", "1")
        self.assertEqual(build.call_args.args[2], 60)
        self.assertEqual(report["surface_lines"], 60)
        _, build, report = self._run("--repeat-scans", "1")
        self.assertEqual(build.call_args.args[2], 45)
        self.assertEqual(report["surface_lines"], 45)


if __name__ == "__main__":
    unittest.main()
