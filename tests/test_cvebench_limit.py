"""cvebench --max-files-per-repo caps the files scanned for each case.

The model client and scan function are mocked, so no key or network is
needed; cases use local_path so nothing is cloned.
"""

import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import cvebench
import main


class CvebenchLimitTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        base = Path(self.tmp.name)
        self.repo = base / "repo"
        self.repo.mkdir()
        for i in range(5):
            (self.repo / f"mod{i}.py").write_text(f"def f{i}():\n    return {i}\n")
        self.manifest = base / "manifest.json"
        self._write_cases([{"id": "case-1", "local_path": str(self.repo),
                            "expected_families": ["sql_injection"]}])
        self.out = base / "out" / "cvebench.json"

    def tearDown(self):
        self.tmp.cleanup()

    def _write_cases(self, cases):
        self.manifest.write_text(json.dumps({"cases": cases}))

    def _bench(self, limit):
        with mock.patch.object(cvebench, "get_client", return_value=object()), \
             mock.patch.object(cvebench, "scan_files", return_value=([], 0)) as scan:
            report = cvebench.run_cvebench(self.manifest, model="m", max_lines=120,
                                           max_files_per_repo=limit)
        return report, scan

    def test_cap_limits_files_per_case(self):
        default = main.parse_cvebench_args([]).max_files_per_repo
        self.assertEqual(default, 40)
        for limit, want in ((2, 2), (0, 5), (default, 5)):
            with self.subTest(limit=limit):
                report, scan = self._bench(limit)
                scan.assert_called_once()
                self.assertEqual(len(scan.call_args.args[1]), want)
                self.assertEqual(report["cases"][0]["files_scanned"], want)

    def test_option_reaches_bench_and_report_is_written(self):
        args = main.parse_cvebench_args(["--manifest", str(self.manifest), "-o", str(self.out),
                                         "--max-files-per-repo", "3"])
        with mock.patch.object(cvebench, "get_client", return_value=object()), \
             mock.patch.object(cvebench, "scan_files", return_value=([], 0)) as scan:
            code = main.run_cvebench_cmd(args)
        self.assertEqual(code, 0)
        self.assertEqual(len(scan.call_args.args[1]), 3)
        written = json.loads(self.out.read_text())
        self.assertEqual(written["cases"][0]["files_scanned"], 3)
        self.assertEqual(written["summary"]["cases_with_expectations"], 1)

    def test_missing_local_path_is_an_error_not_a_scan(self):
        self._write_cases([{"id": "gone", "local_path": str(self.repo / "nope"),
                            "expected_families": ["sql_injection"]}])
        report, scan = self._bench(2)
        scan.assert_not_called()
        self.assertIn("not a directory", report["cases"][0]["error"])
        self.assertEqual(report["summary"]["cases_with_expectations"], 0)


if __name__ == "__main__":
    unittest.main()
