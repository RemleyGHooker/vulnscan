"""--max-files keeps only the first N discovered files before the scan.

The model client and the scan functions are mocked, so no key or network
is needed; the test counts the files that reach the scan call.
"""

import tempfile
import unittest
from pathlib import Path
from unittest import mock

import main


class MaxFilesTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        for i in range(5):
            (self.root / f"mod{i}.py").write_text(f"def f{i}():\n    return {i}\n")
        self.out = self.root / "report.json"

    def tearDown(self):
        self.tmp.cleanup()

    def _scanned(self, *extra):
        argv = [str(self.root), "-o", str(self.out), "--no-secrets-files", *extra]
        with mock.patch.object(main, "get_client", return_value=object()), \
             mock.patch.object(main, "scan_files", return_value=([], 0)) as seq, \
             mock.patch.object(main, "scan_files_parallel", return_value=([], 0)) as par:
            code = main.run_scan(main.parse_scan_args(argv))
        self.assertEqual(code, 0)
        calls = seq.call_args_list + par.call_args_list
        self.assertEqual(len(calls), 1)
        return calls[0].args[1]

    def test_limit_keeps_first_n(self):
        files = self._scanned("--max-files", "2")
        self.assertEqual(len(files), 2)
        all_files = self._scanned()
        self.assertEqual(files, all_files[:2])

    def test_zero_means_no_limit(self):
        self.assertEqual(len(self._scanned("--max-files", "0")), 5)

    def test_limit_applies_to_sequential_path(self):
        files = self._scanned("--max-files", "3", "--parallel-workers", "1")
        self.assertEqual(len(files), 3)


if __name__ == "__main__":
    unittest.main()
