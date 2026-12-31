"""--parallel-workers picks the scan path and the worker count.

The model clients and scan functions are mocked, so no key or network is
needed; the test checks which scan function is called and with how many
workers.
"""

import tempfile
import unittest
from pathlib import Path
from unittest import mock

import main


class ParallelWorkersTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        for i in range(3):
            (self.root / f"mod{i}.py").write_text(f"def f{i}():\n    return {i}\n")
        self.out = self.root / "report.json"

    def tearDown(self):
        self.tmp.cleanup()

    def _run(self, *extra):
        argv = [str(self.root), "-o", str(self.out), "--no-secrets-files", *extra]
        with mock.patch.object(main, "get_client", return_value=object()), \
             mock.patch.object(main, "scan_files", return_value=([], 0)) as seq, \
             mock.patch.object(main, "scan_files_parallel", return_value=([], 0)) as par:
            code = main.run_scan(main.parse_scan_args(argv))
        self.assertEqual(code, 0)
        return seq, par

    def test_default_is_parallel_with_four_workers(self):
        seq, par = self._run()
        seq.assert_not_called()
        par.assert_called_once()
        self.assertEqual(par.call_args.kwargs["max_workers"], 4)

    def test_custom_worker_count_is_passed(self):
        seq, par = self._run("--parallel-workers", "6")
        seq.assert_not_called()
        self.assertEqual(par.call_args.kwargs["max_workers"], 6)

    def test_one_and_zero_run_sequentially(self):
        for n in ("1", "0"):
            with self.subTest(workers=n):
                seq, par = self._run("--parallel-workers", n)
                seq.assert_called_once()
                par.assert_not_called()

    def _compare_workers(self, n):
        argv = [str(self.root), "-o", str(self.out), "--no-secrets-files",
                "--compare", "--parallel-workers", n]
        with mock.patch.object(main, "get_client", return_value=object()), \
             mock.patch.object(main, "get_groq_client", return_value=object()), \
             mock.patch.object(main, "compare_scan_files", return_value=({}, 0)) as cmp_, \
             mock.patch.object(main, "write_compare_report"), \
             mock.patch.object(main, "print_compare_report"):
            code = main.run_scan(main.parse_scan_args(argv))
        self.assertEqual(code, 0)
        return cmp_.call_args.kwargs["max_workers"]

    def test_compare_clamps_workers_to_three(self):
        self.assertEqual(self._compare_workers("8"), 3)
        self.assertEqual(self._compare_workers("2"), 2)
        self.assertEqual(self._compare_workers("0"), 1)


if __name__ == "__main__":
    unittest.main()
