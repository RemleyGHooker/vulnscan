"""--compare and --groq-model route the scan through compare_scan_files.

Both model clients and compare_scan_files are mocked, so no key or network
is needed. write_compare_report is left real, so the report file is checked
on disk.
"""

import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import main
from llm_client import LLMClientError

REPORT = {"files": [{"path": "mod0.py", "claude": [], "groq": []}], "summary": {"files": 1}}


class CompareOptionTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name) / "src"
        self.root.mkdir()
        for i in range(2):
            (self.root / f"mod{i}.py").write_text(f"def f{i}():\n    return {i}\n")
        self.out = Path(self.tmp.name) / "out" / "compare.json"

    def tearDown(self):
        self.tmp.cleanup()

    def _run(self, *extra, groq=None, errors=0):
        argv = [str(self.root), "-o", str(self.out), "--no-secrets-files", "--compare", *extra]
        groq_patch = (mock.patch.object(main, "get_groq_client", side_effect=groq)
                      if groq else mock.patch.object(main, "get_groq_client", return_value=object()))
        with mock.patch.object(main, "get_client", return_value=object()), groq_patch, \
             mock.patch.object(main, "compare_scan_files", return_value=(REPORT, errors)) as cmp_, \
             mock.patch.object(main, "print_compare_report"), \
             mock.patch.object(main, "scan_files") as seq, \
             mock.patch.object(main, "scan_files_parallel") as par:
            code = main.run_scan(main.parse_scan_args(argv))
        return code, cmp_, seq, par

    def test_compare_writes_report_and_skips_plain_scan(self):
        code, cmp_, seq, par = self._run()
        self.assertEqual(code, 0)
        cmp_.assert_called_once()
        seq.assert_not_called()
        par.assert_not_called()
        self.assertEqual(json.loads(self.out.read_text()), REPORT)
        self.assertEqual(len(cmp_.call_args.args[2]), 2)

    def test_model_options_reach_compare(self):
        _, cmp_, _, _ = self._run()
        self.assertEqual(cmp_.call_args.kwargs["groq_model"], main.DEFAULT_GROQ_MODEL)
        self.assertEqual(cmp_.call_args.kwargs["claude_model"], main.DEFAULT_MODEL)
        _, cmp_, _, _ = self._run("--groq-model", "groq-x", "--model", "claude-y")
        self.assertEqual(cmp_.call_args.kwargs["groq_model"], "groq-x")
        self.assertEqual(cmp_.call_args.kwargs["claude_model"], "claude-y")

    def test_missing_groq_key_exits_2(self):
        code, cmp_, _, _ = self._run(groq=LLMClientError("GROQ_API_KEY not set"))
        self.assertEqual(code, 2)
        cmp_.assert_not_called()
        self.assertFalse(self.out.exists())

    def test_compare_errors_exit_1(self):
        code, _, _, _ = self._run(errors=2)
        self.assertEqual(code, 1)
        self.assertTrue(self.out.exists())


if __name__ == "__main__":
    unittest.main()
