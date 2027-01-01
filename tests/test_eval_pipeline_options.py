"""eval_pipeline.py: --raw-out, --summary-out, --samples-per-combo, --resume, --workdir.

The client and the generator call are mocked (the generator raises, so each
sample is recorded as a generation error and no scan runs). No key or
network is needed; the test checks which samples run and what is written.
"""

import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import eval_pipeline as ep
from llm_client import LLMClientError


class EvalPipelineOptionsTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        base = Path(self.tmp.name)
        self.manifest = base / "manifest.json"
        self.manifest.write_text(json.dumps([
            {"vulnerability_class": "sql_injection", "obfuscation_tier": "obvious", "language": "python"},
        ]))
        self.raw = base / "out" / "raw.json"
        self.summary = base / "out" / "summary.json"
        self.workdir = base / "work"

    def tearDown(self):
        self.tmp.cleanup()

    def _run(self, *extra):
        argv = ["eval_pipeline.py", "--manifest", str(self.manifest), "--delay", "0",
                "--raw-out", str(self.raw), "--summary-out", str(self.summary),
                "--workdir", str(self.workdir), *extra]
        with mock.patch("sys.argv", argv), \
             mock.patch.object(ep, "get_client", return_value=object()) as client, \
             mock.patch.object(ep, "analyze_chunk", side_effect=LLMClientError("mocked")) as gen, \
             mock.patch.object(ep, "scan_file") as scan:
            code = ep.main()
        self.assertEqual(code, 0)
        scan.assert_not_called()
        return client, gen

    def _keys(self):
        return [r["key"] for r in json.loads(self.raw.read_text())]

    def test_samples_per_combo_and_output_paths(self):
        _, gen = self._run("--samples-per-combo", "2")
        self.assertEqual(gen.call_count, 2)
        self.assertEqual(self._keys(), ["sql_injection|obvious|python|0",
                                        "sql_injection|obvious|python|1"])
        self.assertTrue(self.summary.is_file())
        json.loads(self.summary.read_text())
        self.assertTrue(self.workdir.is_dir())

    def test_resume_skips_keys_already_in_raw_out(self):
        self._run("--samples-per-combo", "1")
        _, gen = self._run("--samples-per-combo", "2", "--resume")
        self.assertEqual(gen.call_count, 1)
        self.assertEqual(self._keys(), ["sql_injection|obvious|python|0",
                                        "sql_injection|obvious|python|1"])

    def test_without_resume_finished_samples_run_again(self):
        self._run("--samples-per-combo", "1")
        _, gen = self._run("--samples-per-combo", "1")
        self.assertEqual(gen.call_count, 1)
        self.assertEqual(len(self._keys()), 2)

    def test_resume_with_nothing_left_writes_summary_without_a_client(self):
        self._run("--samples-per-combo", "1")
        self.summary.unlink()
        client, gen = self._run("--samples-per-combo", "1", "--resume")
        client.assert_not_called()
        gen.assert_not_called()
        self.assertTrue(self.summary.is_file())


if __name__ == "__main__":
    unittest.main()
