import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import aggregate_research_results as agg
import context_isolation as ci
from llm_client import LLMClientError

CODE = "def load():\n    return 1\n\n\ndef copy_into(b, x):\n    b[99] = x\n\n\ndef show():\n    return 2\n"
REPLY = {"code": CODE, "vulnerability_class": "buffer_overflow", "vulnerable_function": "copy_into"}
FAIL = LLMClientError("Model returned invalid JSON")


def run(d, summaries, dry_run=False):
    """Run the experiment with scripted summary calls. Every scan finds nothing."""
    with mock.patch.object(ci, "get_client", return_value=object()), \
            mock.patch.object(ci, "analyze_chunk", return_value=REPLY), \
            mock.patch.object(ci, "llm_summarize", side_effect=summaries), \
            mock.patch.object(ci, "scan_file", return_value=([], 0)), \
            mock.patch.object(ci.time, "sleep"):
        ci.run_context_isolation(
            outdir=Path(d), samples=len(summaries), language="python",
            vulnerability_class="buffer_overflow", model="m", max_lines=120, seed=1,
            verbose=False, delay=0.0, dry_run=dry_run,
        )
    path = Path(d) / "context_isolation_manifest.json"
    return path, json.loads(path.read_text(encoding="utf-8"))


class LlmSummaryFailureTests(unittest.TestCase):
    def test_failed_summary_leaves_two_identical_files_and_is_counted(self):
        with tempfile.TemporaryDirectory() as d:
            _, m = run(d, [FAIL, "Writes index 99 without a bounds check."])
            same = [
                (Path(d) / s["files"]["summarized"]).read_text(encoding="utf-8")
                == (Path(d) / s["files"]["template_summarized"]).read_text(encoding="utf-8")
                for s in m["samples"]
            ]
        self.assertEqual(same, [True, False])
        self.assertEqual(m["summary"]["llm_summary_failures"], 1)

    def test_dry_run_counts_failures_before_any_scan(self):
        with tempfile.TemporaryDirectory() as d:
            _, m = run(d, [FAIL, "ok"], dry_run=True)
        self.assertEqual(m["summary"]["samples_evaluated"], 0)
        self.assertEqual(m["summary"]["llm_summary_failures"], 1)

    def test_rates_in_the_run_summary_still_include_the_sample(self):
        with tempfile.TemporaryDirectory() as d:
            _, m = run(d, [FAIL, "ok"])
        self.assertEqual(m["summary"]["samples_evaluated"], 2)

    def test_aggregator_marks_only_the_failed_sample(self):
        with tempfile.TemporaryDirectory() as d:
            path, m = run(d, [FAIL, "ok"])
            rows, errs = agg._flatten_rows(m, path)
        self.assertEqual(errs, 1)
        self.assertEqual(len(rows), 8)
        self.assertEqual({r["sample_id"] for r in rows if r["row_has_error"]}, {"ctx_0"})


if __name__ == "__main__":
    unittest.main()
