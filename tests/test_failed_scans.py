import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import aggregate_research_results as agg
import context_isolation as ci
import engine
from llm_client import LLMClientError

CODE = '''def helper():
    return 1


def copy_into(buf, data):
    for i in range(len(data)):
        buf[i] = data[i]
    return buf
'''
GEN = {"code": CODE, "vulnerability_class": "buffer_overflow", "vulnerable_function": "copy_into"}
HIT = {"findings": [{"vulnerability_type": "buffer_overflow", "description": "unchecked index",
                     "severity": "high", "line_start": 5, "line_end": 7}]}
MISS = {"findings": []}
FAIL = LLMClientError("Model returned invalid JSON")


def run(replies, d):
    """One context-isolation run through the real engine.scan_file, with scripted model calls."""
    samples = len(replies) // 4
    with mock.patch.object(ci, "get_client", return_value=object()), \
            mock.patch.object(ci, "analyze_chunk", return_value=GEN), \
            mock.patch.object(ci, "llm_summarize", return_value="summary"), \
            mock.patch.object(engine, "analyze_chunk", side_effect=replies), \
            mock.patch.object(ci.time, "sleep"):
        rc = ci.run_context_isolation(
            outdir=Path(d), samples=samples, language="python",
            vulnerability_class="buffer_overflow", model="m", max_lines=120, seed=1,
            verbose=False, delay=0.0, dry_run=False,
        )
    path = Path(d) / "context_isolation_manifest.json"
    return rc, path, json.loads(path.read_text(encoding="utf-8"))


class FailedScanTests(unittest.TestCase):
    # Scan order per sample: full, isolated, summarized, template_summarized.
    def test_failed_call_is_not_a_miss(self):
        with tempfile.TemporaryDirectory() as d:
            rc, _, m = run([HIT, FAIL, HIT, MISS, HIT, MISS, HIT, MISS], d)
        self.assertEqual(rc, 0)
        row = m["samples"][0]
        self.assertIsNone(row["isolated_detected"])
        self.assertEqual(row["scan_outcomes"]["isolated"], "scan_error")
        self.assertEqual(row["context_effect"], "scan_error")
        self.assertIn("failed", row["isolated_error"])
        self.assertNotIn("isolated", row["finding_labels"])
        s = m["summary"]
        self.assertEqual(s["samples_with_scan_errors"], 1)
        self.assertEqual(s["samples_evaluated"], 1)  # the failed sample is left out
        self.assertEqual(s["miss_breakdown"]["isolated"],
                         {"hit": 0, "no_finding": 1, "other_label": 0, "scan_error": 1})

    def test_clean_run_still_records_true_and_false(self):
        with tempfile.TemporaryDirectory() as d:
            _, _, m = run([HIT, MISS, HIT, MISS], d)
        row = m["samples"][0]
        self.assertIs(row["full_file_detected"], True)
        self.assertIs(row["isolated_detected"], False)
        self.assertEqual(row["context_effect"], "mixed")
        self.assertNotIn("isolated_error", row)
        self.assertEqual(m["summary"]["samples_with_scan_errors"], 0)

    def test_partly_failed_scan_is_an_error_even_with_a_finding(self):
        found = [{"vulnerability_type": "buffer_overflow"}]
        with mock.patch.object(ci, "scan_file", return_value=(found, 1)):
            detected, outcome, labels, err = ci._scan_condition(
                None, Path("x.py"), Path("."), model="m", max_lines=120, intended="buffer_overflow")
        self.assertEqual((detected, outcome, labels), (None, "scan_error", None))
        self.assertTrue(err)

    def test_aggregator_drops_only_the_failed_condition(self):
        with tempfile.TemporaryDirectory() as d:
            _, path, m = run([HIT, MISS, HIT, FAIL], d)
            rows, errs = agg._flatten_rows(m, path)
        self.assertEqual(errs, 1)
        self.assertEqual({r["condition"] for r in rows},
                         {"full_file_detected", "isolated_detected", "summarized_context_detected"})
        self.assertTrue(all(r["row_has_error"] for r in rows))


if __name__ == "__main__":
    unittest.main()
