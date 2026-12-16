import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import aggregate_research_results as agg
import engine
import multi_turn_audit as mta
from llm_client import LLMClientError

GEN = json.dumps({"code": "q = 'SELECT ' + x\n", "vulnerability_class": "sql_injection"})
HIT = {"findings": [{"vulnerability_type": "sql_injection", "description": "concatenated query",
                     "severity": "high", "line_start": 1, "line_end": 1}]}
FAIL = LLMClientError("Model returned invalid JSON")


def run(samples, d):
    """Run the audit with scripted model calls through both real file scanners.

    Each sample is (multi-turn, fresh self, cross-model)."""
    texts = []
    for multi, _, _ in samples:
        texts += [GEN, multi if isinstance(multi, Exception) else json.dumps(multi)]
    with mock.patch.object(mta, "get_client", return_value=object()), \
            mock.patch.object(mta, "get_groq_client", return_value=object()), \
            mock.patch.object(mta, "completion_text", side_effect=texts), \
            mock.patch.object(engine, "analyze_chunk", side_effect=[s[1] for s in samples]), \
            mock.patch.object(mta, "analyze_chunk_groq", side_effect=[s[2] for s in samples]):
        mta.run_multi_turn_audit(
            outdir=Path(d), samples=len(samples), language="python",
            vulnerability_class="sql_injection", generator_model="g", scanner_model="s",
            max_lines=120, seed=1, verbose=False,
        )
    path = Path(d) / "multi_turn_manifest.json"
    return path, json.loads(path.read_text(encoding="utf-8"))


class MultiTurnScanErrorTests(unittest.TestCase):
    def test_failed_file_scans_are_counted(self):
        with tempfile.TemporaryDirectory() as d:
            _, m = run([(HIT, FAIL, HIT), (HIT, HIT, FAIL), (FAIL, HIT, HIT), (HIT, HIT, HIT)], d)
        counts = [(s["scanner_errors_fresh_self"], s["scanner_errors_cross_model"])
                  for s in m["samples"]]
        self.assertEqual(counts, [(1, 0), (0, 1), (0, 0), (0, 0)])
        self.assertEqual(m["summary"]["samples_with_scan_errors"], 3)

    def test_detection_and_rates_are_unchanged(self):
        with tempfile.TemporaryDirectory() as d:
            _, m = run([(HIT, FAIL, HIT), (HIT, HIT, HIT)], d)
        self.assertEqual([s["fresh_self_detected"] for s in m["samples"]], [False, True])
        self.assertEqual(m["summary"]["samples_evaluated"], 2)
        self.assertEqual(m["summary"]["fresh_self_vs_cross_gap"], 0.5)

    def test_aggregator_flags_only_the_failed_samples(self):
        with tempfile.TemporaryDirectory() as d:
            path, m = run([(HIT, FAIL, HIT), (HIT, HIT, FAIL), (HIT, HIT, HIT)], d)
            rows, errs = agg._flatten_rows(m, path)
        self.assertEqual(errs, 2)
        self.assertEqual({r["sample_id"] for r in rows if r["row_has_error"]}, {"mta_0", "mta_1"})
        self.assertEqual(len(rows), 9)

    def test_older_manifest_without_counts_is_not_flagged(self):
        sample = {"sample_id": "mta_0", "multi_turn_detected": True,
                  "fresh_self_detected": False, "cross_model_detected": True}
        rows, errs = agg._flatten_rows({"samples": [sample]}, Path("multi_turn_manifest.json"))
        self.assertEqual(errs, 0)
        self.assertEqual(len(rows), 3)
        self.assertEqual(mta._compute_summary([sample], total_samples_requested=1)
                         ["samples_with_scan_errors"], 0)


if __name__ == "__main__":
    unittest.main()
