import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import aggregate_research_results as agg

ROOT = Path(__file__).resolve().parent.parent


def _manifest() -> dict:
    samples = []
    for i in range(6):
        samples.append({"sample_id": f"bo{i}", "intended_class": "buffer_overflow",
                        "full_file_detected": True, "isolated_detected": i == 0,
                        "summarized_context_detected": True})
    for i in range(32):
        samples.append({"sample_id": f"sq{i}", "intended_class": "sql_injection",
                        "full_file_detected": True, "isolated_detected": True,
                        "summarized_context_detected": True})
    return {"mode": "context_isolation", "version": 1, "model": "test-model", "samples": samples}


class PerClassRatesTests(unittest.TestCase):
    def setUp(self):
        self.rows, _ = agg._flatten_rows(_manifest(), Path("context_isolation_manifest.json"))
        self.cells = {(c["condition"], c["intended_class"]): c for c in agg._group_rates_by_class(self.rows)}

    def test_counts_and_interval(self):
        cell = self.cells[("isolated_detected", "buffer_overflow")]
        self.assertEqual((cell["k"], cell["n"]), (1, 6))
        self.assertAlmostEqual(cell["rate"], 1 / 6, places=5)
        self.assertAlmostEqual(cell["ci95_low"], 0.0301, places=3)
        self.assertAlmostEqual(cell["ci95_high"], 0.5635, places=3)

    def test_small_sample_flag(self):
        self.assertTrue(self.cells[("isolated_detected", "buffer_overflow")]["small_sample"])
        self.assertFalse(self.cells[("isolated_detected", "sql_injection")]["small_sample"])
        loose = agg._group_rates_by_class(self.rows, min_n=5)
        self.assertFalse(any(c["small_sample"] for c in loose))

    def test_missing_class_is_unknown(self):
        rows = [{"experiment": "x", "condition": "c", "intended_class": None, "detected": True}]
        self.assertEqual(agg._group_rates_by_class(rows)[0]["intended_class"], "unknown")

    def test_cli_writes_per_class_block(self):
        with tempfile.TemporaryDirectory() as d:
            m = Path(d) / "context_isolation_manifest.json"
            m.write_text(json.dumps(_manifest()), encoding="utf-8")
            out = Path(d) / "agg.json"
            subprocess.run([sys.executable, str(ROOT / "aggregate_research_results.py"), "--manifests", str(m),
                            "--out", str(out), "--by-class"], check=True, cwd=ROOT, capture_output=True)
            data = json.loads(out.read_text(encoding="utf-8"))
            self.assertEqual(len(data["per_class_rates_with_95ci"]), 6)
            paper = data["paper_ready_metrics"]
            self.assertEqual(paper["small_sample_class_cells"], 3)
            self.assertEqual(paper["min_class_n"], 30)


if __name__ == "__main__":
    unittest.main()
