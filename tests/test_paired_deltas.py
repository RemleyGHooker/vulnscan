import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import aggregate_research_results as agg

ROOT = Path(__file__).resolve().parent.parent
CLASSES = ("buffer_overflow", "memory_leak", "sql_injection")


def _manifest(cls: str, isolated_hits: int, n: int = 10) -> dict:
    # Every real run numbers its samples from ctx_0, so ids repeat across manifests.
    return {
        "mode": "context_isolation",
        "version": 1,
        "model": "test-model",
        "samples": [
            {
                "sample_id": f"ctx_{i}",
                "intended_class": cls,
                "full_file_detected": True,
                "isolated_detected": i < isolated_hits,
                "summarized_context_detected": True,
                "template_summarized_detected": i < isolated_hits,
            }
            for i in range(n)
        ],
    }


def _rows(hits: dict[str, int]) -> list[dict]:
    rows: list[dict] = []
    for cls, k in hits.items():
        path = Path(f"rerun_{cls}") / "context_isolation_manifest.json"
        rows += agg._flatten_rows(_manifest(cls, k), path)[0]
    return rows


class PairedDeltaTests(unittest.TestCase):
    def setUp(self):
        # sql_injection comes last and shows no drop, so if later manifests
        # overwrote earlier ones the pooled comparison would report no difference.
        self.rows = _rows({"buffer_overflow": 2, "memory_leak": 5, "sql_injection": 10})

    def test_repeated_sample_ids_across_manifests_are_all_paired(self):
        d = next(x for x in agg._experiment_deltas(self.rows) if x["comparison"] == "full_vs_isolated")
        self.assertEqual(d["n"], 30)
        self.assertEqual((d["discordant_a1_b0"], d["discordant_a0_b1"]), (13, 0))
        self.assertAlmostEqual(d["mcnemar_p_value"], 2 / 2**13, places=6)

    def test_paired_rates_agree_with_condition_rates(self):
        rates = {r["condition"]: r["rate"] for r in agg._group_rates(self.rows)}
        for d in agg._experiment_deltas(self.rows):
            if d["n"]:
                self.assertEqual(d["rate_a"], rates[d["a_condition"]])
                self.assertEqual(d["rate_b"], rates[d["b_condition"]])

    def test_per_class_deltas(self):
        cells = {
            (d["intended_class"], d["comparison"]): d
            for d in agg._experiment_deltas_by_class(self.rows, min_n=10)
        }
        self.assertEqual({c for c, _ in cells}, set(CLASSES))
        bof = cells[("buffer_overflow", "full_vs_isolated")]
        self.assertEqual((bof["n"], bof["discordant_a1_b0"], bof["discordant_a0_b1"]), (10, 8, 0))
        self.assertAlmostEqual(bof["mcnemar_p_value"], 2 / 2**8, places=6)
        self.assertFalse(bof["small_sample"])
        self.assertEqual(cells[("sql_injection", "full_vs_isolated")]["mcnemar_p_value"], 1.0)
        # No multi-turn or comment data here, so those comparisons are left out.
        self.assertEqual({d["experiment"] for d in cells.values()}, {"context_isolation"})

    def test_cli_over_three_runs(self):
        with tempfile.TemporaryDirectory() as tmp:
            paths = []
            for cls, k in (("buffer_overflow", 2), ("memory_leak", 5), ("sql_injection", 10)):
                p = Path(tmp) / f"rerun_{cls}" / "context_isolation_manifest.json"
                p.parent.mkdir()
                p.write_text(json.dumps(_manifest(cls, k)), encoding="utf-8")
                paths.append(str(p))
            out = Path(tmp) / "agg.json"
            subprocess.run(
                [sys.executable, str(ROOT / "aggregate_research_results.py"), "--manifests", *paths,
                 "--out", str(out), "--by-class"],
                check=True, cwd=ROOT, capture_output=True,
            )
            data = json.loads(out.read_text(encoding="utf-8"))
        pooled = data["paired_deltas_significance_effect_sizes"]
        self.assertEqual(next(d["n"] for d in pooled if d["comparison"] == "full_vs_isolated"), 30)
        self.assertEqual(len(data["per_class_paired_deltas"]), 9)
        self.assertEqual(data["paper_ready_metrics"]["per_class_paired_deltas"], data["per_class_paired_deltas"])


if __name__ == "__main__":
    unittest.main()
