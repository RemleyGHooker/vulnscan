"""--exclude-confounds and the CSV's confound_flags column (Dec 30).

The usage guide says --exclude-confounds drops rows with any confound_flags, and
--export-csv writes a confound_flags column (several flags joined with ';'). Neither had a test.
"""
import csv
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _run(extra):
    samples = []
    for i in range(3):
        s = {"sample_id": f"s{i}", "intended_class": "sql_injection", "full_file_detected": True,
             "isolated_detected": False, "summarized_context_detected": True}
        if i == 0:
            s["isolation_note"] = "risk score fell back"  # flag: risk_score_fallback
            s["scan_skipped"] = True  # second flag, so the join character is tested
        samples.append(s)
    manifest = {"mode": "context_isolation", "version": 1, "model": "m", "samples": samples}
    with tempfile.TemporaryDirectory() as d:
        m = Path(d) / "x_context_isolation_manifest.json"
        m.write_text(json.dumps(manifest), encoding="utf-8")
        out, csv_path = Path(d) / "agg.json", Path(d) / "rows.csv"
        subprocess.run([sys.executable, str(ROOT / "aggregate_research_results.py"), "--manifests", str(m),
                        "--out", str(out), "--export-csv", str(csv_path), *extra],
                       check=True, cwd=ROOT, capture_output=True)
        data = json.loads(out.read_text(encoding="utf-8"))
        with csv_path.open(encoding="utf-8", newline="") as fh:
            rows = list(csv.DictReader(fh))
    return data["paper_ready_metrics"]["error_rates_and_exclusions"], rows


class ConfoundTests(unittest.TestCase):
    def test_flags_are_written_to_the_csv(self):
        _, rows = _run([])
        flagged = [r for r in rows if r["sample_id"] == "s0"]
        self.assertTrue(flagged)
        self.assertTrue(all(r["confound_flags"] == "risk_score_fallback;scan_skipped" for r in flagged))
        self.assertTrue(all(r["confound_flags"] == "" for r in rows if r["sample_id"] != "s0"))

    def test_exclude_confounds_drops_exactly_the_flagged_rows(self):
        _, all_rows = _run([])
        n_flagged = sum(1 for r in all_rows if r["confound_flags"])
        meta, kept = _run(["--exclude-confounds"])
        self.assertEqual(meta["excluded_for_confound_flags"], n_flagged)
        self.assertEqual(len(kept), len(all_rows) - n_flagged)
        self.assertFalse(any(r["sample_id"] == "s0" for r in kept))

    def test_without_the_flag_nothing_is_excluded(self):
        meta, _ = _run([])
        self.assertEqual(meta["excluded_for_confound_flags"], 0)


if __name__ == "__main__":
    unittest.main()
