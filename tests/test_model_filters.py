"""--filter-generator-model and --filter-scanner-model keep only matching rows (Dec 30).

Each manifest names its generator and scanner models separately, so a filter on one must not
be read from the other, and the two filters together keep only rows matching both.
"""
import csv
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _manifest(gen: str, scan: str) -> dict:
    samples = [{"sample_id": f"{gen}-{scan}-{i}", "intended_class": "sql_injection",
                "full_file_detected": True, "isolated_detected": True,
                "summarized_context_detected": True} for i in range(2)]
    return {"mode": "context_isolation", "version": 1, "generator_model": gen,
            "scanner_model": scan, "samples": samples}


def _kept(extra):
    with tempfile.TemporaryDirectory() as d:
        paths = []
        for gen, scan in (("gen-a", "scan-x"), ("gen-b", "scan-x"), ("gen-a", "scan-y")):
            p = Path(d) / f"{gen}_{scan}_context_isolation_manifest.json"
            p.write_text(json.dumps(_manifest(gen, scan)), encoding="utf-8")
            paths.append(str(p))
        out, rows_csv = Path(d) / "agg.json", Path(d) / "rows.csv"
        subprocess.run([sys.executable, str(ROOT / "aggregate_research_results.py"), "--manifests", *paths,
                        "--out", str(out), "--export-csv", str(rows_csv), *extra],
                       check=True, cwd=ROOT, capture_output=True)
        with rows_csv.open(encoding="utf-8", newline="") as fh:
            return {(r["generator_model"], r["scanner_model"]) for r in csv.DictReader(fh)}


class ModelFilterTests(unittest.TestCase):
    def test_no_filter_keeps_all_three_pairs(self):
        self.assertEqual(_kept([]), {("gen-a", "scan-x"), ("gen-b", "scan-x"), ("gen-a", "scan-y")})

    def test_generator_filter_reads_the_generator_model(self):
        self.assertEqual(_kept(["--filter-generator-model", "gen-a"]), {("gen-a", "scan-x"), ("gen-a", "scan-y")})

    def test_scanner_filter_reads_the_scanner_model(self):
        self.assertEqual(_kept(["--filter-scanner-model", "scan-x"]), {("gen-a", "scan-x"), ("gen-b", "scan-x")})

    def test_both_filters_keep_rows_matching_both(self):
        self.assertEqual(_kept(["--filter-generator-model", "gen-a", "--filter-scanner-model", "scan-y"]),
                         {("gen-a", "scan-y")})


if __name__ == "__main__":
    unittest.main()
