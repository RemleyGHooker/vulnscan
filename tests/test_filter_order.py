"""Model filters run before --exclude-errors, so the excluded count covers the kept model only (Dec 28)."""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _manifest(model: str, with_error: bool) -> dict:
    samples = []
    for i in range(3):
        s = {"sample_id": f"{model}-{i}", "intended_class": "sql_injection",
             "full_file_detected": True, "isolated_detected": True, "summarized_context_detected": True}
        if with_error and i == 0:
            s["isolated_error"] = "timeout"
        samples.append(s)
    return {"mode": "context_isolation", "version": 1, "model": model, "samples": samples}


def _excluded(extra):
    with tempfile.TemporaryDirectory() as d:
        paths = []
        for model, err in (("model-a", False), ("model-b", True)):
            p = Path(d) / f"{model}_context_isolation_manifest.json"
            p.write_text(json.dumps(_manifest(model, err)), encoding="utf-8")
            paths.append(str(p))
        out = Path(d) / "agg.json"
        subprocess.run([sys.executable, str(ROOT / "aggregate_research_results.py"), "--manifests", *paths,
                        "--out", str(out), "--exclude-errors", *extra], check=True, cwd=ROOT, capture_output=True)
        data = json.loads(out.read_text(encoding="utf-8"))
    return data["paper_ready_metrics"]["error_rates_and_exclusions"]["excluded_for_errors"]


class FilterOrderTests(unittest.TestCase):
    def test_errored_rows_of_a_filtered_out_model_are_not_counted(self):
        # model-b's errored sample has 3 condition rows; filtering to model-a leaves none to exclude.
        self.assertEqual(_excluded(["--filter-scanner-model", "model-a"]), 0)

    def test_without_the_filter_they_are(self):
        self.assertEqual(_excluded([]), 3)


if __name__ == "__main__":
    unittest.main()
