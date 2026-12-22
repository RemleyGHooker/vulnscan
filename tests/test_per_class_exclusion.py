"""Per-class n after --exclude-errors equals the rows left for that class (Dec 22)."""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _manifest() -> dict:
    samples = []
    for i in range(4):
        s = {"sample_id": f"bo{i}", "intended_class": "buffer_overflow",
             "full_file_detected": True, "isolated_detected": i % 2 == 0,
             "summarized_context_detected": True}
        if i == 0:
            s["isolated_error"] = "timeout"  # one failed scan in this class only
        samples.append(s)
    for i in range(3):
        samples.append({"sample_id": f"sq{i}", "intended_class": "sql_injection",
                        "full_file_detected": True, "isolated_detected": True,
                        "summarized_context_detected": False})
    return {"mode": "context_isolation", "version": 1, "model": "test-model", "samples": samples}


def _run(extra):
    with tempfile.TemporaryDirectory() as d:
        m = Path(d) / "context_isolation_manifest.json"
        m.write_text(json.dumps(_manifest()), encoding="utf-8")
        out = Path(d) / "agg.json"
        subprocess.run([sys.executable, str(ROOT / "aggregate_research_results.py"), "--manifests", str(m),
                        "--out", str(out), "--by-class", *extra], check=True, cwd=ROOT, capture_output=True)
        data = json.loads(out.read_text(encoding="utf-8"))
    return {(c["condition"], c["intended_class"]): c for c in data["per_class_rates_with_95ci"]}


class PerClassExclusionTests(unittest.TestCase):
    def test_counts_without_exclusion(self):
        cells = _run([])
        for cond in ("full_file_detected", "isolated_detected", "summarized_context_detected"):
            self.assertEqual(cells[(cond, "buffer_overflow")]["n"], 4)
            self.assertEqual(cells[(cond, "sql_injection")]["n"], 3)
        self.assertEqual(cells[("isolated_detected", "buffer_overflow")]["k"], 2)

    def test_exclusion_drops_the_failed_sample_from_its_class_only(self):
        cells = _run(["--exclude-errors"])
        for cond in ("full_file_detected", "isolated_detected", "summarized_context_detected"):
            self.assertEqual(cells[(cond, "buffer_overflow")]["n"], 3, cond)
            self.assertEqual(cells[(cond, "sql_injection")]["n"], 3, cond)
        # bo0 was a detection in the isolated condition; with it gone, 1 of 3 remain detected.
        self.assertEqual(cells[("isolated_detected", "buffer_overflow")]["k"], 1)
        self.assertEqual(cells[("summarized_context_detected", "sql_injection")]["k"], 0)


if __name__ == "__main__":
    unittest.main()
