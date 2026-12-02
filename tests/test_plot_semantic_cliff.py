import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from plot_semantic_cliff import counts_by_class, rates_by_class, wilson_interval

ROOT = Path(__file__).resolve().parent.parent


def _fixture(tmp: Path) -> Path:
    samples = []
    for i in range(6):
        samples.append({"intended_class": "buffer_overflow", "full_file_detected": True,
                        "summarized_context_detected": i == 0})
        samples.append({"intended_class": "sql_injection", "full_file_detected": True,
                        "summarized_context_detected": True})
    for _ in range(4):
        samples.append({"intended_class": "zero_class", "full_file_detected": True,
                        "summarized_context_detected": False})
    samples.append({"intended_class": "buffer_overflow", "full_file_detected": None,
                    "summarized_context_detected": True})  # errored row, skipped
    path = tmp / "manifest.json"
    path.write_text(json.dumps({"samples": samples}), encoding="utf-8")
    return path


class PlotSemanticCliffTests(unittest.TestCase):
    def test_wilson_interval(self):
        lo, hi = wilson_interval(1, 6)
        self.assertAlmostEqual(lo, 0.0301, places=3)
        self.assertAlmostEqual(hi, 0.5635, places=3)
        self.assertEqual(wilson_interval(0, 4)[0], 0.0)
        self.assertAlmostEqual(wilson_interval(6, 6)[1], 1.0)
        self.assertEqual(wilson_interval(0, 0), (0.0, 1.0))

    def test_counts_and_rates(self):
        with tempfile.TemporaryDirectory() as d:
            m = _fixture(Path(d))
            counts = counts_by_class(m)
            self.assertEqual(counts["buffer_overflow"], {"n": 6, "full": 6, "summarized": 1})
            self.assertEqual(counts["zero_class"], {"n": 4, "full": 4, "summarized": 0})
            self.assertAlmostEqual(rates_by_class(m)["buffer_overflow"]["summarized"], 1 / 6)

    def test_cli_writes_figure_with_zero_bar(self):
        try:
            import matplotlib  # noqa: F401
        except ImportError:
            self.skipTest("matplotlib not installed")
        with tempfile.TemporaryDirectory() as d:
            m = _fixture(Path(d))
            out = Path(d) / "fig.png"
            subprocess.run(
                [sys.executable, str(ROOT / "plot_semantic_cliff.py"), "--manifest", str(m),
                 "--out", str(out), "--classes", "buffer_overflow", "zero_class", "sql_injection"],
                check=True, cwd=ROOT, env={"MPLBACKEND": "Agg", "PATH": "/usr/bin:/bin"},
            )
            self.assertGreater(out.stat().st_size, 1000)


if __name__ == "__main__":
    unittest.main()
