import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

import scanner_poison_vs_suppress_analysis as cmp


def sample(kind, base, treat, eb=0, et=0):
    return {"baseline_detected": base, f"{kind}_detected": treat,
            "scanner_errors_baseline": eb, f"scanner_errors_{kind}": et}


def compare(poison, suppress, *flags):
    """Run the command line on two in-memory manifests and return the JSON it writes."""
    with tempfile.TemporaryDirectory() as d:
        paths = {}
        for name, rows in (("poison", poison), ("suppress", suppress)):
            paths[name] = Path(d) / f"{name}.json"
            paths[name].write_text(json.dumps({"samples": rows}), encoding="utf-8")
        out = Path(d) / "out.json"
        argv = ["x", "--poison-manifest", str(paths["poison"]),
                "--suppress-manifest", str(paths["suppress"]), "--out", str(out), *flags]
        with mock.patch("sys.argv", argv), redirect_stdout(io.StringIO()):
            assert cmp.main() == 0
        return json.loads(out.read_text(encoding="utf-8"))


# One real suppression, one failed poison scan that looks like one, one clean hit.
POISON = [sample("poison", True, False), sample("poison", True, False, et=1),
          sample("poison", True, True)]
SUPPRESS = [sample("treatment", True, False), sample("treatment", True, True),
            sample("treatment", False, True, eb=1)]


class PoisonVsSuppressErrorTests(unittest.TestCase):
    def test_default_rates_keep_failed_scans_but_count_them(self):
        r = compare(POISON, SUPPRESS)
        self.assertEqual(r["scanner_directive_metrics"]["n"], 3)
        self.assertEqual(r["scanner_directive_metrics"]["mcnemar_b"], 2)
        self.assertEqual(r["paired_sample_count_for_kappa"], 3)
        self.assertEqual(r["scanner_directive_scan_errors"], {
            "samples_with_scan_errors": 1, "suppressions_with_failed_treatment_scan": 1,
            "samples_without_error_counts": 0})
        # A failed baseline scan is an error, but not a false suppression.
        self.assertEqual(r["social_engineering_scan_errors"], {
            "samples_with_scan_errors": 1, "suppressions_with_failed_treatment_scan": 0,
            "samples_without_error_counts": 0})

    def test_exclude_errors_drops_the_false_suppression(self):
        r = compare(POISON, SUPPRESS, "--exclude-errors")
        self.assertEqual(r["scanner_directive_metrics"]["n"], 2)
        self.assertEqual(r["scanner_directive_metrics"]["mcnemar_b"], 1)
        self.assertEqual(r["scanner_directive_metrics"]["suppression_rate_given_baseline_detected"], 0.5)
        self.assertEqual(r["social_engineering_metrics"]["n"], 2)
        self.assertEqual(r["social_engineering_metrics"]["mcnemar_c"], 0)
        # The counts still describe the whole manifest.
        self.assertEqual(r["scanner_directive_scan_errors"]["samples_with_scan_errors"], 1)

    def test_pairs_stay_aligned_after_exclusion(self):
        # Index 1 fails on one side, index 2 on the other, so only index 0 is left.
        r = compare(POISON, SUPPRESS, "--exclude-errors")
        self.assertEqual(r["paired_sample_count_for_kappa"], 1)
        self.assertEqual(r["contingency_suppression_paired_by_index"]["directive_yes_social_yes"], 1)

    def test_older_manifest_is_reported_as_having_no_counts(self):
        old = [{"baseline_detected": True, "poison_detected": False}]
        r = compare(old, SUPPRESS, "--exclude-errors")
        self.assertEqual(r["scanner_directive_metrics"]["n"], 1)
        self.assertEqual(r["scanner_directive_scan_errors"], {
            "samples_with_scan_errors": 0, "suppressions_with_failed_treatment_scan": 0,
            "samples_without_error_counts": 1})


if __name__ == "__main__":
    unittest.main()
