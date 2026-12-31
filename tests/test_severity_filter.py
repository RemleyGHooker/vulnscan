"""--severity-filter keeps findings at the chosen level or above (Dec 30).

The usage guide says the default, low, keeps everything. That holds because
normalize_finding maps a missing or unknown severity to low before the filter runs.
"""
import unittest

from reporter import filter_findings, normalize_finding

LEVELS = ["critical", "high", "medium", "low"]


def _findings():
    return [normalize_finding({"severity": s, "line_number": i}, "f.py") for i, s in enumerate(LEVELS)]


class SeverityFilterTests(unittest.TestCase):
    def test_each_level_keeps_itself_and_above(self):
        for i, level in enumerate(LEVELS):
            kept = [f["severity"] for f in filter_findings(_findings(), level)]
            self.assertEqual(kept, LEVELS[: i + 1], level)

    def test_level_names_ignore_case_and_spaces(self):
        kept = [f["severity"] for f in filter_findings(_findings(), " HIGH ")]
        self.assertEqual(kept, ["critical", "high"])

    def test_default_low_keeps_findings_with_odd_or_missing_severity(self):
        odd = [normalize_finding({"severity": "Severe!"}, "a.py"), normalize_finding({}, "b.py")]
        self.assertEqual([f["severity"] for f in odd], ["low", "low"])
        self.assertEqual(len(filter_findings(odd, "low")), 2)


if __name__ == "__main__":
    unittest.main()
