import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import context_isolation as ci

CODE = '''def helper():
    return 1


def copy_into(buf, data):
    for i in range(len(data)):
        buf[i] = data[i]
    return buf


def config():
    return {"debug": False}
'''

BOF = {"vulnerability_type": "buffer_overflow", "description": "unchecked index"}
OTHER = {"vulnerability_type": "other", "description": "index may exceed buffer"}
PATH = {"vulnerability_type": "directory_traversal", "description": "x"}


class ScanOutcomeTests(unittest.TestCase):
    def test_hit(self):
        self.assertEqual(ci._scan_outcome("buffer_overflow", [OTHER, BOF]), "hit")

    def test_no_finding(self):
        self.assertEqual(ci._scan_outcome("buffer_overflow", []), "no_finding")

    def test_other_label(self):
        self.assertEqual(ci._scan_outcome("buffer_overflow", [OTHER]), "other_label")

    def test_sql_fallback_still_counts_as_hit(self):
        f = {"vulnerability_type": "other", "description": "SQL injection via f-string"}
        self.assertEqual(ci._scan_outcome("sql_injection", [f]), "hit")

    def test_labels_are_normalized(self):
        self.assertEqual(ci._finding_labels([PATH, {}]), ["path_traversal", "other"])


class MissBreakdownTests(unittest.TestCase):
    def test_counts_per_condition_and_skips_old_rows(self):
        rows = [
            {"scan_outcomes": {"full": "hit", "isolated": "no_finding",
                               "summarized": "hit", "template_summarized": "other_label"}},
            {"scan_outcomes": {"full": "hit", "isolated": "other_label",
                               "summarized": "scan_error", "template_summarized": "hit"}},
            {"full_file_detected": True},  # pilot-era row: no scan_outcomes
            {"generation_error": "x", "scan_outcomes": {"full": "hit"}},
        ]
        b = ci._miss_breakdown(rows)
        self.assertEqual(b["full"], {"hit": 2, "no_finding": 0, "other_label": 0, "scan_error": 0})
        self.assertEqual(b["isolated"], {"hit": 0, "no_finding": 1, "other_label": 1, "scan_error": 0})
        self.assertEqual(b["summarized"]["scan_error"], 1)
        self.assertEqual(b["template_summarized"]["other_label"], 1)


class ManifestRecordsOutcomesTests(unittest.TestCase):
    def test_run_records_outcomes_labels_and_summary(self):
        # Scans in order: full, isolated, summarized, template_summarized.
        scans = [([BOF], 0), ([], 0), ([OTHER, PATH], 0), (RuntimeError("boom"))]

        def fake_scan(*a, **k):
            r = scans.pop(0)
            if isinstance(r, Exception):
                raise r
            return r

        reply = {"code": CODE, "vulnerability_class": "buffer_overflow",
                 "vulnerable_function": "copy_into"}
        with tempfile.TemporaryDirectory() as d, \
                mock.patch.object(ci, "get_client", return_value=object()), \
                mock.patch.object(ci, "analyze_chunk", return_value=reply), \
                mock.patch.object(ci, "llm_summarize", return_value="summary"), \
                mock.patch.object(ci, "scan_file", side_effect=fake_scan), \
                mock.patch.object(ci.time, "sleep"):
            rc = ci.run_context_isolation(
                outdir=Path(d), samples=1, language="python",
                vulnerability_class="buffer_overflow", model="m", max_lines=120, seed=1,
                verbose=False, delay=0.0, dry_run=False,
            )
            self.assertEqual(rc, 0)
            manifest = json.loads(
                (Path(d) / "context_isolation_manifest.json").read_text(encoding="utf-8")
            )
        row = manifest["samples"][0]
        self.assertEqual(row["scan_outcomes"], {
            "full": "hit", "isolated": "no_finding",
            "summarized": "other_label", "template_summarized": "scan_error",
        })
        self.assertEqual(row["finding_labels"], {
            "full": ["buffer_overflow"], "isolated": [],
            "summarized": ["other", "path_traversal"],
        })
        # Existing booleans are unchanged by the new fields.
        self.assertTrue(row["full_file_detected"])
        self.assertFalse(row["summarized_context_detected"])
        mb = manifest["summary"]["miss_breakdown"]
        self.assertEqual(mb["isolated"]["no_finding"], 1)
        self.assertEqual(mb["summarized"]["other_label"], 1)


if __name__ == "__main__":
    unittest.main()
