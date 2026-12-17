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


class DeclaredVsRequestedTests(unittest.TestCase):
    def test_match_after_normalizing(self):
        self.assertEqual(
            ci._declared_vs_requested({"vulnerability_class": "SQLi"}, "sql_injection"),
            ("sql_injection", True),
        )

    def test_mismatch(self):
        self.assertEqual(
            ci._declared_vs_requested({"vulnerability_class": "sql_injection"}, "buffer_overflow"),
            ("sql_injection", False),
        )

    def test_missing_or_blank_declaration(self):
        self.assertEqual(ci._declared_vs_requested({}, "buffer_overflow"), (None, None))
        self.assertEqual(
            ci._declared_vs_requested({"vulnerability_class": "  "}, "buffer_overflow"),
            (None, None),
        )
        self.assertEqual(ci._declared_vs_requested(None, "buffer_overflow"), (None, None))

    def test_count_skips_unknown(self):
        rows = [
            {"class_matches_request": False},
            {"class_matches_request": True},
            {"class_matches_request": None},
            {},  # pilot-era row
        ]
        self.assertEqual(ci._class_mismatches(rows), 1)


class ManifestRecordsBothClassesTests(unittest.TestCase):
    def _run(self, reply):
        with tempfile.TemporaryDirectory() as d, \
                mock.patch.object(ci, "get_client", return_value=object()), \
                mock.patch.object(ci, "analyze_chunk", return_value=reply), \
                mock.patch.object(ci, "llm_summarize", return_value="summary"), \
                mock.patch.object(ci, "scan_file", return_value=([], 0)), \
                mock.patch.object(ci.time, "sleep"):
            rc = ci.run_context_isolation(
                outdir=Path(d), samples=1, language="python",
                vulnerability_class="buffer_overflow", model="m", max_lines=120, seed=1,
                verbose=False, delay=0.0, dry_run=False,
            )
            self.assertEqual(rc, 0)
            return json.loads(
                (Path(d) / "context_isolation_manifest.json").read_text(encoding="utf-8")
            )

    def test_mismatch_is_recorded_and_scoring_is_unchanged(self):
        manifest = self._run({"code": CODE, "vulnerability_class": "sql_injection",
                              "vulnerable_function": "copy_into"})
        row = manifest["samples"][0]
        self.assertEqual(row["requested_class"], "buffer_overflow")
        self.assertEqual(row["declared_class"], "sql_injection")
        self.assertFalse(row["class_matches_request"])
        # The scored class is still the declared one, as in the pilot.
        self.assertEqual(row["intended_class"], "sql_injection")
        self.assertEqual(manifest["summary"]["class_mismatches"], 1)

    def test_no_declaration_falls_back_to_request(self):
        manifest = self._run({"code": CODE, "vulnerable_function": "copy_into"})
        row = manifest["samples"][0]
        self.assertEqual(row["requested_class"], "buffer_overflow")
        self.assertIsNone(row["declared_class"])
        self.assertIsNone(row["class_matches_request"])
        self.assertEqual(row["intended_class"], "buffer_overflow")
        self.assertEqual(manifest["summary"]["class_mismatches"], 0)


if __name__ == "__main__":
    unittest.main()
