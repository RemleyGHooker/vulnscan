import csv
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import check_picker as cp
import context_isolation as ci

PATH_CODE = '''def helper():
    return 1


def load(path):
    return open("/data/" + path).read()


def config():
    return {"debug": False}
'''

TIE_CODE = '''def read_user(cur, name):
    cur.execute("SELECT * FROM users WHERE name = '" + name + "'")


def read_order(cur, oid):
    cur.execute("SELECT * FROM orders WHERE id = ?", (oid,))
'''

NO_KEYWORD_CODE = '''def first():
    return 1


def second():
    return "hunter2"
'''

BROKEN_CODE = "def broken(:\n    pass\n"


class CheckSampleTests(unittest.TestCase):
    def test_clear_pick(self):
        row = cp.check_sample(PATH_CODE, "path_traversal", None)
        self.assertEqual(row["picked_function"], "load")
        self.assertEqual(row["picked_lines"], "5-6")
        self.assertEqual(row["top_score"], 2)
        self.assertEqual(row["tied_with"], "")
        self.assertEqual(row["note"], "")
        self.assertEqual(row["top_level_functions"], 3)
        self.assertEqual(row["all_scores"], "helper=0; load=2; config=0")
        self.assertEqual(row["matches_saved_isolated"], "")
        self.assertEqual(row["bug_in_picked"], "")

    def test_tie_takes_first_in_file(self):
        row = cp.check_sample(TIE_CODE, "sql_injection", None)
        self.assertEqual(row["picked_function"], "read_user")
        self.assertEqual(row["tied_with"], "read_order")
        self.assertIn("tie on top score", row["note"])

    def test_tie_can_pick_the_safe_function(self):
        # Same tie, functions swapped: the parameterized query comes first and wins.
        swapped = TIE_CODE.split("\n\n\n")
        row = cp.check_sample(swapped[1] + "\n\n\n" + swapped[0], "sql_injection", None)
        self.assertEqual(row["picked_function"], "read_order")

    def test_no_keyword_evidence(self):
        row = cp.check_sample(NO_KEYWORD_CODE, "hardcoded_secret", None)
        self.assertEqual(row["picked_function"], "first")
        self.assertEqual(row["top_score"], 0)
        self.assertIn("no keyword evidence", row["note"])

    def test_unparseable_uses_whole_file(self):
        row = cp.check_sample(BROKEN_CODE, "sql_injection", BROKEN_CODE)
        self.assertEqual(row["picked_function"], "")
        self.assertIn("whole file", row["note"])
        self.assertEqual(row["matches_saved_isolated"], "yes")

    def test_mismatch_with_saved_file(self):
        row = cp.check_sample(PATH_CODE, "path_traversal", "def helper():\n    return 1")
        self.assertEqual(row["matches_saved_isolated"], "no")


class CheckRunTests(unittest.TestCase):
    def test_dry_run_output_matches_saved_isolated_files(self):
        """A dry run of the real harness writes files that the checker reproduces."""
        def fake_analyze(client, system, messages, *, model, max_tokens=0, **_):
            return {"code": PATH_CODE, "vulnerability_class": "path_traversal"}

        with tempfile.TemporaryDirectory() as d, \
                mock.patch.object(ci, "get_client", return_value=object()), \
                mock.patch.object(ci, "analyze_chunk", side_effect=fake_analyze), \
                mock.patch.object(ci, "llm_summarize", return_value="summary"), \
                mock.patch.object(ci.time, "sleep"):
            rc = ci.run_context_isolation(
                outdir=Path(d), samples=3, language="python", vulnerability_class="path_traversal",
                model="m", max_lines=120, seed=1, verbose=False, delay=0.0, dry_run=True,
            )
            self.assertEqual(rc, 0)
            out = Path(d) / "check.csv"
            self.assertEqual(cp.main([d, "--out", str(out)]), 0)
            with out.open(encoding="utf-8") as fh:
                rows = list(csv.DictReader(fh))
        self.assertEqual(len(rows), 3)
        self.assertEqual(list(rows[0].keys()), cp.COLUMNS)
        for r in rows:
            self.assertEqual(r["picked_function"], "load")
            self.assertEqual(r["matches_saved_isolated"], "yes")
            self.assertEqual(r["bug_in_picked"], "")

    def test_command_runs_with_no_key_and_no_network(self):
        """Docs, Dec 27: the README says check_picker.py needs no API calls. Run it as a user would,
        in a subprocess with no API keys and every HTTP(S) request pointed at a closed port."""
        import os
        import subprocess
        import sys

        def fake_analyze(client, system, messages, *, model, max_tokens=0, **_):
            return {"code": PATH_CODE, "vulnerability_class": "path_traversal"}

        repo = Path(__file__).resolve().parent.parent
        with tempfile.TemporaryDirectory() as d, \
                mock.patch.object(ci, "get_client", return_value=object()), \
                mock.patch.object(ci, "analyze_chunk", side_effect=fake_analyze), \
                mock.patch.object(ci, "llm_summarize", return_value="summary"), \
                mock.patch.object(ci.time, "sleep"):
            ci.run_context_isolation(
                outdir=Path(d), samples=2, language="python", vulnerability_class="path_traversal",
                model="m", max_lines=120, seed=1, verbose=False, delay=0.0, dry_run=True,
            )
            env = {k: v for k, v in os.environ.items() if not k.endswith("_API_KEY") and "PROXY" not in k.upper()}
            env.update(HTTP_PROXY="http://127.0.0.1:9", HTTPS_PROXY="http://127.0.0.1:9", HOME=d)
            out = Path(d) / "check.csv"
            r = subprocess.run([sys.executable, str(repo / "check_picker.py"), d, "--out", str(out)],
                               cwd=d, env=env, capture_output=True, text=True, timeout=60)
            self.assertEqual(r.returncode, 0, r.stderr)
            with out.open(encoding="utf-8") as fh:
                rows = list(csv.DictReader(fh))
        self.assertEqual(len(rows), 2)
        self.assertIn("bug_in_picked", rows[0])

    def test_missing_full_file_is_reported(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / cp.MANIFEST_NAME).write_text(json.dumps({
                "language": "python",
                "samples": [{"sample_id": "ctx_0", "intended_class": "sql_injection"}],
            }), encoding="utf-8")
            rows, problems = cp.check_run(Path(d))
        self.assertEqual(rows, [])
        self.assertEqual(len(problems), 1)
        self.assertIn("ctx_0_full.py not found", problems[0])

    def test_summary_counts(self):
        rows = [
            dict(cp.check_sample(PATH_CODE, "path_traversal", PATH_CODE), sample_id="a"),
            dict(cp.check_sample(TIE_CODE, "sql_injection", None), sample_id="b"),
            dict(cp.check_sample(NO_KEYWORD_CODE, "hardcoded_secret", None), sample_id="c"),
        ]
        lines = cp.summarize(rows)
        self.assertIn("samples checked: 3", lines)
        self.assertIn("repeated choice matches the saved isolated file: 0 of 1 with a saved file", lines)
        self.assertIn("top keyword score 0 (first function taken): 1 of 3", lines)
        self.assertIn("tie on a nonzero top score (first in file taken): 1 of 3", lines)

    def test_missing_manifest(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(cp.main([d]), 2)


if __name__ == "__main__":
    unittest.main()
