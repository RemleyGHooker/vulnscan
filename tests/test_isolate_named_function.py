import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import context_isolation as ci

# A Python "buffer overflow" sample: no C keywords, so every function scores 0
# and the keyword picker takes the first function, which is not the buggy one.
CODE = '''def helper():
    return 1


def copy_into(buf, data):
    for i in range(len(data)):
        buf[i] = data[i]
    return buf


def config():
    return {"debug": False}
'''


class SelectIsolatedFunctionTests(unittest.TestCase):
    def test_uses_generator_named_function(self):
        fn, src, method = ci._select_isolated_function(CODE, "buffer_overflow", "copy_into")
        self.assertEqual(method, "generator_named")
        self.assertEqual(fn.name, "copy_into")
        self.assertTrue(src.startswith("def copy_into"))

    def test_strips_whitespace_in_name(self):
        fn, _, method = ci._select_isolated_function(CODE, "buffer_overflow", "  copy_into \n")
        self.assertEqual((fn.name, method), ("copy_into", "generator_named"))

    def test_falls_back_to_keywords_when_name_missing(self):
        fn, _, method = ci._select_isolated_function(CODE, "buffer_overflow", None)
        self.assertEqual(method, "keyword_score")
        self.assertEqual(fn.name, "helper")  # zero-score tie: first function

    def test_falls_back_when_name_not_found(self):
        fn, _, method = ci._select_isolated_function(CODE, "buffer_overflow", "no_such_fn")
        self.assertEqual((fn.name, method), ("helper", "keyword_score"))

    def test_falls_back_when_name_not_a_string(self):
        _, _, method = ci._select_isolated_function(CODE, "buffer_overflow", ["copy_into"])
        self.assertEqual(method, "keyword_score")

    def test_unparseable_code(self):
        fn, src, method = ci._select_isolated_function("def (:", "buffer_overflow", "x")
        self.assertEqual((fn, src, method), (None, None, "none"))


class ManifestRecordsPickTests(unittest.TestCase):
    def _run(self, gen_reply: dict, language: str = "python") -> dict:
        with tempfile.TemporaryDirectory() as d, \
                mock.patch.object(ci, "get_client", return_value=object()), \
                mock.patch.object(ci, "analyze_chunk", return_value=gen_reply), \
                mock.patch.object(ci, "llm_summarize", return_value="summary"), \
                mock.patch.object(ci.time, "sleep"):
            rc = ci.run_context_isolation(
                outdir=Path(d), samples=1, language=language,
                vulnerability_class="buffer_overflow", model="m", max_lines=120, seed=1,
                verbose=False, delay=0.0, dry_run=True,
            )
            self.assertEqual(rc, 0)
            manifest = json.loads(
                (Path(d) / "context_isolation_manifest.json").read_text(encoding="utf-8")
            )
            iso = (Path(d) / manifest["samples"][0]["files"]["isolated"]).read_text(encoding="utf-8")
        return manifest["samples"][0], iso

    def test_named_function_is_isolated_and_recorded(self):
        row, iso = self._run({
            "code": CODE, "vulnerability_class": "buffer_overflow",
            "vulnerable_function": "copy_into",
        })
        self.assertEqual(row["pick_method"], "generator_named")
        self.assertEqual(row["picked_function"], "copy_into")
        self.assertEqual(row["generator_named_function"], "copy_into")
        self.assertTrue(iso.startswith("def copy_into"))

    def test_old_style_reply_falls_back_and_is_recorded(self):
        row, iso = self._run({"code": CODE, "vulnerability_class": "buffer_overflow"})
        self.assertEqual(row["pick_method"], "keyword_score")
        self.assertEqual(row["picked_function"], "helper")
        self.assertIsNone(row["generator_named_function"])

    def test_non_python_uses_full_file(self):
        row, iso = self._run(
            {"code": "int main(void) { return 0; }", "vulnerable_function": "main"},
            language="c",
        )
        self.assertEqual(row["pick_method"], "full_file")
        self.assertIsNone(row["picked_function"])


if __name__ == "__main__":
    unittest.main()
