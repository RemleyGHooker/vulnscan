import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import context_isolation as ci

CODE = '''def helper():
    return 1


def load(path):
    return open("/data/" + path).read()


def config():
    return {"debug": False}
'''


class GeneratorModelTests(unittest.TestCase):
    def _run(self, **kwargs) -> tuple[list[str], dict]:
        used: list[str] = []

        def fake_analyze(client, system, messages, *, model, max_tokens=0, **_):
            used.append(model)
            return {"code": CODE, "vulnerability_class": "path_traversal"}

        with tempfile.TemporaryDirectory() as d, \
                mock.patch.object(ci, "get_client", return_value=object()), \
                mock.patch.object(ci, "analyze_chunk", side_effect=fake_analyze), \
                mock.patch.object(ci, "llm_summarize", return_value="summary"), \
                mock.patch.object(ci.time, "sleep"):
            rc = ci.run_context_isolation(
                outdir=Path(d), samples=2, language="python", vulnerability_class="path_traversal",
                max_lines=120, seed=1, verbose=False, delay=0.0, dry_run=True, **kwargs,
            )
            self.assertEqual(rc, 0)
            manifest = json.loads((Path(d) / "context_isolation_manifest.json").read_text(encoding="utf-8"))
        return used, manifest

    def test_generator_defaults_to_scanner_model(self):
        used, manifest = self._run(model="scanner-x")
        self.assertEqual(set(used), {"scanner-x"})
        self.assertEqual(manifest["generator_model"], "scanner-x")
        self.assertEqual(manifest["scanner_model"], "scanner-x")
        self.assertEqual(manifest["model"], "scanner-x")

    def test_separate_generator_model(self):
        used, manifest = self._run(model="scanner-x", generator_model="writer-y")
        self.assertEqual(set(used), {"writer-y"})
        self.assertEqual(manifest["generator_model"], "writer-y")
        self.assertEqual(manifest["scanner_model"], "scanner-x")


if __name__ == "__main__":
    unittest.main()
