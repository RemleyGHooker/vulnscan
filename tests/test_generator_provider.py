"""--generator-provider groq: samples written through Groq, scans still through Anthropic (no network)."""
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import context_isolation as ci
import llm_groq

CODE = '''def helper():
    return 1


def load(path):
    return open("/data/" + path).read()


def config():
    return {"debug": False}
'''


class GeneratorProviderTests(unittest.TestCase):
    def _run(self, **kwargs):
        anthropic_models: list[str] = []
        groq_calls: list[tuple[str, str]] = []

        def fake_analyze(client, system, messages, *, model, max_tokens=0, **_):
            anthropic_models.append(model)
            return {"code": CODE, "vulnerability_class": "path_traversal"}

        def fake_groq(client, system, user_content, model="", max_tokens=0):
            groq_calls.append((model, user_content))
            return {"code": CODE, "vulnerability_class": "path_traversal"}

        with tempfile.TemporaryDirectory() as d, \
                mock.patch.object(ci, "get_client", return_value=object()), \
                mock.patch.object(ci, "analyze_chunk", side_effect=fake_analyze), \
                mock.patch.object(ci, "llm_summarize", return_value="summary"), \
                mock.patch.dict(os.environ, {"GROQ_API_KEY": "test-not-a-key"}), \
                mock.patch.object(llm_groq, "get_groq_client", return_value=object()), \
                mock.patch.object(llm_groq, "analyze_chunk_groq", side_effect=fake_groq), \
                mock.patch.object(ci.time, "sleep"):
            rc = ci.run_context_isolation(
                outdir=Path(d), samples=2, language="python", vulnerability_class="path_traversal",
                model="scanner-x", max_lines=120, seed=1, verbose=False, delay=0.0, dry_run=True, **kwargs,
            )
            path = Path(d) / "context_isolation_manifest.json"
            manifest = json.loads(path.read_text(encoding="utf-8")) if path.exists() else None
        return rc, anthropic_models, groq_calls, manifest

    def test_default_provider_is_anthropic(self):
        rc, anth, groq, manifest = self._run()
        self.assertEqual(rc, 0)
        self.assertEqual(set(anth), {"scanner-x"})
        self.assertEqual(groq, [])
        self.assertEqual(manifest["generator_provider"], "anthropic")

    def test_groq_writes_the_samples(self):
        rc, anth, groq, manifest = self._run(generator_provider="groq", generator_model="writer-y")
        self.assertEqual(rc, 0)
        self.assertEqual(anth, [])  # dry run: no scans, and generation did not go through Anthropic
        self.assertEqual([m for m, _ in groq], ["writer-y", "writer-y"])
        self.assertIn("vulnerable_function", groq[0][1])  # same prompt as the Anthropic generator
        self.assertEqual(manifest["generator_provider"], "groq")
        self.assertEqual(manifest["generator_model"], "writer-y")
        self.assertEqual(manifest["scanner_model"], "scanner-x")

    def test_groq_defaults_to_its_own_model_not_the_scanner(self):
        rc, _, groq, manifest = self._run(generator_provider="groq")
        self.assertEqual(rc, 0)
        self.assertEqual({m for m, _ in groq}, {llm_groq.DEFAULT_GROQ_MODEL})
        self.assertEqual(manifest["generator_model"], llm_groq.DEFAULT_GROQ_MODEL)

    def test_missing_groq_key_stops_before_any_call(self):
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("GROQ_API_KEY", None)
            with tempfile.TemporaryDirectory() as d, \
                    mock.patch.object(ci, "get_client", return_value=object()), \
                    mock.patch.object(ci, "analyze_chunk") as anth:
                rc = ci.run_context_isolation(
                    outdir=Path(d), samples=1, language="python", vulnerability_class="path_traversal",
                    model="scanner-x", max_lines=120, seed=1, verbose=False, delay=0.0, dry_run=True,
                    generator_provider="groq",
                )
                self.assertEqual(rc, 2)
                anth.assert_not_called()
                self.assertFalse((Path(d) / "context_isolation_manifest.json").exists())


if __name__ == "__main__":
    unittest.main()
