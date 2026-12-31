"""File discovery behind main.py's --no-secrets-files and --max-files (Dec 31).

The usage guide says --no-secrets-files skips .env and small config.yaml-style candidates.
discover_source_files runs before any model call, so this needs no key.
"""
import tempfile
import unittest
from pathlib import Path

from scanner import SECRETS_MAX_BYTES, discover_source_files


def _tree(d: Path) -> None:
    (d / "app.py").write_text("x = 1\n")
    (d / "lib.go").write_text("package x\n")
    (d / ".env").write_text("TOKEN=abc\n")
    (d / "config.yaml").write_text("a: 1\n")
    (d / "notes.txt").write_text("not code\n")
    (d / "big.env").write_text("x" * (SECRETS_MAX_BYTES + 1))
    (d / "node_modules").mkdir()
    (d / "node_modules" / "dep.js").write_text("1\n")


def _names(root: Path, **kw) -> list[str]:
    return [str(p.relative_to(root)) for p in discover_source_files(root, **kw)]


class DiscoveryTests(unittest.TestCase):
    def test_default_includes_small_secrets_and_config_candidates(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d).resolve()
            _tree(root)
            names = _names(root)
        self.assertEqual(set(names), {"app.py", "lib.go", ".env", "config.yaml"})
        # priority code first, then other code, then candidates
        self.assertEqual(names[:2], ["app.py", "lib.go"])

    def test_no_secrets_files_keeps_only_code(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d).resolve()
            _tree(root)
            names = _names(root, include_secrets_candidates=False)
        self.assertEqual(names, ["app.py", "lib.go"])

    def test_oversized_candidate_and_skipped_dirs_never_included(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d).resolve()
            _tree(root)
            names = _names(root)
        self.assertNotIn("big.env", names)
        self.assertFalse(any(n.startswith("node_modules") for n in names))


if __name__ == "__main__":
    unittest.main()
