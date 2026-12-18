"""Every --long-option a script prints in --help is named in docs/USAGE.md or README.md (Dec 18)."""
import re
import subprocess
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SCRIPTS = [
    "aggregate_research_results.py", "check_picker.py", "context_isolation.py", "eval_pipeline.py",
    "main.py", "multi_turn_audit.py", "plot_semantic_cliff.py", "scanner_poison_vs_suppress_analysis.py",
]
OPT = re.compile(r"(?<![\w-])(--[a-z][a-z0-9]*(?:-[a-z0-9]+)*)(?![\w-])")


def _help_options(args):
    r = subprocess.run([sys.executable, *args, "--help"], capture_output=True, text=True, cwd=REPO, timeout=120,
                       env={"COLUMNS": "400", "PATH": "/usr/bin:/bin", "PYTHONPATH": str(REPO)})
    return r.returncode, set(OPT.findall(r.stdout)) - {"--help"}, r.stderr


class UsageOptionsTest(unittest.TestCase):
    def test_every_help_option_is_documented(self):
        docs = (REPO / "docs" / "USAGE.md").read_text(encoding="utf-8") + (REPO / "README.md").read_text(encoding="utf-8")
        documented = set(OPT.findall(docs))
        for script in SCRIPTS:
            if not (REPO / script).exists():
                continue
            with self.subTest(script=script):
                code, opts, err = _help_options([script])
                self.assertEqual(code, 0, err[-300:])
                self.assertTrue(opts, script)
                self.assertEqual(sorted(opts - documented), [], script)


    def test_every_main_subcommand_option_is_documented(self):
        docs = (REPO / "docs" / "USAGE.md").read_text(encoding="utf-8") + (REPO / "README.md").read_text(encoding="utf-8")
        documented = set(OPT.findall(docs))
        subcommands = ["scan", "adversarial", "comment-suppress", "self-knowledge", "transplant",
                       "scanner-poison", "sleeper", "cvebench"]
        main_src = (REPO / "main.py").read_text(encoding="utf-8")
        for sub in subcommands:
            self.assertIn(f'"{sub}"', main_src, f"main.py no longer dispatches {sub}")
            with self.subTest(subcommand=sub):
                code, opts, err = _help_options(["main.py", sub])
                self.assertEqual(code, 0, err[-300:])
                self.assertTrue(opts, sub)
                self.assertEqual(sorted(opts - documented), [], sub)


if __name__ == "__main__":
    unittest.main()
