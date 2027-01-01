"""--diff scans only the files changed in the last git commit.

The model client and scan function are mocked, so no key or network is
needed. The git cases build a small repo in a temp folder and are skipped
when git is not installed.
"""

import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import main

HAS_GIT = shutil.which("git") is not None


def _git(root, *args):
    env = dict(os.environ, GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1")
    subprocess.run(["git", "-C", str(root), *args], check=True,
                   capture_output=True, env=env)


class DiffOptionTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.out = Path(tempfile.mkdtemp()) / "report.json"

    def tearDown(self):
        self.tmp.cleanup()
        shutil.rmtree(self.out.parent, ignore_errors=True)

    def _make_repo(self):
        _git(self.root, "init", "-q")
        _git(self.root, "config", "user.name", "test")
        _git(self.root, "config", "user.email", "test@example.com")
        for name in ("a.py", "b.py", "c.py"):
            (self.root / name).write_text(f"def {name[0]}():\n    return 1\n")
        _git(self.root, "add", ".")
        _git(self.root, "commit", "-q", "-m", "first")

    def _run(self):
        argv = [str(self.root), "-o", str(self.out), "--no-secrets-files",
                "--diff", "--parallel-workers", "1"]
        with mock.patch.object(main, "get_client", return_value=object()), \
             mock.patch.object(main, "scan_files", return_value=([], 0)) as seq:
            code = main.run_scan(main.parse_scan_args(argv))
        return code, seq

    @unittest.skipUnless(HAS_GIT, "git not installed")
    def test_only_files_in_last_commit_are_scanned(self):
        self._make_repo()
        (self.root / "b.py").write_text("def b():\n    return 2\n")
        (self.root / "notes.txt").write_text("changed\n")
        _git(self.root, "add", ".")
        _git(self.root, "commit", "-q", "-m", "second")
        code, seq = self._run()
        self.assertEqual(code, 0)
        seq.assert_called_once()
        self.assertEqual([p.name for p in seq.call_args.args[1]], ["b.py"])

    @unittest.skipUnless(HAS_GIT, "git not installed")
    def test_commit_with_no_scannable_files_skips_scan(self):
        self._make_repo()
        (self.root / "notes.txt").write_text("only notes\n")
        _git(self.root, "add", ".")
        _git(self.root, "commit", "-q", "-m", "notes only")
        code, seq = self._run()
        self.assertEqual(code, 0)
        seq.assert_not_called()

    def test_plain_folder_is_refused(self):
        (self.root / "a.py").write_text("def a():\n    return 1\n")
        with mock.patch.object(main, "git_toplevel", return_value=None):
            code, seq = self._run()
        self.assertEqual(code, 2)
        seq.assert_not_called()


if __name__ == "__main__":
    unittest.main()
