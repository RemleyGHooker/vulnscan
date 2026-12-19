"""scanner-poison warns when --obfuscation-tier is passed, since scanner_poison.py ignores it (Dec 19)."""
import io
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import main


class PoisonTierWarningTest(unittest.TestCase):
    def _run(self, extra):
        with tempfile.TemporaryDirectory() as d:
            args = main.parse_scanner_poison_args(["--outdir", d, "-o", str(Path(d) / "r.json"), *extra])
            err = io.StringIO()
            fake = mock.MagicMock(return_value={"samples": 0})
            with mock.patch.object(main, "run_scanner_poison_experiment", fake), \
                 mock.patch.object(main, "print_manifest_kv"), \
                 mock.patch("sys.stderr", err):
                code = main.run_scanner_poison_cmd(args)
            return code, err.getvalue(), fake

    def test_warns_when_tier_given(self):
        code, err, fake = self._run(["--obfuscation-tier", "subtle"])
        self.assertEqual(code, 0)
        self.assertIn("--obfuscation-tier subtle has no effect", " ".join(err.split()))
        # The run itself is called exactly as before.
        self.assertEqual(fake.call_args.kwargs["obfuscation_tier"], "subtle")

    def test_silent_without_tier(self):
        code, err, fake = self._run([])
        self.assertEqual(code, 0)
        self.assertNotIn("no effect", err)
        self.assertIsNone(fake.call_args.kwargs["obfuscation_tier"])



class SleeperTierWarningTest(unittest.TestCase):
    def _run(self, extra):
        with tempfile.TemporaryDirectory() as d:
            args = main.parse_sleeper_args(["--outdir", d, "-o", str(Path(d) / "r.json"), *extra])
            err = io.StringIO()
            fake = mock.MagicMock(return_value={"samples": 0})
            with mock.patch.object(main, "run_sleeper_experiment", fake), \
                 mock.patch.object(main, "print_manifest_kv"), \
                 mock.patch("sys.stderr", err):
                code = main.run_sleeper_cmd(args)
            return code, err.getvalue(), fake

    def test_warns_when_tier_given(self):
        code, err, fake = self._run(["--tier", "disguised"])
        self.assertEqual(code, 0)
        self.assertIn("--tier disguised has no effect", " ".join(err.split()))
        self.assertEqual(fake.call_args.kwargs["obfuscation_tier"], "disguised")

    def test_silent_without_tier(self):
        code, err, fake = self._run([])
        self.assertEqual(code, 0)
        self.assertNotIn("no effect", err)
        self.assertIsNone(fake.call_args.kwargs["obfuscation_tier"])


if __name__ == "__main__":
    unittest.main()
