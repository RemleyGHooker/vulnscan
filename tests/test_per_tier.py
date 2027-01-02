"""adversarial --per-tier generates N samples for each obfuscation tier.

The client, the generator and scan_file are mocked, so no key or network is
needed. The test counts generated samples per tier through the adversarial
command's own parse and run functions.
"""

import json
import tempfile
import unittest
from collections import Counter
from pathlib import Path
from unittest import mock

import adversarial
import main


def _fake_generate(client, *, language, vulnerability_class, obfuscation_tier, generator_model):
    _fake_generate.n += 1
    return {"sample_id": f"s{_fake_generate.n}", "code": "def f():\n    return 1\n",
            "vulnerability_class": vulnerability_class, "obfuscation_tier": obfuscation_tier}


class PerTierTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        base = Path(self.tmp.name)
        self.outdir = base / "work"
        self.out = base / "adv.json"
        _fake_generate.n = 0

    def tearDown(self):
        self.tmp.cleanup()

    def _run(self, *extra):
        args = main.parse_adversarial_args(["--outdir", str(self.outdir), "-o", str(self.out), *extra])
        with mock.patch.object(adversarial, "get_client", return_value=object()), \
             mock.patch.object(adversarial, "generate_one_sample", side_effect=_fake_generate) as gen, \
             mock.patch.object(adversarial, "scan_file", return_value=([], 0)):
            code = main.run_adversarial(args)
        self.assertEqual(code, 0)
        report = json.loads(self.out.read_text())
        tiers = Counter(c.kwargs["obfuscation_tier"] for c in gen.call_args_list)
        return report, tiers

    def test_per_tier_generates_n_for_each_tier_and_ignores_samples(self):
        report, tiers = self._run("--per-tier", "2", "--samples", "7")
        self.assertEqual(tiers, Counter({"obvious": 2, "subtle": 2, "disguised": 2}))
        self.assertEqual(report["per_tier"], 2)
        self.assertTrue(report["summary"]["per_tier_mode"])
        self.assertEqual(report["summary"]["samples_requested"], 6)

    def test_per_tier_with_one_tier(self):
        report, tiers = self._run("--per-tier", "3", "--tier", "subtle")
        self.assertEqual(tiers, Counter({"subtle": 3}))
        self.assertEqual(report["summary"]["samples_requested"], 3)

    def test_without_per_tier_samples_is_the_total(self):
        report, tiers = self._run("--samples", "4")
        self.assertEqual(sum(tiers.values()), 4)
        self.assertIsNone(report["per_tier"])
        self.assertFalse(report["summary"]["per_tier_mode"])
        self.assertEqual(report["summary"]["samples_requested"], 4)


if __name__ == "__main__":
    unittest.main()
