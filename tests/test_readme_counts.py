"""Counts the README states that do not depend on run files match the code (Dec 27)."""
import re
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
WORDS = {"two": 2, "three": 3, "four": 4, "five": 5, "six": 6, "seven": 7, "eight": 8, "nine": 9, "ten": 10}


def _readme():
    return (REPO / "README.md").read_text(encoding="utf-8")


class ReadmeCountsTest(unittest.TestCase):
    def test_conditions_table_lists_every_condition(self):
        src = (REPO / "context_isolation.py").read_text(encoding="utf-8")
        conditions = re.search(r"^CONDITIONS = \(([^)]*)\)", src, re.M).group(1)
        n = len(re.findall(r'"[a-z_]+"', conditions))
        table = re.search(r"\| Condition \| What the scanner sees \|\n\|---\|---\|\n((?:\|.*\n)+)", _readme()).group(1)
        self.assertEqual(len(table.strip().splitlines()), n)

    def test_main_subcommand_count_in_readme(self):
        dispatched = re.findall(r'^    if argv\[0\] == "([a-z-]+)":', (REPO / "main.py").read_text(encoding="utf-8"), re.M)
        said = re.search(r"or the (\w+) `main\.py` subcommands' `--help`", _readme()).group(1)
        self.assertEqual(WORDS[said], len(dispatched), dispatched)

    def test_script_count_in_readme(self):
        from test_usage_options import SCRIPTS
        said = re.search(r"any option in the (\w+) scripts' `--help`", _readme()).group(1)
        self.assertEqual(WORDS[said], len([s for s in SCRIPTS if (REPO / s).exists()]))


if __name__ == "__main__":
    unittest.main()
