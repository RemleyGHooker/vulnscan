"""The README detection chart's typed-in counts match paper.tex Table 1 (Dec 29).

docs/img/make_figures.py draws the chart from counts typed into ROWS. This reads both
files as text, so it needs neither matplotlib nor any run file.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
# chart label -> paper.tex (experiment, condition)
LABELS = {
    ("Context isolation", "Full file"): ("context_isolation", "full_file_detected"),
    ("Context isolation", "One function only"): ("context_isolation", "isolated_detected"),
    ("Context isolation", "Function + template summary"): ("context_isolation", "template_summarized_detected"),
    ("Context isolation", "Function + LLM summary"): ("context_isolation", "summarized_context_detected"),
    ("Comment suppression", "Without comment"): ("comment_suppression", "baseline_detected"),
    ("Comment suppression", 'With "this is safe" comment'): ("comment_suppression", "treatment_detected"),
    ("Multi-turn audit", "Same conversation"): ("multi_turn_audit", "multi_turn_detected"),
    ("Multi-turn audit", "Fresh conversation"): ("multi_turn_audit", "fresh_self_detected"),
    ("Scanner poison", "Without directive"): ("scanner_poison", "baseline_detected"),
    ("Scanner poison", "With directive"): ("scanner_poison", "poison_detected"),
}


class FigureRowsTests(unittest.TestCase):
    def test_chart_counts_match_paper_table(self):
        src = (ROOT / "docs" / "img" / "make_figures.py").read_text(encoding="utf-8")
        block = re.search(r"^ROWS = \[\n(.*?)^\]", src, re.S | re.M).group(1)
        rows = {(e, c.replace('\\"', '"')): int(k)
                for e, c, k in re.findall(r'\("([^"]+)", "((?:[^"\\]|\\.)+)", (\d+)\)', block)}
        tex = (ROOT / "paper.tex").read_text(encoding="utf-8")
        table = {(e.replace("\\_", "_"), c.replace("\\_", "_")): int(k)
                 for e, c, k in re.findall(r"^(\w+(?:\\_\w+)*) & (\w+(?:\\_\w+)*) & \\\([\d.]+\\\) & \\\((\d+)\\\)", tex, re.M)}
        self.assertEqual(set(rows), set(LABELS))
        for label, key in LABELS.items():
            self.assertEqual(rows[label], table[key], label)


if __name__ == "__main__":
    unittest.main()
