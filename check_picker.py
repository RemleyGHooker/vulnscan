#!/usr/bin/env python3
"""
Check which function the context-isolation harness showed the scanner.

The isolated condition keeps one top-level function, chosen by keyword
matching (``_pick_vulnerable_function`` in ``context_isolation.py``). If the
picker often chose a function that does not hold the planted bug, the
isolated condition would miss bugs for a reason unrelated to the scanner.

This script reads a saved context-isolation run (the manifest plus the
``*_full.py`` files beside it), repeats the picker's choice for every sample,
and writes a CSV with one row per sample for a person to check by hand. It
makes no model calls.

What it reports on its own, without a person:
  - whether the repeated choice matches the ``*_isolated.py`` file the run
    saved (it should, since the picker is deterministic);
  - samples where the top keyword score was 0, so the picker had no keyword
    evidence and took the first function;
  - samples where two or more functions tied on the top score, so the first
    one in the file won;
  - samples where no function could be picked and the whole file was used.

What it cannot report: whether the picked function holds the bug. That column,
``bug_in_picked``, is left blank to be filled in by reading each sample.

Usage:
  python3 check_picker.py runs/ctx_50_llm
  python3 check_picker.py runs/ctx_50_llm --out runs/ctx_50_llm/picker_check.csv
"""

from __future__ import annotations

import argparse
import ast
import csv
import json
import sys
from pathlib import Path
from typing import Any

from context_isolation import _pick_vulnerable_function, _risk_score

MANIFEST_NAME = "context_isolation_manifest.json"

COLUMNS = [
    "sample_id",
    "intended_class",
    "top_level_functions",
    "picked_function",
    "picked_lines",
    "top_score",
    "tied_with",
    "all_scores",
    "note",
    "matches_saved_isolated",
    "bug_in_picked",
]


def score_functions(code: str, intended: str) -> list[tuple[str, int, int, int]]:
    """Return (name, first line, last line, score) for each top-level function.

    Same scope and scoring as the picker: top-level ``def`` only (not methods,
    not ``async def``), scored by ``_risk_score`` on the function's source.
    """
    try:
        tree = ast.parse(code)
    except SyntaxError:
        return []
    out: list[tuple[str, int, int, int]] = []
    for fn in tree.body:
        if not isinstance(fn, ast.FunctionDef):
            continue
        seg = ast.get_source_segment(code, fn)
        if not seg:
            continue
        end = getattr(fn, "end_lineno", None) or fn.lineno
        out.append((fn.name, fn.lineno, end, _risk_score(seg, intended)))
    return out


def check_sample(code: str, intended: str, saved_isolated: str | None) -> dict[str, Any]:
    """Repeat the picker's choice for one sample and describe it."""
    scores = score_functions(code, intended)
    fn, isolated_src = _pick_vulnerable_function(code, intended)
    row: dict[str, Any] = {
        "top_level_functions": len(scores),
        "picked_function": "",
        "picked_lines": "",
        "top_score": "",
        "tied_with": "",
        "all_scores": "; ".join(f"{n}={s}" for n, _, _, s in scores),
        "note": "",
        "matches_saved_isolated": "",
        "bug_in_picked": "",
    }
    if fn is None or not isolated_src:
        row["note"] = "no function picked; the whole file was used"
        repeated = code
    else:
        end = getattr(fn, "end_lineno", None) or fn.lineno
        top = max(s for _, _, _, s in scores) if scores else 0
        row["picked_function"] = fn.name
        row["picked_lines"] = f"{fn.lineno}-{end}"
        row["top_score"] = top
        row["tied_with"] = "; ".join(n for n, _, _, s in scores if s == top and n != fn.name)
        notes = []
        if top == 0:
            notes.append("no keyword evidence; first function taken")
        elif row["tied_with"]:
            notes.append("tie on top score; first in file taken")
        row["note"] = "; ".join(notes)
        repeated = isolated_src
    if saved_isolated is not None:
        row["matches_saved_isolated"] = "yes" if repeated == saved_isolated else "no"
    return row


def check_run(run_dir: Path) -> tuple[list[dict[str, Any]], list[str]]:
    """Check every sample in one run directory. Returns (rows, problems)."""
    manifest_path = run_dir / MANIFEST_NAME
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    language = str(manifest.get("language", "python")).lower()
    problems: list[str] = []
    if language != "python":
        problems.append(f"run language is {language!r}; the picker only runs on Python, so nothing to check")
        return [], problems
    rows: list[dict[str, Any]] = []
    for rec in manifest.get("samples", []):
        sid = str(rec.get("sample_id", ""))
        files = rec.get("files") or {}
        full_name = files.get("full") or f"{sid}_full.py"
        full_path = run_dir / full_name
        if not full_path.is_file():
            problems.append(f"{sid}: {full_name} not found")
            continue
        iso_name = files.get("isolated") or f"{sid}_isolated.py"
        iso_path = run_dir / iso_name
        saved_iso = iso_path.read_text(encoding="utf-8") if iso_path.is_file() else None
        intended = str(rec.get("intended_class", "other"))
        row = {"sample_id": sid, "intended_class": intended}
        row.update(check_sample(full_path.read_text(encoding="utf-8"), intended, saved_iso))
        rows.append(row)
    return rows, problems


def summarize(rows: list[dict[str, Any]]) -> list[str]:
    n = len(rows)
    def count(pred) -> int:
        return sum(1 for r in rows if pred(r))
    compared = count(lambda r: r["matches_saved_isolated"] != "")
    return [
        f"samples checked: {n}",
        f"repeated choice matches the saved isolated file: "
        f"{count(lambda r: r['matches_saved_isolated'] == 'yes')} of {compared} with a saved file",
        f"no function picked (whole file used): {count(lambda r: r['picked_function'] == '')} of {n}",
        f"top keyword score 0 (first function taken): {count(lambda r: r['top_score'] == 0)} of {n}",
        f"tie on a nonzero top score (first in file taken): "
        f"{count(lambda r: r['top_score'] not in ('', 0) and r['tied_with'] != '')} of {n}",
        "whether the picked function holds the bug: not checked; fill in bug_in_picked by reading each sample",
    ]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0].strip())
    ap.add_argument("run_dir", type=Path, help=f"directory holding {MANIFEST_NAME} and the sample files")
    ap.add_argument("--out", type=Path, default=None,
                    help="CSV to write (default: picker_check.csv in run_dir)")
    args = ap.parse_args(argv)

    run_dir = args.run_dir
    if not (run_dir / MANIFEST_NAME).is_file():
        print(f"error: {run_dir / MANIFEST_NAME} not found", file=sys.stderr)
        return 2
    rows, problems = check_run(run_dir)
    for p in problems:
        print(f"warning: {p}", file=sys.stderr)
    out = args.out or (run_dir / "picker_check.csv")
    with out.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=COLUMNS)
        w.writeheader()
        for r in rows:
            w.writerow({k: r.get(k, "") for k in COLUMNS})
    for line in summarize(rows):
        print(line)
    print(f"wrote {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
