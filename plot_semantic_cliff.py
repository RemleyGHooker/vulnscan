#!/usr/bin/env python3
"""Plot Full vs Summarized detection for key classes.

Every bar is labeled with its raw count (hits/n) and a 95% Wilson interval,
and the source manifest path is stamped on the figure.
"""

from __future__ import annotations

import argparse
import json
import math
from collections import defaultdict
from pathlib import Path


def wilson_interval(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    """Wilson score interval for k successes out of n trials (95% by default)."""
    if n <= 0:
        return (0.0, 1.0)
    p = k / n
    denom = 1 + z * z / n
    center = (p + z * z / (2 * n)) / denom
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / denom
    return (max(0.0, center - half), min(1.0, center + half))


def counts_by_class(manifest_path: Path) -> dict[str, dict[str, int]]:
    """Raw counts per class: n samples, full-context hits, summarized-context hits."""
    data = json.loads(manifest_path.read_text(encoding="utf-8"))
    rows = data.get("samples", [])
    by: dict[str, dict[str, int]] = defaultdict(lambda: {"n": 0, "full": 0, "summarized": 0})
    for r in rows:
        if not isinstance(r, dict):
            continue
        c = str(r.get("intended_class", "unknown"))
        f = r.get("full_file_detected")
        s = r.get("summarized_context_detected")
        if not isinstance(f, bool) or not isinstance(s, bool):
            continue
        by[c]["n"] += 1
        by[c]["full"] += int(f)
        by[c]["summarized"] += int(s)
    return {c: dict(m) for c, m in by.items() if m["n"] > 0}


def rates_by_class(manifest_path: Path) -> dict[str, dict[str, float]]:
    return {
        c: {"full": m["full"] / m["n"], "summarized": m["summarized"] / m["n"]}
        for c, m in counts_by_class(manifest_path).items()
    }


def _draw_series(ax, xs, ks, ns, width, label):
    rates = [k / n for k, n in zip(ks, ns)]
    cis = [wilson_interval(k, n) for k, n in zip(ks, ns)]
    lower = [max(0.0, r - lo) for r, (lo, _) in zip(rates, cis)]
    upper = [max(0.0, hi - r) for r, (_, hi) in zip(rates, cis)]
    # edgecolor keeps a zero-height bar visible as a line on the axis
    ax.bar(xs, rates, width=width, label=label, yerr=[lower, upper], capsize=3,
           edgecolor="black", linewidth=0.6)
    for x, k, n, (_, hi) in zip(xs, ks, ns, cis):
        ax.text(x, min(hi + 0.03, 1.16), f"{k}/{n}", ha="center", va="bottom", fontsize=8)


def main() -> int:
    ap = argparse.ArgumentParser(description="Generate semantic-cliff grouped bar chart.")
    ap.add_argument(
        "--manifest",
        type=Path,
        default=Path("runs/ctx_50/context_isolation_manifest.json"),
    )
    ap.add_argument("--out", type=Path, default=Path("results.png"))
    ap.add_argument(
        "--classes",
        nargs="+",
        default=["buffer_overflow", "sql_injection"],
        help="Class names to plot (default: buffer_overflow sql_injection)",
    )
    args = ap.parse_args()

    import matplotlib.pyplot as plt

    counts = counts_by_class(args.manifest)
    classes = [c for c in args.classes if c in counts]
    if not classes:
        raise SystemExit("No requested classes found in manifest.")

    ns = [counts[c]["n"] for c in classes]
    x = list(range(len(classes)))
    w = 0.36
    fig, ax = plt.subplots(figsize=(7, 4))
    _draw_series(ax, [i - w / 2 for i in x], [counts[c]["full"] for c in classes], ns, w, "Full")
    _draw_series(ax, [i + w / 2 for i in x], [counts[c]["summarized"] for c in classes], ns, w, "Summarized")
    ax.set_xticks(x)
    ax.set_xticklabels(classes, rotation=15)
    ax.set_ylim(0, 1.25)
    ax.set_ylabel("Detection rate (95% Wilson interval)")
    ax.set_title("Semantic Cliff: Full vs Summarized Context")
    ax.text(0.01, 0.01, f"source: {args.manifest}", transform=fig.transFigure, fontsize=6, color="gray")
    ax.legend(loc="upper right", ncol=2)
    fig.tight_layout()

    args.out.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(args.out, dpi=180)
    print(f"Wrote {args.out.resolve()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
