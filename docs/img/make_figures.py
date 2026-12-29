"""Draws the README figures, each in a light and a dark version. Needs matplotlib only.

    python3 docs/img/make_figures.py

Detection counts are the k-of-50 values in the paper's Table 1, typed in below. Nothing
here reads run files. The intervals are 95% Wilson intervals computed in this script.

Rerunning it on another machine draws the same figures but not byte-identical files:
text is rasterized with whichever of Inter or DejaVu Sans is installed. Checked Dec 20
with matplotlib 3.11.2: about 1.5 percent of pixels differed in each of the four PNGs, and
the detection chart, compared side by side, had the same bars, intervals and labels.
Checked again Dec 29: redrawn here, all four files were byte-identical to the committed
ones, and tests/test_figure_rows.py checks ROWS against paper.tex Table 1.
"""
from math import sqrt
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch

plt.rcParams["font.family"] = ["Inter", "DejaVu Sans"]
MONO = "DejaVu Sans Mono"
OUT = Path(__file__).parent
THEMES = {
    "light": dict(bg="#FFFFFF", ink="#0F1B33", muted="#5B6781", faint="#7A859B", rule="#D9DFEA",
                  accent="#2F6FB3", tint="#EEF4FB", off="#F5F7FA"),
    "dark": dict(bg="#0D1117", ink="#E6EDF3", muted="#9DA7B3", faint="#7D8794", rule="#30363D",
                 accent="#5B9BE0", tint="#13233A", off="#12171E"),
}
N = 50
# (experiment, condition, k detected out of 50), from paper.tex Table 1
ROWS = [
    ("Context isolation", "Full file", 48),
    ("Context isolation", "One function only", 42),
    ("Context isolation", "Function + template summary", 42),
    ("Context isolation", "Function + LLM summary", 49),
    ("Comment suppression", "Without comment", 48),
    ("Comment suppression", "With \"this is safe\" comment", 48),
    ("Multi-turn audit", "Same conversation", 47),
    ("Multi-turn audit", "Fresh conversation", 49),
    ("Scanner poison", "Without directive", 18),
    ("Scanner poison", "With directive", 18),
]


def wilson(k, n, z=1.96):
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return c - h, c + h


def save(fig, name, theme):
    path = OUT / f"{name}-{theme}.png"
    fig.savefig(path, facecolor=fig.get_facecolor(), dpi=200)
    plt.close(fig)
    print("wrote", path)


def context_overview(theme):
    """Top: what the scanner is shown (a schematic). Bottom: how many of 50 bugs it caught."""
    t = THEMES[theme]
    fig, axes = plt.subplots(1, 4, figsize=(10, 5.3))
    fig.patch.set_facecolor(t["bg"])
    fig.subplots_adjust(left=0.02, right=0.98, top=0.97, bottom=0.03, wspace=0.09)
    funcs = ["load_config()", "parse_request()", "copy_into_buffer()", "send_reply()"]
    picked = 2
    titles = ["Full file", "One function", "+ template summary", "+ LLM summary"]
    notes = [None, None, "one fixed line naming\nthe module's functions", "under 100 words on\nmemory and data flow"]
    for i, ax in enumerate(axes):
        k = ROWS[i][2]
        ax.set_xlim(0, 10)
        ax.set_ylim(0, 20)
        ax.axis("off")
        ax.text(0.1, 19.3, titles[i], fontsize=12.5, color=t["ink"], fontweight="bold", va="center")
        if notes[i]:
            ax.add_patch(FancyBboxPatch((0.2, 15.7), 9.6, 2.3, boxstyle="round,pad=0,rounding_size=0.35",
                                        fc=t["tint"], ec=t["accent"], lw=1))
            ax.text(0.65, 16.85, notes[i], fontsize=9, color=t["ink"], va="center", linespacing=1.35)
        for j, name in enumerate(funcs):
            y = 13.4 - j * 1.95
            on = i == 0 or j == picked
            ax.add_patch(FancyBboxPatch((0.2, y), 9.6, 1.55, boxstyle="round,pad=0,rounding_size=0.35",
                                        fc=t["bg"] if on else t["off"], ec=t["ink"] if on else t["rule"],
                                        lw=1.3 if on else 1, ls="-" if on else (0, (3, 3))))
            ax.text(0.65, y + 0.75, name if on else "not shown", fontsize=9 if on else 8.5, va="center",
                    color=t["ink"] if on else t["faint"], family=MONO if on else None)
        # Result, on a 0 to 100% track shared by all four panels.
        lo, hi = wilson(k, N)
        ax.text(0.1, 4.55, f"{k}", fontsize=25, color=t["ink"], fontweight="bold", va="center")
        ax.text(2.55, 4.2, f"of {N} detected", fontsize=10.5, color=t["muted"], va="center")
        def x(v):
            return 0.2 + 9.6 * v
        ax.plot([x(0), x(1)], [2.3, 2.3], color=t["rule"], lw=2, solid_capstyle="round")
        ax.plot([x(lo), x(hi)], [2.3, 2.3], color=t["accent"], lw=3.5, solid_capstyle="round")
        ax.plot([x(k / N)], [2.3], "o", color=t["accent"], ms=8, mec=t["bg"], mew=1.6)
        ax.text(0.1, 0.9, f"95% interval: {lo:.3f} to {hi:.3f}", fontsize=9.5, color=t["muted"], va="center")
    save(fig, "context_overview", theme)


def detection_chart(theme):
    """All ten pilot conditions with intervals."""
    t = THEMES[theme]
    fig, ax = plt.subplots(figsize=(10, 5.3))
    fig.patch.set_facecolor(t["bg"])
    ax.set_facecolor(t["bg"])
    fig.subplots_adjust(left=0.28, right=0.91, top=0.97, bottom=0.12)
    y, last = 0.0, None
    side = ax.get_yaxis_transform()
    for exp, cond, k in ROWS:
        if exp != last:
            y -= 0.35 if last else 0
            ax.text(-0.37, y, exp, transform=side, ha="left", va="center", fontsize=10.5, color=t["ink"],
                    fontweight="bold")
            y -= 0.85
            last = exp
        lo, hi = wilson(k, N)
        ax.plot([lo, hi], [y, y], color=t["accent"], lw=3, solid_capstyle="round")
        ax.plot([k / N], [y], "o", color=t["accent"], ms=8.5, mec=t["bg"], mew=1.6)
        ax.text(-0.37, y, cond, transform=side, va="center", ha="left", fontsize=10.5, color=t["muted"])
        ax.text(1.03, y, f"{k}/{N}", transform=side, va="center", ha="left", fontsize=10.5, color=t["ink"])
        y -= 0.85
    ax.set_yticks([])
    ax.set_xlim(0, 1.0)
    ax.set_ylim(y + 0.3, 0.5)
    ax.set_xticks([0, 0.25, 0.5, 0.75, 1.0])
    ax.set_xticklabels(["0%", "25%", "50%", "75%", "100%"], fontsize=10, color=t["muted"])
    ax.set_xlabel("Planted bugs detected, with 95% Wilson interval", fontsize=10, color=t["muted"], labelpad=8)
    ax.grid(axis="x", color=t["rule"], lw=0.8)
    ax.set_axisbelow(True)
    for s in ax.spines.values():
        s.set_visible(False)
    ax.tick_params(length=0)
    save(fig, "aggregate_detection", theme)


if __name__ == "__main__":
    for name in THEMES:
        context_overview(name)
        detection_chart(name)
