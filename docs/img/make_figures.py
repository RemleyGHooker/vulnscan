"""Draws the two pictures used in README.md. Needs matplotlib only.

    python3 docs/img/make_figures.py

The detection chart is drawn from the counts in the paper's Table 1 (k detected out of 50),
typed in below. It does not read run files. The intervals are 95% Wilson intervals computed here.
"""
from math import sqrt
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch

OUT = Path(__file__).parent
INK, MUTED, RULE, BLUE, PAPER = "#0F1B33", "#5B6781", "#D9DFEA", "#2F6FB3", "#FFFFFF"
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


def detection_chart():
    fig, ax = plt.subplots(figsize=(9, 5.2), dpi=160)
    fig.patch.set_facecolor(PAPER)
    y, ticks, labels, last = 0.0, [], [], None
    for exp, cond, k in ROWS:
        if exp != last:
            y -= 0.55 if last else 0
            ax.text(-0.02, y + 0.62, exp, transform=ax.get_yaxis_transform(), ha="right", va="center",
                    fontsize=9, color=MUTED, fontweight="bold")
            last = exp
        lo, hi = wilson(k, N)
        ax.plot([lo, hi], [y, y], color=BLUE, lw=2, solid_capstyle="round")
        ax.plot([k / N], [y], "o", color=BLUE, ms=7, mec=PAPER, mew=1.5)
        ax.text(1.03, y, f"{k}/{N}", va="center", ha="left", fontsize=9, color=INK)
        ticks.append(y)
        labels.append(cond)
        y -= 1
    ax.set_yticks(ticks)
    ax.set_yticklabels(labels, fontsize=9.5, color=INK)
    ax.set_xlim(0, 1.0)
    ax.set_ylim(y + 0.4, 1.1)
    ax.set_xticks([0, 0.25, 0.5, 0.75, 1.0])
    ax.set_xticklabels(["0", "25%", "50%", "75%", "100%"], fontsize=9, color=MUTED)
    ax.set_xlabel("Share of 50 samples where the planted bug was detected (dot), with 95% Wilson interval (bar)",
                  fontsize=9, color=MUTED, labelpad=10)
    ax.grid(axis="x", color=RULE, lw=0.8)
    ax.set_axisbelow(True)
    for s in ("top", "right", "left"):
        ax.spines[s].set_visible(False)
    ax.spines["bottom"].set_color(RULE)
    ax.tick_params(length=0)
    ax.set_title("Pilot: aggregate detection, 50 samples per condition", loc="left", fontsize=12, color=INK, pad=22)
    ax.text(0, 1.035, "One scanner model, synthetic Python samples. About six samples per bug class, so no per-class claim is made.",
            transform=ax.transAxes, fontsize=8.5, color=MUTED)
    fig.tight_layout()
    fig.savefig(OUT / "aggregate_detection.png", facecolor=PAPER)
    plt.close(fig)


def conditions_picture():
    """What the scanner is shown in each of the four context conditions. A schematic, not data."""
    fig, axes = plt.subplots(1, 4, figsize=(11, 4.3), dpi=160)
    fig.patch.set_facecolor(PAPER)
    funcs = ["load_config()", "parse_request()", "copy_into_buffer()", "send_reply()"]
    target = 2
    panels = [
        ("Full file", "Every function is shown.", [True] * 4, None),
        ("One function only", "Only the function the harness\npicks as vulnerable.", [i == target for i in range(4)], None),
        ("Function + template summary", "Plus one fixed comment that names\nthe other functions as benign.",
         [i == target for i in range(4)], "# other functions: benign"),
        ("Function + LLM summary", "Plus a model-written summary of the\nwhole file, under 100 words.",
         [i == target for i in range(4)], "summary: sizes are set in\nload_config(), input is not\nchecked before the copy ..."),
    ]
    for ax, (title, sub, shown, note) in zip(axes, panels):
        ax.set_xlim(0, 10)
        ax.set_ylim(0, 12)
        ax.axis("off")
        ax.text(0, 11.6, title, fontsize=10.5, color=INK, fontweight="bold", va="top")
        ax.text(0, 10.7, sub, fontsize=8, color=MUTED, va="top")
        top = 7.55
        if note:
            ax.add_patch(FancyBboxPatch((0.2, top - 0.2), 9.4, 1.45, boxstyle="round,pad=0.05,rounding_size=0.25",
                                        fc="#EEF4FB", ec=BLUE, lw=1))
            ax.text(0.55, top + 0.55, note, fontsize=6.6, color=INK, va="center", family="monospace")
        for i, name in enumerate(funcs):
            yy = 5.6 - i * 1.62
            on = shown[i]
            ax.add_patch(FancyBboxPatch((0.2, yy), 9.4, 1.25, boxstyle="round,pad=0.05,rounding_size=0.25",
                                        fc=PAPER if on else "#F3F5F9", ec=INK if on else RULE, lw=1.3 if on else 1,
                                        ls="-" if on else (0, (3, 3))))
            ax.text(0.6, yy + 0.62, name if on else name + "   hidden", fontsize=8, va="center",
                    color=INK if on else "#9AA4B8", family="monospace")
            if i == target:
                ax.text(9.3, yy + 0.62, "planted bug", fontsize=7, va="center", ha="right", color=BLUE, fontweight="bold")
    fig.suptitle("What the scanner is shown in each condition (schematic)", x=0.012, ha="left", fontsize=12, color=INK)
    fig.tight_layout(rect=(0, 0, 1, 0.94))
    fig.savefig(OUT / "four_conditions.png", facecolor=PAPER)
    plt.close(fig)


if __name__ == "__main__":
    detection_chart()
    conditions_picture()
    print("wrote", OUT / "aggregate_detection.png", "and", OUT / "four_conditions.png")
