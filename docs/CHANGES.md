# Changes

## December 2026

A review of this repository against its own paper listed thirteen reporting and reproducibility points to fix or check. Twelve changes went in on December 13, 2026. None of them changes a number from the pilot. They change what is claimed, what is shown beside each number, and what a rerun can check.

```mermaid
flowchart TB
    subgraph A["Claims"]
        A1["Prior work credited to its authors<br/>(Lira et al., Thornton)"]
        A2["Known disagreements between figures<br/>and paper table listed openly"]
        A3["'Deterministic' removed where the seed<br/>has no effect"]
    end
    subgraph B["Numbers"]
        B1["Every rate shown with its count<br/>and a 95% Wilson interval"]
        B2["Per-class table: aggregate script<br/>gains --by-class"]
        B3["Paper Table 1 gains a count column;<br/>tables and figure referenced in the text"]
    end
    subgraph C["Reproducibility"]
        C1["Result files and samples under runs/<br/>can be committed"]
        C2["RERUN.md: step-by-step larger rerun"]
        C3["--generator-model separates the model<br/>that writes samples from the scanner"]
    end
    subgraph D["Upkeep"]
        D1["Unit tests run in CI, no API key"]
        D2["Command reference moved to docs/USAGE.md"]
    end
    A --> E["A reader can tell what the pilot shows,<br/>what it does not, and how to check it"]
    B --> E
    C --> E
    D --> E
```

| Area | Before | After |
|---|---|---|
| Credit | The finding that context changes detection read as this project's own | Credited to Lira et al. (2026), with what is new here stated separately |
| Rates | Percentages alone, such as 0.84 | Count and interval beside each, such as 42 of 50, 0.715 to 0.917 |
| Classes | A class-level pattern stated as a finding | Stated as a signal resting on about six samples per class, pending the rerun |
| Plots | Bars with no counts | Counts and intervals drawn on the bars |
| Run files | Ignored by git, so results could not be committed | `runs/` result files and generated samples are tracked |
| Rerun | No written protocol | `RERUN.md`, with sample sizes, two models and a separate generator |
| Seed | Described as making runs deterministic | Stated plainly: recorded, with no effect on generation |
| Tests | Run by hand | 26 unit tests run in CI on every push |
