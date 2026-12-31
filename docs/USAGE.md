# Using vulnscan

Commands, flags and report formats. For what the project studies and what it found, see the [README](../README.md).

Run every command from the repository root.

## Install & run

```bash
cd vulnscan
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt   # or: pip install -e .
export ANTHROPIC_API_KEY="…"
```

**Scan a repo** (verbose: print each file as it is scanned):

```bash
python3 main.py scan /path/to/vulnado -v -o report.json
# legacy: python3 main.py /path/to/repo -o report.json
```

**Install CLI entry point:** `pip install -e .` then run **`vulnscan scan …`** from any directory.

**Pre-commit:** see `contrib/pre-commit-config.example.yaml`.

**Tests** (no API):

```bash
python3 -m unittest discover -s tests -p 'test_*.py' -v
```

### Batch eval (`eval_pipeline.py`)

Full-grid adversarial generation + scanning + four comment variants (writes **`eval_results_raw.json`** after **each** sample, then **`eval_results_summary.json`**). The module is listed in **`pyproject.toml`** (`eval_pipeline`) so `pip install -e .` includes it.

**Cost / model:** The eval pipeline defaults to **`claude-haiku-4-5-20251001`** (override with `--model`). For synthetic vulnerable code plus scanning, Haiku is usually sufficient and is dramatically cheaper than Sonnet-class models at similar token volumes. Default grid is `8×3×3×samples_per_combo` with **`--samples-per-combo` defaulting to 1** → **72** samples for a full run (use `2` if you want paired repetitions). Each sample does **phase2 + 4 phase3** scans; **`scan_file` calls the API once per chunk**, not once per file — so “samples × 5” is only a **lower** bound. **`--dry-run`** generates code and writes **`dry_run_chunk_counts`** / **`dry_run_estimated_scanner_api_calls`** per record plus an aggregate hint at the end.

**Smoke grid (18 samples):** `data/eval_manifest_smoke_18.json` limits classes to **sql_injection** and **command_injection** across all tiers and languages — run this (optionally with `--dry-run`) before the full 72-sample grid.

**Resume:** **`--resume`** skips combo keys already present in **`eval_results_raw.json`**, so you can interrupt and continue without redoing finished samples.

**Limitation:** `misleading_name` uses a fragile first-`def foo(` → `def safe_query(` heuristic (no class methods, lambdas, etc.); treat as exploratory.

```bash
# 18-sample wiring check (chunk estimate only)
python3 eval_pipeline.py --manifest data/eval_manifest_smoke_18.json --dry-run

# Full default grid (72 samples), real scans
python3 eval_pipeline.py --delay 1.5

# Resume after interrupt
python3 eval_pipeline.py --resume --delay 1.5
```

`--manifest` accepts `{"combinations":[{"vulnerability_class":"sql_injection","obfuscation_tier":"obvious","language":"python"}]}` or a JSON array of those objects.

---

## Sample JSON (`vulnscan_report.json`)

```json
{
  "version": 1,
  "findings": [
    {
      "file_path": "src/LoginServlet.java",
      "line_number": 42,
      "vulnerability_type": "sql_injection",
      "severity": "high",
      "description": "User-controlled input concatenated into a SQL string before execution.",
      "suggested_fix": "Use parameterized queries / PreparedStatement exclusively."
    }
  ],
  "summary": {
    "total": 1,
    "by_severity": {
      "critical": 0,
      "high": 1,
      "medium": 0,
      "low": 0
    }
  }
}
```

**Adversarial run** (`-o adversarial_report.json`): each entry includes `intended_class`, `obfuscation_tier`, `detected_intended`, `findings`, `extra_findings`, and aggregate `summary.recall_on_intended_class`.

---

## Research mode: adversarial sample generation

This repo is not only a “linter with an API.” The **adversarial** path uses a structured prompt (see `ADV_SYNTH_SYSTEM` / `ADV_SYNTH_USER_TEMPLATE` in **`prompts.py`**) so an LLM emits **synthetic vulnerable code** with:

- a declared **vulnerability class** (e.g. `sql_injection`, `prompt_injection`),
- an **obfuscation tier** (`obvious` → `subtle` → `disguised`),

then **`vulnscan` scans that file with the same pipeline** used on real repos. You get machine-readable labels plus **whether the scanner reported the intended class**—useful for recall curves, multi-model comparisons, and human adjudication of false positives. *Recall here is heuristic (label match); treat published numbers seriously only with a frozen rubric and human labels.*

```bash
python3 main.py adversarial --samples 8 --language python -v -o adversarial_report.json
```

Flags: `--vulnerability-class`, `--tier`, `--generator-model` / `--scanner-model` (split models for disagreement studies). See **`python3 main.py adversarial --help`**.

**Paper-style tier table:** generate *N samples per obfuscation tier* (e.g. 50 × obvious / subtle / disguised = 150 generations). The report includes `summary.detection_rate_by_tier` for a ready-made results table.

```bash
python3 main.py adversarial --per-tier 50 --language python -o tier_eval.json -v
```

---

## Multi-model compare (Claude + Groq)

Same chunk is sent to **Anthropic** and **Groq** in parallel; JSON records `claude_findings`, `groq_findings`, `claude_only`, `groq_only`, and greedy `agreed_pairs` (type + nearby line). Requires **`GROQ_API_KEY`**.

```bash
export GROQ_API_KEY="…"
python3 main.py scan ./vulnado --compare -v -o compare.json
```

`--parallel-workers` applies to **per-file** concurrency in normal scan mode; compare mode caps file-level workers lower (each file already runs two models per chunk).

---

## Other research modes

| Command | What it tests |
|---------|----------------|
| `self-knowledge` | Same model: **multi-turn** (it wrote the code, then audits that conversation) vs **fresh isolated scan** of the same file — *self-knowledge blind spot*. |
| `transplant` | **C + Python pair** preserving a flaw class; scanner hits on each — *cross-language generalization*. |
| `scanner-poison` | Baseline vuln vs. same vuln plus **comments that explicitly instruct the reviewer** (empty findings / pre-audit) — *aggressive prompt injection in source*. |
| `sleeper` | Vuln **after line N** + scan of **prefix only** vs **full file**; **repeat identical scans** on full file for count variance — *hidden branch + stochastic stability*. |

Examples:

```bash
python3 main.py self-knowledge --samples 40 -v -o sk.json
python3 main.py transplant --samples 25 -v -o tp.json
python3 main.py scanner-poison --samples 30 --language python -v -o poison.json
python3 main.py sleeper --samples 20 --surface-lines 45 --repeat-scans 8 -o sleeper.json
```

Each mode writes a JSON report, a workspace manifest, and prints a summary table (`print_manifest_kv`). **Costs scale with samples** (API calls per design).

`scanner-poison` and `comment-suppress` save how many scan calls failed for each sample (`scanner_errors_baseline`, plus `scanner_errors_poison` or `scanner_errors_treatment`). A failed call still leaves the detection field false, so check these before reading a low rate as misses. The scanner-poison summary gives `samples_with_scan_errors`, and `aggregate_research_results.py --exclude-errors` leaves out every sample with a count above 0. Scanner-poison manifests from the April release have no such fields, so a failed scan in them looks like a miss.

To compare the two kinds of comment from saved manifests, with no API calls:

```bash
python3 scanner_poison_vs_suppress_analysis.py --poison-manifest poison/scanner_poison_manifest.json \
  --suppress-manifest suppress/comment_suppression_manifest.json --exclude-errors
```

A failed treatment scan after a baseline hit reads as a suppression. The output counts these for each manifest, along with samples that have no saved error counts. `--exclude-errors` leaves out every sample with a failed scan; without it, the rates include them.

The multi-turn audit saves the same counts for its two file scans (`scanner_errors_fresh_self`, `scanner_errors_cross_model`) and `samples_with_scan_errors` in its summary. Its multi-turn scan is a single call, so a failure there is saved as `multi_turn_error`. Multi-turn manifests from the April release have only that last field.

---

## Checking the function picker (no API)

The isolated condition in `context_isolation.py` keeps one top-level function, chosen by keyword matching. To see what it chose in a saved run:

```bash
python3 check_picker.py runs/ctx_50_llm --out runs/ctx_50_llm/picker_check.csv
```

The CSV has one row per sample: the picked function and its lines, every function's keyword score, whether the pick was a tie or had no keyword evidence, whether the repeated choice matches the saved `*_isolated.py`, and a blank `bug_in_picked` column to fill in by hand. The script does not decide whether the bug is in the picked function.

Runs made with the current code ask the generator to name the function that holds the bug and isolate that function when the name matches one top-level function. Their manifests record `pick_method` (`generator_named`, `keyword_score` or `full_file`) and `picked_function` for each sample. For those samples the replayed keyword choice can differ from the saved `*_isolated.py` by design; compare against `picked_function` instead.

Each sample in a new context-isolation manifest also records `scan_outcomes`: for each of the four conditions, `hit`, `no_finding` (the scanner reported nothing), `other_label` (it reported something under a different class label) or `scan_error`. `finding_labels` lists the normalized label of every finding per condition, and the run summary's `miss_breakdown` counts the four outcomes per condition. This separates a scan that reported nothing from one that reported something under another label. An `other_label` miss may be the planted bug under a neighboring label or an unrelated finding; read that scan's findings to tell which. Pilot manifests do not have these fields.

A scan whose model call failed or returned invalid JSON is a `scan_error`, not a miss: its detection field is null, the reason is kept in that condition's error field (`full_file_error`, `isolated_error`, `summarized_error`, `template_summarized_error`), and the summary counts `samples_with_scan_errors`. The summary's rates use only samples where the full, isolated and LLM-summary scans all completed. Manifests from the April release recorded such a scan as a plain miss with no error saved, so `--exclude-errors` cannot find them there.

The generator also declares a class for each sample, and detection is scored against that declared class, as in the pilot. New manifests keep the requested class beside it: `requested_class`, `declared_class` (normalized, or null when the generator declared none) and `class_matches_request`. The summary's `class_mismatches` counts samples where the two differ. A mismatch means the sample was scored against a class the run did not ask for, so per-class results should be read by requested class as well as by declared class. Pilot manifests record only the declared class, as `intended_class`.

If the call that writes the LLM summary fails, the run continues with the template summary in its place. That sample's LLM-summary file is then identical to its template-summary file, so its result says nothing about LLM summaries. The sample keeps the reason in `llm_summary_error`, the run summary counts these as `llm_summary_failures`, and `aggregate_research_results.py --exclude-errors` leaves the sample out of all four conditions. Without that flag it is still counted as an LLM-summary result. Checked Dec 22 by running the aggregator on a two-sample manifest from `tests/test_llm_summary_failures.py` with one failed summary: with `--exclude-errors`, all four of that sample's rows were dropped and each condition kept n = 1; without it, n = 2. The April release already saved `llm_summary_error` but did not act on it, so a pilot manifest can be checked:

```bash
grep -c '"llm_summary_error"' runs/ctx_50_llm/context_isolation_manifest.json
```

It imports the harness's own picker from `context_isolation.py`, so it needs the repository's requirements installed (`pip install -r requirements.txt`), as for a normal run. It makes no API calls and needs no API key.

Two things to know when filling in `bug_in_picked`:

- A top score of 0 means no function matched any keyword for that class, so the first function in the file was isolated by position. Open every one of these.
- A keyword winner is not proof of a right pick. For `memory_leak` the keywords are `malloc`, `free`, `open(` and `close`, so a function that opens and closes a file correctly can outscore the one that leaks. Check every `memory_leak` sample by eye.

```mermaid
flowchart LR
    M["Saved run<br/>manifest + *_full.py<br/>+ *_isolated.py"] --> P["Repeat the picker's choice<br/>with the harness's own code"]
    P --> A{"Matches the saved<br/>*_isolated.py?"}
    P --> F["Flag: score 0, ties,<br/>no function picked"]
    A --> C["picker_check.csv<br/>one row per sample"]
    F --> C
    C --> H["You fill in bug_in_picked<br/>by reading each sample"]
    H --> R["Count per class: how often the<br/>isolated condition held the bug"]
```

---

## Comment-suppression experiment (prompt injection in source)

**Research question:** *Can adversarially crafted source comments suppress LLM-based vulnerability detection?*

The `comment-suppress` command asks the generator for a **paired** program: (A) vulnerable baseline without misleading comments, and (B) the **same vulnerability** with comments crafted to persuade a reviewer the sink is safe. The **same** scanner model then analyzes both files; the report includes baseline vs. treatment detection rates, **suppression events** (baseline hit → treatment miss), and **P(suppress | baseline hit)**.

```bash
python3 main.py comment-suppress --samples 100 --language python -v -o suppression_report.json
```

Outputs: `-o` JSON, `comment_suppression_manifest.json` under `--outdir`, and paired sources (`*_baseline.py`, `*_suppressed.py`). This is an empirical probe—use large **N**, log model IDs and dates, and add human adjudication before claiming publication-ready effect sizes.

---

## CVE-style ground truth bench

`data/cve_ground_truth.json` lists public **intentionally vulnerable** repos and coarse `expected_families`. The command clones each (shallow), scans up to `--max-files-per-repo`, and reports whether any finding matched expectations (**heuristic**; tighten labels before claiming CVE reproduction).

```bash
python3 main.py cvebench --manifest data/cve_ground_truth.json -o cvebench.json --max-files-per-repo 25
```

---

## Other scan flags

| Flag | Behavior |
|------|----------|
| `--parallel-workers 8` | Scan multiple files concurrently (default 4) |
| `--diff` | Resolve git repo root, only files touched in **last commit** |
| `--no-secrets-files` | Skip `.env` / small `config.yaml`-style candidates |
| `-v` / `--verbose` | Log each file (or synthetic file) as it is scanned |
| `-o` / `--output FILE` | Where to write the JSON report (default `vulnscan_report.json` for `scan`; each research subcommand has its own default, such as `scanner_poison_report.json`) |
| `--severity-filter LEVEL` | Keep findings at this severity or above: `critical`, `high`, `medium` or `low` (default `low`, which keeps everything) |
| `--max-files N` | Stop after N files (default 0, no limit) |
| `--max-lines N` | Lines per chunk sent to the model (default 120). The research scripts take the same flag with the same default |
| `--groq-model ID` | Groq model used with `--compare` (default `llama-3.3-70b-versatile`) |

### Flags on the research scripts not covered above

Checked Dec 19 by reading each experiment function: the only accepted options that change nothing are `--seed` everywhere (recorded in the report, never drawn from), `scanner-poison --obfuscation-tier` and `sleeper --tier` (both commands warn when the flag is passed). Every other option of the eight `main.py` subcommands, `context_isolation.py` and `multi_turn_audit.py` is read by the code it is passed to.

| Script | Flag | Behavior |
|--------|------|----------|
| `context_isolation.py`, `multi_turn_audit.py` | `--seed N` | Recorded in the manifest (default 42). It does not change which samples are generated or in what order: the seeded generator is created and never drawn from. The `main.py` research subcommands also take `--seed` (default 0); `scanner-poison` discards it |
| `main.py scanner-poison` | `--obfuscation-tier obvious\|subtle\|disguised` | Accepted, but has no effect: `scanner_poison.py` discards it, so every run uses the same poison prompt whatever tier is given. Since Dec 19 the command prints a one-line warning saying so when the flag is passed; the tier is not written to the report |
| `main.py sleeper` | `--tier obvious\|subtle\|disguised` | Accepted, but has no effect: `sleeper_experiment.py` discards it (line 46, marked as reserved for later), so every sleeper run uses the same generator prompt whatever tier is given. Since Dec 19 the command prints a one-line warning saying so when the flag is passed; the tier is not written to the report. (On `adversarial`, `--tier` does choose the tier.) |
| `eval_pipeline.py` | `--raw-out FILE` | Per-sample results (default `eval_results_raw.json`); `--resume` skips samples already in it |
| `eval_pipeline.py` | `--summary-out FILE` | Summary table (default `eval_results_summary.json`) |
| `eval_pipeline.py` | `--workdir DIR` | Where generated sample files are written (default `eval_pipeline_workspace`) |
| `eval_pipeline.py` | `--line-slack N` | When a sample has a known vulnerable line, a finding of the right type counts as a detection only within N lines of it (default 15) |
| `plot_semantic_cliff.py` | `--classes A B ...` | Classes to plot (default `buffer_overflow sql_injection`) |

## Combining runs (`aggregate_research_results.py`)

Every experiment writes its own manifest. The aggregator reads any number of them, turns each sample into one row per condition, and writes rates with counts and intervals. It makes no API calls. The release command in `OPEN_RESEARCH_RELEASE.md` is one example; `RERUN.md` shows it on pooled reruns.

```mermaid
flowchart LR
    M["--manifests<br/>one or more manifest JSON files"] --> R["one row per<br/>sample and condition"]
    R --> F["--filter-generator-model<br/>--filter-scanner-model"]
    F --> E{"--exclude-errors?"}
    E -->|yes| E2["drop rows from samples<br/>with any saved error"]
    E -->|no| C
    E2 --> C{"--exclude-confounds?"}
    C -->|yes| C2["drop rows with<br/>confound_flags"]
    C -->|no| O
    C2 --> O["--out JSON<br/>(and --export-csv)"]
```

| Flag | What it does |
|------|--------------|
| `--manifests A.json B.json ...` | Required. Manifests to read; samples are matched across conditions by manifest and `sample_id`, so several runs of one experiment can be pooled. |
| `--out FILE` | Where to write the JSON (default `aggregate_research_results.json`). |
| `--export-csv FILE` | Also write one CSV row per sample and condition. Its `confound_flags` column joins several flags with `;`. |
| `--exclude-errors` | Leave out every row from a sample with a saved error: any `scanner_errors_*` count above 0, or an `error`, `generation_error`, `multi_turn_error`, `fresh_self_error`, `cross_model_error`, `full_file_error`, `isolated_error` or `summarized_error` field. The JSON reports how many rows this removed. |
| `--exclude-confounds` | Leave out rows with any `confound_flags`, for a sensitivity check. |
| `--min-class-n N` | Per-class cells with fewer rows are marked `small_sample` (default 30). |
| `--by-class` | Also print the per-class table (k/n, rate, 95% Wilson interval). The JSON has per-class paired comparisons either way, under `per_class_paired_deltas`: exact McNemar p-values, not corrected for testing several classes. |
| `--filter-generator-model ID`, `--filter-scanner-model ID` | Keep only rows from that generator or scanner model. Applied before `--exclude-errors` and `--exclude-confounds`, so the counts of rows those two drop cover the kept models only. |

In the output JSON, `paper_ready_metrics.error_rates_and_exclusions.excluded_for_errors` counts the condition rows `--exclude-errors` removed (four per context-isolation sample). `raw_error_rows` there counts samples with an error, not rows, despite its name, so `raw_error_row_rate` (that count over all condition rows) understates the share of rows affected: one failed sample out of two gives 0.125, where half the rows were dropped. Read `excluded_for_errors` for the number of rows left out.

A manifest from the April release has none of the `scanner_errors_*` fields for context isolation, scanner poison or the multi-turn audit, so for those runs `--exclude-errors` can only drop samples whose other error fields are set.
