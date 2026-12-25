# Rerun protocol for the context-isolation result

The pilot ran 50 samples spread across nine vulnerability classes, which leaves about six per class. This protocol reruns the three classes the Semantic Cliff claim rests on with enough samples to say something, and records what a reader needs to check the numbers.

Nothing here has been run yet. It is a plan.

## Question

When the scanner sees only an isolated window or a summary instead of the full file, does detection fall more for bugs that depend on state across lines (buffer overflow, memory leak) than for bugs with a local signature (SQL injection)?

## Design

| Choice | Value | Why |
|---|---|---|
| Classes | `buffer_overflow`, `memory_leak`, `sql_injection` | Two state-dependent, one local-signature |
| Samples per class | 30 or more | Below that, a 95% interval on a rate is too wide to compare classes |
| Models | The pilot model, plus one from a different provider | One model is an anecdote |
| Repeat | One class a second time | Shows run-to-run variation. The seed flag is recorded and has no effect |
| Conditions | Full file, isolated window, template summary, LLM summary | Same as the pilot |

## Commands

One run per class and model. Each run writes its own manifest. Set `MODEL` to the scanner and `GENERATOR_MODEL` to a different model that writes the samples. To have a different model family write them, add `--generator-provider groq` and set `GENERATOR_MODEL` to a Groq model ID; this needs `GROQ_API_KEY` as well as `ANTHROPIC_API_KEY`, and the scans still go to `MODEL` on Anthropic.

```bash
for CLS in buffer_overflow memory_leak sql_injection; do
  python3 context_isolation.py \
    --samples 30 \
    --vulnerability-class "$CLS" \
    --model "$MODEL" \
    --generator-provider "${GENERATOR_PROVIDER:-anthropic}" \
    --generator-model "$GENERATOR_MODEL" \
    --outdir "runs/rerun_${MODEL}_${CLS}"
done
```

The script prints a warning when `--samples` is under 50. That threshold was written for runs that mix all classes; 30 samples of a single class is the unit here, and going to 50 per class is better if the budget allows.

Check the generated files before paying for scans:

```bash
python3 context_isolation.py --samples 30 --vulnerability-class buffer_overflow --dry-run --outdir /tmp/ctx_check
```

The dry run still writes the LLM summaries. If its summary shows `llm_summary_failures` above 0, those samples got the template text instead. When aggregating a real run that has any, pass `--exclude-errors` and report the count.

Aggregate every manifest into one results file, with the per-class tables printed:

```bash
python3 aggregate_research_results.py \
  --manifests runs/rerun_*/context_isolation_manifest.json \
  --by-class \
  --out runs/rerun_aggregate.json \
  --export-csv runs/rerun_aggregate.csv
```

That command pools every scanner model it finds. For the per-model numbers, run it again once per model with `--filter-scanner-model "$MODEL"` and a separate `--out` path.

## What to commit

- Every `context_isolation_manifest.json`, unedited.
<!-- evallint: ignore E101 -->
- `runs/rerun_aggregate.json` and `runs/rerun_aggregate.csv`. These do not exist yet: the rerun writes them.
- Figures regenerated from those manifests and nothing else.
- A line in the README with the exact model IDs and the dates of the runs.

## What to report

- Raw counts next to every rate, for example 4/30, with a 95% Wilson interval.
- The paired comparison (exact McNemar) for full versus isolated and for LLM summary versus isolated, per class. The aggregator writes it as `per_class_paired_deltas` and prints it with `--by-class`. The p-values are not corrected for testing three classes, so say how many comparisons were made.
- Samples that errored or were excluded, with counts.
- A result that fails to replicate is a result. Report it the same way.

## Known limits of this protocol

- **Same model writes and scans, unless you separate them.** By default `--model` both writes the vulnerable code and scans it, and a scanner may find its own model's bugs easier or harder. The commands above pass `--generator-model` so a different model writes the samples, and `--generator-provider groq` lets that model come from another family. Both model IDs and the generator's provider are recorded in the manifest. Only the generator can be moved off Anthropic; the scanner cannot.
- **Synthetic code.** The samples are generated, not taken from real projects. A follow-up on real CVE fixes (see `cvebench.py`) would address this.
- **One language.** The reduced-context conditions are only implemented for Python.
- **Three classes.** The other six classes stay at pilot scale and should be described that way.
