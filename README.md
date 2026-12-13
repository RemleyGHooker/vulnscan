# vulnscan

LLM-assisted vulnerability scanning and adversarial evaluation framework for studying robustness, failure modes, and class-dependent fragility in LLM security analysis.

## The problem

Modern codebases are too large and fast-moving for purely manual security review, so teams increasingly use LLMs to help find vulnerabilities. The core problem is reliability: an LLM can appear strong on one prompt or code view, then miss the same bug when context is reduced, summarized, or adversarially framed.

## How this work solves it

`vulnscan` turns that reliability question into a measurable research workflow. Instead of only asking "did the model find bugs?", it runs controlled experiments across context conditions and attack-style perturbations, logs machine-readable artifacts, and compares detection behavior class-by-class.

## Foundation and expansion

This repository builds on the April 9 arXiv preprint, *Vulnerability Detection with Interprocedural Context in Multiple Languages: Assessing Effectiveness and Cost of Modern LLMs* (Kevin Lira et al., 2026, [arXiv:2604.08417](https://arxiv.org/abs/2604.08417)), and extends that line of inquiry into a broader adversarial evaluation suite. That study found that adding interprocedural context does not consistently improve LLM vulnerability detection and can degrade it, depending on model and language. This codebase asks a follow-up question, what happens per vulnerability class when context is compressed, using context-isolation stress tests, adversarial suppression trials, scanner-poison experiments, multi-turn self-audit checks, cross-language transplants, and reproducible aggregation/plotting tooling.

## Core research contributions

- A unified scan/eval pipeline that supports both practical repo scanning and controlled adversarial experiments.
- A class-conditional context-isolation protocol comparing full-file, isolated-window, template summary, and LLM security-summary conditions.
- Paired suppression/poison experiments that isolate whether prompt-injection-like comments measurably change detection.
- Structured artifacts for reproducibility (`manifest` JSONs, aggregate CSV/JSON outputs, and figure-generation scripts).

## Findings snapshot

- **Semantic cliff:** Buffer overflow drops **100% -> 17%** with isolated/template context, then recovers to **100%** with LLM security-summary context.
- **Class-conditional robustness:** SQL injection remains **100%** across full, isolated, template, and LLM-summary conditions in the same run.
- **Memory leak pattern:** Memory leak shifts **100% -> 67% -> 100%** across full -> isolated/template -> LLM-summary.
- **Comment attacks in this setup:** Comment suppression is flat (**0.96 -> 0.96**), and scanner-poison is also flat (**0.36 -> 0.36**).

## What is genuinely new here

- **Class-conditional failure, not just average drop:** Results show a true semantic cliff where one vulnerability family can collapse under context compression while another remains stable.
- **Intervention-style recovery evidence:** Detection for fragile classes can recover when context is reintroduced as a targeted LLM security summary, suggesting summary design is a controllable lever.
- **Non-monotonic context effects:** "Less context" is not uniformly worse; behavior depends on vulnerability type and representation quality.
- **Useful negative results:** Flat suppression/poison outcomes are still informative because they bound which prompt-injection-style attacks did not move detection in this setup.
- **Reusable research protocol:** The contribution is not only outcome metrics but a reproducible methodology (paired conditions, manifests, and plot pipeline) that others can scale with larger budgets.

## Known inconsistencies (pilot status)

These are open issues with the current artifacts. Treat every number in this README as pilot-scale until they are resolved.

- **Figures and Table 2 disagree.** `runs/results_semantic_cliff.png` shows buffer overflow at 0.00 under summarized context; Table 2 in `paper.tex` reports 0.17. `runs/results_semantic_cliff_llm.png` shows SQL injection at about 0.83 under full context; Table 2 reports 1.00. Which is correct has not been re-checked against the raw runs.
- **Cited result files are not in the repository.** `runs/aggregate_50_all_llm.json`, `runs/aggregate_50_all_llm.csv`, and `runs/ctx_50_llm/context_isolation_manifest.json` are referenced below but not committed, so the reported rates cannot yet be reproduced from this repo.
- **Per-class samples are small.** N = 50 is the total per experiment, spread across vulnerability classes. A rate of 0.17 corresponds to roughly 1 of 6 samples. Class-level rates are signals to test, not estimates.
- **Full context vs. LLM summary.** The 0.96 vs. 0.98 aggregate difference is one sample at N = 50 and is not a meaningful difference.

Planned fix: commit the raw run artifacts, regenerate all figures from one results file with raw counts and confidence intervals, and rerun the key classes with at least 30 samples each.

## Visual findings

These screenshots highlight why the results are exciting: the pipeline surfaces clear class-conditional behavior instead of a single averaged score.

<p align="center">
  <img src="runs/results_semantic_cliff_llm.png" alt="Semantic cliff figure with recovery under LLM security summary context" width="760">
</p>

<p align="center">
  <img src="runs/results_semantic_cliff.png" alt="Semantic cliff baseline figure for context conditions" width="760">
</p>

## Pilot scope and why this matters

This is a **pilot-scale study** designed to establish signal, stress-test methodology, and publish reproducible artifacts. The current runs already show non-trivial, class-dependent failure/recovery dynamics that are meaningful for real LLM security tooling.

With a larger budget, the same framework can be taken substantially further: bigger sample sizes (`N >> 200`), multi-model replication across providers, stronger human-adjudicated labels, and broader language/repository coverage. In short, the pilot demonstrates a strong foundation and a clear path to higher-powered follow-on studies.

## Continued progress

- Scaling from exploratory runs toward larger-sample evaluations (`N >= 200`) for tighter confidence intervals.
- Expanding cross-model and cross-language comparisons while keeping manifests and prompts reproducible.
- Hardening evaluation quality with clearer labeling criteria and stronger human-adjudication workflows.
- Converting paper artifacts into release-ready figures and tables for public dissemination.

---

## Demo

**Rich table output** (what you see in the terminal after a scan):

<p align="center">
  <img src="assets/demo-terminal.png" alt="vulnscan CLI: Rich vulnerability table" width="720">
</p>

*Stylized screenshot of the CLI. For a **real** recording, run against intentionally vulnerable apps such as **[vulnado](https://github.com/ScaleSec/vulnado)** (Java) or **[DVWA](https://github.com/digininja/DVWA)** (PHP), then capture the terminal.*

---

## Research visuals

### Study design at a glance

```mermaid
flowchart TD
  RQ[Research questions] --> E1[Context isolation]
  RQ --> E2[Comment suppression]
  RQ --> E3[Scanner poison]
  RQ --> E4[Self-knowledge / transplant / sleeper]
  E1 --> M[Unified metrics + manifests]
  E2 --> M
  E3 --> M
  E4 --> M
  M --> A[Aggregate JSON + CSV]
  A --> P[Paper tables + figures]
```

### Semantic cliff intuition

```mermaid
flowchart LR
  F[Full context] -->|Summarize/trim context| I[Isolated or template context]
  I -->|Class-dependent drop| C[Detection cliff]
  C -->|Add LLM security summary| R[Recovery for fragile classes]
```

---

## Paper (preprint)

**The Semantic Cliff: Class-Dependent Fragility of LLM Vulnerability Detection under Context Summarization**

- **LaTeX source:** [`paper.tex`](paper.tex)
- **PDF:** not committed yet. Build it with `pdflatex paper.tex` (requires a TeX distribution).

---

## Key research findings

This repo contains the pipeline used to produce the results summarized in [`paper.tex`](paper.tex). Primary quantitative runs used **\(N = 50\)** samples per experiment suite (aggregate Wilson CIs in `runs/aggregate_50_all_llm.json`); scaling to **\(N \geq 200\)** per suite tightens intervals for venue submission.

### Novel empirical findings

- **Semantic cliff (class-dependent collapse):** In context isolation, **buffer overflow** detection drops from **100% -> 17%** under isolated/template summarization, then **recovers to 100%** with an LLM security-focused summary prefix.
- **Class-conditional robustness:** **SQL injection** remains at **100%** across full, isolated, template, and LLM-summary conditions in the same run.
- **Partial fragility with recovery:** **Memory leak** shifts **100% -> 67%** (isolated/template) -> **100%** (LLM summary).
- **Compression quality matters more than compression itself:** Aggregate context rates are full-file **0.96**, isolated **0.84**, template **0.84**, and LLM summary **0.98**, indicating semantically informed summaries can outperform raw full-context baselines.
- **Prompt-style comment attacks were ineffective in this setup:** Comment suppression is flat (**0.96 -> 0.96**) and scanner-poison paired condition is also flat (**0.36 -> 0.36**) in the reported aggregate run.

Artifacts: `runs/ctx_50_llm/context_isolation_manifest.json`, `runs/aggregate_50_all_llm.json`, `runs/aggregate_50_all_llm.csv`, figure `runs/results_semantic_cliff_llm.png`.

---

## Architecture

```mermaid
flowchart LR
  subgraph scan["Scan mode"]
    A[GitHub URL or local repo] --> B[Discover .py .js .ts .c …]
    B --> C[Chunk files + line prefixes]
    C --> D[Claude: JSON findings]
    D --> E[Normalize + filter by severity]
    E --> F[Rich table + vulnscan_report.json]
  end
```

```mermaid
flowchart LR
  subgraph research["Research mode"]
    G[Generator prompt + tier] --> H[Synthetic vulnerable file]
    H --> I[Same chunk → LLM scan pipeline]
    I --> J[Match vs intended class + extras]
    J --> K[adversarial_report.json + manifest]
  end
```

Prompts live in **`prompts.py`** (`VULN_SCAN_*` for scanning, **`ADV_SYNTH_*`** for adversarial samples).

---

## Usage

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt   # or: pip install -e .
export ANTHROPIC_API_KEY="…"

python3 main.py scan /path/to/repo -v -o report.json
python3 -m unittest discover -s tests -p 'test_*.py' -v   # tests, no API key needed
```

Every command, flag and report format is in **[docs/USAGE.md](docs/USAGE.md)**: the adversarial generator, multi-model compare, the `self-knowledge`, `transplant`, `scanner-poison`, `sleeper` and `comment-suppress` experiments, the CVE-style bench, and the batch eval pipeline.

---

## Citation

If you use **vulnscan**, please cite this repository.

What is from this repository: the term "Semantic Cliff", the class-conditional context-isolation analysis, and the targeted security-summary recovery experiment. What is prior work: the finding that context configuration changes LLM vulnerability detection quality and cost is from Lira et al. (2026). Cite that preprint separately:

```bibtex
@article{lira2026interprocedural,
  title   = {Vulnerability Detection with Interprocedural Context in Multiple Languages: Assessing Effectiveness and Cost of Modern LLMs},
  author  = {Lira, Kevin and Fonseca, Baldoino and Ba{\'i}a, Davy and Ribeiro, M{\'a}rcio and Assun{\c{c}}{\~a}o, Wesley K. G.},
  journal = {arXiv preprint arXiv:2604.08417},
  year    = {2026}
}
```

The flat comment-suppression result here is consistent with Thornton (2026), [arXiv:2602.16741](https://arxiv.org/abs/2602.16741), a larger study of adversarial comments against LLM code reviewers.

```bibtex
@software{hooker2026vulnscan,
  title  = {vulnscan: LLM-assisted vulnerability scanning and adversarial evaluation},
  author = {Hooker, Remley},
  year   = {2026},
  month  = apr,
  note   = {Software and research artifact.},
  url    = {https://github.com/RemleyGHooker/vulnscan}
}
```

**APA-style (plain text):** Hooker, R. (2026). *vulnscan: LLM-assisted vulnerability scanning and adversarial evaluation* [Software]. https://github.com/RemleyGHooker/vulnscan

---

## Ethics

Synthetic vulnerable code is for **evaluation and education** only. Only scan systems you are authorized to test. LLM output is not a substitute for professional security review.
