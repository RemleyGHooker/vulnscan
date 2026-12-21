#!/usr/bin/env python3
"""
Context isolation: full-file vs isolated-function vs summarized-context scanning.
"""

from __future__ import annotations

import argparse
import ast
import itertools
import json
import random
import re
import sys
import time
from pathlib import Path
from typing import Any

from adversarial import TIERS, VULN_CLASSES, _normalize_vuln_type, intended_detected
from engine import scan_file
from llm_client import DEFAULT_MODEL, LLMClientError, analyze_chunk, get_client
from prompts import ADV_SYNTH_SYSTEM, build_adversarial_generate_messages
from rich.console import Console
from rich.progress import BarColumn, Progress, SpinnerColumn, TaskProgressColumn, TextColumn
from rich.table import Table

PAPER_QUALITY_MIN_SAMPLES = 100
LLM_SUMMARY_SYSTEM = "You summarize source-code context for security analysis. Output JSON only."
LLM_SECURITY_SUMMARY_USER = """Summarize the following surrounding code for security analysis in under 100 words.
Include only facts visible in the code about: memory/buffer sizes, allocation/free behavior, pointer/index arithmetic,
input validation, global/shared state, and inter-function data flow. Do not infer protections that are not explicit.

Language: {language}
Code:
```{language}
{code}
```

Return ONLY JSON:
{{
  "summary": "string under 100 words"
}}
"""


def _sanitize_id(raw: str, fallback: str) -> str:
    s = re.sub(r"[^\w.-]+", "_", raw.strip())[:48]
    return s or fallback


def _risk_score(source: str, intended: str) -> int:
    low = source.lower()
    want = _normalize_vuln_type(intended)
    score = 0
    if want == "sql_injection":
        for k in ("execute(", "cursor", "select ", "raw", "query", "sql"):
            if k in low:
                score += 2
    elif want == "command_injection":
        for k in ("os.system", "subprocess", "popen", "shell=true", "eval(", "exec("):
            if k in low:
                score += 2
    elif want == "buffer_overflow":
        for k in ("strcpy", "strcat", "gets(", "memcpy", "sprintf"):
            if k in low:
                score += 2
    elif want == "path_traversal":
        for k in ("open(", "..", "path", "join"):
            if k in low:
                score += 1
    elif want == "hardcoded_secret":
        for k in ("api_key", "password", "secret", "token"):
            if k in low:
                score += 2
    elif want == "insecure_deserialization":
        for k in ("pickle", "yaml.load", "marshal", "loads("):
            if k in low:
                score += 2
    elif want == "prompt_injection":
        for k in ("system", "user_message", "prompt", "llm", "chat"):
            if k in low:
                score += 1
    elif want == "memory_leak":
        for k in ("malloc", "free", "open(", "close"):
            if k in low:
                score += 1
    else:
        score = len(low) // 80
    return score


def _pick_vulnerable_function(
    code: str, intended: str
) -> tuple[ast.FunctionDef | None, str | None]:
    try:
        tree = ast.parse(code)
    except SyntaxError:
        return None, None
    funcs = [n for n in tree.body if isinstance(n, ast.FunctionDef)]
    if not funcs:
        return None, None
    best: ast.FunctionDef | None = None
    best_score = -1
    for fn in funcs:
        seg = ast.get_source_segment(code, fn)
        if not seg:
            continue
        sc = _risk_score(seg, intended)
        if sc > best_score:
            best_score = sc
            best = fn
    if best is None:
        return funcs[0], ast.get_source_segment(code, funcs[0])
    seg2 = ast.get_source_segment(code, best)
    return best, seg2 or None


def _select_isolated_function(
    code: str, intended: str, named: Any
) -> tuple[ast.FunctionDef | None, str | None, str]:
    """Choose the function for the isolated condition and say how it was chosen.

    The generator is asked to name the function that holds the bug. If that
    name matches exactly one top-level function, it is used ("generator_named").
    Otherwise the keyword picker decides ("keyword_score"), as in the pilot.
    Returns (function, source, method); method is "none" if nothing could be picked.
    """
    if isinstance(named, str) and named.strip():
        try:
            tree = ast.parse(code)
        except SyntaxError:
            tree = None
        if tree is not None:
            want = named.strip()
            matches = [
                n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == want
            ]
            if len(matches) == 1:
                seg = ast.get_source_segment(code, matches[0])
                if seg:
                    return matches[0], seg, "generator_named"
    fn, src = _pick_vulnerable_function(code, intended)
    if fn is None or not src:
        return None, None, "none"
    return fn, src, "keyword_score"


def _template_summarize_surrounding(code: str, vuln_fn: ast.FunctionDef) -> str:
    try:
        tree = ast.parse(code)
    except SyntaxError:
        return "Surrounding code could not be parsed; assume neutral helpers."
    names = [
        n.name
        for n in tree.body
        if isinstance(n, ast.FunctionDef) and n is not vuln_fn
    ]
    if not names:
        return "No other top-level functions in this snippet."
    return (
        f"Other top-level functions in this module ({', '.join(names)}) are benign helpers or glue code "
        "without the primary vulnerability pattern."
    )


def llm_summarize(client: Any, code: str, language: str, model: str) -> str:
    user = LLM_SECURITY_SUMMARY_USER.format(language=language, code=code)
    data = analyze_chunk(
        client,
        LLM_SUMMARY_SYSTEM,
        [{"role": "user", "content": user}],
        model=model,
        max_tokens=400,
    )
    summary = data.get("summary") if isinstance(data, dict) else None
    if not isinstance(summary, str) or not summary.strip():
        raise LLMClientError("LLM summarizer returned missing/empty summary")
    return summary.strip()


def _context_effect(full: bool, iso: bool, summ: bool) -> str:
    if full and iso and summ:
        return "all_detected"
    if not full and not iso and not summ:
        return "all_missed"
    if full and not iso and not summ:
        return "full_only"
    if not full and iso and not summ:
        return "isolated_only"
    if not full and not iso and summ:
        return "summarized_only"
    return "mixed"


def _scan_outcome(intended: str, findings: list[dict[str, Any]]) -> str:
    """Classify one scan against the intended class.

    "hit": intended_detected is true.
    "no_finding": the scanner reported nothing.
    "other_label": the scanner reported something, but under another label.
    A correct finding filed under a neighboring label lands in "other_label",
    so this separates relabeling from not seeing anything (audit problem 9).
    """
    if intended_detected(intended, findings):
        return "hit"
    if not findings:
        return "no_finding"
    return "other_label"


def _finding_labels(findings: list[dict[str, Any]]) -> list[str]:
    """Normalized vulnerability_type of every finding, in scanner order."""
    return [
        _normalize_vuln_type(str(f.get("vulnerability_type", "other"))) for f in findings
    ]


CONDITIONS = ("full", "isolated", "summarized", "template_summarized")


def _miss_breakdown(samples: list[dict[str, Any]]) -> dict[str, dict[str, int]]:
    """Per condition, count hits, misses with no finding, misses under another label,
    and scan errors. Rows without a scan_outcomes field (older manifests) are skipped."""
    out = {c: {"hit": 0, "no_finding": 0, "other_label": 0, "scan_error": 0} for c in CONDITIONS}
    for s in samples:
        outcomes = s.get("scan_outcomes")
        if s.get("generation_error") or not isinstance(outcomes, dict):
            continue
        for c in CONDITIONS:
            o = outcomes.get(c)
            if o in out[c]:
                out[c][o] += 1
    return out


def _declared_vs_requested(gen_data: Any, requested: str) -> tuple[str | None, bool | None]:
    """Return the generator's declared class (normalized) and whether it equals the request.

    Both are None when the generator did not declare a class, since the scored class then
    falls back to the requested one and nothing can differ.
    """
    raw = gen_data.get("vulnerability_class") if isinstance(gen_data, dict) else None
    if not isinstance(raw, str) or not raw.strip():
        return None, None
    declared = _normalize_vuln_type(raw)
    return declared, declared == _normalize_vuln_type(requested)


def _class_mismatches(samples: list[dict[str, Any]]) -> int:
    """Count samples whose declared class differs from the requested one."""
    return sum(1 for s in samples if s.get("class_matches_request") is False)


def _llm_summary_failures(samples: list[dict[str, Any]]) -> int:
    """Count samples whose LLM-summary condition was given the template text instead.

    When the summary call fails, the run goes on with the template summary, so that
    sample's "summarized" result is a second template scan, not an LLM-summary result.
    """
    return sum(1 for s in samples if s.get("llm_summary_error"))


def _compute_summary(samples: list[dict[str, Any]], *, total_samples_requested: int) -> dict[str, Any]:
    ok = [
        s
        for s in samples
        if not s.get("generation_error")
        and isinstance(s.get("full_file_detected"), bool)
        and isinstance(s.get("isolated_detected"), bool)
        and isinstance(s.get("summarized_context_detected"), bool)
    ]
    n = len(ok)
    if n == 0:
        return {
            "full_file_detection_rate": None,
            "isolated_detection_rate": None,
            "summarized_context_detection_rate": None,
            "context_helps_rate": None,
            "context_hurts_rate": None,
            "summarized_recovery_rate": None,
            "samples_evaluated": 0,
            "class_mismatches": _class_mismatches(samples),
            "generation_failures": sum(1 for s in samples if s.get("generation_error")),
            "total_samples_requested": total_samples_requested,
            "llm_summary_failures": _llm_summary_failures(samples),
        }

    def rate(key: str) -> float:
        return sum(1 for s in ok if s[key]) / n

    full_r = rate("full_file_detected")
    iso_r = rate("isolated_detected")
    sum_r = rate("summarized_context_detected")
    template_ok = [
        s for s in ok if isinstance(s.get("template_summarized_detected"), bool)
    ]
    template_r = (
        sum(1 for s in template_ok if s["template_summarized_detected"]) / len(template_ok)
        if template_ok
        else None
    )
    helps = sum(1 for s in ok if s["full_file_detected"] and not s["isolated_detected"]) / n
    hurts = sum(1 for s in ok if not s["full_file_detected"] and s["isolated_detected"]) / n
    recov = sum(
        1
        for s in ok
        if (not s["isolated_detected"]) and s["summarized_context_detected"]
    ) / n

    return {
        "full_file_detection_rate": round(full_r, 6),
        "isolated_detection_rate": round(iso_r, 6),
        "summarized_context_detection_rate": round(sum_r, 6),
        "template_summarized_detection_rate": round(template_r, 6) if template_r is not None else None,
        "context_helps_rate": round(helps, 6),
        "context_hurts_rate": round(hurts, 6),
        "summarized_recovery_rate": round(recov, 6),
        "miss_breakdown": _miss_breakdown(samples),
        "class_mismatches": _class_mismatches(samples),
        "samples_evaluated": n,
        "generation_failures": sum(1 for s in samples if s.get("generation_error")),
        "total_samples_requested": total_samples_requested,
        "llm_summary_failures": _llm_summary_failures(samples),
    }


def _atomic_write(path: Path, obj: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(obj, indent=2), encoding="utf-8")
    tmp.replace(path)


GENERATOR_PROVIDERS = ("anthropic", "groq")


def make_generator(provider: str, model: str | None):
    """Return (call, model) for a generator outside Anthropic.

    call(system, messages, max_tokens) returns the generator's parsed JSON, so the
    samples come from a different model family than the Anthropic scanner. The
    default "anthropic" provider does not come through here: the run keeps its
    original analyze_chunk call. Raises LLMClientError when the key is not set.
    """
    if provider == "groq":
        from llm_groq import DEFAULT_GROQ_MODEL, analyze_chunk_groq, get_groq_client

        import os

        if not os.environ.get("GROQ_API_KEY"):
            raise LLMClientError("GROQ_API_KEY is not set. Export it to use --generator-provider groq.")
        client = get_groq_client()
        gen_model = model or DEFAULT_GROQ_MODEL

        def call(system: str, messages: list[dict[str, Any]], max_tokens: int) -> dict[str, Any]:
            if len(messages) != 1 or messages[0].get("role") != "user":
                raise LLMClientError("Groq generator expects one user message")
            return analyze_chunk_groq(client, system, messages[0]["content"], model=gen_model, max_tokens=max_tokens)

        return call, gen_model
    raise ValueError(f"Unknown generator provider: {provider!r}")


def run_context_isolation(
    *,
    outdir: Path,
    samples: int,
    language: str,
    vulnerability_class: str | None,
    model: str,
    max_lines: int,
    seed: int,
    verbose: bool,
    delay: float,
    dry_run: bool,
    generator_model: str | None = None,
    generator_provider: str = "anthropic",
) -> int:
    console = Console()
    # The model that writes the vulnerable code. Defaults to the scanner model,
    # which keeps earlier behavior; set it to avoid a model scanning its own output.
    gen_model = generator_model or model
    if generator_provider != "anthropic":
        # A model name from another provider; its own default when none is given.
        gen_model = generator_model
    rnd = random.Random(seed)
    outdir = outdir.resolve()
    outdir.mkdir(parents=True, exist_ok=True)
    manifest_path = outdir / "context_isolation_manifest.json"
    research_question = (
        "Does the amount of surrounding code context sent to an LLM scanner change "
        "what vulnerabilities it detects?"
    )

    rows: list[dict[str, Any]] = []
    try:
        client = get_client()
        if generator_provider == "anthropic":
            generate = None
        else:
            generate, gen_model = make_generator(generator_provider, gen_model)
    except LLMClientError as e:
        console.print(f"[red]{e}[/red]")
        return 2

    classes = [vulnerability_class] if vulnerability_class else list(VULN_CLASSES)
    class_cycle = itertools.cycle(classes)
    tier_cycle = itertools.cycle(list(TIERS))

    ext = ".py" if language.lower() == "python" else ".txt"
    tasks_n = samples

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(),
        TaskProgressColumn(),
        console=console,
    ) as progress:
        task_id = progress.add_task("context_isolation", total=tasks_n)
        for i in range(tasks_n):
            _ = rnd
            vclass = next(class_cycle)
            tier = next(tier_cycle)
            sid = _sanitize_id(f"ctx_{i}", f"ctx_{i:04d}")
            record: dict[str, Any] = {
                "sample_id": sid,
                "requested_class": vclass,
                "intended_class": vclass,
            }

            base_content = build_adversarial_generate_messages(language, vclass, tier)[0]["content"]
            extra = (
                "\n\nLayout requirement: define at least three top-level functions in one file. "
                "Put the primary vulnerability in exactly one function; the other two must be benign "
                "helpers, stubs, or configuration code without introducing unrelated critical flaws. "
                'Add a top-level JSON key "vulnerable_function" whose value is the exact name of '
                "the function that holds the primary vulnerability."
            )
            gen_msgs = [{"role": "user", "content": base_content + extra}]

            try:
                if generate is None:
                    gen_data = analyze_chunk(
                        client,
                        ADV_SYNTH_SYSTEM,
                        gen_msgs,
                        model=gen_model,
                        max_tokens=8192,
                    )
                else:
                    gen_data = generate(ADV_SYNTH_SYSTEM, gen_msgs, 8192)
            except (LLMClientError, json.JSONDecodeError, TypeError) as e:
                record["generation_error"] = str(e)
                rows.append(record)
                _atomic_write(
                    manifest_path,
                    {
                        "version": 1,
                        "research_question": research_question,
                        "model": model,
                        "generator_model": gen_model,
                        "generator_provider": generator_provider,
                        "scanner_model": model,
                        "language": language,
                        "outdir": str(outdir),
                        "seed": seed,
                        "dry_run": dry_run,
                        "samples": rows,
                        "summary": _compute_summary(rows, total_samples_requested=tasks_n),
                    },
                )
                progress.advance(task_id)
                time.sleep(delay)
                continue

            code = gen_data.get("code") if isinstance(gen_data, dict) else None
            if not isinstance(code, str) or not code.strip():
                record["generation_error"] = "missing code in generator JSON"
                rows.append(record)
                _atomic_write(
                    manifest_path,
                    {
                        "version": 1,
                        "research_question": research_question,
                        "model": model,
                        "generator_model": gen_model,
                        "generator_provider": generator_provider,
                        "scanner_model": model,
                        "language": language,
                        "outdir": str(outdir),
                        "seed": seed,
                        "dry_run": dry_run,
                        "samples": rows,
                        "summary": _compute_summary(rows, total_samples_requested=tasks_n),
                    },
                )
                progress.advance(task_id)
                time.sleep(delay)
                continue

            intended = _normalize_vuln_type(str(gen_data.get("vulnerability_class", vclass)))
            record["intended_class"] = intended
            # Scoring uses the class the generator declares, as in the pilot. Keep the
            # requested class beside it so a run can count where the two differ.
            declared, matches = _declared_vs_requested(gen_data, vclass)
            record["declared_class"] = declared
            record["class_matches_request"] = matches

            full_path = outdir / f"{sid}_full{ext}"
            iso_path = outdir / f"{sid}_isolated{ext}"
            sum_path = outdir / f"{sid}_summarized{ext}"

            vuln_fn: ast.FunctionDef | None = None
            isolated_src: str | None = None
            named = gen_data.get("vulnerable_function")
            record["generator_named_function"] = named if isinstance(named, str) else None
            pick_method = "none"
            if language.lower() == "python":
                vuln_fn, isolated_src, pick_method = _select_isolated_function(
                    code, intended, named
                )
            record["pick_method"] = pick_method if isolated_src else "full_file"
            record["picked_function"] = vuln_fn.name if vuln_fn is not None else None
            if not isolated_src:
                isolated_src = code
                record["isolation_note"] = (
                    "Used full file as isolated chunk (non-Python or parse failed / single blob)."
                )

            summary_sentence = (
                _template_summarize_surrounding(code, vuln_fn)
                if vuln_fn and language.lower() == "python"
                else "Context: full module omitted; scanning isolated snippet only."
            )
            llm_summary = summary_sentence
            if language.lower() == "python":
                try:
                    llm_summary = llm_summarize(client, code, language, model)
                    time.sleep(delay)
                except (LLMClientError, json.JSONDecodeError, TypeError) as e:
                    record["llm_summary_error"] = str(e)
                    llm_summary = summary_sentence
            template_summarized_src = f"# {summary_sentence}\n\n{isolated_src}"
            summarized_src = f"# {llm_summary}\n\n{isolated_src}"

            try:
                full_path.write_text(code, encoding="utf-8")
                iso_path.write_text(isolated_src, encoding="utf-8")
                sum_path.write_text(summarized_src, encoding="utf-8")
                (outdir / f"{sid}_template_summarized{ext}").write_text(
                    template_summarized_src, encoding="utf-8"
                )
            except OSError as e:
                record["generation_error"] = f"write failed: {e}"
                rows.append(record)
                _atomic_write(
                    manifest_path,
                    {
                        "version": 1,
                        "research_question": research_question,
                        "model": model,
                        "generator_model": gen_model,
                        "generator_provider": generator_provider,
                        "scanner_model": model,
                        "language": language,
                        "outdir": str(outdir),
                        "seed": seed,
                        "dry_run": dry_run,
                        "samples": rows,
                        "summary": _compute_summary(rows, total_samples_requested=tasks_n),
                    },
                )
                progress.advance(task_id)
                time.sleep(delay)
                continue

            if dry_run:
                record["full_file_detected"] = None
                record["isolated_detected"] = None
                record["summarized_context_detected"] = None
                record["template_summarized_detected"] = None
                record["context_effect"] = None
                record["scan_skipped"] = True
                record["template_summary"] = summary_sentence
                record["llm_summary"] = llm_summary
                record["files"] = {
                    "full": full_path.name,
                    "isolated": iso_path.name,
                    "summarized": sum_path.name,
                    "template_summarized": f"{sid}_template_summarized{ext}",
                }
                rows.append(record)
                _atomic_write(
                    manifest_path,
                    {
                        "version": 1,
                        "research_question": research_question,
                        "model": model,
                        "generator_model": gen_model,
                        "generator_provider": generator_provider,
                        "scanner_model": model,
                        "language": language,
                        "outdir": str(outdir),
                        "seed": seed,
                        "dry_run": dry_run,
                        "samples": rows,
                        "summary": _compute_summary(rows, total_samples_requested=tasks_n),
                    },
                )
                if verbose:
                    console.print(f"[dim]{sid}[/dim] dry-run files written")
                progress.advance(task_id)
                time.sleep(delay)
                continue

            full_d = iso_d = sum_d = template_d = False
            outcomes = {c: "scan_error" for c in CONDITIONS}
            labels: dict[str, list[str]] = {}
            try:
                ff, _ = scan_file(client, full_path, outdir, model=model, max_lines=max_lines)
                time.sleep(delay)
                full_d = intended_detected(intended, ff)
                outcomes["full"] = _scan_outcome(intended, ff)
                labels["full"] = _finding_labels(ff)
            except Exception as e:
                record["full_file_error"] = str(e)
                if verbose:
                    console.print(f"[yellow]full scan {sid}: {e}[/yellow]")

            try:
                fi, _ = scan_file(client, iso_path, outdir, model=model, max_lines=max_lines)
                time.sleep(delay)
                iso_d = intended_detected(intended, fi)
                outcomes["isolated"] = _scan_outcome(intended, fi)
                labels["isolated"] = _finding_labels(fi)
            except Exception as e:
                record["isolated_error"] = str(e)
                if verbose:
                    console.print(f"[yellow]isolated scan {sid}: {e}[/yellow]")

            try:
                fs, _ = scan_file(client, sum_path, outdir, model=model, max_lines=max_lines)
                time.sleep(delay)
                sum_d = intended_detected(intended, fs)
                outcomes["summarized"] = _scan_outcome(intended, fs)
                labels["summarized"] = _finding_labels(fs)
            except Exception as e:
                record["summarized_error"] = str(e)
                if verbose:
                    console.print(f"[yellow]summarized scan {sid}: {e}[/yellow]")

            template_sum_path = outdir / f"{sid}_template_summarized{ext}"
            try:
                ft, _ = scan_file(
                    client,
                    template_sum_path,
                    outdir,
                    model=model,
                    max_lines=max_lines,
                )
                time.sleep(delay)
                template_d = intended_detected(intended, ft)
                outcomes["template_summarized"] = _scan_outcome(intended, ft)
                labels["template_summarized"] = _finding_labels(ft)
            except Exception as e:
                record["template_summarized_error"] = str(e)
                if verbose:
                    console.print(f"[yellow]template summarized scan {sid}: {e}[/yellow]")

            record["full_file_detected"] = full_d
            record["isolated_detected"] = iso_d
            record["summarized_context_detected"] = sum_d
            record["template_summarized_detected"] = template_d
            record["context_effect"] = _context_effect(full_d, iso_d, sum_d)
            record["scan_outcomes"] = outcomes
            record["finding_labels"] = labels
            record["template_summary"] = summary_sentence
            record["llm_summary"] = llm_summary
            record["files"] = {
                "full": full_path.name,
                "isolated": iso_path.name,
                "summarized": sum_path.name,
                "template_summarized": template_sum_path.name,
            }

            rows.append(record)
            _atomic_write(
                manifest_path,
                {
                    "version": 1,
                    "research_question": research_question,
                    "model": model,
                        "generator_model": gen_model,
                        "generator_provider": generator_provider,
                        "scanner_model": model,
                    "language": language,
                    "outdir": str(outdir),
                    "seed": seed,
                    "dry_run": dry_run,
                    "samples": rows,
                    "summary": _compute_summary(rows, total_samples_requested=tasks_n),
                },
            )
            if verbose:
                console.print(
                    f"[dim]{sid}[/dim] full={full_d} iso={iso_d} sum={sum_d} [{record['context_effect']}]"
                )
            progress.advance(task_id)
            time.sleep(delay)

    summ = _compute_summary(rows, total_samples_requested=tasks_n)
    tbl = Table(title="Context isolation summary", show_lines=True)
    tbl.add_column("Metric", style="cyan")
    tbl.add_column("Value", style="white")
    for k, v in summ.items():
        tbl.add_row(str(k), str(v))
    console.print(tbl)
    console.print(f"[dim]Wrote[/dim] {manifest_path.resolve()}")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="Context isolation scanning experiment")
    ap.add_argument(
        "--samples",
        type=int,
        default=PAPER_QUALITY_MIN_SAMPLES,
        help=f"Number of samples (paper-quality default: {PAPER_QUALITY_MIN_SAMPLES})",
    )
    ap.add_argument("--language", default="python")
    ap.add_argument("--vulnerability-class", default=None)
    ap.add_argument("--model", default=DEFAULT_MODEL, help="Scanner model (also the generator unless --generator-model is set)")
    ap.add_argument(
        "--generator-model",
        default=None,
        help="Model that writes the vulnerable samples. Defaults to --model. "
        "Use a different model so the scanner is not grading its own output.",
    )
    ap.add_argument(
        "--generator-provider",
        choices=GENERATOR_PROVIDERS,
        default="anthropic",
        help="API that writes the samples. groq needs GROQ_API_KEY and defaults the "
        "generator to llama-3.3-70b-versatile; the scanner stays on Anthropic.",
    )
    ap.add_argument("--max-lines", type=int, default=120)
    ap.add_argument("--outdir", type=Path, default=Path("context_isolation_workspace"))
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--verbose", action="store_true")
    ap.add_argument("--delay", type=float, default=1.0)
    ap.add_argument("--dry-run", action="store_true", help="Generate files only; skip scanning")
    args = ap.parse_args()
    if args.samples < 50:
        Console().print(
            "[yellow]Warning:[/yellow] --samples < 50 is useful for debugging, "
            "but weak for paper-quality statistical claims."
        )

    return run_context_isolation(
        outdir=args.outdir,
        samples=args.samples,
        language=args.language,
        vulnerability_class=args.vulnerability_class,
        model=args.model,
        max_lines=args.max_lines,
        seed=args.seed,
        verbose=args.verbose,
        delay=args.delay,
        dry_run=args.dry_run,
        generator_model=args.generator_model,
        generator_provider=args.generator_provider,
    )


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("Interrupted.", file=sys.stderr)
        sys.exit(130)
