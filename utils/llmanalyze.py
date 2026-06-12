#!/usr/bin/env python3
"""
LLM Analysis Pipeline v2 - Automated binary diff analysis via LLM.

Features:
  - Two-stage scoring: cheap model pre-filters, expensive model deep-analyzes
  - Unified diff format (before/after/udiff) instead of raw HTML
  - CVE metadata in every prompt (FAQ, CWE, description, CVSS)
  - Structured output via Pydantic schemas
  - Per-purpose model selection (scoring vs analysis vs evaluation)
  - Iterative refinement loop (up to 3 passes)
  - Multi-model eval mode (--eval)
  - Cost tracking per call
  - Added function context from Ghidriff JSON
  - Caching with crash recovery
"""

from __future__ import annotations

import argparse
import difflib
import json
import os
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

import yaml

from llm_client import (
    call_llm, call_llm_json, call_llm_structured,
    LlmError, get_cost_summary, reset_cost_summary,
    ModelPurpose,
)
from schemas import ScoredFunctions, SecurityEvaluation, AnalysisReport

PROMPTS_YAML = Path(__file__).resolve().parent / "prompts.yaml"
LEVELS = ["NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL"]

BACKEND = "auto"
MODEL: Optional[str] = None
TEMPERATURE = 0.7
VERBOSE = False

MAX_CHARS_PER_CHUNK = 40_000
SECURITY_SCORE_THRESHOLD = 0.5  # Functions scoring below this are skipped
MAX_REFINEMENT_ITERATIONS = 3
TIMEOUT_SCORING = 180           # Scoring call (one batch)
TIMEOUT_ANALYSIS = 300          # Per-function deep analysis (5 min)
TIMEOUT_SYNTHESIS = 300         # Final synthesis (5 min)
TIMEOUT_EVALUATION = 180        # Structured evaluation


def _load_dotenv():
    env_path = Path(__file__).resolve().parent.parent / ".env"
    if not env_path.exists():
        return
    loaded = 0
    with open(env_path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if "=" not in line:
                continue
            key, _, value = line.partition("=")
            key = key.strip()
            value = value.strip()
            if key and key not in os.environ:
                os.environ[key] = value
                loaded += 1
    if loaded:
        print(f"[+] Loaded {loaded} env vars from {env_path.name}")


_load_dotenv()


def level_ge(a: str, b: str) -> bool:
    try:
        return LEVELS.index(a.upper()) >= LEVELS.index(b.upper())
    except ValueError:
        return False


def load_prompts(path: Path) -> Dict[str, Dict[str, str]]:
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or "prompts" not in data:
        raise ValueError("Invalid prompts.yaml: missing 'prompts'")
    return data["prompts"]


def fill_prompt_template(template: str, context: Dict[str, str]) -> str:
    for key, value in context.items():
        template = template.replace(f"{{{key}}}", str(value))
    return template


def load_cache(cache_path: Path) -> Dict:
    if cache_path.exists():
        try:
            return json.loads(cache_path.read_text(encoding="utf-8"))
        except Exception:
            pass
    return {}


def save_cache(cache: Dict, cache_path: Path):
    cache_path.write_text(
        json.dumps(cache, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )


def is_good_entry(entry: Dict) -> bool:
    a = entry.get("analysis", "")
    return bool(a) and not a.startswith("[LLM ERROR]") and len(a) >= 100


def extract_added_functions_json(ghidriff_dir: Path) -> str:
    """Extract added/deleted function summaries from Ghidriff JSON output."""
    json_dir = ghidriff_dir / "json"
    if not json_dir.exists():
        return ""

    json_files = list(json_dir.glob("*.ghidriff.json"))
    if not json_files:
        return ""

    try:
        with open(json_files[0], encoding="utf-8") as f:
            data = json.load(f)
    except Exception:
        return ""

    funcs = data.get("functions", {})
    stats = data.get("stats", {})

    lines = []
    added = funcs.get("added", [])
    deleted = funcs.get("deleted", [])

    if added:
        lines.append(f"### ADDED FUNCTIONS ({len(added)}):")
        for f in added:
            name = f.get("fullname", f.get("name", "unknown"))
            sig = f.get("sig", "")
            code = f.get("code", "")
            calling = f.get("calling", [])
            called = f.get("called", [])
            lines.append(f"\n**{name}**")
            if sig:
                lines.append(f"  Signature: `{sig}`")
            if calling:
                lines.append(f"  Called by: {', '.join(calling[:10])}")
            if called:
                lines.append(f"  Calls: {', '.join(called)}")
            if code and code.strip():
                lines.append(f"  Decompiled code:")
                for code_line in code.strip().split("\n"):
                    lines.append(f"    {code_line}")

    if deleted:
        lines.append(f"\n### DELETED FUNCTIONS ({len(deleted)}):")
        for f in deleted:
            name = f.get("fullname", f.get("name", "unknown"))
            lines.append(f"  - {name}")

    return "\n".join(lines)


def build_context(args: argparse.Namespace) -> Dict[str, str]:
    """Build template context from args, including CVE metadata."""
    return {
        "cve_id": args.cve_id or "",
        "component_name": args.component_name or "Unknown Component",
        "component_file": args.component_file or "unknown.sys",
        "vuln_build": args.vuln_build or "unknown",
        "patched_build": args.patched_build or "unknown",
        "cve_title": getattr(args, "cve_title", "") or "",
        "cve_description": getattr(args, "cve_description", "") or "",
        "cve_faq": getattr(args, "cve_faq", "") or "",
        "cve_cwe": getattr(args, "cve_cwe", "") or "",
        "cve_cvss": str(getattr(args, "cve_cvss", 0.0) or 0.0),
        "cve_severity": getattr(args, "cve_severity", "") or "",
        "added_functions": getattr(args, "added_functions", "") or "",
        "deleted_functions": getattr(args, "deleted_functions", "") or "",
    }


# ─────────────────────────────────────────────────────────────────────────────
# STAGE 1: SCORING (pre-filter functions by security relevance)
# ─────────────────────────────────────────────────────────────────────────────

def score_functions(
    md_files: List[Path],
    context: Dict[str, str],
    prompts: Dict[str, Dict[str, str]],
    cache: Dict,
    cache_path: Path,
) -> Dict[str, float]:
    """Score each function's security relevance using a fast/cheap model.

    Returns dict of {filename: score}.
    Uses batched scoring (5-8 functions per call) with a plain-JSON fallback
    if structured output parsing fails.
    """
    print(f"\n  [*] Stage 1: Scoring {len(md_files)} functions for security relevance...")

    # Check if we already have scores cached
    scores_key = "__scores__"
    if scores_key in cache and isinstance(cache[scores_key], dict):
        cached_scores = cache[scores_key]
        if len(cached_scores) >= len(md_files):
            print(f"  [+] Using cached scores ({len(cached_scores)} functions)")
            return cached_scores

    sys_prompt = fill_prompt_template(prompts["scoring"]["system"], context)
    usr_prompt = fill_prompt_template(prompts["scoring"]["user"], context)

    # Score in batches of BATCH_SIZE to improve accuracy
    BATCH_SIZE = 8
    all_scores: Dict[str, float] = {}

    for batch_start in range(0, len(md_files), BATCH_SIZE):
        batch = md_files[batch_start:batch_start + BATCH_SIZE]
        batch_num = batch_start // BATCH_SIZE + 1
        total_batches = (len(md_files) + BATCH_SIZE - 1) // BATCH_SIZE
        print(f"  [*] Scoring batch {batch_num}/{total_batches} ({len(batch)} functions)...")

        # Build compact summaries for this batch
        summaries = []
        for md_path in batch:
            md_text = md_path.read_text(encoding="utf-8", errors="replace")
            # Take first 500 chars as a summary
            summary = md_text[:500].strip()
            summaries.append(f"--- {md_path.name} ---\n{summary}\n")

        all_summaries = "\n".join(summaries)

        messages = [
            {"role": "system", "content": sys_prompt},
            {"role": "user", "content": f"{usr_prompt}\n\n{all_summaries}"},
        ]

        # Try 1: Structured output (Pydantic schema)
        batch_scores = _try_structured_scoring(messages, batch, context)
        if batch_scores is not None:
            all_scores.update(batch_scores)
            continue

        # Try 2: Plain JSON fallback (more reliable with local models)
        batch_scores = _try_json_scoring(messages, batch)
        if batch_scores is not None:
            all_scores.update(batch_scores)
            continue

        # Try 3: Per-function individual scoring (most reliable, slowest)
        print(f"  [!] Batch scoring failed — scoring functions individually")
        for md_path in batch:
            score = _score_single_function(md_path, sys_prompt, usr_prompt, context)
            all_scores[md_path.name] = score

    # Cache all scores
    cache[scores_key] = all_scores
    save_cache(cache, cache_path)

    high = sum(1 for s in all_scores.values() if s >= SECURITY_SCORE_THRESHOLD)
    print(f"  [+] Scored {len(all_scores)} functions: {high} above threshold ({SECURITY_SCORE_THRESHOLD})")
    return all_scores


def _try_structured_scoring(
    messages: List[Dict],
    batch: List[Path],
    context: Dict[str, str],
) -> Optional[Dict[str, float]]:
    """Try scoring with structured output (Pydantic schema). Returns None on failure."""
    try:
        result = call_llm_structured(
            messages,
            ScoredFunctions,
            backend=BACKEND,
            model=MODEL,
            temperature=0.2,
            purpose=ModelPurpose.SCORING,
            timeout=TIMEOUT_SCORING,
        )

        if result and result.functions:
            scores = {}
            matched = 0
            for func_score in result.functions:
                for md_path in batch:
                    if func_score.name in md_path.name or md_path.stem.endswith(func_score.name):
                        scores[md_path.name] = func_score.score
                        matched += 1
                        break

            # Fill unmatched with 0.5
            for md_path in batch:
                if md_path.name not in scores:
                    scores[md_path.name] = 0.5

            if matched > 0:
                print(f"  [+] Structured scoring: matched {matched}/{len(batch)} functions")
                return scores
            else:
                print(f"  [!] Structured scoring: 0 matches — falling back")
                return None

    except Exception as e:
        print(f"  [!] Structured scoring failed: {e}")
        return None


def _try_json_scoring(
    messages: List[Dict],
    batch: List[Path],
) -> Optional[Dict[str, float]]:
    """Fallback: score via plain JSON output (no Pydantic schema enforcement)."""
    # Inject explicit JSON instruction
    modified = list(messages)
    json_instruction = (
        "\n\nIMPORTANT: Respond with ONLY a JSON array. Each element must have "
        "\"name\" (the function name) and \"score\" (0.0-1.0 float). "
        "No markdown, no explanation, just the JSON array.\n"
        "Example: [{\"name\": \"ExtendMetadataBlockDescriptor\", \"score\": 0.9}]"
    )
    for i, msg in enumerate(modified):
        if msg.get("role") == "user":
            modified[i] = {"role": "user", "content": msg["content"] + json_instruction}
            break

    try:
        text = call_llm(
            modified,
            backend=BACKEND,
            model=MODEL,
            temperature=0.2,
            purpose=ModelPurpose.SCORING,
            timeout=TIMEOUT_SCORING,
        )

        # Try to parse JSON from the response
        import re
        json_match = re.search(r'\[.*\]', text, re.DOTALL)
        if not json_match:
            print(f"  [!] JSON fallback: no array found in response")
            return None

        parsed = json.loads(json_match.group())
        if not isinstance(parsed, list):
            return None

        scores = {}
        for item in parsed:
            if isinstance(item, dict) and "name" in item and "score" in item:
                name = item["name"]
                score = float(item["score"])
                score = max(0.0, min(1.0, score))  # Clamp
                for md_path in batch:
                    if name in md_path.name or md_path.stem.endswith(name):
                        scores[md_path.name] = score
                        break

        for md_path in batch:
            if md_path.name not in scores:
                scores[md_path.name] = 0.5

        matched = len([s for s in scores.values() if s != 0.5])
        print(f"  [+] JSON fallback scoring: matched {matched}/{len(batch)} functions")
        return scores

    except Exception as e:
        print(f"  [!] JSON fallback scoring failed: {e}")
        return None


def _score_single_function(
    md_path: Path,
    sys_prompt: str,
    usr_prompt: str,
    context: Dict[str, str],
) -> float:
    """Score a single function individually. Returns a 0.0-1.0 score."""
    md_text = md_path.read_text(encoding="utf-8", errors="replace")
    summary = md_text[:800].strip()

    prompt = (
        f"{usr_prompt}\n\n"
        f"Score this SINGLE function's security relevance (0.0-1.0):\n\n"
        f"--- {md_path.name} ---\n{summary}\n\n"
        f"Respond with ONLY a number between 0.0 and 1.0. Nothing else."
    )

    try:
        text = call_llm(
            [
                {"role": "system", "content": sys_prompt},
                {"role": "user", "content": prompt},
            ],
            backend=BACKEND,
            model=MODEL,
            temperature=0.2,
            purpose=ModelPurpose.SCORING,
            timeout=60,
        )
        # Extract number from response
        import re
        match = re.search(r'(\d+\.?\d*)', text.strip())
        if match:
            score = float(match.group(1))
            score = max(0.0, min(1.0, score))
            print(f"  [+] Individual score for {md_path.name}: {score:.2f}")
            return score
    except Exception as e:
        print(f"  [!] Individual scoring failed for {md_path.name}: {e}")

    print(f"  [!] Default score for {md_path.name}: 0.50")
    return 0.5


# ─────────────────────────────────────────────────────────────────────────────
# STAGE 2: PER-FUNCTION ANALYSIS (deep analysis of high-scoring functions)
# ─────────────────────────────────────────────────────────────────────────────

def analyze_single_doc(
    md_text: str,
    sys_prompt: str,
    usr_prompt: str,
    cache_path: Path,
    doc_key: str,
) -> str:
    def make_msg(text):
        return [
            {"role": "system", "content": sys_prompt},
            {"role": "user", "content": f"{usr_prompt}\n\n{text}"},
        ]

    if len(md_text) <= MAX_CHARS_PER_CHUNK:
        try:
            return call_llm(
                make_msg(md_text),
                backend=BACKEND, model=MODEL,
                temperature=TEMPERATURE,
                purpose=ModelPurpose.ANALYSIS,
                timeout=TIMEOUT_ANALYSIS,
            )
        except LlmError:
            raise

    print(f"    [SPLIT] Document is {len(md_text):,} chars - splitting into chunks")
    chunk_size = MAX_CHARS_PER_CHUNK
    chunks = []
    pos = 0
    while pos < len(md_text):
        end = min(pos + chunk_size, len(md_text))
        if end < len(md_text):
            nl = md_text.rfind('\n', pos, end)
            if nl > pos + chunk_size // 2:
                end = nl + 1
        chunks.append(md_text[pos:end])
        pos = end

    print(f"    [SPLIT] {len(chunks)} chunks of ~{chunk_size:,} chars each")

    chunk_analyses = []
    for ci, chunk in enumerate(chunks, 1):
        chunk_header = (
            f"[PART {ci}/{len(chunks)} OF A LARGE FUNCTION]\n"
            f"Analyze this portion. If this is not the first part, continue "
            f"the analysis from the previous part context.\n\n"
        )
        try:
            analysis = call_llm(
                make_msg(chunk_header + chunk),
                backend=BACKEND, model=MODEL,
                temperature=TEMPERATURE,
                purpose=ModelPurpose.ANALYSIS,
                timeout=TIMEOUT_ANALYSIS,
            )
            chunk_analyses.append(f"### Part {ci}/{len(chunks)}\n\n{analysis}")
            print(f"    [SPLIT] Part {ci}/{len(chunks)} done ({len(analysis):,} chars)")
        except LlmError as e:
            chunk_analyses.append(f"### Part {ci}/{len(chunks)}\n\n[FAILED: {e}]")

    merged = "\n\n---\n\n".join(chunk_analyses)
    merge_prompt = (
        "The following are partial analyses of the same function analyzed "
        "in chunks. Synthesize them into a single coherent analysis using "
        "the same 9-section format (Function Purpose, Exact Change, "
        "Vulnerability Class, Root Cause, Exploitation Primitive, "
        "Trigger Conditions, Patch Analysis, Exploitation Relevance, "
        "Confidence).\n\n"
        f"{merged[:MAX_CHARS_PER_CHUNK]}"
    )

    try:
        final = call_llm(
            [{"role": "system", "content": sys_prompt},
             {"role": "user", "content": merge_prompt}],
            backend=BACKEND, model=MODEL,
            temperature=TEMPERATURE,
                purpose=ModelPurpose.ANALYSIS,
                timeout=TIMEOUT_ANALYSIS,
        )
        return final
    except LlmError:
        return merged


# ─────────────────────────────────────────────────────────────────────────────
# PRIMARY FUNCTION IDENTIFICATION (new stage between Stage 2 and Stage 3)
# ─────────────────────────────────────────────────────────────────────────────

def _identify_primary_function(
    good_analyses: Dict[str, str],
    prompts: Dict[str, Dict[str, str]],
    context: Dict[str, str],
) -> str:
    """Identify THE single function that is the actual bug fix (not hardening)."""
    if not good_analyses:
        return "unknown"

    if "primary_ident" not in prompts:
        # Fallback: use highest-scored function
        return _fallback_primary(good_analyses)

    ident_sys = fill_prompt_template(prompts["primary_ident"]["system"], context)
    ident_usr = fill_prompt_template(prompts["primary_ident"]["user"], context)

    # Build condensed input — first 1500 chars of each analysis
    condensed = []
    for k, v in good_analyses.items():
        condensed.append(f"### {k}\n{v[:1500]}\n")
    all_text = "\n---\n".join(condensed)

    try:
        result = call_llm(
            [
                {"role": "system", "content": ident_sys},
                {"role": "user", "content": f"{ident_usr}\n\n{all_text[:60_000]}"},
            ],
            backend=BACKEND, model=MODEL,
            temperature=0.2,
            purpose=ModelPurpose.ANALYSIS,
            timeout=TIMEOUT_ANALYSIS,
        )

        # Parse the response for PRIMARY_FUNCTION
        import re
        match = re.search(r'PRIMARY_FUNCTION:\s*(.+)', result)
        if match:
            func_name = match.group(1).strip()
            # Verify it matches one of our analyzed functions
            for k in good_analyses:
                if func_name in k:
                    return func_name
            # Partial match
            for k in good_analyses:
                if any(word in k for word in func_name.split()) and len(func_name) > 3:
                    return func_name
            return func_name  # Return even if not exact match

    except Exception as e:
        print(f"  [!] Primary identification failed: {e}")

    return _fallback_primary(good_analyses)


def _fallback_primary(good_analyses: Dict[str, str]) -> str:
    """Fallback: extract function name from the first analysis that mentions
    'the bug' or 'vulnerability' most strongly."""
    best_name = ""
    best_score = -1

    for k, v in good_analyses.items():
        # Simple heuristic: count strong signal words
        text_lower = v.lower()
        score = 0
        for signal in ["the bug", "the vulnerability", "root cause", "double free",
                       "use-after-free", "the actual", "this is the"]:
            if signal in text_lower:
                score += 3
        for signal in ["structural fix", "not defensive", "minimal change",
                       "revert", "necessary and sufficient"]:
            if signal in text_lower:
                score += 5
        for signal in ["feature flag", "defensive hardening", "additive"]:
            if signal in text_lower:
                score += 1  # These mentions could be about THIS function being defensive
        if score > best_score:
            best_score = score
            best_name = k

    # Extract function name from filename
    if best_name:
        # e.g. "clfs_xxx.sys-clfs_yyy.sys.ghidriff.ExtendMetadataBlockDescriptor.md"
        parts = best_name.split(".ghidriff.")
        if len(parts) >= 2:
            return parts[-1].replace(".md", "")

    return "unknown"


def _strip_katex(text: str) -> str:
    """Remove katex/LaTeX artifacts from LLM output."""
    import re
    # Remove <span class="katex">...</span> blocks
    text = re.sub(r'<span\s+class="katex[^"]*">.*?</span>', '', text, flags=re.DOTALL)
    # Remove <span class="katex-mathml">...</span> blocks
    text = re.sub(r'<span\s+class="katex-mathml">.*?</span>', '', text, flags=re.DOTALL)
    # Remove standalone $...$ math (but not currency)
    text = re.sub(r'(?<!\w)\$([^$\n]+?)\$(?!\w)', r'\1', text)
    # Remove $$...$$ blocks
    text = re.sub(r'\$\$.*?\$\$', '', text, flags=re.DOTALL)
    # Clean up leftover HTML tags
    text = re.sub(r'</?span[^>]*>', '', text)
    return text


# ─────────────────────────────────────────────────────────────────────────────
# MAIN ANALYSIS PIPELINE
# ─────────────────────────────────────────────────────────────────────────────

def run_analysis(
    input_dir: Path,
    output_file: Path,
    cache_path: Path,
    prompts: Dict[str, Dict[str, str]],
    context: Dict[str, str],
    trigger_cmd: Optional[str] = None,
    threshold: str = "HIGH",
    eval_mode: bool = False,
    max_iterations: int = MAX_REFINEMENT_ITERATIONS,
) -> Dict:
    sys_prompt = fill_prompt_template(prompts["per_doc"]["system"], context)
    usr_prompt = fill_prompt_template(prompts["per_doc"]["user"], context)

    cache = load_cache(cache_path)
    md_files = sorted(input_dir.glob("*.md"))
    total = len(md_files)

    good = sum(1 for v in cache.values() if isinstance(v, dict) and is_good_entry(v))
    print(f"[*] Cache: {good} good, {total - good} pending (total {total})")

    # ── Stage 1: Score all functions ──
    scores = score_functions(md_files, context, prompts, cache, cache_path)

    # Sort files by score (highest first) for priority processing
    md_files_sorted = sorted(md_files, key=lambda f: scores.get(f.name, 0.5), reverse=True)

    # ── Stage 2: Analyze high-scoring functions ──
    high_score_files = [f for f in md_files_sorted if scores.get(f.name, 0.5) >= SECURITY_SCORE_THRESHOLD]
    low_score_files = [f for f in md_files_sorted if scores.get(f.name, 0.5) < SECURITY_SCORE_THRESHOLD]

    print(f"\n[*] Stage 2: Analyzing {len(high_score_files)} high-scoring functions "
          f"(skipping {len(low_score_files)} below {SECURITY_SCORE_THRESHOLD})")

    done = retried = skipped = failed = 0

    for i, md_path in enumerate(high_score_files, 1):
        doc_key = md_path.name
        md_text = md_path.read_text(encoding="utf-8", errors="replace")

        if is_good_entry(cache.get(doc_key, {})):
            VERBOSE and print(f"  [CACHE] {i}/{len(high_score_files)}: {doc_key}")
            skipped += 1
            continue

        is_retry = bool(cache.get(doc_key))
        label = "RETRY" if is_retry else str(i)
        score_val = scores.get(doc_key, 0.5)
        print(f"\n  [{label}/{len(high_score_files)}] {doc_key}  "
              f"({len(md_text):,} chars, score={score_val:.2f})")

        if is_retry:
            retried += 1

        t0 = time.time()
        try:
            analysis = analyze_single_doc(
                md_text, sys_prompt, usr_prompt, cache_path, doc_key,
            )
            elapsed = time.time() - t0

            if not analysis or len(analysis) < 100:
                raise LlmError("Empty or too-short response")

            print(f"  [OK]  {doc_key} - {len(analysis):,} chars ({elapsed:.0f}s)")
            cache[doc_key] = {
                "analysis": analysis,
                "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S"),
                "elapsed_s": round(elapsed, 1),
                "score": score_val,
            }
            save_cache(cache, cache_path)
            done += 1

        except LlmError as e:
            elapsed = time.time() - t0
            err = f"[LLM ERROR] {e}"
            print(f"  [FAIL] {doc_key}: {e}")
            cache[doc_key] = {
                "analysis": err,
                "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S"),
                "elapsed_s": round(elapsed, 1),
                "score": score_val,
            }
            save_cache(cache, cache_path)
            failed += 1

    # ── Iterative refinement: if no high-confidence results, analyze lower-scored functions ──
    iteration = 1
    while iteration < max_iterations:
        good_analyses = {k: v for k, v in cache.items() if isinstance(v, dict) and is_good_entry(v)}
        if not good_analyses:
            # No good results yet — try the next batch of lower-scored functions
            if low_score_files:
                next_batch = low_score_files[:5]  # Try 5 at a time
                low_score_files = low_score_files[5:]
                print(f"\n  [*] Refinement iteration {iteration}: trying {len(next_batch)} more functions")

                for md_path in next_batch:
                    doc_key = md_path.name
                    md_text = md_path.read_text(encoding="utf-8", errors="replace")
                    score_val = scores.get(doc_key, 0.5)
                    print(f"  [REFINE] {doc_key} (score={score_val:.2f})")

                    t0 = time.time()
                    try:
                        analysis = analyze_single_doc(md_text, sys_prompt, usr_prompt, cache_path, doc_key)
                        elapsed = time.time() - t0
                        if analysis and len(analysis) >= 100:
                            cache[doc_key] = {
                                "analysis": analysis,
                                "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S"),
                                "elapsed_s": round(elapsed, 1),
                                "score": score_val,
                            }
                            save_cache(cache, cache_path)
                            done += 1
                    except LlmError as e:
                        print(f"  [FAIL] {doc_key}: {e}")

            iteration += 1
        else:
            break  # We have good results, no need to iterate

    print(f"\n  Per-doc: {done} new, {retried} retried, {skipped} cached, {failed} failed")

    # ── Stage 2.5: Primary Function Identification ──
    print("\n  [*] Stage 2.5: Identifying primary vulnerability function...")
    good_analyses = {
        k: v["analysis"]
        for k, v in sorted(cache.items())
        if isinstance(v, dict) and is_good_entry(v)
    }

    primary_function = _identify_primary_function(good_analyses, prompts, context)
    context["primary_function"] = primary_function
    print(f"  [+] Primary function: {primary_function}")

    # ── Stage 3: Final synthesis ──
    print("\n  [*] Stage 3: Generating final synthesis report...")

    if not good_analyses:
        print("  [FAIL] No good analyses to synthesize")
        return {"level": "NONE", "security_score": 0}

    # Send only top-scored analyses to synthesis (max 5) to maintain focus
    scored_analyses = []
    for k, v in good_analyses.items():
        entry = cache.get(k, {})
        score_val = entry.get("score", 0.5) if isinstance(entry, dict) else 0.5
        scored_analyses.append((k, v, score_val))
    scored_analyses.sort(key=lambda x: x[2], reverse=True)

    # Top 5 functions + ensure primary function is included
    top_analyses = scored_analyses[:5]
    top_names = {k for k, v, s in top_analyses}
    for k, v, s in scored_analyses:
        if primary_function and primary_function in k and k not in top_names:
            top_analyses.append((k, v, s))
            break

    all_text = "\n\n---\n\n".join(
        f"### {k}\n\n{v}" for k, v, s in top_analyses
    )

    synth_in = all_text[:80_000]
    synth_sys = fill_prompt_template(prompts["final_synthesis"]["system"], context)
    synth_usr = fill_prompt_template(prompts["final_synthesis"]["user"], context)

    try:
        final = call_llm(
            [
                {"role": "system", "content": synth_sys},
                {"role": "user", "content": f"{synth_usr}\n\n{synth_in}"},
            ],
            backend=BACKEND, model=MODEL,
            temperature=TEMPERATURE,
            purpose=ModelPurpose.SYNTHESIS,
            timeout=TIMEOUT_SYNTHESIS,
        )
        # Strip katex artifacts from output
        final = _strip_katex(final)
    except Exception as e:
        print(f"  [WARN] Synthesis failed: {e}")
        final = f"Synthesis failed: {e}\n\nRaw analyses:\n\n{all_text}"

    # ── Stage 4: Evaluation ──
    print("  [*] Stage 4: Evaluating security relevance...")
    eval_sys = fill_prompt_template(prompts["evaluation"]["system"], context)
    eval_usr = fill_prompt_template(prompts["evaluation"]["user"], context)

    try:
        evaln = call_llm_structured(
            [
                {"role": "system", "content": eval_sys},
                {"role": "user", "content": f"{eval_usr}\n\n{final[:30_000]}"},
            ],
            SecurityEvaluation,
            backend=BACKEND,
            model=MODEL,
            temperature=0.2,
            purpose=ModelPurpose.EVALUATION,
            timeout=TIMEOUT_EVALUATION,
        )
    except Exception as e:
        print(f"  [WARN] Evaluation failed: {e}")
        evaln = None

    # Build appendix
    if evaln:
        appendix = (
            f"\n\n---\n\n## Security Relevance Evaluation\n\n"
            f"**Level:** {evaln.level}  \n"
            f"**Score:** {evaln.security_score}  \n"
            f"**Primary Function:** {evaln.primary_function}  \n"
            f"**CWE:** {evaln.cwe}  \n"
            f"**Primitive:** {evaln.exploitation_primitive}  \n"
            f"**Confidence:** {evaln.confidence}  \n\n"
            f"**Summary:** {evaln.summary}  \n\n"
            f"**Rationale:** {evaln.rationale}  \n"
        )
        level = evaln.level
        score = evaln.security_score
    else:
        appendix = "\n\n---\n\n## Security Relevance Evaluation\n\nEvaluation failed.\n"
        level = "UNKNOWN"
        score = 0

    # Cost summary
    cost_summary = get_cost_summary()
    cost_appendix = (
        f"\n\n---\n\n## LLM Cost Summary\n\n"
        f"**Total calls:** {cost_summary['total_calls']}  \n"
        f"**Total tokens:** {cost_summary['total_input_tokens']:,} in + "
        f"{cost_summary['total_output_tokens']:,} out  \n"
        f"**Estimated cost:** ${cost_summary['total_cost_usd']:.4f}  \n\n"
    )
    for purpose, data in cost_summary.get("by_purpose", {}).items():
        cost_appendix += (
            f"- {purpose}: {data['calls']} calls, "
            f"${data['cost_usd']:.4f}, "
            f"{data['input_tokens']:,}+{data['output_tokens']:,} tokens  \n"
        )

    output_file.write_text(final + appendix + cost_appendix, encoding="utf-8")
    print(f"\n  [+] Report: {output_file}")
    print(f"  [+] Size:   {output_file.stat().st_size:,} bytes")
    print(f"  [+] Level:  {level}  Score: {score}")

    # ── Eval mode: generate reports with multiple models ──
    if eval_mode:
        print("\n  [*] Eval mode: generating multi-model reports...")
        eval_models = _get_eval_models()
        for model_name in eval_models:
            eval_output = output_file.parent / f"analysis_{model_name.replace('/', '_').replace(' ', '_')}.md"
            print(f"  [EVAL] Generating report with {model_name}...")
            try:
                eval_final = call_llm(
                    [
                        {"role": "system", "content": synth_sys},
                        {"role": "user", "content": f"{synth_usr}\n\n{synth_in}"},
                    ],
                    backend=BACKEND,
                    model=model_name,
                    temperature=TEMPERATURE,
                    purpose=ModelPurpose.SYNTHESIS,
                    timeout=TIMEOUT_SYNTHESIS,
                )
                eval_output.write_text(eval_final, encoding="utf-8")
                print(f"  [EVAL] Saved: {eval_output}")
            except Exception as e:
                print(f"  [EVAL] Failed for {model_name}: {e}")

    # Trigger check
    if trigger_cmd and level_ge(level, threshold):
        print(f"\n  [!] Threshold met ({level} >= {threshold}) - triggering command")
        import subprocess
        import shlex
        line = f"{context.get('cve_id', 'unknown')} {score} {level}\n".encode()
        proc = subprocess.run(
            shlex.split(trigger_cmd),
            input=line,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )

    return {"level": level, "security_score": score}


def _get_eval_models() -> List[str]:
    """Get list of models for eval mode."""
    try:
        from llm_client import get_local_providers, get_active_providers
    except ImportError:
        return []
    models = []
    for p in get_local_providers()[:2]:
        models.append(p.get("model", ""))
    for p in get_active_providers()[:2]:
        models.append(p.get("model", ""))
    return [m for m in models if m]


def main() -> None:
    global VERBOSE, BACKEND, MODEL, SECURITY_SCORE_THRESHOLD

    p = argparse.ArgumentParser(description="Automated diff analysis via LLM workflow")
    p.add_argument("-i", "--input", type=Path, required=True,
                   help="Directory containing diff files (.md)")
    p.add_argument("-o", "--output", type=Path, default=Path("analysis.md"),
                   help="File to write the consolidated report")
    p.add_argument("--cache", type=Path, default=None,
                   help="Path to analysis_cache.json")
    p.add_argument("-v", "--verbose", action="store_true")
    p.add_argument("-lc", "--trigger-cmd", type=str, default=None)
    p.add_argument("-lt", "--level-threshold", type=str, default="HIGH", choices=LEVELS)
    p.add_argument("-lb", "--llm-backend", type=str, default="auto",
                   choices=["auto", "local", "ollama", "openai", "anthropic"])
    p.add_argument("-lm", "--llm-model", type=str)
    p.add_argument("--eval", action="store_true",
                   help="Generate reports with multiple models for comparison")
    p.add_argument("--max-iterations", type=int, default=MAX_REFINEMENT_ITERATIONS,
                   help="Max refinement iterations (default: 3)")
    p.add_argument("--score-threshold", type=float, default=SECURITY_SCORE_THRESHOLD,
                   help="Min score to include in analysis (default: 0.5)")
    p.add_argument("--cve-id", type=str, default="")
    p.add_argument("--component-name", type=str, default="")
    p.add_argument("--component-file", type=str, default="")
    p.add_argument("--vuln-build", type=str, default="")
    p.add_argument("--patched-build", type=str, default="")
    # CVE metadata fields
    p.add_argument("--cve-title", type=str, default="")
    p.add_argument("--cve-description", type=str, default="")
    p.add_argument("--cve-faq", type=str, default="")
    p.add_argument("--cve-cwe", type=str, default="")
    p.add_argument("--cve-cvss", type=float, default=0.0)
    p.add_argument("--cve-severity", type=str, default="")
    # Added/deleted functions context
    p.add_argument("--added-functions", type=str, default="")
    p.add_argument("--deleted-functions", type=str, default="")

    args = p.parse_args()
    VERBOSE = args.verbose
    BACKEND = args.llm_backend
    MODEL = args.llm_model

    SECURITY_SCORE_THRESHOLD = args.score_threshold

    if not PROMPTS_YAML.exists():
        print(f"[!] Prompts file not found: {PROMPTS_YAML}")
        sys.exit(1)

    prompts = load_prompts(PROMPTS_YAML)
    context = build_context(args)

    cache_path = args.cache
    if cache_path is None:
        cache_path = args.input.parent / "analysis_cache.json"

    print(f"[*] Starting analysis with backend: {BACKEND}")
    if MODEL:
        print(f"    Model: {MODEL}")
    print(f"    Input: {args.input}")
    print(f"    Output: {args.output}")
    print(f"    Cache: {cache_path}")
    print(f"    Score threshold: {SECURITY_SCORE_THRESHOLD}")
    print(f"    Max iterations: {args.max_iterations}")
    if args.eval:
        print(f"    Eval mode: ON")
    print(f"    Context: CVE={context['cve_id']}, Component={context['component_name']}")

    evaln = run_analysis(
        input_dir=args.input,
        output_file=args.output,
        cache_path=cache_path,
        prompts=prompts,
        context=context,
        trigger_cmd=args.trigger_cmd,
        threshold=args.level_threshold,
        eval_mode=args.eval,
        max_iterations=args.max_iterations,
    )

    level = evaln.get("level", "NONE")
    if level_ge(level, "HIGH"):
        print(f"[!] HIGH/CRITICAL severity detected: {level}")
        sys.exit(2)
    elif level_ge(level, "MEDIUM"):
        print(f"[!] MEDIUM severity detected: {level}")
        sys.exit(1)


if __name__ == "__main__":
    main()
