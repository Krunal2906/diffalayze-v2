# diffalayze v2

Automated Windows binary patch diffing & LLM-assisted security analysis. Give it a CVE, and it will:

1. Resolve the CVE to the affected Windows component and patch month
2. Download the vulnerable and patched binaries from Microsoft Symbol Server
3. Run Ghidriff (Ghidra-based diffing) to extract per-function diffs
4. Score each changed function's security relevance using a fast LLM
5. Deep-analyze high-scoring functions with an expert LLM
6. Synthesize a final vulnerability report with exploitation primitives, root cause, and PoC guidance

```
python diffalayze.py --cve CVE-2025-32706 -a -lb auto
```

## Architecture

```
diffalayze.py                  ← Main entry point / orchestrator
├── utils/
│   ├── cve_resolver.py        ← Maps CVE → component + patch month (MSRC API)
│   ├── winbindexer.py         ← Finds vulnerable/patched build versions
│   ├── binary_downloader.py   ← Downloads binaries from Microsoft Symbol Server
│   ├── ghidriff_runner.py     ← Runs Ghidriff (Ghidra diffing) with auto-discovery
│   ├── llmanalyze.py          ← LLM analysis pipeline (4-stage)
│   ├── llm_client.py          ← Multi-provider LLM client with failover
│   ├── schemas.py             ← Pydantic structured output schemas
│   ├── prompts.yaml           ← LLM prompt templates (4 pipeline stages)
│   ├── html2md.py             ← HTML → Markdown converter
│   └── binary_downloader.py   ← PDB-compressed binary downloader
├── targets/                   ← Output directory (created per CVE)
│   └── cve-xxxx-xxxxx/
│       ├── old/               ← Vulnerable binary
│       ├── new/               ← Patched binary
│       ├── ghidriff_output/   ← Raw Ghidriff output
│       ├── llm_input/         ← Per-function diff MD files
│       ├── analysis.md        ← Final vulnerability report
│       └── analysis_cache.json← Cached per-function analyses
├── .env.example               ← Template for API keys and config
└── requirements.txt           ← Python dependencies
```

## Pipeline Stages

### Stage 1: CVE Resolution
`cve_resolver.py` queries the Microsoft Security Response Center (MSRC) API to map a CVE ID to:
- The affected Windows component (e.g., `clfs.sys`)
- The patch month (e.g., `2025-05`)
- CVE metadata: title, description, FAQ, CWE, CVSS score, severity

### Stage 2: Binary Discovery & Download
`winbindexer.py` queries the [winbindex](https://winbindex.m417z.com/) database to find the exact vulnerable and patched build versions. `binary_downloader.py` then downloads both from the Microsoft Symbol Server.

### Stage 3: Ghidriff Patch Diff
`ghidriff_runner.py` runs [Ghidriff](https://github.com/clearbluejar/ghidriff) — a Ghidra headless analysis tool that produces per-function diffs. It auto-discovers Ghidra in:
- `GHIDRA_INSTALL_DIR` env var
- `C:\ghidra`, `C:\tools\ghidra`
- `~/.ghidra/`, `~/Downloads/`, `~/Desktop/` (searches for `ghidra_*` directories)

Output: one `.md` file per changed function with before/after decompiled pseudocode.

### Stage 4: LLM Analysis Pipeline
`llmanalyze.py` runs a 4-stage pipeline:

| Stage | Purpose | Model | Output |
|---|---|---|---|
| **Scoring** | Pre-filter functions by security relevance | Fast/cheap model | Score 0.0–1.0 per function |
| **Analysis** | Deep vulnerability analysis of high-scoring functions | Best reasoning model | 9-section per-function report |
| **Synthesis** | Merge all analyses into one coherent report | Strong synthesis model | Unified vulnerability report |
| **Evaluation** | Structured JSON scoring for automation/CI | Structured-output model | Level, score, CWE, primitive |

**Scoring rubric** (Stage 1):
- `0.00` — Clearly cosmetic / refactor
- `0.25` — Unlikely security, minor logic tweak
- `0.50` — Possibly related (some safety hints)
- `0.75` — Probable security fix (bounds checks, lock additions)
- `1.00` — Direct, obvious vulnerability site

Functions scoring below `--score-threshold` (default 0.5) are skipped in Stage 2.

### LLM Provider Failover Chain

`llm_client.py` tries providers in priority order, automatically falling through on failure:

```
Local Gateway (4 models, LAN)
  → NVIDIA API (8 models, round-robin)
    → Groq API (2 models)
      → Ollama (localhost:11434)
        → OpenAI / Anthropic (optional)
```

Each provider is tried independently — if one model times out or returns an error, the next is attempted.

### Per-Purpose Model Selection

Models can be assigned per pipeline stage via environment variables:
```bash
MODEL_SCORING=local:DeepSeek        # Fast model for pre-filtering
MODEL_ANALYSIS=local:DeepSeek       # Best reasoning for deep analysis
MODEL_SYNTHESIS=local:DeepSeek      # Strong model for reports
MODEL_EVALUATION=local:DeepSeek     # Structured output for JSON
```

Format: `provider:model_name` (e.g., `local:DeepSeek`, `nvidia:Qwen3.5-397B`).

## Installation

### Prerequisites

| Requirement | Purpose | Install |
|---|---|---|
| **Python 3.10+** | Runtime | [python.org](https://www.python.org/downloads/) |
| **Ghidra 11.x+** | Binary diffing | [ghidra-sre.org](https://ghidra-sre.org/) |
| **Java 17+** | Ghidra runtime | [adoptium.net](https://adoptium.net/) (Ghidra bundles this) |
| **ghidriff** | Python wrapper for Ghidra headless | `pip install ghidriff` |
| **At least one LLM provider** | Security analysis | See [LLM Configuration](#llm-configuration) |

### Setup

```bash
# 1. Clone the repo
git clone https://github.com/YOUR_USER/diffalayze-v2.git
cd diffalayze-v2

# 2. Install Python dependencies
pip install -r requirements.txt

# 3. Install ghidriff (Ghidra wrapper)
pip install ghidriff

# 4. Create your .env config
cp .env.example .env
# Edit .env with your API keys and Ghidra path
```

### LLM Configuration

The tool needs at least **one working LLM provider** to run analysis. Configure in `.env`:

#### Option A: Local Gateway (recommended, free)
If you have an OpenAI-compatible API gateway on your LAN:
```env
LOCAL_LLM_URL=http://192.168.x.x:8085/v1
LOCAL_LLM_KEY=sk-your-key
LOCAL_LLM_DEEPSEEK=DeepSeek        # Must match gateway's model names
```

**Important:** Model names must exactly match what your gateway exposes. Check with:
```bash
curl http://YOUR_GATEWAY:8085/v1/models -H "Authorization: Bearer YOUR_KEY"
```

#### Option B: NVIDIA API (free tier available)
Get keys from [build.nvidia.com](https://build.nvidia.com/). Each model needs its own key:
```env
NVIDIA_KEY_DEEPSEEK=nvapi-...
NVIDIA_KEY_QWEN397=nvapi-...
```

#### Option C: Groq API (free tier available)
```env
GROQ_API_KEY=gsk_...
```

#### Option D: Ollama (fully local, no API key)
```bash
# Install and start Ollama
ollama serve
ollama pull qwen3:32b
```

## Usage

### Full Pipeline (CVE mode)
```bash
# Run everything: resolve → download → diff → analyze
python diffalayze.py --cve CVE-2025-32706 -a -lb auto
```

### Manual Mode (specify component)
```bash
python diffalayze.py --filename clfs.sys --patch-month 2025-03 -a -lb auto
```

### Analysis Only (skip download/diff)
```bash
python diffalayze.py --input-dir targets/cve-2025-32706/llm_input -a -lb auto
```

### With Multi-Model Eval
```bash
python diffalayze.py --cve CVE-2025-32706 -a -lb auto --eval
```

### CLI Reference

| Flag | Description | Default |
|---|---|---|
| `--cve CVE-ID` | CVE ID to analyze (auto-resolves component) | — |
| `--filename FILE` | Component filename (e.g., `clfs.sys`) | — |
| `--input-dir PATH` | Analyze existing MD files only | — |
| `--patch-month YYYY-MM` | Patch month (required with `--filename`) | — |
| `-a` / `--analyze` | Run LLM analysis after diffing | off |
| `-lb` / `--llm-backend` | LLM backend: `auto`, `local`, `ollama`, `openai`, `anthropic` | `auto` |
| `-lm` / `--llm-model` | Override LLM model name | auto |
| `--eval` | Multi-model eval mode | off |
| `--score-threshold` | Min score to include in analysis | `0.5` |
| `--max-iterations` | Max refinement iterations | `3` |
| `-w` / `--windows-version` | Windows version for winbindex | `11-24H2` |
| `--ghidra-path` | Override Ghidra installation path | auto-detect |

## How Scoring Works

Stage 1 sends all function summaries (first 500 chars each) to a fast/cheap LLM in **one batch call**. The prompt includes:
- CVE metadata (title, description, CWE, CVSS)
- Added/deleted function summaries from Ghidriff JSON

The LLM returns a `ScoredFunctions` structured JSON with a 0.0–1.0 score per function:
- **High scores (0.75–1.0):** Functions with security-relevant changes (bounds checks added, privilege checks added, validation added)
- **Medium scores (0.5–0.74):** Possibly related changes (some safety hints)
- **Low scores (0.0–0.49):** Cosmetic changes, refactoring, unrelated

Only functions above `--score-threshold` proceed to deep analysis in Stage 2, saving time and API costs.

## Output

The final report (`analysis.md`) contains:

- **Executive Summary** — What was patched, bug class, exploitability
- **Root Cause** — Primary vulnerable function, exact missing check
- **Exploitation Primitive** — What capability the bug gives (OOB write, arbitrary write, etc.)
- **Attack Surface & Trigger Path** — Step-by-step to reach the vulnerable code
- **Patch Completeness** — Are all variants fixed? Bypass potential?
- **High-Priority Functions (Ranked)** — Table of security-relevant functions
- **Recommended Next Steps** — Concrete actions for PoC development
- **Security Evaluation** — Automated level/score/CWE/primitive (structured JSON)
- **LLM Cost Summary** — Tokens used, estimated cost by purpose

## File Reference

### `diffalayze.py` — Main Orchestrator
Entry point. Handles CLI args, runs the full pipeline (resolve → download → diff → convert → analyze), and manages the target directory structure.

Key functions:
- `run_autodiff_cve()` — Full CVE-mode pipeline
- `run_autodiff_manual()` — Manual mode (--filename + --patch-month)
- `run_analyze_only()` — Skip download/diff, just run LLM analysis
- `convert_ghidriff_output()` — Extract per-function MDs from Ghidriff output, skip combined/summary files
- `run_llm_analysis()` — Spawn `llmanalyze.py` subprocess with all context args

### `utils/cve_resolver.py` — CVE to Component Mapping
Queries the MSRC API (`api.msrc.microsoft.com`) to resolve a CVE ID into:
- Affected component name and filename
- Patch month
- Title, description, FAQ, CWE, CVSS score, severity rating

Contains a mapping table of ~60 known Windows components.

### `utils/winbindexer.py` — Build Version Discovery
Downloads the winbindex database for a given filename, then searches for:
- The **patched** version (from the Patch Tuesday of the specified month)
- The **vulnerable** version (from the previous month's Patch Tuesday)

### `utils/binary_downloader.py` — Microsoft Symbol Server Downloader
Downloads compressed Windows binaries from `msdl.microsoft.com/download/symbols`.

### `utils/ghidriff_runner.py` — Ghidriff Runner
Runs Ghidriff in headless mode with auto-discovery of Ghidra installation. Searches:
- `GHIDRA_INSTALL_DIR` env var
- Common Windows paths (`C:\ghidra`, `C:\tools\ghidra`)
- Home directory subdirectories (`~/.ghidra/`, `~/Downloads/`, `~/Desktop/`)

### `utils/llm_client.py` — Multi-Provider LLM Client
OpenAI-compatible client with automatic failover across providers:
- **Local gateway** — Up to 4 models via OpenAI-compatible API
- **NVIDIA** — 8 models with round-robin key rotation
- **Groq** — 2 Llama models with retry logic
- **Ollama** — Local inference on `localhost:11434`
- **OpenAI / Anthropic** — Optional direct API access

Features:
- Per-purpose model selection (`MODEL_SCORING`, `MODEL_ANALYSIS`, etc.)
- `<think>` tag stripping for reasoning models
- `reasoning_content` field fallback for gateways that use it
- Cost tracking (calls, tokens, estimated USD per purpose)
- `call_llm_structured()` — Pydantic schema enforcement for JSON outputs

### `utils/llmanalyze.py` — LLM Analysis Pipeline
4-stage pipeline (scoring → analysis → synthesis → evaluation):

- **Stage 1 (Scoring):** One batch LLM call with all function summaries → `ScoredFunctions` schema
- **Stage 2 (Analysis):** Deep per-function analysis with chunking for large files (40K char limit per chunk, with merge step)
- **Stage 3 (Synthesis):** Merge all per-function analyses into one coherent report
- **Stage 4 (Evaluation):** Structured `SecurityEvaluation` JSON with level, score, CWE, primitive
- **Iterative refinement:** If no good results, tries lower-scored functions in batches of 5
- **Crash recovery:** Analysis cache saved after each function; resumes from cache on restart

### `utils/schemas.py` — Pydantic Schemas
Structured output schemas enforced via `call_llm_structured()`:
- `FunctionScore` / `ScoredFunctions` — Per-function security relevance scores
- `SecurityEvaluation` — Final report evaluation (level, score, CWE, primitive)
- `AnalysisReport` — Structured analysis report
- `LLMCallRecord` — Cost tracking record

### `utils/prompts.yaml` — LLM Prompt Templates
Four prompt templates, each with `system` and `user` sections:
- `scoring` — Quick triage of function security relevance
- `per_doc` — Deep vulnerability analysis of each function (9-section format)
- `final_synthesis` — Merge into unified report
- `evaluation` — Structured JSON scoring for automation

All templates support variable substitution: `{cve_id}`, `{component_name}`, `{cve_title}`, `{cve_description}`, `{cve_faq}`, `{cve_cwe}`, `{cve_cvss}`, `{added_functions}`, `{deleted_functions}`.

### `utils/html2md.py` — HTML to Markdown Converter
Converts Ghidriff HTML side-by-side diff output to Markdown using BeautifulSoup and markdownify.

## Troubleshooting

### "No API keys found!"
Create a `.env` file from `.env.example` and add at least one LLM provider's credentials.

### "All providers failed"
- Check your `.env` model names match what the gateway exposes
- For local gateways: verify the URL is reachable and model names are correct
- For NVIDIA: check that your API keys are valid at [build.nvidia.com](https://build.nvidia.com/)

### Ghidriff fails / "Ghidra not found"
- Set `GHIDRA_INSTALL_DIR` in `.env` to your Ghidra installation directory
- Ensure Java 17+ is installed
- Run `pip install ghidriff`

### Local gateway returns 401
- Model names in `.env` must **exactly** match the gateway's model IDs
- Check available models: `curl http://GATEWAY:PORT/v1/models -H "Authorization: Bearer KEY"`

### Analysis is slow
- The pipeline makes 1 + N + 1 + 1 LLM calls (scoring + per-function + synthesis + evaluation)
- Large functions are split into 40K-char chunks, each requiring a separate call
- Use `--score-threshold 0.75` to skip more functions
- Use a local gateway for fastest response times

## License

MIT License — Copyright (c) 2025 SySS GmbH
