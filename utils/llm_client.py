#!/usr/bin/env python3
"""
utils/llm_client.py
Multi-provider LLM client with per-purpose model selection, round-robin failover,
and cost tracking.

Priority chain (set env vars to activate each):
  LOCAL GATEWAY (4 models via OpenAI-compatible API):
    LOCAL_LLM_URL + LOCAL_LLM_KEY
    LOCAL_LLM_DEEPSEEK   → DeepSeek V4            (scoring + analysis)
    LOCAL_LLM_CODER      → Qwen 3.6 abl           (analysis)
    LOCAL_LLM_GLM        → GLM-5.1                (fallback)
    LOCAL_LLM_LLAMA      → Llama 3.3 70B          (fallback)
  NVIDIA (8 models, round-robin):
    NVIDIA_KEY_DEEPSEEK   → deepseek-ai/deepseek-v4-flash
    NVIDIA_KEY_QWEN397    → qwen/qwen3.5-397b-a17b
    NVIDIA_KEY_QWENCODER  → qwen/qwen3-coder-480b-a35b-instruct
    NVIDIA_KEY_KIMI       → moonshotai/kimi-k2.6
    NVIDIA_KEY_QWEN122    → qwen/qwen3.5-122b-a10b
    NVIDIA_KEY_GPTOSS     → openai/gpt-oss-120b
    NVIDIA_KEY_GLM        → z-ai/glm-5.1
    NVIDIA_KEY_MINIMAX    → minimaxai/minimax-m2.7
  GROQ_API_KEY            → llama-3.3-70b-versatile / llama-3.1-8b-instant

Per-purpose model selection:
  - scoring:    Fast/cheap model for pre-filtering functions
  - analysis:   Best reasoning model for deep vulnerability analysis
  - synthesis:  Strong model for report generation
  - evaluation: Structured-output model for JSON scoring
"""

from __future__ import annotations

import json
import os
import re
import time
from typing import Dict, List, Optional, Tuple

import requests

try:
    import openai
except ImportError:
    openai = None

try:
    import anthropic
except ImportError:
    anthropic = None

__all__ = ["call_llm", "call_llm_json", "call_llm_structured", "LlmError",
           "get_active_providers", "get_model_for_purpose", "get_cost_summary",
           "reset_cost_summary"]

_THINK_RE = re.compile(r"<\s*think\s*>.*?<\s*/\s*think\s*>", re.I | re.S)

NVIDIA_BASE = "https://integrate.api.nvidia.com/v1"

# ─────────────────────────────────────────────────────────────────────────────
# PER-PURPOSE MODEL SELECTION
# ─────────────────────────────────────────────────────────────────────────────

class ModelPurpose:
    SCORING = "scoring"          # Fast/cheap model for function pre-scoring
    ANALYSIS = "analysis"        # Best reasoning for deep vulnerability analysis
    SYNTHESIS = "synthesis"      # Strong model for final report
    EVALUATION = "evaluation"    # Structured-output for JSON evaluation

# Default model assignments per purpose (overridden by env vars)
_PURPOSE_DEFAULTS = {
    ModelPurpose.SCORING: "local:GLM5_teams",
    ModelPurpose.ANALYSIS: "local:GLM5_teams",
    ModelPurpose.SYNTHESIS: "local:GLM5_teams",
    ModelPurpose.EVALUATION: "local:GLM5_teams",
}

# ─────────────────────────────────────────────────────────────────────────────
# COST TRACKING
# ─────────────────────────────────────────────────────────────────────────────

_cost_records: List[Dict] = []


def _track_call(model: str, purpose: str, input_tokens: int, output_tokens: int,
                elapsed_s: float, success: bool = True):
    """Record an LLM call for cost tracking."""
    # Rough cost estimates (USD per 1M tokens)
    COST_PER_MTOK = {
        "local": (0.0, 0.0),
        "nvidia": (0.15, 0.45),
        "groq": (0.0, 0.0),
        "ollama": (0.0, 0.0),
        "openai": (2.5, 10.0),
        "anthropic": (3.0, 15.0),
    }
    provider = "local"
    for p in COST_PER_MTOK:
        if p in model.lower():
            provider = p
            break

    in_cost, out_cost = COST_PER_MTOK.get(provider, (0.0, 0.0))
    cost_usd = (input_tokens / 1_000_000 * in_cost) + (output_tokens / 1_000_000 * out_cost)

    _cost_records.append({
        "model": model,
        "purpose": purpose,
        "input_tokens": input_tokens,
        "output_tokens": output_tokens,
        "elapsed_s": round(elapsed_s, 2),
        "cost_usd": round(cost_usd, 6),
        "success": success,
    })


def get_cost_summary() -> Dict:
    """Return cost summary across all tracked calls."""
    total_input = sum(r["input_tokens"] for r in _cost_records)
    total_output = sum(r["output_tokens"] for r in _cost_records)
    total_cost = sum(r["cost_usd"] for r in _cost_records)
    total_calls = len(_cost_records)
    by_purpose = {}
    for r in _cost_records:
        p = r["purpose"]
        if p not in by_purpose:
            by_purpose[p] = {"calls": 0, "cost_usd": 0.0, "input_tokens": 0, "output_tokens": 0}
        by_purpose[p]["calls"] += 1
        by_purpose[p]["cost_usd"] += r["cost_usd"]
        by_purpose[p]["input_tokens"] += r["input_tokens"]
        by_purpose[p]["output_tokens"] += r["output_tokens"]
    return {
        "total_calls": total_calls,
        "total_input_tokens": total_input,
        "total_output_tokens": total_output,
        "total_cost_usd": round(total_cost, 4),
        "by_purpose": by_purpose,
    }


def reset_cost_summary():
    """Clear all cost tracking records."""
    _cost_records.clear()


# ─────────────────────────────────────────────────────────────────────────────
# LOCAL LLM GATEWAY
# ─────────────────────────────────────────────────────────────────────────────

LOCAL_PROVIDERS = [
    {"env": "LOCAL_LLM_GLM",      "label": "Local/GLM-5.1",     "priority": 1},
    {"env": "LOCAL_LLM_CODER",    "label": "Local/Qwen Coder",  "priority": 2},
    {"env": "LOCAL_LLM_LLAMA",    "label": "Local/Llama 3.3",   "priority": 3},
    {"env": "LOCAL_LLM_DEEPSEEK", "label": "Local/DeepSeek V4", "priority": 4},
]


def get_local_providers() -> List[Dict]:
    """Return list of local gateway models that have env vars set."""
    base_url = os.getenv("LOCAL_LLM_URL")
    api_key = os.getenv("LOCAL_LLM_KEY")
    if not base_url or not api_key:
        return []

    active = []
    for p in LOCAL_PROVIDERS:
        model_name = os.getenv(p["env"])
        if model_name:
            active.append({
                **p,
                "base_url": base_url.rstrip("/"),
                "api_key": api_key,
                "model": model_name,
            })
    return sorted(active, key=lambda x: x["priority"])


def _call_local_model(
    provider: Dict,
    messages: List[Dict[str, str]],
    temperature: float,
    timeout: int,
) -> Tuple[str, bool, int, int]:
    """Call one local gateway model. Returns (text, success, input_tokens, output_tokens). Never raises."""
    label = provider["label"]
    model = provider["model"]
    base_url = provider["base_url"]
    api_key = provider["api_key"]

    payload = {
        "model": model,
        "messages": messages,
        "temperature": temperature,
        "max_tokens": 16384,
        "stream": False,
    }
    headers = {
        "Authorization": f"Bearer {api_key}",
        "Content-Type": "application/json",
    }

    try:
        print(f"    [LLM] {label} (timeout={timeout}s)...")
        t0 = time.time()
        resp = requests.post(
            f"{base_url}/chat/completions",
            json=payload, headers=headers, timeout=timeout
        )
        elapsed = time.time() - t0

        if resp.status_code in (401, 403):
            print(f"    [LLM] {label}: auth failed ({resp.status_code})")
            return "", False, 0, 0

        if resp.status_code == 429:
            print(f"    [LLM] {label}: rate limited — skip")
            return "", False, 0, 0

        if resp.status_code >= 500:
            print(f"    [LLM] {label}: server error {resp.status_code}")
            return "", False, 0, 0

        if resp.status_code >= 400:
            print(f"    [LLM] {label}: HTTP {resp.status_code}: {resp.text[:150]}")
            return "", False, 0, 0

        data = resp.json()
        text = _strip_think(_extract_text(data))
        usage = data.get("usage", {})
        in_tok = usage.get("prompt_tokens", 0)
        out_tok = usage.get("completion_tokens", 0)
        print(f"    [LLM] {label}: OK in {elapsed:.1f}s ({len(text):,} chars, {in_tok}+{out_tok} tok)")
        return text, True, in_tok, out_tok

    except requests.exceptions.Timeout:
        print(f"    [LLM] {label}: timeout after {timeout}s")
        return "", False, 0, 0
    except requests.exceptions.ConnectionError:
        print(f"    [LLM] {label}: connection error")
        return "", False, 0, 0
    except Exception as e:
        print(f"    [LLM] {label}: unexpected error: {e}")
        return "", False, 0, 0


def _call_local_roundrobin(
    messages: List[Dict[str, str]],
    temperature: float,
    timeout: int,
) -> Tuple[str, bool]:
    """Try each local gateway model in priority order."""
    active = get_local_providers()
    if not active:
        return "", False

    for provider in active:
        text, ok, _, _ = _call_local_model(provider, messages, temperature, timeout)
        if ok and text:
            return text, True
    return "", False


# ─────────────────────────────────────────────────────────────────────────────
# NVIDIA PROVIDERS
# ─────────────────────────────────────────────────────────────────────────────

NVIDIA_PROVIDERS = [
    {"env": "NVIDIA_KEY_DEEPSEEK",  "model": "deepseek-ai/deepseek-v4-flash",           "label": "DeepSeek-V4-Flash",   "extra": {"chat_template_kwargs": {"thinking": True, "reasoning_effort": "high"}}},
    {"env": "NVIDIA_KEY_QWEN397",   "model": "qwen/qwen3.5-397b-a17b",                  "label": "Qwen3.5-397B",        "extra": {}},
    {"env": "NVIDIA_KEY_QWENCODER", "model": "qwen/qwen3-coder-480b-a35b-instruct",     "label": "Qwen3-Coder-480B",    "extra": {}},
    {"env": "NVIDIA_KEY_KIMI",      "model": "moonshotai/kimi-k2.6",                    "label": "Kimi-K2.6",           "extra": {"chat_template_kwargs": {"thinking": True}}},
    {"env": "NVIDIA_KEY_QWEN122",   "model": "qwen/qwen3.5-122b-a10b",                  "label": "Qwen3.5-122B",        "extra": {}},
    {"env": "NVIDIA_KEY_GPTOSS",    "model": "openai/gpt-oss-120b",                     "label": "GPT-OSS-120B",        "extra": {}},
    {"env": "NVIDIA_KEY_GLM",       "model": "z-ai/glm-5.1",                           "label": "GLM-5.1",             "extra": {}},
    {"env": "NVIDIA_KEY_MINIMAX",   "model": "minimaxai/minimax-m2.7",                  "label": "MiniMax-M2.7",        "extra": {}},
]

_COMPAT_MAP = {
    "NVIDIA_API_KEY": "NVIDIA_KEY_KIMI",
    "KIMI_API_KEY": "NVIDIA_KEY_KIMI",
}


class LlmError(Exception):
    pass


# ─────────────────────────────────────────────────────────────────────────────
# HELPERS
# ─────────────────────────────────────────────────────────────────────────────

def _strip_think(txt: str) -> str:
    return _THINK_RE.sub("", txt).lstrip()


def _robust_json(txt: str) -> dict:
    obj: object = txt
    for _ in range(3):
        if not isinstance(obj, str):
            break
        clean = obj.strip()
        for fence in ("```json", "```"):
            if clean.startswith(fence):
                clean = clean[len(fence):]
        if clean.endswith("```"):
            clean = clean[:-3]
        clean = clean.strip()
        try:
            obj = json.loads(clean)
        except json.JSONDecodeError:
            break
    if not isinstance(obj, dict):
        raise ValueError("response is not a JSON object")
    return obj


def _extract_text(data: dict) -> str:
    choices = data.get("choices", [{}])
    if choices:
        msg = choices[0].get("message", {})
        content = msg.get("content") or msg.get("reasoning_content") or ""
        return content
    return ""


def _parse_retry_after(resp) -> int:
    ra = resp.headers.get("Retry-After") or resp.headers.get("retry-after")
    if ra:
        try:
            return max(int(ra), 5)
        except ValueError:
            pass
    reset = (resp.headers.get("x-ratelimit-reset-requests") or
             resp.headers.get("x-ratelimit-reset-tokens"))
    if reset:
        try:
            return max(int(reset), 5)
        except ValueError:
            pass
    return 30


def get_active_providers() -> List[dict]:
    """Return list of NVIDIA providers that have env vars set."""
    for old, new in _COMPAT_MAP.items():
        val = os.getenv(old)
        if val and not os.getenv(new):
            os.environ[new] = val

    active = []
    for p in NVIDIA_PROVIDERS:
        key = os.getenv(p["env"])
        if key:
            active.append({**p, "key": key})
    return active


def print_provider_summary():
    """Print which providers are active at startup."""
    local = get_local_providers()
    nvidia = get_active_providers()
    groq = os.getenv("GROQ_API_KEY")
    print(f"  Providers loaded: {len(local)} Local + {len(nvidia)} NVIDIA + "
          f"{'Groq' if groq else 'no Groq'}")
    for p in local:
        print(f"    [{p['label']}]")
    for p in nvidia:
        print(f"    [{p['label']}]")
    if not local and not nvidia and not groq:
        print("  [WARN] No API keys found!")


def get_model_for_purpose(purpose: str) -> str:
    """Get the backend string for a given purpose."""
    env_key = f"MODEL_{purpose.upper()}"
    env_val = os.getenv(env_key)
    if env_val:
        return env_val
    return _PURPOSE_DEFAULTS.get(purpose, "auto")


# ─────────────────────────────────────────────────────────────────────────────
# SINGLE NVIDIA MODEL CALL
# ─────────────────────────────────────────────────────────────────────────────

def _call_nvidia_model(
    provider: dict,
    messages: List[Dict[str, str]],
    temperature: float,
    timeout: int,
) -> Tuple[str, bool]:
    api_key = provider["key"]
    model = provider["model"]
    label = provider["label"]

    payload = {
        "model": model,
        "messages": messages,
        "temperature": temperature,
        "max_tokens": 16384,
        "top_p": 0.95,
        "stream": False,
    }
    payload.update(provider.get("extra", {}))

    headers = {
        "Authorization": f"Bearer {api_key}",
        "Content-Type": "application/json",
    }

    try:
        print(f"    [LLM] {label} (timeout={timeout}s)...")
        t0 = time.time()
        resp = requests.post(
            f"{NVIDIA_BASE}/chat/completions",
            json=payload, headers=headers, timeout=timeout
        )
        elapsed = time.time() - t0

        if resp.status_code in (401, 403):
            print(f"    [LLM] {label}: auth failed ({resp.status_code})")
            return "", False
        if resp.status_code == 429:
            wait = _parse_retry_after(resp)
            print(f"    [LLM] {label}: rate limited — wait {wait}s then skip")
            time.sleep(min(wait, 15))
            return "", False
        if resp.status_code >= 500:
            print(f"    [LLM] {label}: server error {resp.status_code}")
            return "", False
        if resp.status_code >= 400:
            print(f"    [LLM] {label}: HTTP {resp.status_code}: {resp.text[:150]}")
            return "", False

        data = resp.json()
        text = _strip_think(_extract_text(data))
        usage = data.get("usage", {})
        in_tok = usage.get("prompt_tokens", 0)
        out_tok = usage.get("completion_tokens", 0)
        print(f"    [LLM] {label}: OK in {elapsed:.1f}s ({len(text):,} chars, {in_tok}+{out_tok} tok)")
        return text, True

    except requests.exceptions.Timeout:
        print(f"    [LLM] {label}: timeout after {timeout}s")
        return "", False
    except requests.exceptions.ConnectionError:
        print(f"    [LLM] {label}: connection error")
        return "", False
    except Exception as e:
        print(f"    [LLM] {label}: unexpected error: {e}")
        return "", False


def _call_nvidia_roundrobin(
    messages: List[Dict[str, str]],
    temperature: float,
    timeout: int,
) -> Tuple[str, bool]:
    active = get_active_providers()
    if not active:
        return "", False
    for provider in active:
        text, ok = _call_nvidia_model(provider, messages, temperature, timeout)
        if ok and text:
            return text, True
    return "", False


# ─────────────────────────────────────────────────────────────────────────────
# GROQ BACKEND
# ─────────────────────────────────────────────────────────────────────────────

def _call_groq(
    messages: List[Dict[str, str]],
    temperature: float,
    timeout: int,
    max_retries: int = 2,
) -> Tuple[str, bool]:
    api_key = os.getenv("GROQ_API_KEY")
    if not api_key:
        return "", False

    models_to_try = [
        ("llama-3.3-70b-versatile", 1),
        ("llama-3.1-8b-instant", 2),
    ]

    for model, attempt in models_to_try:
        payload = {
            "model": model,
            "messages": messages,
            "temperature": temperature,
            "max_tokens": 4096,
            "stream": False,
        }
        headers = {
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
        }

        for retry in range(1, max_retries + 1):
            try:
                print(f"    [LLM] Groq/{model} attempt {retry}/{max_retries}...")
                t0 = time.time()
                resp = requests.post(
                    "https://api.groq.com/openai/v1/chat/completions",
                    json=payload, headers=headers, timeout=timeout
                )
                elapsed = time.time() - t0

                if resp.status_code == 413:
                    break
                if resp.status_code == 429:
                    wait = _parse_retry_after(resp)
                    time.sleep(wait)
                    continue
                if resp.status_code >= 500:
                    if retry < max_retries:
                        time.sleep(10)
                    continue
                if resp.status_code >= 400:
                    return "", False

                data = resp.json()
                text = _strip_think(_extract_text(data))
                print(f"    [LLM] Groq/{model}: OK in {elapsed:.1f}s ({len(text):,} chars)")
                return text, True

            except requests.exceptions.Timeout:
                if retry < max_retries:
                    time.sleep(5)
            except Exception as e:
                if retry < max_retries:
                    time.sleep(5)

    return "", False


# ─────────────────────────────────────────────────────────────────────────────
# OLLAMA (local last resort)
# ─────────────────────────────────────────────────────────────────────────────

def _call_ollama(
    messages: List[Dict[str, str]],
    model: Optional[str],
    temperature: float,
    ollama_url: Optional[str],
    timeout: int,
) -> str:
    base = (ollama_url or os.getenv("OLLAMA_URL", "http://localhost:11434")).rstrip("/")
    payload = {
        "model": model or os.getenv("OLLAMA_MODEL", "qwen3:32b"),
        "messages": messages,
        "temperature": temperature,
        "stream": False,
    }
    resp = requests.post(
        f"{base}/v1/chat/completions",
        json=payload,
        headers={"Content-Type": "application/json"},
        timeout=timeout
    )
    resp.raise_for_status()
    return _strip_think(_extract_text(resp.json()))


# ─────────────────────────────────────────────────────────────────────────────
# OPENAI / ANTHROPIC (optional extras)
# ─────────────────────────────────────────────────────────────────────────────

def _call_openai(messages, model, temperature, timeout) -> str:
    if openai is None:
        raise RuntimeError("pip install openai")
    api_key = os.getenv("OPENAI_API_KEY") or os.getenv("OPENAI_KEY")
    if not api_key:
        raise EnvironmentError("OPENAI_API_KEY not set")
    kw: dict = {"api_key": api_key}
    base_url = os.getenv("OPENAI_BASE_URL")
    if base_url:
        kw["base_url"] = base_url
    client = openai.OpenAI(**kw)
    resp = client.chat.completions.create(
        model=model or "gpt-4o-mini",
        messages=messages,
        temperature=temperature,
    )
    return _strip_think(_extract_text(resp.model_dump()))


def _call_anthropic(messages, model, temperature, timeout) -> str:
    if anthropic is None:
        raise RuntimeError("pip install anthropic")
    api_key = os.getenv("ANTHROPIC_API_KEY") or os.getenv("CLAUDE_API_KEY")
    if not api_key:
        raise EnvironmentError("ANTHROPIC_API_KEY not set")
    client = anthropic.Anthropic(api_key=api_key)
    system_content = None
    msgs = messages
    if messages and messages[0].get("role") == "system":
        system_content = messages[0]["content"]
        msgs = messages[1:]
    resp = client.messages.create(
        model=model or "claude-opus-4-0",
        system=system_content,
        messages=msgs,
        temperature=temperature,
        max_tokens=8192,
    )
    parts = resp.content or []
    return _strip_think("".join(
        p.get("text", "") for p in parts if isinstance(p, dict)
    ))


# ─────────────────────────────────────────────────────────────────────────────
# MAIN ENTRY POINTS
# ─────────────────────────────────────────────────────────────────────────────

def call_llm(
    messages: List[Dict[str, str]],
    *,
    backend: str = "auto",
    model: Optional[str] = None,
    temperature: float = 0.7,
    ollama_url: Optional[str] = None,
    timeout: int = 120,
    max_retries: int = 2,
    purpose: str = "",
) -> str:
    """
    Call an LLM with automatic multi-provider failover.

    backend:
      "auto"         — Local → NVIDIA → Groq → Ollama (recommended)
      "local"        — Local gateway only
      "nvidia"       — NVIDIA round-robin only
      "groq"         — Groq only
      "ollama"       — local Ollama only
      "openai"       — OpenAI API
      "anthropic"    — Anthropic Claude
    """
    backend = backend.lower()
    if backend in ("kimi", "kimi-nvidia", "kimi-moonshot"):
        backend = "auto"

    # If purpose is set, check for purpose-specific model override
    if purpose and backend == "auto":
        purpose_model = get_model_for_purpose(purpose)
        # purpose_model like "local:DeepSeek V4" or "nvidia:Qwen3.5-397B"
        if ":" in purpose_model:
            forced_backend, forced_model = purpose_model.split(":", 1)
            # Try the purpose-specific provider first, then fall through to auto
            t0 = time.time()
            try:
                if forced_backend == "local":
                    local_providers = get_local_providers()
                    for p in local_providers:
                        if p["model"] == forced_model or p["label"].endswith(forced_model):
                            text, ok, in_tok, out_tok = _call_local_model(p, messages, temperature, timeout)
                            if ok and text:
                                elapsed = time.time() - t0
                                _track_call(p["label"], purpose, in_tok, out_tok, elapsed)
                                return text
                elif forced_backend == "nvidia":
                    nvidia_providers = get_active_providers()
                    for p in nvidia_providers:
                        if forced_model.lower() in p["model"].lower():
                            text, ok = _call_nvidia_model(p, messages, temperature, timeout)
                            if ok and text:
                                elapsed = time.time() - t0
                                _track_call(p["label"], purpose, 0, 0, elapsed)
                                elapsed = time.time() - t0
                                _track_call(p["label"], purpose, 0, 0, elapsed)
                                return text
            except Exception:
                pass
            # Purpose-specific failed, fall through to auto

    if backend == "auto":
        # 1. Local gateway
        text, ok = _call_local_roundrobin(messages, temperature, timeout)
        if ok:
            return text

        # 2. NVIDIA round-robin
        text, ok = _call_nvidia_roundrobin(messages, temperature, timeout)
        if ok:
            return text

        # 3. Groq fallback
        text, ok = _call_groq(messages, temperature, min(timeout, 90))
        if ok:
            return text

        # 4. Ollama last resort
        try:
            return _call_ollama(messages, model, temperature, ollama_url, timeout)
        except Exception as e:
            raise LlmError(f"All providers failed. Last: {e}")

    if backend == "local":
        text, ok = _call_local_roundrobin(messages, temperature, timeout)
        if not ok:
            raise LlmError("All local gateway models failed")
        return text

    if backend == "nvidia":
        text, ok = _call_nvidia_roundrobin(messages, temperature, timeout)
        if not ok:
            raise LlmError("All NVIDIA models failed")
        return text

    if backend == "groq":
        text, ok = _call_groq(messages, temperature, timeout)
        if not ok:
            raise LlmError("Groq failed")
        return text

    if backend == "ollama":
        try:
            return _call_ollama(messages, model, temperature, ollama_url, timeout)
        except Exception as e:
            raise LlmError(f"Ollama failed: {e}")

    if backend == "openai":
        return _call_openai(messages, model, temperature, timeout)

    if backend == "anthropic":
        return _call_anthropic(messages, model, temperature, timeout)

    raise ValueError(f"Unknown backend '{backend}'")


def call_llm_json(
    messages: List[Dict[str, str]],
    *,
    backend: str = "auto",
    model: Optional[str] = None,
    temperature: float = 0.7,
    **kw,
) -> dict:
    return _robust_json(
        call_llm(messages, backend=backend, model=model,
                 temperature=temperature, **kw)
    )


def call_llm_structured(
    messages: List[Dict[str, str]],
    schema_cls,
    *,
    backend: str = "auto",
    model: Optional[str] = None,
    temperature: float = 0.2,
    purpose: str = "",
    timeout: int = 120,
    **kw,
):
    """
    Call LLM and parse response into a Pydantic model.

    Returns an instance of schema_cls, or None if parsing fails.
    """
    # Add JSON schema instruction to the system prompt
    schema_json = schema_cls.model_json_schema()
    schema_str = json.dumps(schema_json, indent=2)

    # Inject schema instruction into the last system message
    modified_messages = list(messages)
    schema_instruction = (
        f"\n\nIMPORTANT: You MUST respond with valid JSON matching this schema:\n"
        f"```json\n{schema_str}\n```\n"
        f"Do NOT include markdown fences, preamble, or explanation. "
        f"Output ONLY the JSON object."
    )

    # Find and augment the system message, or prepend one
    found_system = False
    for i, msg in enumerate(modified_messages):
        if msg.get("role") == "system":
            modified_messages[i] = {
                "role": "system",
                "content": msg["content"] + schema_instruction,
            }
            found_system = True
            break
    if not found_system:
        modified_messages.insert(0, {"role": "system", "content": schema_instruction})

    text = call_llm(
        modified_messages,
        backend=backend,
        model=model,
        temperature=temperature,
        purpose=purpose,
        timeout=timeout,
        **kw,
    )

    try:
        parsed = _robust_json(text)
        return schema_cls.model_validate(parsed)
    except Exception as e:
        print(f"    [STRUCTURED] Parse failed: {e}")
        print(f"    [STRUCTURED] Raw response: {text[:200]}")
        return None
