#!/usr/bin/env python3
"""
schemas.py - Pydantic structured output schemas for LLM calls.

Enforces structured output from the LLM for:
  - Function scoring (two-stage pipeline)
  - Per-function vulnerability analysis
  - Final report evaluation
"""

from pydantic import BaseModel, Field


# ─────────────────────────────────────────────────────────────────────────────
# SCORING STAGE
# ─────────────────────────────────────────────────────────────────────────────

class FunctionScore(BaseModel):
    """Score for a single changed function's security relevance."""
    name: str = Field(..., description="Function name")
    score: float = Field(
        ...,
        ge=0.0,
        le=1.0,
        description=(
            "Security relevance score:\n"
            "0.00 = Clearly cosmetic / refactor\n"
            "0.25 = Unlikely security, minor logic tweak\n"
            "0.50 = Possibly related (some safety hints)\n"
            "0.75 = Probable security fix (strong indicators)\n"
            "1.00 = Direct, obvious patch for a vulnerability"
        ),
    )
    why: str = Field(..., description="One-sentence justification for this score")


class ScoredFunctions(BaseModel):
    """Structured output from the scoring LLM call."""
    functions: list[FunctionScore] = Field(default_factory=list)


# ─────────────────────────────────────────────────────────────────────────────
# ANALYSIS STAGE
# ─────────────────────────────────────────────────────────────────────────────

class FunctionAnalysis(BaseModel):
    """Structured per-function analysis output."""
    function_name: str = Field(..., description="Function name")
    purpose: str = Field(..., description="What does this function do?")
    exact_change: str = Field(..., description="What precisely changed?")
    vulnerability_class: str = Field(..., description="CWE classification (e.g. CWE-190)")
    root_cause: str = Field(..., description="Why was the original code wrong?")
    exploitation_primitive: str = Field(..., description="What attacker capability does the bug provide?")
    trigger_conditions: str = Field(..., description="What input/state reaches the vulnerable code?")
    patch_analysis: str = Field(..., description="What does the patch add/remove? Is it complete?")
    exploitation_relevance: int = Field(..., ge=0, le=10, description="0=unrelated, 10=direct vulnerability site")
    confidence: str = Field(..., description="LOW, MEDIUM, or HIGH")


class AnalysisReport(BaseModel):
    """Structured output from the final analysis LLM call."""
    found: bool = Field(..., description="Whether a vulnerability was identified")
    confidence: float = Field(..., ge=0.0, le=1.0, description="Overall confidence 0.0-1.0")
    executive_summary: str = Field(..., description="2-3 sentence summary")
    root_cause: str = Field(..., description="Primary vulnerable function and missing check")
    exploitation_primitive: str = Field(..., description="What primitive does the bug give?")
    attack_surface: str = Field(..., description="Step-by-step trigger path")
    patch_completeness: str = Field(..., description="Are all variants fixed? Bypass potential?")
    high_priority_functions: str = Field(..., description="Ranked table of security-relevant functions")
    recommended_next_steps: str = Field(..., description="Concrete actions for PoC development")


# ─────────────────────────────────────────────────────────────────────────────
# EVALUATION STAGE
# ─────────────────────────────────────────────────────────────────────────────

class SecurityEvaluation(BaseModel):
    """Structured JSON output for automated evaluation."""
    summary: str = Field(..., description="One sentence describing the vulnerability")
    security_score: int = Field(..., ge=0, le=100, description="0-100 security score")
    level: str = Field(..., description="NONE, LOW, MEDIUM, HIGH, or CRITICAL")
    rationale: str = Field(..., description="2-3 sentences explaining the score")
    primary_function: str = Field(..., description="Name of the most likely vulnerable function")
    cwe: str = Field(..., description="CWE-NNN classification")
    exploitation_primitive: str = Field(..., description="e.g. heap OOB write, arbitrary write")
    confidence: str = Field(..., description="LOW, MEDIUM, or HIGH")


# ─────────────────────────────────────────────────────────────────────────────
# COST TRACKING
# ─────────────────────────────────────────────────────────────────────────────

class LLMCallRecord(BaseModel):
    """Record of a single LLM call for cost tracking."""
    model: str = ""
    purpose: str = ""  # "scoring", "analysis", "synthesis", "evaluation"
    input_tokens: int = 0
    output_tokens: int = 0
    elapsed_s: float = 0.0
    cost_usd: float = 0.0
    success: bool = True
