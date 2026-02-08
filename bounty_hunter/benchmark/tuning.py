"""
Tuning Guide: Variables that affect audit precision and recall.

This module documents all tunable parameters and provides
helper functions for tuning recommendations.
"""

from dataclasses import dataclass
from typing import Optional


@dataclass
class TuningRecommendation:
    """Actionable tuning suggestion."""

    category: str  # "pattern", "threshold", "scanner", "model", "brain"
    action: str  # What to do
    target: str  # Pattern ID, setting name, etc.
    reason: str  # Why this is recommended
    expected_impact: str  # "precision +5-10%", "recall -2%"
    priority: int  # 1=high, 2=medium, 3=low


TUNING_VARIABLES = {
    # =========================================================================
    # CLI Flags
    # =========================================================================
    "scan_mode": {
        "location": "CLI: --scan-mode",
        "options": ["patterns", "unified", "combined"],
        "default": "unified",
        "precision_impact": "unified > combined > patterns",
        "recall_impact": "combined > unified > patterns",
        "speed_impact": "patterns > unified > combined",
        "recommendation": "Use 'unified' for best precision/speed balance",
    },
    "confidence_threshold": {
        "location": "CLI: --min-confidence",
        "options": "0.0 - 1.0",
        "default": "0.5",
        "precision_impact": "higher threshold = higher precision",
        "recall_impact": "higher threshold = lower recall",
        "recommendation": "Raise to 0.7+ if too many low-confidence FPs",
    },
    "adversarial": {
        "location": "CLI: --adversarial / --no-adversarial",
        "default": "enabled",
        "precision_impact": "ON = +15-25% precision",
        "recall_impact": "minimal impact",
        "speed_impact": "ON = 2-3x slower",
        "recommendation": "Keep ON unless speed is critical",
    },
    "llm_model": {
        "location": "CLI: --llm-model or LLM_MODEL env",
        "options": ["deepseek-r1:7b", "qwen2.5-coder:7b", "claude"],
        "default": "deepseek-r1:7b (via Ollama)",
        "precision_impact": "reasoning models (R1) > coding models",
        "recommendation": "Use DeepSeek R1 for best local FP filtering",
    },
    "severity_filter": {
        "location": "CLI: --min-severity",
        "options": ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"],
        "default": "INFO (show all)",
        "precision_impact": "higher severity = higher precision (fewer low-value findings)",
        "recall_impact": "higher severity = lower recall (miss subtle issues)",
    },
    # =========================================================================
    # Configuration Files
    # =========================================================================
    "always_skip": {
        "location": "agent_builder/core/tiered_verification.py: ALWAYS_SKIP",
        "type": "set of pattern IDs",
        "precision_impact": "add noisy patterns = higher precision",
        "recall_impact": "over-aggressive = lower recall",
        "recommendation": "Add patterns with >80% FP rate from benchmarks",
    },
    "auto_accept_threshold": {
        "location": "agent_builder/core/tiered_verification.py",
        "default": "0.80",
        "precision_impact": "higher threshold = stricter auto-accept",
        "recommendation": "Raise to 0.90 if auto-accepted findings have FPs",
    },
    "auto_reject_threshold": {
        "location": "agent_builder/core/tiered_verification.py",
        "default": "0.20",
        "precision_impact": "higher threshold = more aggressive rejection",
        "recall_impact": "higher threshold = might reject real issues",
        "recommendation": "Lower to 0.10 if losing real vulns",
    },
    "ensemble_min_scanners": {
        "location": "agent_builder/core/tiered_verification.py",
        "default": "3",
        "precision_impact": "higher = require more agreement = fewer FPs",
        "recall_impact": "higher = might miss single-scanner finds",
        "recommendation": "Keep at 3; lower to 2 only if recall drops",
    },
    # =========================================================================
    # Language Manifests
    # =========================================================================
    "external_scanners": {
        "location": "languages/<lang>/manifest.yaml: external_scanners",
        "options": "slither, semgrep, mythril, bandit, etc.",
        "precision_impact": "fewer scanners = higher precision",
        "recall_impact": "more scanners = higher recall",
        "recommendation": "Disable mythril (slow, duplicate). Keep slither + semgrep.",
    },
    "disabled_checks": {
        "location": "languages/<lang>/manifest.yaml: external_scanners.<tool>.disabled_checks",
        "type": "list of check IDs",
        "precision_impact": "disable noisy checks = higher precision",
        "recommendation": "Disable style checks (naming-convention, solc-version)",
    },
    "pattern_enabled": {
        "location": "languages/<lang>/manifest.yaml or patterns.yaml",
        "type": "per-pattern enable/disable",
        "precision_impact": "disable noisy patterns = higher precision",
        "recall_impact": "disable too many = lower recall",
        "recommendation": "Disable patterns with <20% precision from benchmarks",
    },
}


DECISION_TREE = """
PRECISION LOW (< 50%)?
├── Check FP breakdown in benchmark report
│   ├── Same pattern repeatedly? → Add to ALWAYS_SKIP
│   ├── External scanner noise? → Disable checks in manifest
│   └── All patterns? → Enable adversarial, raise --min-confidence
│
└── Check brain state
    ├── Few auto-tier patterns? → Run more benchmarks to train
    └── Auto-accept has FPs? → Raise AUTO_ACCEPT_THRESHOLD

RECALL LOW (< 80%)?
├── Check vuln coverage matrix
│   ├── Specific vulns missed? → Add patterns for that vuln type
│   ├── Inconsistent detection? → Check ALWAYS_SKIP for over-filtering
│   └── Scanner not running? → Enable in manifest
│
└── Check tiered-skipped findings
    ├── Real vulns being skipped? → Lower ensemble threshold
    └── Bayesian rejecting too much? → Lower AUTO_REJECT_THRESHOLD

SPEED TOO SLOW?
├── Using unified mode? → Switch to patterns (trades precision)
├── Adversarial on? → Disable for speed (trades precision)
├── Mythril enabled? → Disable (slow, often duplicates slither)
└── Large codebase? → Use --exclude-paths for test/vendor dirs
"""


def get_tuning_guide() -> str:
    """Return formatted tuning guide as markdown."""
    lines = ["# Audit Tuning Guide", ""]

    lines.append("## Tunable Variables")
    lines.append("")

    for name, info in TUNING_VARIABLES.items():
        lines.append(f"### {name}")
        lines.append(f"- **Location**: `{info['location']}`")
        if "default" in info:
            lines.append(f"- **Default**: {info['default']}")
        if "options" in info:
            opts = info["options"]
            if isinstance(opts, list):
                opts = ", ".join(opts)
            lines.append(f"- **Options**: {opts}")
        if "precision_impact" in info:
            lines.append(f"- **Precision**: {info['precision_impact']}")
        if "recall_impact" in info:
            lines.append(f"- **Recall**: {info['recall_impact']}")
        if "speed_impact" in info:
            lines.append(f"- **Speed**: {info['speed_impact']}")
        if "recommendation" in info:
            lines.append(f"- **Recommendation**: {info['recommendation']}")
        lines.append("")

    lines.append("## Decision Tree")
    lines.append("")
    lines.append("```")
    lines.append(DECISION_TREE.strip())
    lines.append("```")

    return "\n".join(lines)


def generate_recommendations_from_fp_patterns(
    fp_patterns: list[dict],
) -> list[TuningRecommendation]:
    """Generate recommendations based on false positive patterns."""
    recommendations = []

    for pattern in fp_patterns[:5]:  # Top 5 noisy patterns
        if pattern.get("precision", 1.0) < 0.3:
            recommendations.append(
                TuningRecommendation(
                    category="pattern",
                    action="Add to ALWAYS_SKIP or disable in manifest",
                    target=pattern["pattern_id"],
                    reason=f"{pattern.get('total_fp', 0)} FPs across {pattern.get('run_count', 0)} runs "
                    f"({pattern.get('precision', 0) * 100:.0f}% precision)",
                    expected_impact=f"precision improvement by removing {pattern.get('total_fp', 0)} FPs",
                    priority=1,
                )
            )
        elif pattern.get("precision", 1.0) < 0.5:
            recommendations.append(
                TuningRecommendation(
                    category="pattern",
                    action="Review pattern or add context-specific exclusions",
                    target=pattern["pattern_id"],
                    reason=f"Low precision ({pattern.get('precision', 0) * 100:.0f}%) "
                    f"with {pattern.get('total_fp', 0)} FPs",
                    expected_impact="precision +5-10%",
                    priority=2,
                )
            )

    return recommendations
