"""
Feedback Collection Module

Collects implicit and explicit feedback signals to measure system effectiveness:

- Implicit: Automatic signals from PR merges (code modified = true positive)
- Explicit: User confirmations/dismissals via UI or CLI

This data enables:
- Pattern precision tracking
- Confidence scoring
- Automatic tuning of noisy patterns
- Evidence for system value (signal-to-noise ratio)
"""

from .implicit_tracker import (
    FeedbackType,
    TrackedFinding,
    PatternStats,
    FixOutcome,
    FeedbackStore,
    compute_code_hash,
    analyze_pr_merge,
    get_default_store,
    get_project_store,
    track_scan_findings,
    record_user_feedback,
    get_pattern_precision,
    get_noisy_patterns,
)

__all__ = [
    "FeedbackType",
    "TrackedFinding",
    "PatternStats",
    "FixOutcome",
    "FeedbackStore",
    "compute_code_hash",
    "analyze_pr_merge",
    "get_default_store",
    "get_project_store",
    "track_scan_findings",
    "record_user_feedback",
    "get_pattern_precision",
    "get_noisy_patterns",
]
