"""
Extended Episode Types for Brain Integration.

These episode types extend the base HiveMemory types to cover
pipeline, tuning, and benchmark events.
"""

from enum import Enum


class BrainEpisodeType(str, Enum):
    """Extended episode types for brain integration."""

    # ─────────────────────────────────────────────────────────────
    # Pipeline Events
    # ─────────────────────────────────────────────────────────────

    PIPELINE_FAILURE = "pipeline_failure"
    """Pipeline step failed — stores error, causes, fix applied."""

    PIPELINE_FAILURE_FIXED = "pipeline_failure_fixed"
    """Pipeline failure was successfully fixed — learning signal."""

    PIPELINE_REGRESSION = "pipeline_regression"
    """Pipeline performance regressed — stores metrics delta."""

    PIPELINE_RECOVERY = "pipeline_recovery"
    """Pipeline recovered from regression — what changed."""

    # ─────────────────────────────────────────────────────────────
    # Tuning Events
    # ─────────────────────────────────────────────────────────────

    TUNING_ACTION_APPLIED = "tuning_action_applied"
    """Tuning lever adjusted — stores before/after metrics."""

    TUNING_ACTION_REVERTED = "tuning_action_reverted"
    """Tuning action was reverted — learning signal (bad action)."""

    TUNING_SESSION_COMPLETED = "tuning_session_completed"
    """Tuning session completed — aggregate improvement."""

    TUNING_RECOMMENDATION_FOLLOWED = "tuning_recommendation_followed"
    """User followed a tuning recommendation — positive signal."""

    TUNING_RECOMMENDATION_REJECTED = "tuning_recommendation_rejected"
    """User rejected a tuning recommendation — learning signal."""

    # ─────────────────────────────────────────────────────────────
    # Benchmark Events
    # ─────────────────────────────────────────────────────────────

    BENCHMARK_REGRESSION = "benchmark_regression"
    """Benchmark metrics regressed — stores which metrics dropped."""

    BENCHMARK_IMPROVEMENT = "benchmark_improvement"
    """Benchmark metrics improved — what caused improvement."""

    BENCHMARK_RUN_COMPLETED = "benchmark_run_completed"
    """Benchmark run completed — summary of results."""

    VULN_COVERAGE_CHANGE = "vuln_coverage_change"
    """Vulnerability coverage changed — new vulns found or missed."""

    # ─────────────────────────────────────────────────────────────
    # Diagnosis Events
    # ─────────────────────────────────────────────────────────────

    DIAGNOSIS_MADE = "diagnosis_made"
    """Pipeline Advisor made a diagnosis — stores analysis."""

    FIX_RECIPE_APPLIED = "fix_recipe_applied"
    """Fix recipe was applied — stores which recipe, outcome."""

    FIX_RECIPE_FAILED = "fix_recipe_failed"
    """Fix recipe failed — learning signal."""

    ENVIRONMENT_ISSUE_DETECTED = "environment_issue_detected"
    """Environment issue detected — stores issue and resolution."""
