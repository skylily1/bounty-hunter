"""
Brain Bridge — Connect All Data Stores to HiveMemory.

This module bridges the gap between isolated data stores and the
unified HiveMemory brain, enabling cross-system learning.

Architecture:
```
┌─────────────────────────────────────────────────────────────────────┐
│                         BrainBridge                                  │
├─────────────────────────────────────────────────────────────────────┤
│                                                                     │
│  PipelineMetricsStore ──┐                                           │
│  TuningActionStore ─────┼──→ Episode Conversion ──→ HiveMemory      │
│  BenchmarkHistoryStore ─┤         │                     │           │
│  PipelineAdvisor ───────┘         │                     ▼           │
│                                   │              L2 Episodic DB     │
│                                   │                     │           │
│                                   └──→ Recall ←─────────┘           │
│                                                                     │
└─────────────────────────────────────────────────────────────────────┘
```

Features:
- Automatic episode creation from store events
- Semantic recall across all systems
- Cross-project learning (global episodes)
- Decay management based on outcome importance
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass
from datetime import datetime, UTC
from pathlib import Path
from typing import Any, Optional

from .episode_types import BrainEpisodeType

logger = logging.getLogger(__name__)

# Lazy imports to avoid circular dependencies
_hive_memory = None
_Episode = None
_EpisodeType = None
_DecayPriority = None


def _get_hive_imports():
    """Lazy import HiveMemory components."""
    global _hive_memory, _Episode, _EpisodeType, _DecayPriority
    if _hive_memory is None:
        from bounty_hunter.memory.memory_tiers import (
            get_hive_memory,
            Episode,
            EpisodeType,
            DecayPriority,
        )
        _hive_memory = get_hive_memory
        _Episode = Episode
        _EpisodeType = EpisodeType
        _DecayPriority = DecayPriority
    return _hive_memory, _Episode, _EpisodeType, _DecayPriority


# =============================================================================
# Data Classes for Brain Events
# =============================================================================


@dataclass
class PipelineFailureEvent:
    """Event representing a pipeline failure."""
    step_id: str
    step_name: str
    error: str
    causes: list[str]
    fix_applied: Optional[str] = None
    fix_succeeded: Optional[bool] = None
    audit_id: Optional[str] = None
    repo_name: Optional[str] = None


@dataclass
class TuningEvent:
    """Event representing a tuning action."""
    action: str  # ADD_TO_ALWAYS_SKIP, SET_THRESHOLD, etc.
    target: str  # Pattern ID, threshold name, etc.
    old_value: Any
    new_value: Any
    metric_before: Optional[dict] = None
    metric_after: Optional[dict] = None
    was_reverted: bool = False
    repo_name: Optional[str] = None


@dataclass
class BenchmarkEvent:
    """Event representing a benchmark result."""
    repo_name: str
    recall: float
    precision: float
    f1: float
    is_regression: bool = False
    regressed_metrics: list[str] = None
    vulns_found: int = 0
    vulns_missed: int = 0

    def __post_init__(self):
        if self.regressed_metrics is None:
            self.regressed_metrics = []


@dataclass
class DiagnosisEvent:
    """Event representing a pipeline diagnosis."""
    audit_id: str
    step_id: str
    step_name: str
    error: str
    root_causes: list[str]
    suggested_fixes: list[str]
    fix_applied: Optional[str] = None
    fix_succeeded: Optional[bool] = None
    recipe_used: Optional[str] = None


# =============================================================================
# Brain Bridge
# =============================================================================


class BrainBridge:
    """
    Bridge between isolated data stores and HiveMemory brain.

    Provides:
    - Episode creation from store events
    - Semantic recall across all systems
    - Learning from outcomes
    """

    def __init__(self, project_root: Optional[Path] = None):
        """Initialize the brain bridge.

        Args:
            project_root: Project root for HiveMemory. Defaults to cwd.
        """
        self.project_root = project_root or Path.cwd()
        self._memory = None

    @property
    def memory(self):
        """Lazy-load HiveMemory."""
        if self._memory is None:
            get_hive_memory, _, _, _ = _get_hive_imports()
            self._memory = get_hive_memory(self.project_root)
        return self._memory

    # ─────────────────────────────────────────────────────────────
    # Pipeline Events
    # ─────────────────────────────────────────────────────────────

    def record_pipeline_failure(
        self,
        event: PipelineFailureEvent,
        compute_embedding: bool = True,
    ) -> str:
        """Record a pipeline failure as an episode.

        Returns:
            Episode ID
        """
        _, Episode, EpisodeType, DecayPriority = _get_hive_imports()

        # Build summary for semantic search
        summary = f"Pipeline step {event.step_name} ({event.step_id}) failed: {event.error[:100]}"

        # Build detailed content
        content_parts = [
            f"Step: {event.step_name} ({event.step_id})",
            f"Error: {event.error}",
            f"Causes: {', '.join(event.causes)}",
        ]
        if event.fix_applied:
            content_parts.append(f"Fix applied: {event.fix_applied}")
            content_parts.append(f"Fix succeeded: {event.fix_succeeded}")

        content = "\n".join(content_parts)

        # Determine decay priority
        if event.fix_succeeded:
            decay = DecayPriority.HIGH  # Successful fixes are valuable
        elif event.fix_applied:
            decay = DecayPriority.MEDIUM  # Failed fixes still useful
        else:
            decay = DecayPriority.LOW  # Unfixed failures decay faster

        episode = Episode(
            event_type=EpisodeType.USER_FEEDBACK,  # Using existing type
            summary=summary,
            content=content,
            source="brain_bridge:pipeline",
            project_id=event.repo_name or "",
            tags=[
                "pipeline_failure",
                f"step:{event.step_id}",
                f"step_name:{event.step_name}",
            ],
            metadata={
                "brain_event_type": BrainEpisodeType.PIPELINE_FAILURE.value,
                "step_id": event.step_id,
                "step_name": event.step_name,
                "error": event.error,
                "causes": event.causes,
                "fix_applied": event.fix_applied,
                "fix_succeeded": event.fix_succeeded,
                "audit_id": event.audit_id,
            },
            decay_priority=decay,
        )

        return self.memory.store_episode(episode, compute_embedding=compute_embedding)

    def record_pipeline_fix_outcome(
        self,
        step_id: str,
        step_name: str,
        fix_description: str,
        succeeded: bool,
        error_context: str = "",
    ) -> str:
        """Record the outcome of a pipeline fix attempt."""
        _, Episode, EpisodeType, DecayPriority = _get_hive_imports()

        event_type = (
            BrainEpisodeType.PIPELINE_FAILURE_FIXED
            if succeeded
            else BrainEpisodeType.PIPELINE_FAILURE
        )

        summary = (
            f"Fix {'succeeded' if succeeded else 'failed'} for {step_name}: {fix_description[:50]}"
        )

        episode = Episode(
            event_type=EpisodeType.USER_FEEDBACK,
            summary=summary,
            content=f"Step: {step_name} ({step_id})\nFix: {fix_description}\nSucceeded: {succeeded}\nContext: {error_context}",
            source="brain_bridge:pipeline_fix",
            tags=[
                "pipeline_fix",
                f"step:{step_id}",
                "fix_succeeded" if succeeded else "fix_failed",
            ],
            metadata={
                "brain_event_type": event_type.value,
                "step_id": step_id,
                "fix_description": fix_description,
                "succeeded": succeeded,
            },
            decay_priority=DecayPriority.HIGH if succeeded else DecayPriority.MEDIUM,
        )

        return self.memory.store_episode(episode, compute_embedding=True)

    # ─────────────────────────────────────────────────────────────
    # Tuning Events
    # ─────────────────────────────────────────────────────────────

    def record_tuning_action(
        self,
        event: TuningEvent,
        compute_embedding: bool = True,
    ) -> str:
        """Record a tuning action as an episode."""
        _, Episode, EpisodeType, DecayPriority = _get_hive_imports()

        # Calculate improvement if metrics available
        improvement = ""
        if event.metric_before and event.metric_after:
            for metric in ["precision", "recall", "f1"]:
                before = event.metric_before.get(metric, 0)
                after = event.metric_after.get(metric, 0)
                delta = after - before
                if abs(delta) > 0.01:
                    improvement += f"{metric}: {delta:+.1%}, "
            improvement = improvement.rstrip(", ")

        summary = f"Tuning {event.action} on {event.target}: {event.old_value} → {event.new_value}"
        if improvement:
            summary += f" ({improvement})"

        content_parts = [
            f"Action: {event.action}",
            f"Target: {event.target}",
            f"Old value: {event.old_value}",
            f"New value: {event.new_value}",
        ]
        if event.metric_before:
            content_parts.append(f"Metrics before: {json.dumps(event.metric_before)}")
        if event.metric_after:
            content_parts.append(f"Metrics after: {json.dumps(event.metric_after)}")
        if event.was_reverted:
            content_parts.append("Status: REVERTED")

        episode = Episode(
            event_type=EpisodeType.USER_FEEDBACK,
            summary=summary,
            content="\n".join(content_parts),
            source="brain_bridge:tuning",
            project_id=event.repo_name or "",
            tags=[
                "tuning_action",
                f"action:{event.action}",
                f"target:{event.target}",
                "reverted" if event.was_reverted else "applied",
            ],
            metadata={
                "brain_event_type": (
                    BrainEpisodeType.TUNING_ACTION_REVERTED.value
                    if event.was_reverted
                    else BrainEpisodeType.TUNING_ACTION_APPLIED.value
                ),
                "action": event.action,
                "target": event.target,
                "old_value": str(event.old_value),
                "new_value": str(event.new_value),
                "metric_before": event.metric_before,
                "metric_after": event.metric_after,
                "was_reverted": event.was_reverted,
            },
            decay_priority=(
                DecayPriority.EPHEMERAL if event.was_reverted else DecayPriority.HIGH
            ),
        )

        return self.memory.store_episode(episode, compute_embedding=compute_embedding)

    # ─────────────────────────────────────────────────────────────
    # Benchmark Events
    # ─────────────────────────────────────────────────────────────

    def record_benchmark_result(
        self,
        event: BenchmarkEvent,
        compute_embedding: bool = True,
    ) -> str:
        """Record a benchmark result as an episode."""
        _, Episode, EpisodeType, DecayPriority = _get_hive_imports()

        if event.is_regression:
            summary = f"Benchmark REGRESSION on {event.repo_name}: {', '.join(event.regressed_metrics)}"
            event_type = BrainEpisodeType.BENCHMARK_REGRESSION
            decay = DecayPriority.HIGH  # Regressions are important to remember
        else:
            summary = f"Benchmark {event.repo_name}: recall={event.recall:.1%}, precision={event.precision:.1%}"
            event_type = BrainEpisodeType.BENCHMARK_RUN_COMPLETED
            decay = DecayPriority.MEDIUM

        content = f"""Repo: {event.repo_name}
Recall: {event.recall:.1%}
Precision: {event.precision:.1%}
F1: {event.f1:.1%}
Vulns found: {event.vulns_found}
Vulns missed: {event.vulns_missed}
Is regression: {event.is_regression}"""

        episode = Episode(
            event_type=EpisodeType.SCAN_COMPLETED,
            summary=summary,
            content=content,
            source="brain_bridge:benchmark",
            project_id=event.repo_name,
            tags=[
                "benchmark",
                f"repo:{event.repo_name}",
                "regression" if event.is_regression else "normal",
            ],
            metadata={
                "brain_event_type": event_type.value,
                "recall": event.recall,
                "precision": event.precision,
                "f1": event.f1,
                "vulns_found": event.vulns_found,
                "vulns_missed": event.vulns_missed,
                "is_regression": event.is_regression,
                "regressed_metrics": event.regressed_metrics,
            },
            decay_priority=decay,
        )

        return self.memory.store_episode(episode, compute_embedding=compute_embedding)

    # ─────────────────────────────────────────────────────────────
    # Diagnosis Events
    # ─────────────────────────────────────────────────────────────

    def record_diagnosis(
        self,
        event: DiagnosisEvent,
        compute_embedding: bool = True,
    ) -> str:
        """Record a pipeline diagnosis as an episode."""
        _, Episode, EpisodeType, DecayPriority = _get_hive_imports()

        summary = f"Diagnosed {event.step_name}: {event.root_causes[0] if event.root_causes else 'unknown'}"

        content_parts = [
            f"Audit ID: {event.audit_id}",
            f"Step: {event.step_name} ({event.step_id})",
            f"Error: {event.error}",
            f"Root causes: {', '.join(event.root_causes)}",
            f"Suggested fixes: {', '.join(event.suggested_fixes[:3])}",
        ]
        if event.fix_applied:
            content_parts.append(f"Fix applied: {event.fix_applied}")
            content_parts.append(f"Fix succeeded: {event.fix_succeeded}")
        if event.recipe_used:
            content_parts.append(f"Recipe used: {event.recipe_used}")

        # Determine decay based on outcome
        if event.fix_succeeded:
            decay = DecayPriority.HIGH  # Successful diagnoses are golden
        elif event.fix_applied:
            decay = DecayPriority.MEDIUM  # Failed attempts still informative
        else:
            decay = DecayPriority.LOW  # Diagnoses without action decay faster

        episode = Episode(
            event_type=EpisodeType.USER_FEEDBACK,
            summary=summary,
            content="\n".join(content_parts),
            source="brain_bridge:diagnosis",
            tags=[
                "diagnosis",
                f"step:{event.step_id}",
                f"step_name:{event.step_name}",
            ],
            metadata={
                "brain_event_type": BrainEpisodeType.DIAGNOSIS_MADE.value,
                "audit_id": event.audit_id,
                "step_id": event.step_id,
                "step_name": event.step_name,
                "error": event.error,
                "root_causes": event.root_causes,
                "suggested_fixes": event.suggested_fixes,
                "fix_applied": event.fix_applied,
                "fix_succeeded": event.fix_succeeded,
                "recipe_used": event.recipe_used,
            },
            decay_priority=decay,
        )

        return self.memory.store_episode(episode, compute_embedding=compute_embedding)

    # ─────────────────────────────────────────────────────────────
    # Recall Methods
    # ─────────────────────────────────────────────────────────────

    def recall_similar_failures(
        self,
        error_description: str,
        limit: int = 5,
    ) -> list[dict]:
        """Recall similar pipeline failures from brain.

        Returns list of dicts with:
        - summary: Episode summary
        - fix_applied: What fix was used
        - fix_succeeded: Whether it worked
        - similarity: How relevant (0-1)
        """
        episodes = self.memory.recall(
            f"pipeline failure: {error_description}",
            limit=limit,
        )

        results = []
        for ep in episodes:
            if ep.metadata.get("brain_event_type") in (
                BrainEpisodeType.PIPELINE_FAILURE.value,
                BrainEpisodeType.PIPELINE_FAILURE_FIXED.value,
            ):
                results.append({
                    "summary": ep.summary,
                    "step_id": ep.metadata.get("step_id"),
                    "error": ep.metadata.get("error"),
                    "fix_applied": ep.metadata.get("fix_applied"),
                    "fix_succeeded": ep.metadata.get("fix_succeeded"),
                    "causes": ep.metadata.get("causes", []),
                    "relevance": ep.relevance_score,
                })

        return results

    def recall_effective_tuning(
        self,
        target: str,
        limit: int = 5,
    ) -> list[dict]:
        """Recall effective tuning actions for a target.

        Returns actions that were NOT reverted and had positive impact.
        """
        episodes = self.memory.recall(
            f"tuning action for {target}",
            limit=limit * 2,  # Get more, filter later
        )

        results = []
        for ep in episodes:
            if ep.metadata.get("brain_event_type") == BrainEpisodeType.TUNING_ACTION_APPLIED.value:
                if not ep.metadata.get("was_reverted", False):
                    results.append({
                        "summary": ep.summary,
                        "action": ep.metadata.get("action"),
                        "target": ep.metadata.get("target"),
                        "old_value": ep.metadata.get("old_value"),
                        "new_value": ep.metadata.get("new_value"),
                        "metric_before": ep.metadata.get("metric_before"),
                        "metric_after": ep.metadata.get("metric_after"),
                        "relevance": ep.relevance_score,
                    })

        return results[:limit]

    def recall_benchmark_patterns(
        self,
        repo_name: str,
        limit: int = 5,
    ) -> list[dict]:
        """Recall benchmark history patterns for a repo."""
        episodes = self.memory.recall(
            f"benchmark {repo_name}",
            limit=limit,
        )

        results = []
        for ep in episodes:
            if ep.metadata.get("brain_event_type") in (
                BrainEpisodeType.BENCHMARK_RUN_COMPLETED.value,
                BrainEpisodeType.BENCHMARK_REGRESSION.value,
            ):
                results.append({
                    "summary": ep.summary,
                    "recall": ep.metadata.get("recall"),
                    "precision": ep.metadata.get("precision"),
                    "f1": ep.metadata.get("f1"),
                    "is_regression": ep.metadata.get("is_regression"),
                    "timestamp": ep.timestamp,
                    "relevance": ep.relevance_score,
                })

        return results

    def recall_diagnoses(
        self,
        step_id: str,
        limit: int = 5,
    ) -> list[dict]:
        """Recall past diagnoses for a step."""
        episodes = self.memory.recall(
            f"diagnosis step {step_id}",
            limit=limit,
        )

        results = []
        for ep in episodes:
            if ep.metadata.get("brain_event_type") == BrainEpisodeType.DIAGNOSIS_MADE.value:
                results.append({
                    "summary": ep.summary,
                    "error": ep.metadata.get("error"),
                    "root_causes": ep.metadata.get("root_causes", []),
                    "suggested_fixes": ep.metadata.get("suggested_fixes", []),
                    "fix_applied": ep.metadata.get("fix_applied"),
                    "fix_succeeded": ep.metadata.get("fix_succeeded"),
                    "recipe_used": ep.metadata.get("recipe_used"),
                    "relevance": ep.relevance_score,
                })

        return results

    # ─────────────────────────────────────────────────────────────
    # Stats
    # ─────────────────────────────────────────────────────────────

    def get_brain_stats(self) -> dict:
        """Get statistics about brain episodes."""
        # Count episodes by type
        stats = {
            "pipeline_failures": 0,
            "pipeline_fixes_succeeded": 0,
            "pipeline_fixes_failed": 0,
            "tuning_actions": 0,
            "tuning_reverted": 0,
            "benchmark_runs": 0,
            "benchmark_regressions": 0,
            "diagnoses": 0,
        }

        # Note: This is a simplified count - in practice you'd query the L2 store
        # For now, this provides the interface
        return stats


# =============================================================================
# Singleton accessor
# =============================================================================

_brain_bridge_instance: Optional[BrainBridge] = None


def get_brain_bridge(project_root: Optional[Path] = None) -> BrainBridge:
    """Get or create the global BrainBridge instance."""
    global _brain_bridge_instance

    if _brain_bridge_instance is None:
        _brain_bridge_instance = BrainBridge(project_root)

    return _brain_bridge_instance
