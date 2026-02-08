"""
Attention System — Proactive context for agents.

Part 4 of Durable Brain Architecture. Provides agents with relevant
context BEFORE they start work:
- Similar past experiences
- Known patterns that might apply
- Warnings from past failures
- Predictions of what might go wrong
- Suggested approaches based on success rates

Usage:
    from bounty_hunter.brain.attention import get_brain_context

    # Before starting a task
    context = await get_brain_context(
        "scan solidity project for reentrancy",
        repo="defi-protocol",
        language="solidity",
    )

    print(f"Warnings: {context.warnings}")
    print(f"Suggested: {context.suggested_approach}")
"""

import logging
from dataclasses import dataclass, field
from typing import Any, Optional

from bounty_hunter.memory.memory_tiers import (
    HiveMemory,
    get_hive_memory,
)
from bounty_hunter.brain.semantic_memory import (
    SemanticMemory,
    Pattern,
    get_semantic_memory,
)

logger = logging.getLogger(__name__)


@dataclass
class ContextBundle:
    """Proactive context provided to agents before they start work."""

    similar_experiences: list[dict] = field(default_factory=list)
    """Past similar work with outcomes."""

    known_patterns: list[Pattern] = field(default_factory=list)
    """Relevant patterns that might apply."""

    warnings: list[str] = field(default_factory=list)
    """Things that failed before in similar contexts."""

    predictions: list[str] = field(default_factory=list)
    """What might go wrong based on history."""

    suggested_approach: Optional[str] = None
    """Recommended approach based on success rates."""

    metadata: dict[str, Any] = field(default_factory=dict)
    """Additional context information."""

    @property
    def has_context(self) -> bool:
        """Whether any useful context was found."""
        return bool(
            self.similar_experiences
            or self.known_patterns
            or self.warnings
            or self.predictions
            or self.suggested_approach
        )

    def to_prompt_text(self) -> str:
        """Format context for inclusion in agent prompts."""
        parts = []

        if self.warnings:
            parts.append("**Warnings from past experience:**")
            for w in self.warnings:
                parts.append(f"- {w}")
            parts.append("")

        if self.suggested_approach:
            parts.append(f"**Suggested approach:** {self.suggested_approach}")
            parts.append("")

        if self.known_patterns:
            parts.append("**Known patterns that may apply:**")
            for p in self.known_patterns[:3]:  # Limit to top 3
                parts.append(
                    f"- When '{p.trigger[:50]}...' → {p.resolution[:80]}... "
                    f"({p.success_rate:.0%} success, {p.occurrences} occurrences)"
                )
            parts.append("")

        if self.predictions:
            parts.append("**Potential issues to watch for:**")
            for p in self.predictions[:3]:  # Limit to top 3
                parts.append(f"- {p}")
            parts.append("")

        if self.similar_experiences:
            parts.append("**Similar past experiences:**")
            for exp in self.similar_experiences[:3]:  # Limit to top 3
                outcome = exp.get("outcome", "unknown")
                summary = exp.get("summary", "")[:80]
                parts.append(f"- [{outcome}] {summary}")

        return "\n".join(parts) if parts else "No relevant context found."

    def to_dict(self) -> dict:
        """Convert to dictionary for serialization."""
        return {
            "similar_experiences": self.similar_experiences,
            "known_patterns": [
                {
                    "pattern_id": p.pattern_id,
                    "trigger": p.trigger,
                    "resolution": p.resolution,
                    "success_rate": p.success_rate,
                    "occurrences": p.occurrences,
                }
                for p in self.known_patterns
            ],
            "warnings": self.warnings,
            "predictions": self.predictions,
            "suggested_approach": self.suggested_approach,
            "has_context": self.has_context,
        }


class AttentionSystem:
    """
    Proactively push relevant context to agents.

    Called BEFORE an agent starts work to provide:
    - Similar past experiences
    - Known patterns that might apply
    - Warnings from past failures
    - Predictions of what might go wrong
    """

    def __init__(
        self,
        memory: Optional[HiveMemory] = None,
        semantic: Optional[SemanticMemory] = None,
    ):
        """
        Initialize the attention system.

        Args:
            memory: HiveMemory instance for querying episodes
            semantic: SemanticMemory instance for querying patterns
        """
        self._memory = memory
        self._semantic = semantic

    @property
    def memory(self) -> HiveMemory:
        """Lazy-load HiveMemory."""
        if self._memory is None:
            self._memory = get_hive_memory()
        return self._memory

    @property
    def semantic(self) -> SemanticMemory:
        """Lazy-load SemanticMemory."""
        if self._semantic is None:
            self._semantic = get_semantic_memory()
        return self._semantic

    async def get_context_for_task(
        self,
        task_description: str,
        repo: Optional[str] = None,
        language: Optional[str] = None,
        limit: int = 5,
    ) -> ContextBundle:
        """
        Get relevant context before starting a task.

        Args:
            task_description: What the agent is about to do
            repo: Optional repository context
            language: Optional language context
            limit: Maximum number of items per category

        Returns:
            ContextBundle with proactive information
        """
        # Build context query
        query_parts = [task_description]
        if repo:
            query_parts.append(f"repo:{repo}")
        if language:
            query_parts.append(language)
        query = " ".join(query_parts)

        # Gather context in parallel
        similar_experiences = await self._find_similar_experiences(query, limit)
        patterns = self._find_relevant_patterns(query, limit)
        warnings = await self._find_warnings(query, repo, language, limit)
        predictions = self._predict_issues(similar_experiences, patterns)
        suggested_approach = self._suggest_approach(patterns)

        return ContextBundle(
            similar_experiences=similar_experiences,
            known_patterns=patterns,
            warnings=warnings,
            predictions=predictions,
            suggested_approach=suggested_approach,
            metadata={
                "query": query,
                "repo": repo,
                "language": language,
            },
        )

    async def get_context_for_error(
        self,
        error: str,
        context: Optional[str] = None,
    ) -> ContextBundle:
        """
        Get context for handling an error.

        Specialized method for when an error occurs.

        Args:
            error: The error message
            context: Additional context about the situation

        Returns:
            ContextBundle with recovery suggestions
        """
        # Find patterns matching the error
        pattern = self.semantic.find_pattern(error)
        patterns = [pattern] if pattern else []

        # Build query for similar experiences
        query = f"{error} {context or ''}"

        similar = await self._find_similar_experiences(query, limit=3)
        warnings = await self._find_warnings(query, None, None, limit=3)

        suggested = None
        if pattern and pattern.success_rate > 0.5:
            suggested = (
                f"Previously resolved with: {pattern.resolution} "
                f"({pattern.success_rate:.0%} success rate)"
            )

        return ContextBundle(
            similar_experiences=similar,
            known_patterns=patterns,
            warnings=warnings,
            predictions=[],
            suggested_approach=suggested,
            metadata={"error": error, "context": context},
        )

    async def _find_similar_experiences(
        self,
        query: str,
        limit: int,
    ) -> list[dict]:
        """Find similar past experiences from episodic memory."""
        try:
            # Use L2 recall with the query
            episodes = self.memory.l2.recall(query, limit=limit)

            return [
                {
                    "episode_id": ep.episode_id,
                    "summary": ep.summary,
                    "outcome": (
                        "success" if ep.metadata.get("success") else
                        "failure" if ep.metadata.get("success") is False else
                        "unknown"
                    ),
                    "relevance": ep.relevance_score,
                    "tags": ep.tags[:5],  # Limit tags
                }
                for ep in episodes
            ]
        except Exception as e:
            logger.warning("Failed to find similar experiences: %s", e)
            return []

    def _find_relevant_patterns(self, query: str, limit: int) -> list[Pattern]:
        """Find relevant patterns from semantic memory."""
        try:
            return self.semantic.find_patterns_for_context(
                query,
                limit=limit,
                min_success_rate=0.0,  # Include all for context
            )
        except Exception as e:
            logger.warning("Failed to find patterns: %s", e)
            return []

    async def _find_warnings(
        self,
        query: str,
        repo: Optional[str],
        language: Optional[str],
        limit: int,
    ) -> list[str]:
        """Find warnings from past failures."""
        warnings = []

        try:
            # Search for past failures
            failure_query = f"{query} failure error"
            failures = self.memory.l2.recall(failure_query, limit=limit)

            for ep in failures:
                # Only include actual failures
                if ep.metadata.get("success") is False or "failure" in ep.tags:
                    warning = f"Previously failed: {ep.summary[:100]}"
                    if warning not in warnings:
                        warnings.append(warning)

            # Add warnings from patterns with low success rate
            patterns = self.semantic.find_patterns_for_context(query, limit=3)
            for pattern in patterns:
                if pattern.success_rate < 0.5:
                    warning = (
                        f"Often fails ({pattern.success_rate:.0%}): "
                        f"{pattern.trigger[:50]}"
                    )
                    if warning not in warnings:
                        warnings.append(warning)

        except Exception as e:
            logger.warning("Failed to find warnings: %s", e)

        return warnings[:limit]

    def _predict_issues(
        self,
        similar_experiences: list[dict],
        patterns: list[Pattern],
    ) -> list[str]:
        """Predict what might go wrong based on history."""
        predictions = []

        # From similar experiences
        for exp in similar_experiences:
            if exp["outcome"] == "failure":
                # Extract error if available
                tags = exp.get("tags", [])
                error_tags = [t for t in tags if t.startswith("error:")]
                if error_tags:
                    predictions.append(f"May encounter: {error_tags[0][6:]}")
                else:
                    predictions.append(f"Similar task failed before: {exp['summary'][:50]}")

        # From patterns with low success rate
        for pattern in patterns:
            if pattern.success_rate < 0.5:
                predictions.append(
                    f"Pattern '{pattern.trigger[:30]}' has only "
                    f"{pattern.success_rate:.0%} success rate"
                )

        # Deduplicate and limit
        seen = set()
        unique_predictions = []
        for p in predictions:
            if p not in seen:
                seen.add(p)
                unique_predictions.append(p)

        return unique_predictions[:5]

    def _suggest_approach(self, patterns: list[Pattern]) -> Optional[str]:
        """Suggest an approach based on successful patterns."""
        if not patterns:
            return None

        # Find best pattern (highest success rate × occurrences)
        best = max(
            patterns,
            key=lambda p: p.success_rate * min(p.occurrences, 10),  # Cap at 10
            default=None,
        )

        if best and best.success_rate > 0.6:  # Only suggest if reasonably successful
            return (
                f"Recommended: {best.resolution[:100]} "
                f"(worked {best.success_rate:.0%} of the time, "
                f"{best.occurrences} occurrences)"
            )

        return None

    def get_stats(self) -> dict:
        """Get attention system statistics."""
        semantic_stats = self.semantic.get_stats()
        memory_stats = self.memory.l2.get_episode_count() if hasattr(self.memory.l2, 'get_episode_count') else 0

        return {
            "patterns_available": semantic_stats["pattern_count"],
            "facts_available": semantic_stats["fact_count"],
            "avg_pattern_success_rate": semantic_stats["avg_success_rate"],
            "episodes_available": memory_stats,
        }


# =============================================================================
# Singleton and convenience functions
# =============================================================================

_attention: Optional[AttentionSystem] = None


def get_attention_system() -> AttentionSystem:
    """Get the global attention system instance."""
    global _attention
    if _attention is None:
        _attention = AttentionSystem()
    return _attention


async def get_brain_context(
    task: str,
    repo: Optional[str] = None,
    language: Optional[str] = None,
) -> ContextBundle:
    """
    Convenience function to get brain context for a task.

    Args:
        task: Description of the task
        repo: Optional repository name
        language: Optional programming language

    Returns:
        ContextBundle with proactive context
    """
    attention = get_attention_system()
    return await attention.get_context_for_task(task, repo, language)


async def get_context_for_error(
    error: str,
    context: Optional[str] = None,
) -> ContextBundle:
    """
    Convenience function to get context for an error.

    Args:
        error: The error message
        context: Additional context

    Returns:
        ContextBundle with recovery suggestions
    """
    attention = get_attention_system()
    return await attention.get_context_for_error(error, context)
