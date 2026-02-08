"""
Advisor Agent

The In-App Advisor with persistent memory that guides users through
intelligent, context-aware recommendations.

This is the "brain" of agent-builder - it queries multiple memory sources,
synthesizes insights, and presents options to the user.
"""

import time
from pathlib import Path
from typing import Any, Optional

from .types import (
    AdvisorOption,
    AdvisorOutcome,
    AdvisorQuery,
    AdvisorResponse,
    ConfidenceLevel,
    MemoryInsight,
    RecommendationType,
)


class AdvisorAgent:
    """
    In-App Advisor Agent with persistent memory.

    Queries three sources:
    1. Knowledge Graph - Project structure, file relationships, hotspots
    2. L2 Episodic Memory - Past experiences, outcomes, patterns
    3. Feedback Tracker - Pattern precision scores

    Presents options to user and routes decisions to execution.
    """

    def __init__(
        self,
        project_path: Optional[Path] = None,
        enable_kg: bool = True,
        enable_l2: bool = True,
        enable_feedback: bool = True,
    ):
        self.project_path = project_path or Path.cwd()
        self.enable_kg = enable_kg
        self.enable_l2 = enable_l2
        self.enable_feedback = enable_feedback

        # Lazy-loaded components
        self._kg = None
        self._hive_memory = None
        self._feedback_tracker = None
        self._project_detector = None

    # -------------------------------------------------------------------------
    # Lazy Initialization
    # -------------------------------------------------------------------------

    def _init_knowledge_graph(self):
        """Lazy-load Knowledge Graph."""
        if self._kg is None and self.enable_kg:
            try:
                from agent_builder.knowledge import ProjectKnowledgeGraph

                self._kg = ProjectKnowledgeGraph(self.project_path)
            except ImportError:
                self._kg = None

    def _init_hive_memory(self):
        """Lazy-load L2 Episodic Memory."""
        if self._hive_memory is None and self.enable_l2:
            try:
                from bounty_hunter.memory.memory_tiers import get_hive_memory

                self._hive_memory = get_hive_memory(self.project_path)
            except ImportError:
                self._hive_memory = None

    def _init_feedback_tracker(self):
        """Lazy-load Feedback Tracker."""
        if self._feedback_tracker is None and self.enable_feedback:
            try:
                from bounty_hunter.feedback.implicit_tracker import ImplicitFeedbackTracker

                self._feedback_tracker = ImplicitFeedbackTracker(self.project_path)
            except ImportError:
                self._feedback_tracker = None

    def _init_project_detector(self):
        """Lazy-load Project Detector."""
        if self._project_detector is None:
            try:
                from agent_builder.hive.project_detector import ProjectDetector

                self._project_detector = ProjectDetector(self.project_path)
            except (ImportError, TypeError):
                self._project_detector = None

    # -------------------------------------------------------------------------
    # Memory Queries
    # -------------------------------------------------------------------------

    def _query_knowledge_graph(self, intent: str) -> list[MemoryInsight]:
        """Query Knowledge Graph for project context."""
        self._init_knowledge_graph()
        if not self._kg:
            return []

        insights = []

        try:
            # Get project hotspots (high-risk files)
            from agent_builder.knowledge.graph_query import get_hotspots

            hotspots = get_hotspots(self._kg, limit=5)
            if hotspots:
                hotspot_files = [h.get("file_path", "unknown") for h in hotspots[:3]]
                insights.append(MemoryInsight(
                    source="kg",
                    insight_type="hotspots",
                    content=f"High-risk files: {', '.join(hotspot_files)}",
                    relevance_score=0.8,
                    metadata={"hotspots": hotspots}
                ))

            # Get file context if specific file mentioned
            # TODO: Extract file mentions from intent

        except Exception:
            pass  # Graceful degradation

        return insights

    def _query_episodic_memory(self, intent: str) -> list[MemoryInsight]:
        """Query L2 Episodic Memory for past experiences."""
        self._init_hive_memory()
        if not self._hive_memory:
            return []

        insights = []

        try:
            # Search for similar past intents
            from bounty_hunter.memory.memory_tiers import EpisodeType

            # Query for past advisor outcomes
            past_episodes = self._hive_memory.recall(
                query=intent,
                episode_types=[
                    EpisodeType.GENESIS_PLAN_CREATED,
                    EpisodeType.GENESIS_IMPLEMENTED,
                    EpisodeType.CONTEXT_DISCOVERED,
                    EpisodeType.FINDING_FIXED,
                ],
                limit=5
            )

            for episode in past_episodes:
                content = episode.content if hasattr(episode, 'content') else {}
                episode_type = episode.episode_type if hasattr(episode, 'episode_type') else "unknown"

                # Extract relevant info
                if isinstance(content, dict):
                    success = content.get("success", content.get("outcome") == "success")
                    playbook = content.get("playbook_id", content.get("workflow"))

                    if success:
                        insights.append(MemoryInsight(
                            source="l2",
                            insight_type="past_success",
                            content=f"Similar task succeeded with {playbook or 'this approach'}",
                            relevance_score=episode.relevance if hasattr(episode, 'relevance') else 0.7,
                            metadata={"episode": content, "type": str(episode_type)}
                        ))
                    else:
                        insights.append(MemoryInsight(
                            source="l2",
                            insight_type="past_failure",
                            content=f"Similar task had issues: {content.get('errors', ['unknown'])}",
                            relevance_score=episode.relevance if hasattr(episode, 'relevance') else 0.6,
                            metadata={"episode": content, "type": str(episode_type)}
                        ))

        except Exception:
            pass  # Graceful degradation

        return insights

    def _query_feedback_tracker(self) -> list[MemoryInsight]:
        """Query Feedback Tracker for pattern precision."""
        self._init_feedback_tracker()
        if not self._feedback_tracker:
            return []

        insights = []

        try:
            # Get noisy patterns (low precision)
            noisy_patterns = self._feedback_tracker.get_noisy_patterns(threshold=0.5)
            if noisy_patterns:
                pattern_ids = [p.pattern_id for p in noisy_patterns[:3]]
                insights.append(MemoryInsight(
                    source="feedback",
                    insight_type="noisy_patterns",
                    content=f"Low-precision patterns to watch: {', '.join(pattern_ids)}",
                    relevance_score=0.6,
                    metadata={"patterns": [p.__dict__ for p in noisy_patterns]}
                ))

            # Get overall precision stats
            stats = self._feedback_tracker.get_overall_stats()
            if stats and stats.get("total_findings", 0) > 10:
                precision = stats.get("overall_precision", 0)
                insights.append(MemoryInsight(
                    source="feedback",
                    insight_type="overall_precision",
                    content=f"Scanner precision in this codebase: {precision:.0%}",
                    relevance_score=0.5,
                    metadata=stats
                ))

        except Exception:
            pass  # Graceful degradation

        return insights

    # -------------------------------------------------------------------------
    # Project Analysis
    # -------------------------------------------------------------------------

    def _detect_project(self) -> tuple[Optional[str], list[str]]:
        """Detect project type and languages."""
        self._init_project_detector()

        project_type = None
        languages = []

        if self._project_detector:
            try:
                result = self._project_detector.detect(self.project_path)
                project_type = result.project_type if hasattr(result, 'project_type') else None
                languages = result.languages if hasattr(result, 'languages') else []
            except Exception:
                pass

        # Fallback: check for common files
        if not languages:
            if (self.project_path / "package.json").exists():
                languages.append("javascript")
            if (self.project_path / "pyproject.toml").exists() or (self.project_path / "requirements.txt").exists():
                languages.append("python")
            if (self.project_path / "Cargo.toml").exists():
                languages.append("rust")
            if (self.project_path / "foundry.toml").exists() or list(self.project_path.glob("**/*.sol")):
                languages.append("solidity")
            if list(self.project_path.glob("**/*.mo")):
                languages.append("motoko")

        return project_type, languages

    # -------------------------------------------------------------------------
    # Recommendation Generation
    # -------------------------------------------------------------------------

    def _classify_intent(self, intent: str) -> tuple[str, bool]:
        """
        Classify user intent into category and complexity.

        Returns:
            (category, is_complex)
        """
        intent_lower = intent.lower()

        # Security-focused intents
        if any(word in intent_lower for word in ["audit", "security", "scan", "vulnerab", "finding"]):
            is_complex = any(word in intent_lower for word in ["full", "deep", "comprehensive", "all"])
            return "security", is_complex

        # Build/create intents
        if any(word in intent_lower for word in ["build", "create", "add", "implement", "feature"]):
            is_complex = any(word in intent_lower for word in [
                "system", "module", "auth", "api", "database", "refactor",
                "migration", "oauth", "payment", "integration"
            ])
            return "build", is_complex

        # Fix intents
        if any(word in intent_lower for word in ["fix", "repair", "patch", "resolve"]):
            is_complex = "all" in intent_lower or "batch" in intent_lower
            return "fix", is_complex

        # UI/UX intents
        if any(word in intent_lower for word in ["ui", "ux", "dashboard", "interface", "lovable", "beautiful"]):
            return "ux", True  # UI work is usually complex

        # Maintenance intents
        if any(word in intent_lower for word in ["maintain", "update", "upgrade", "dependency", "deps"]):
            return "maintenance", False

        # Default: unknown, assume medium complexity
        return "unknown", False

    def _generate_options(
        self,
        intent: str,
        insights: list[MemoryInsight],
        project_type: Optional[str],
        languages: list[str],
        prefer_quick: bool,
        prefer_thorough: bool,
    ) -> list[AdvisorOption]:
        """Generate recommendation options based on intent and context."""
        options = []
        category, is_complex = self._classify_intent(intent)

        # Calculate base confidence from insights
        has_history = any(i.source == "l2" for i in insights)
        has_kg = any(i.source == "kg" for i in insights)
        base_confidence = ConfidenceLevel.HIGH if (has_history and has_kg) else \
                         ConfidenceLevel.MEDIUM if (has_history or has_kg) else \
                         ConfidenceLevel.LOW

        # Generate options based on category
        if category == "security":
            if prefer_quick or not is_complex:
                options.append(AdvisorOption(
                    id="A",
                    recommendation_type=RecommendationType.QUICK_SCAN,
                    title="Quick Pattern Scan",
                    description="Fast scan using pattern matching only (no LLM)",
                    rationale="Good for quick checks and CI pipelines",
                    confidence=base_confidence,
                    command=f"agent-builder audit {self.project_path} --mode patterns",
                    score=0.7 if prefer_quick else 0.5,
                ))

            options.append(AdvisorOption(
                id="B" if options else "A",
                recommendation_type=RecommendationType.DEEP_SCAN,
                title="Deep Security Scan",
                description="Comprehensive scan with LLM analysis",
                rationale="Catches subtle vulnerabilities patterns miss",
                confidence=base_confidence,
                command=f"agent-builder audit {self.project_path} --mode llm_deep",
                score=0.8 if not prefer_quick else 0.6,
            ))

            if is_complex or prefer_thorough:
                options.append(AdvisorOption(
                    id="C",
                    recommendation_type=RecommendationType.PLAYBOOK_SECURITY,
                    title="Full Security Audit Playbook",
                    description="Complete audit with fix generation and verification",
                    rationale="End-to-end security workflow with approval gates",
                    confidence=base_confidence,
                    playbook_id="security-audit",
                    playbook_inputs={"target": str(self.project_path)},
                    command=f"agent-builder playbook run security-audit --input target={self.project_path}",
                    score=0.9 if prefer_thorough else 0.7,
                ))

            # Add domain-specific if detected
            if "solidity" in languages:
                options.append(AdvisorOption(
                    id=chr(ord("A") + len(options)),
                    recommendation_type=RecommendationType.PLAYBOOK_DEFI,
                    title="DeFi Security Audit",
                    description="Specialized audit for DeFi protocols",
                    rationale="Solidity detected - includes reentrancy, flash loan, MEV checks",
                    confidence=ConfidenceLevel.HIGH if "solidity" in languages else ConfidenceLevel.MEDIUM,
                    playbook_id="defi-audit",
                    playbook_inputs={"target": str(self.project_path)},
                    score=0.85 if "solidity" in languages else 0.5,
                ))

        elif category == "build":
            if not is_complex and prefer_quick:
                options.append(AdvisorOption(
                    id="A",
                    recommendation_type=RecommendationType.PLAYBOOK_GENESIS,
                    title="Quick Genesis",
                    description="Fast feature implementation with Self-Aware Genesis",
                    rationale="Good for simple, well-defined features",
                    confidence=base_confidence,
                    playbook_id="self-aware-genesis",
                    playbook_inputs={"goal": intent, "project_path": str(self.project_path)},
                    score=0.7,
                ))

            options.append(AdvisorOption(
                id="B" if options else "A",
                recommendation_type=RecommendationType.PLAYBOOK_GENESIS,
                title="Self-Aware Genesis",
                description="Autonomous feature building with context discovery",
                rationale="Discovers patterns and references before implementing",
                confidence=base_confidence,
                playbook_id="self-aware-genesis",
                playbook_inputs={"goal": intent, "project_path": str(self.project_path)},
                score=0.8,
            ))

            if is_complex or prefer_thorough:
                options.append(AdvisorOption(
                    id="C",
                    recommendation_type=RecommendationType.PLAYBOOK_PHASED,
                    title="Phased Implementation (PMO)",
                    description="Multi-phase implementation with quality gates",
                    rationale="Best for complex features requiring decomposition",
                    confidence=base_confidence,
                    playbook_id="phased-implementation",
                    playbook_inputs={"epic": intent, "project_path": str(self.project_path)},
                    score=0.9 if is_complex else 0.6,
                ))

        elif category == "ux":
            options.append(AdvisorOption(
                id="A",
                recommendation_type=RecommendationType.PLAYBOOK_LOVABLE,
                title="Lovable App Builder",
                description="Creates delightful UI with Product Designer mode",
                rationale="Includes user flows, design system, and UX review",
                confidence=base_confidence,
                playbook_id="lovable-app",
                playbook_inputs={"feature_request": intent, "project_path": str(self.project_path)},
                score=0.9,
            ))

        elif category == "fix":
            options.append(AdvisorOption(
                id="A",
                recommendation_type=RecommendationType.SINGLE_FIX,
                title="Quick Fix",
                description="Apply fixes to specific findings",
                rationale="Fast remediation for known issues",
                confidence=base_confidence,
                command=f"agent-builder heal {self.project_path}",
                score=0.7,
            ))

        elif category == "maintenance":
            options.append(AdvisorOption(
                id="A",
                recommendation_type=RecommendationType.PLAYBOOK_PROGENITOR,
                title="Pro-Genitor Self-Maintenance",
                description="Ecosystem scan, security audit, and PR creation",
                rationale="Automated maintenance workflow",
                confidence=base_confidence,
                playbook_id="pro-genitor-mission",
                playbook_inputs={"target_path": str(self.project_path)},
                score=0.8,
            ))

        # Fallback: always offer context discovery
        if not options or len(options) < 2:
            options.append(AdvisorOption(
                id=chr(ord("A") + len(options)),
                recommendation_type=RecommendationType.CONTEXT_DISCOVERY,
                title="Explore First",
                description="Discover project context before deciding",
                rationale="When unsure, let the system learn about your codebase",
                confidence=ConfidenceLevel.MEDIUM,
                command=f"agent-builder playbook run self-aware-genesis --input goal='Explore {intent}'",
                score=0.5,
            ))

        # Sort by score and assign proper IDs
        options.sort(key=lambda x: x.score, reverse=True)
        for i, opt in enumerate(options):
            opt.id = chr(ord("A") + i)

        # Attach relevant insights to options
        for opt in options:
            opt.insights = [i for i in insights if i.relevance_score > 0.5][:3]

        return options[:4]  # Max 4 options

    # -------------------------------------------------------------------------
    # Main Entry Point
    # -------------------------------------------------------------------------

    def advise(self, query: AdvisorQuery) -> AdvisorResponse:
        """
        Main entry point: analyze query and return recommendations.

        Args:
            query: The user's query with intent and constraints

        Returns:
            AdvisorResponse with ranked options
        """
        start_time = time.time()

        # Update project path from query
        self.project_path = Path(query.project_path)

        # Gather insights from all sources
        insights = []
        insights.extend(self._query_knowledge_graph(query.intent))
        insights.extend(self._query_episodic_memory(query.intent))
        insights.extend(self._query_feedback_tracker())

        # Detect project
        project_type, languages = self._detect_project()

        # Generate options
        options = self._generate_options(
            intent=query.intent,
            insights=insights,
            project_type=project_type,
            languages=languages,
            prefer_quick=query.prefer_quick,
            prefer_thorough=query.prefer_thorough,
        )

        # Build response
        response = AdvisorResponse(
            query=query,
            options=options,
            recommended_option=options[0].id if options else None,
            project_type=project_type,
            languages=languages,
            insights_gathered=sorted(insights, key=lambda x: x.relevance_score, reverse=True),
            query_time_ms=(time.time() - start_time) * 1000,
        )

        return response

    def record_outcome(self, outcome: AdvisorOutcome) -> None:
        """
        Record the outcome of an Advisor-guided execution to L2 memory.

        This is the learning loop - outcomes inform future recommendations.
        """
        self._init_hive_memory()
        if not self._hive_memory:
            return

        try:
            from bounty_hunter.memory.memory_tiers import EpisodeType

            # Determine episode type based on outcome
            if outcome.user_override:
                episode_type = EpisodeType.USER_FEEDBACK
            elif outcome.success:
                episode_type = EpisodeType.GENESIS_IMPLEMENTED
            else:
                episode_type = EpisodeType.CONTEXT_DISCOVERED  # Record failures too

            self._hive_memory.store(
                episode_type=episode_type,
                content=outcome.to_episode_content(),
                tags=["advisor", outcome.selected_option.recommendation_type.value],
            )

        except Exception:
            pass  # Don't fail on memory write errors


# -----------------------------------------------------------------------------
# Convenience Functions
# -----------------------------------------------------------------------------

_advisor_instance: Optional[AdvisorAgent] = None


def get_advisor(project_path: Optional[Path] = None) -> AdvisorAgent:
    """Get or create the global Advisor instance."""
    global _advisor_instance
    if _advisor_instance is None or (project_path and _advisor_instance.project_path != project_path):
        _advisor_instance = AdvisorAgent(project_path)
    return _advisor_instance


def quick_advise(intent: str, project_path: Optional[str] = None) -> AdvisorResponse:
    """Quick helper to get advice for an intent."""
    advisor = get_advisor(Path(project_path) if project_path else None)
    query = AdvisorQuery(
        intent=intent,
        project_path=str(advisor.project_path),
    )
    return advisor.advise(query)
