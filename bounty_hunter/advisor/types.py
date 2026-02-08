"""
Advisor Agent Types

Core types for the In-App Advisor system that provides intelligent,
memory-backed recommendations to users.
"""

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Optional


class RecommendationType(Enum):
    """Type of recommendation the Advisor can make."""

    # Single-action recommendations (quick tasks)
    QUICK_SCAN = "quick_scan"           # Pattern scan only
    DEEP_SCAN = "deep_scan"             # LLM-enhanced scan
    SINGLE_FIX = "single_fix"           # Fix one finding
    CONTEXT_DISCOVERY = "context_discovery"  # Explore only

    # Playbook recommendations (complex tasks)
    PLAYBOOK_GENESIS = "playbook_genesis"           # self-aware-genesis
    PLAYBOOK_LOVABLE = "playbook_lovable"           # lovable-app
    PLAYBOOK_PHASED = "playbook_phased"             # phased-implementation
    PLAYBOOK_SECURITY = "playbook_security"         # security-audit
    PLAYBOOK_DEFI = "playbook_defi"                 # defi-audit
    PLAYBOOK_API = "playbook_api"                   # api-security
    PLAYBOOK_IAC = "playbook_iac"                   # iac-security
    PLAYBOOK_PROGENITOR = "playbook_progenitor"     # pro-genitor-mission
    PLAYBOOK_CUSTOM = "playbook_custom"             # User-specified playbook


class ConfidenceLevel(Enum):
    """Confidence level for recommendations."""

    HIGH = "high"       # Strong signal from multiple sources
    MEDIUM = "medium"   # Good signal but some uncertainty
    LOW = "low"         # Limited data, educated guess
    UNKNOWN = "unknown" # No relevant history


@dataclass
class MemoryInsight:
    """An insight retrieved from persistent memory."""

    source: str                     # kg, l2, feedback, corpus
    insight_type: str               # past_success, past_failure, pattern_precision, etc.
    content: str                    # Human-readable description
    relevance_score: float          # 0-1, how relevant to current query
    metadata: dict[str, Any] = field(default_factory=dict)

    def format_for_display(self) -> str:
        """Format insight for CLI/UI display."""
        icon = {
            "kg": "🗺️",
            "l2": "🧠",
            "feedback": "📊",
            "corpus": "📚"
        }.get(self.source, "💡")

        return f"{icon} [{self.source.upper()}] {self.content}"


@dataclass
class AdvisorOption:
    """A single recommendation option presented to the user."""

    id: str                                     # e.g., "A", "B", "C"
    recommendation_type: RecommendationType
    title: str                                  # Short display title
    description: str                            # What this option does
    rationale: str                              # Why this is recommended
    confidence: ConfidenceLevel

    # Execution details
    playbook_id: Optional[str] = None           # If playbook recommendation
    playbook_inputs: dict[str, Any] = field(default_factory=dict)
    command: Optional[str] = None               # CLI equivalent

    # Supporting evidence
    insights: list[MemoryInsight] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    # Scoring (for ranking)
    score: float = 0.0                          # Combined relevance score
    historical_success_rate: Optional[float] = None  # From L2 memory

    def format_for_cli(self) -> str:
        """Format option for CLI display."""
        confidence_icon = {
            ConfidenceLevel.HIGH: "🟢",
            ConfidenceLevel.MEDIUM: "🟡",
            ConfidenceLevel.LOW: "🟠",
            ConfidenceLevel.UNKNOWN: "⚪"
        }.get(self.confidence, "⚪")

        lines = [
            f"[{self.id}] {self.title} {confidence_icon}",
            f"    {self.description}",
            f"    📝 {self.rationale}"
        ]

        if self.historical_success_rate is not None:
            lines.append(f"    📈 Historical success: {self.historical_success_rate:.0%}")

        if self.warnings:
            for warning in self.warnings:
                lines.append(f"    ⚠️  {warning}")

        if self.command:
            lines.append(f"    💻 CLI: {self.command}")

        return "\n".join(lines)


@dataclass
class AdvisorQuery:
    """A query to the Advisor Agent."""

    intent: str                         # User's natural language request
    project_path: str                   # Target project
    context: dict[str, Any] = field(default_factory=dict)  # Additional context

    # Optional constraints
    prefer_quick: bool = False          # Prefer single actions over playbooks
    prefer_thorough: bool = False       # Prefer comprehensive playbooks
    max_options: int = 4                # Max options to present


@dataclass
class AdvisorResponse:
    """Response from the Advisor Agent."""

    query: AdvisorQuery
    options: list[AdvisorOption]
    recommended_option: Optional[str]   # ID of top recommendation

    # Context gathered
    project_type: Optional[str] = None  # Detected project type
    languages: list[str] = field(default_factory=list)
    insights_gathered: list[MemoryInsight] = field(default_factory=list)

    # Metadata
    advisor_version: str = "1.0.0"
    generated_at: str = field(default_factory=lambda: datetime.utcnow().isoformat())
    query_time_ms: float = 0.0

    def get_recommended(self) -> Optional[AdvisorOption]:
        """Get the recommended option."""
        if not self.recommended_option:
            return None
        for opt in self.options:
            if opt.id == self.recommended_option:
                return opt
        return None

    def format_for_cli(self) -> str:
        """Format full response for CLI display."""
        lines = [
            "=" * 60,
            "🤖 ADVISOR RECOMMENDATIONS",
            "=" * 60,
            "",
            f"Project: {self.query.project_path}",
            f"Intent: {self.query.intent}",
        ]

        if self.project_type:
            lines.append(f"Detected: {self.project_type} ({', '.join(self.languages)})")

        lines.append("")
        lines.append("-" * 60)

        # Show insights summary
        if self.insights_gathered:
            lines.append("📚 What I learned from memory:")
            for insight in self.insights_gathered[:5]:  # Top 5
                lines.append(f"   {insight.format_for_display()}")
            lines.append("")

        lines.append("-" * 60)
        lines.append("🎯 OPTIONS:")
        lines.append("")

        for option in self.options:
            if self.recommended_option == option.id:
                lines.append(f"⭐ RECOMMENDED:")
            lines.append(option.format_for_cli())
            lines.append("")

        lines.append("-" * 60)
        lines.append("Enter option letter (A/B/C/...) or 'other' for custom: ")

        return "\n".join(lines)


@dataclass
class AdvisorOutcome:
    """Outcome of an Advisor-guided execution (for learning loop)."""

    query: AdvisorQuery
    selected_option: AdvisorOption

    # Execution results
    success: bool
    execution_time_seconds: float
    findings_count: int = 0
    fixes_applied: int = 0
    errors: list[str] = field(default_factory=list)

    # User feedback
    user_override: bool = False         # Did user override recommendation?
    override_reason: Optional[str] = None
    user_satisfaction: Optional[int] = None  # 1-5 if provided

    # For learning
    completed_at: str = field(default_factory=lambda: datetime.utcnow().isoformat())

    def to_episode_content(self) -> dict[str, Any]:
        """Convert to content for L2 episodic memory storage."""
        return {
            "intent": self.query.intent,
            "project_path": self.query.project_path,
            "recommendation_type": self.selected_option.recommendation_type.value,
            "playbook_id": self.selected_option.playbook_id,
            "success": self.success,
            "execution_time_seconds": self.execution_time_seconds,
            "findings_count": self.findings_count,
            "fixes_applied": self.fixes_applied,
            "user_override": self.user_override,
            "override_reason": self.override_reason,
            "confidence_was": self.selected_option.confidence.value,
            "errors": self.errors,
        }
