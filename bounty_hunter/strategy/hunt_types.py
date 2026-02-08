"""
Hunt Types - Data models for the Hunt Optimization Engine.

These types define the structured data flowing through the hunt strategist:
- ProgramSignal: Bug bounty program data from platforms
- CoverageMatch: How well our patterns match a program's scope
- CompetitionIntel: Multi-tier competition intelligence
- HuntOpportunity: Scored opportunity with Expected Value
- FreshnessSignal: Real-time activity signals from repositories
- HuntMemo: Final strategic recommendation

The tiered data model reflects API reality:
- Tier 1: Always available (public program data)
- Tier 2: Sometimes available (response times, launch dates)
- Tier 3: Derived from our own data (scan history, pattern coverage)
- Tier 4: Reputation signals (trust scores, triage quality)
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Optional


class BountyPlatform(str, Enum):
    """Supported bug bounty platforms."""

    HACKERONE = "hackerone"
    BUGCROWD = "bugcrowd"
    IMMUNEFI = "immunefi"
    INTIGRITI = "intigriti"
    CUSTOM = "custom"


class ProgramCategory(str, Enum):
    """Categories of bounty program scope."""

    WEB = "web"
    API = "api"
    MOBILE_IOS = "mobile_ios"
    MOBILE_ANDROID = "mobile_android"
    SMART_CONTRACT = "smart_contract"
    DEFI = "defi"
    INFRASTRUCTURE = "infrastructure"
    DESKTOP = "desktop"
    IOT = "iot"
    OTHER = "other"


# =============================================================================
# Tier 1: Always Available (Public Program Data)
# =============================================================================

@dataclass
class ProgramSignal:
    """
    Bug bounty program signal from a platform.

    Contains Tier 1 (always available) and Tier 2 (sometimes available)
    data from bug bounty platform APIs.
    """

    # Identity
    program_id: str
    platform: BountyPlatform
    name: str
    url: str

    # Tier 1: Always available
    scope_languages: list[str] = field(default_factory=list)
    scope_categories: list[ProgramCategory] = field(default_factory=list)
    scope_assets: list[str] = field(default_factory=list)  # domains, repos, etc.

    # Payouts
    min_bounty: float = 0.0
    max_bounty: float = 0.0
    avg_bounty: float = 0.0
    total_paid: float = 0.0

    # Program status
    is_active: bool = True
    is_private: bool = False
    requires_signal: Optional[int] = None  # Min reputation to participate

    # Tier 2: Sometimes available
    launch_date: Optional[datetime] = None
    reports_resolved: Optional[int] = None
    response_time_days: Optional[float] = None

    # Repository info (if available)
    github_repos: list[str] = field(default_factory=list)

    # Metadata
    fetched_at: datetime = field(default_factory=datetime.now)

    def to_dict(self) -> dict[str, Any]:
        return {
            "program_id": self.program_id,
            "platform": self.platform.value,
            "name": self.name,
            "url": self.url,
            "scope_languages": self.scope_languages,
            "scope_categories": [c.value for c in self.scope_categories],
            "scope_assets": self.scope_assets,
            "min_bounty": self.min_bounty,
            "max_bounty": self.max_bounty,
            "avg_bounty": self.avg_bounty,
            "total_paid": self.total_paid,
            "is_active": self.is_active,
            "is_private": self.is_private,
            "requires_signal": self.requires_signal,
            "launch_date": self.launch_date.isoformat() if self.launch_date else None,
            "reports_resolved": self.reports_resolved,
            "response_time_days": self.response_time_days,
            "github_repos": self.github_repos,
            "fetched_at": self.fetched_at.isoformat(),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ProgramSignal:
        return cls(
            program_id=data["program_id"],
            platform=BountyPlatform(data["platform"]),
            name=data["name"],
            url=data["url"],
            scope_languages=data.get("scope_languages", []),
            scope_categories=[ProgramCategory(c) for c in data.get("scope_categories", [])],
            scope_assets=data.get("scope_assets", []),
            min_bounty=data.get("min_bounty", 0.0),
            max_bounty=data.get("max_bounty", 0.0),
            avg_bounty=data.get("avg_bounty", 0.0),
            total_paid=data.get("total_paid", 0.0),
            is_active=data.get("is_active", True),
            is_private=data.get("is_private", False),
            requires_signal=data.get("requires_signal"),
            launch_date=datetime.fromisoformat(data["launch_date"]) if data.get("launch_date") else None,
            reports_resolved=data.get("reports_resolved"),
            response_time_days=data.get("response_time_days"),
            github_repos=data.get("github_repos", []),
            fetched_at=datetime.fromisoformat(data["fetched_at"]) if data.get("fetched_at") else datetime.now(),
        )


# =============================================================================
# Tier 3: Derived from Our Own Data
# =============================================================================

@dataclass
class CoverageMatch:
    """
    How well our patterns match a program's scope.

    This is our proprietary intelligence - we know which patterns
    we have and how well they apply to a given program's attack surface.
    """

    program_id: str

    # Overall coverage
    pattern_coverage: float  # 0.0 to 1.0

    # Matched patterns by category
    matched_patterns: list[str] = field(default_factory=list)
    matched_by_language: dict[str, int] = field(default_factory=dict)
    matched_by_category: dict[str, int] = field(default_factory=dict)

    # Gaps - what we can't detect
    gap_languages: list[str] = field(default_factory=list)
    gap_categories: list[str] = field(default_factory=list)

    # Pattern quality for this scope
    avg_pattern_precision: float = 0.0
    reliable_pattern_count: int = 0  # Patterns with precision >= 0.85

    def to_dict(self) -> dict[str, Any]:
        return {
            "program_id": self.program_id,
            "pattern_coverage": self.pattern_coverage,
            "matched_patterns": self.matched_patterns,
            "matched_by_language": self.matched_by_language,
            "matched_by_category": self.matched_by_category,
            "gap_languages": self.gap_languages,
            "gap_categories": self.gap_categories,
            "avg_pattern_precision": self.avg_pattern_precision,
            "reliable_pattern_count": self.reliable_pattern_count,
        }


@dataclass
class OurIntelligence:
    """
    What we know from our own scanning history.

    This is proprietary data that gives us an edge -
    our historical success rate with specific programs.
    """

    program_id: str

    # Scan history
    last_scanned: Optional[datetime] = None
    total_scans: int = 0

    # Finding history
    findings_submitted: int = 0
    findings_accepted: int = 0
    findings_paid: int = 0
    total_earned: float = 0.0

    @property
    def our_success_rate(self) -> float:
        """Historical success rate with this program."""
        if self.findings_submitted == 0:
            return 0.5  # No data, assume neutral
        return self.findings_paid / self.findings_submitted

    @property
    def marginal_value(self) -> float:
        """Is there likely more to find?"""
        if self.last_scanned is None:
            return 1.0  # Never scanned, high potential

        days_since = (datetime.now() - self.last_scanned).days

        # Value recovers over time as code changes
        return min(1.0, days_since / 90)  # Full value after 90 days

    def to_dict(self) -> dict[str, Any]:
        return {
            "program_id": self.program_id,
            "last_scanned": self.last_scanned.isoformat() if self.last_scanned else None,
            "total_scans": self.total_scans,
            "findings_submitted": self.findings_submitted,
            "findings_accepted": self.findings_accepted,
            "findings_paid": self.findings_paid,
            "total_earned": self.total_earned,
            "our_success_rate": self.our_success_rate,
            "marginal_value": self.marginal_value,
        }


# =============================================================================
# Tier 4: Reputation Signals
# =============================================================================

@dataclass
class ReputationIntel:
    """
    Reputation signals about a program's trustworthiness.

    Not all bounties are created equal - some programs have
    reputations for bad triage, slow payments, or bad faith.
    """

    program_id: str

    # Platform trust (derived from community signals)
    platform_trust_score: float = 0.8  # Default to "probably fine"

    # Triage quality
    triage_quality_score: float = 0.8  # Do they honor valid findings?
    avg_dispute_rate: float = 0.0  # How often hunters dispute decisions

    # Payment reliability
    avg_payment_days: Optional[float] = None
    payment_reliability: float = 0.9  # Do they actually pay?

    # Known issues (manual flags)
    known_issues: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "program_id": self.program_id,
            "platform_trust_score": self.platform_trust_score,
            "triage_quality_score": self.triage_quality_score,
            "avg_dispute_rate": self.avg_dispute_rate,
            "avg_payment_days": self.avg_payment_days,
            "payment_reliability": self.payment_reliability,
            "known_issues": self.known_issues,
        }


# =============================================================================
# Competition Intelligence
# =============================================================================

@dataclass
class CompetitionIntel:
    """
    Multi-tier competition intelligence.

    Combines available data into competition assessment.
    Designed for graceful degradation when data is missing.
    """

    program_id: str

    # Tier 1: Always available (derived from public data)
    activity_estimate: float = 0.5  # 0=dead, 1=very active

    # Tier 2: Sometimes available
    hunters_active: Optional[int] = None
    reports_last_90d: Optional[int] = None

    # Derived scores
    activity_score: float = 0.5  # Normalized activity
    freshness_score: float = 0.5  # How fresh is the attack surface

    @property
    def competition_score(self) -> float:
        """Overall competition level (0=low, 1=high)."""
        return self.activity_score

    def to_dict(self) -> dict[str, Any]:
        return {
            "program_id": self.program_id,
            "activity_estimate": self.activity_estimate,
            "hunters_active": self.hunters_active,
            "reports_last_90d": self.reports_last_90d,
            "activity_score": self.activity_score,
            "freshness_score": self.freshness_score,
            "competition_score": self.competition_score,
        }


# =============================================================================
# Commit Info (for Freshness Analysis)
# =============================================================================

@dataclass
class CommitInfo:
    """Information about a Git commit."""

    sha: str
    summary: str
    repo_url: str
    author: str
    timestamp: datetime
    changed_files: list[str] = field(default_factory=list)
    diff_content: Optional[str] = None

    @property
    def age_hours(self) -> float:
        """Hours since this commit."""
        delta = datetime.now() - self.timestamp
        return delta.total_seconds() / 3600

    def to_dict(self) -> dict[str, Any]:
        return {
            "sha": self.sha,
            "summary": self.summary,
            "repo_url": self.repo_url,
            "author": self.author,
            "timestamp": self.timestamp.isoformat(),
            "age_hours": self.age_hours,
            "changed_files": self.changed_files,
        }


# =============================================================================
# Freshness Signal (On-Demand)
# =============================================================================

@dataclass
class FreshnessSignal:
    """
    Fresh activity signal for a bounty program.

    Generated on-demand by checking recent repository commits
    and analyzing them for security-relevant changes.
    """

    program_id: str

    # Activity status
    has_recent_activity: bool = False
    most_recent_commit: Optional[CommitInfo] = None
    commit_age_hours: float = float('inf')

    # Risk analysis
    risk_score: float = 0.0  # 0.0 to 1.0
    pattern_hits: list[str] = field(default_factory=list)  # Which patterns matched

    # Files changed
    security_sensitive_files: list[str] = field(default_factory=list)

    # Resulting boost
    boost_multiplier: float = 1.0  # Applied to Expected Value

    def to_dict(self) -> dict[str, Any]:
        return {
            "program_id": self.program_id,
            "has_recent_activity": self.has_recent_activity,
            "most_recent_commit": self.most_recent_commit.to_dict() if self.most_recent_commit else None,
            "commit_age_hours": self.commit_age_hours,
            "risk_score": self.risk_score,
            "pattern_hits": self.pattern_hits,
            "security_sensitive_files": self.security_sensitive_files,
            "boost_multiplier": self.boost_multiplier,
        }


# =============================================================================
# Hunt Opportunity (Scored)
# =============================================================================

@dataclass
class HuntOpportunity:
    """
    A scored hunting opportunity.

    Combines all signals into a single Expected Value calculation.
    """

    program: ProgramSignal
    coverage: CoverageMatch
    competition: CompetitionIntel
    our_intel: Optional[OurIntelligence] = None
    reputation: Optional[ReputationIntel] = None
    freshness: Optional[FreshnessSignal] = None

    # Calculated scores
    base_expected_value: float = 0.0
    live_expected_value: float = 0.0  # After freshness boost

    # Component probabilities
    p_find: float = 0.0  # Can we find something?
    p_valid: float = 0.0  # Will they accept it?
    p_paid: float = 0.0  # Will they pay?

    # Rationale
    rationale: str = ""
    strengths: list[str] = field(default_factory=list)
    risks: list[str] = field(default_factory=list)

    @property
    def expected_value(self) -> float:
        """Current Expected Value (with freshness if available)."""
        return self.live_expected_value if self.freshness else self.base_expected_value

    def to_dict(self) -> dict[str, Any]:
        return {
            "program_id": self.program.program_id,
            "program_name": self.program.name,
            "platform": self.program.platform.value,
            "expected_value": self.expected_value,
            "base_expected_value": self.base_expected_value,
            "live_expected_value": self.live_expected_value,
            "p_find": self.p_find,
            "p_valid": self.p_valid,
            "p_paid": self.p_paid,
            "pattern_coverage": self.coverage.pattern_coverage,
            "competition_score": self.competition.competition_score,
            "freshness": self.freshness.to_dict() if self.freshness else None,
            "rationale": self.rationale,
            "strengths": self.strengths,
            "risks": self.risks,
        }


# =============================================================================
# Hunt Memo (Final Output)
# =============================================================================

@dataclass
class HuntMemo:
    """
    Strategic recommendation for where to hunt.

    The final output of the HuntStrategist - a ranked list of
    opportunities with strategic analysis.
    """

    generated_at: datetime = field(default_factory=datetime.now)
    analysis_period: str = "7 days"

    # Top opportunities ranked by Expected Value
    opportunities: list[HuntOpportunity] = field(default_factory=list)

    # Strategic position
    our_strengths: list[str] = field(default_factory=list)
    our_gaps: list[str] = field(default_factory=list)

    # Market overview
    total_programs_analyzed: int = 0
    total_potential_value: float = 0.0

    # Actionable recommendation
    primary_recommendation: str = ""
    reasoning: str = ""
    next_steps: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "generated_at": self.generated_at.isoformat(),
            "analysis_period": self.analysis_period,
            "opportunities": [o.to_dict() for o in self.opportunities],
            "our_strengths": self.our_strengths,
            "our_gaps": self.our_gaps,
            "total_programs_analyzed": self.total_programs_analyzed,
            "total_potential_value": self.total_potential_value,
            "primary_recommendation": self.primary_recommendation,
            "reasoning": self.reasoning,
            "next_steps": self.next_steps,
        }

    def format_cli_output(self) -> str:
        """Format memo for CLI display."""
        lines = [
            "",
            "=" * 66,
            "                         HUNT MEMO",
            f"                    Generated: {self.generated_at.strftime('%Y-%m-%d %H:%M')}",
            "=" * 66,
            "",
            "TOP OPPORTUNITIES",
            "-" * 66,
        ]

        for i, opp in enumerate(self.opportunities[:5], 1):
            ev_str = f"${opp.expected_value:,.0f}"
            platform = opp.program.platform.value.upper()

            lines.append(f"{i}. {opp.program.name} ({platform})")
            lines.append(f"   Expected Value: {ev_str}")
            lines.append(f"   Coverage Match: {opp.coverage.pattern_coverage:.0%}")

            comp_level = "LOW" if opp.competition.competition_score < 0.3 else \
                         "MEDIUM" if opp.competition.competition_score < 0.7 else "HIGH"
            lines.append(f"   Competition: {comp_level}")

            if opp.freshness and opp.freshness.has_recent_activity:
                commit_msg = opp.freshness.most_recent_commit.summary if opp.freshness.most_recent_commit else "Recent activity"
                lines.append(f"   FRESH: \"{commit_msg[:50]}\" ({opp.freshness.commit_age_hours:.0f}h ago)")
                if opp.freshness.pattern_hits:
                    lines.append(f"   Pattern Hits: {', '.join(opp.freshness.pattern_hits[:3])}")

            if opp.rationale:
                lines.append(f"   Rationale: {opp.rationale}")

            lines.append("")

        lines.extend([
            "-" * 66,
            "STRATEGIC POSITION",
            "-" * 66,
        ])

        if self.our_strengths:
            lines.append("Strengths:")
            for s in self.our_strengths[:5]:
                lines.append(f"  + {s}")

        if self.our_gaps:
            lines.append("Gaps:")
            for g in self.our_gaps[:5]:
                lines.append(f"  - {g}")

        lines.extend([
            "",
            "-" * 66,
            "RECOMMENDATION",
            "-" * 66,
            self.primary_recommendation,
            "",
            "Next Steps:",
        ])

        for i, step in enumerate(self.next_steps[:5], 1):
            lines.append(f"  {i}. {step}")

        lines.append("=" * 66)

        return "\n".join(lines)
