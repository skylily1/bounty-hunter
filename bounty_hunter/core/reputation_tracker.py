#!/usr/bin/env python3
"""
Reputation Tracker - Bug Bounty Reputation Management

Tracks and monitors reputation metrics across bug bounty platforms.
Monitors HackerOne Signal score, Bugcrowd ranking, and submission statistics
to optimize for private program invites.

Features:
    - Signal Score Tracking: Monitor HackerOne reputation metrics
    - Submission Analytics: Track acceptance rates, bounty earnings
    - Milestone Tracking: Track progress toward private invites
    - Recommendation Engine: Suggest optimal targets for reputation building

Usage:
    from bounty_hunter.core.reputation_tracker import ReputationTracker

    tracker = ReputationTracker(project_root=Path("."))

    # Get current reputation
    rep = tracker.get_reputation()

    # Get program recommendations
    recs = tracker.get_recommendations()
"""

import json
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from enum import Enum
from pathlib import Path
from typing import Optional, Any


class Platform(Enum):
    """Bug bounty platforms."""
    HACKERONE = "hackerone"
    BUGCROWD = "bugcrowd"
    IMMUNEFI = "immunefi"


class SubmissionStatus(Enum):
    """Submission status values."""
    PENDING = "pending"
    TRIAGED = "triaged"
    ACCEPTED = "accepted"
    RESOLVED = "resolved"
    DUPLICATE = "duplicate"
    INFORMATIVE = "informative"
    NOT_APPLICABLE = "not_applicable"
    SPAM = "spam"


class ReputationTier(Enum):
    """Reputation tiers for program access."""
    NEWCOMER = (0, 0, "Newcomer")
    BRONZE = (1, 10, "Bronze")
    SILVER = (2, 50, "Silver")
    GOLD = (3, 100, "Gold")
    PLATINUM = (4, 200, "Platinum")
    ELITE = (5, 500, "Elite")

    def __init__(self, level: int, min_signal: int, display: str):
        self.level = level
        self.min_signal = min_signal
        self.display = display

    @classmethod
    def from_signal(cls, signal: int) -> "ReputationTier":
        """Get tier from signal score."""
        for tier in reversed(cls):
            if signal >= tier.min_signal:
                return tier
        return cls.NEWCOMER


@dataclass
class Submission:
    """Represents a bug bounty submission."""
    submission_id: str
    platform: Platform
    program_name: str
    title: str
    severity: str
    status: SubmissionStatus
    submitted_at: str
    resolved_at: Optional[str]
    bounty_amount: float
    signal_change: int  # Points gained/lost
    impact_change: int  # Impact points gained/lost
    vrt_category: str
    notes: str = ""

    @property
    def is_successful(self) -> bool:
        """Check if submission was successful (accepted/resolved)."""
        return self.status in (SubmissionStatus.ACCEPTED, SubmissionStatus.RESOLVED, SubmissionStatus.TRIAGED)

    @property
    def is_negative(self) -> bool:
        """Check if submission had negative reputation impact."""
        return self.status in (SubmissionStatus.NOT_APPLICABLE, SubmissionStatus.SPAM)

    def to_dict(self) -> dict:
        return {
            "submission_id": self.submission_id,
            "platform": self.platform.value,
            "program_name": self.program_name,
            "title": self.title,
            "severity": self.severity,
            "status": self.status.value,
            "submitted_at": self.submitted_at,
            "resolved_at": self.resolved_at,
            "bounty_amount": self.bounty_amount,
            "signal_change": self.signal_change,
            "impact_change": self.impact_change,
            "is_successful": self.is_successful,
        }


@dataclass
class PlatformReputation:
    """Reputation metrics for a single platform."""
    platform: Platform
    signal_score: int  # HackerOne Signal
    impact_score: int  # HackerOne Impact
    rank: Optional[int]  # Global ranking
    percentile: float  # Top X%
    total_submissions: int
    accepted_submissions: int
    duplicate_submissions: int
    informative_submissions: int
    na_submissions: int  # Not Applicable
    total_bounties: float
    average_bounty: float
    programs_participated: int
    private_invites: int
    joined_at: str
    last_updated: str

    @property
    def acceptance_rate(self) -> float:
        """Calculate submission acceptance rate."""
        if self.total_submissions == 0:
            return 0.0
        return (self.accepted_submissions / self.total_submissions) * 100

    @property
    def tier(self) -> ReputationTier:
        """Get current reputation tier."""
        return ReputationTier.from_signal(self.signal_score)

    @property
    def next_tier(self) -> Optional[ReputationTier]:
        """Get next tier to achieve."""
        current = self.tier
        for tier in ReputationTier:
            if tier.level > current.level:
                return tier
        return None

    @property
    def signal_to_next_tier(self) -> int:
        """Calculate signal needed for next tier."""
        next_t = self.next_tier
        if next_t is None:
            return 0
        return max(0, next_t.min_signal - self.signal_score)

    def to_dict(self) -> dict:
        return {
            "platform": self.platform.value,
            "signal_score": self.signal_score,
            "impact_score": self.impact_score,
            "rank": self.rank,
            "percentile": self.percentile,
            "tier": self.tier.display,
            "acceptance_rate": round(self.acceptance_rate, 1),
            "total_submissions": self.total_submissions,
            "accepted_submissions": self.accepted_submissions,
            "duplicate_submissions": self.duplicate_submissions,
            "total_bounties": self.total_bounties,
            "average_bounty": self.average_bounty,
            "programs_participated": self.programs_participated,
            "private_invites": self.private_invites,
            "signal_to_next_tier": self.signal_to_next_tier,
            "next_tier": self.next_tier.display if self.next_tier else None,
            "last_updated": self.last_updated,
        }


@dataclass
class Milestone:
    """Reputation milestone to achieve."""
    name: str
    description: str
    target_value: int
    current_value: int
    metric: str  # "signal", "submissions", "bounties", etc.
    achieved: bool = False
    achieved_at: Optional[str] = None

    @property
    def progress_percent(self) -> float:
        """Calculate progress percentage."""
        if self.target_value == 0:
            return 100.0
        return min(100.0, (self.current_value / self.target_value) * 100)

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "description": self.description,
            "target_value": self.target_value,
            "current_value": self.current_value,
            "progress_percent": round(self.progress_percent, 1),
            "achieved": self.achieved,
            "achieved_at": self.achieved_at,
        }


@dataclass
class ProgramRecommendation:
    """Recommendation for a bug bounty program."""
    program_name: str
    program_handle: str
    platform: Platform
    reason: str
    priority: int  # 1-5, higher = more recommended
    expected_signal_gain: int
    estimated_difficulty: str  # "easy", "medium", "hard"
    tech_match: list[str]
    notes: str = ""

    def to_dict(self) -> dict:
        return {
            "program_name": self.program_name,
            "program_handle": self.program_handle,
            "platform": self.platform.value,
            "reason": self.reason,
            "priority": self.priority,
            "expected_signal_gain": self.expected_signal_gain,
            "estimated_difficulty": self.estimated_difficulty,
            "tech_match": self.tech_match,
        }


class ReputationTracker:
    """
    Reputation Tracker - Bug Bounty Career Management.

    Tracks reputation metrics across platforms, monitors progress toward
    milestones, and provides recommendations for optimal reputation building.
    """

    # Default milestones for HackerOne
    DEFAULT_MILESTONES = [
        ("First Blood", "Submit your first accepted vulnerability", 1, "accepted_submissions"),
        ("Signal 10", "Reach Signal score of 10 (Bronze tier)", 10, "signal"),
        ("Signal 50", "Reach Signal score of 50 (Silver tier)", 50, "signal"),
        ("Signal 100", "Reach Signal score of 100 (Gold tier)", 100, "signal"),
        ("10 Submissions", "Submit 10 vulnerability reports", 10, "total_submissions"),
        ("50 Submissions", "Submit 50 vulnerability reports", 50, "total_submissions"),
        ("First Bounty", "Earn your first bounty payment", 1, "bounty_count"),
        ("$1,000 Club", "Earn $1,000 in total bounties", 1000, "total_bounties"),
        ("$10,000 Club", "Earn $10,000 in total bounties", 10000, "total_bounties"),
        ("Private Invite", "Receive first private program invite", 1, "private_invites"),
        ("Top 1000", "Reach top 1000 global ranking", 1000, "rank_milestone"),
    ]

    def __init__(
        self,
        project_root: Path,
        data_file: Optional[Path] = None,
    ):
        """
        Initialize ReputationTracker.

        Args:
            project_root: Project root directory
            data_file: Path to reputation data file
        """
        self.project_root = project_root
        self.data_file = data_file or (project_root / "data" / "reputation.json")

        # State
        self._reputations: dict[Platform, PlatformReputation] = {}
        self._submissions: list[Submission] = []
        self._milestones: list[Milestone] = []

        # Load existing data
        self._load_data()

    def _load_data(self) -> None:
        """Load reputation data from file."""
        if not self.data_file.exists():
            self._initialize_default_data()
            return

        try:
            data = json.loads(self.data_file.read_text())
            # Parse reputations
            for plat_data in data.get("reputations", []):
                platform = Platform(plat_data["platform"])
                self._reputations[platform] = PlatformReputation(
                    platform=platform,
                    signal_score=plat_data.get("signal_score", 0),
                    impact_score=plat_data.get("impact_score", 0),
                    rank=plat_data.get("rank"),
                    percentile=plat_data.get("percentile", 100.0),
                    total_submissions=plat_data.get("total_submissions", 0),
                    accepted_submissions=plat_data.get("accepted_submissions", 0),
                    duplicate_submissions=plat_data.get("duplicate_submissions", 0),
                    informative_submissions=plat_data.get("informative_submissions", 0),
                    na_submissions=plat_data.get("na_submissions", 0),
                    total_bounties=plat_data.get("total_bounties", 0.0),
                    average_bounty=plat_data.get("average_bounty", 0.0),
                    programs_participated=plat_data.get("programs_participated", 0),
                    private_invites=plat_data.get("private_invites", 0),
                    joined_at=plat_data.get("joined_at", datetime.now().isoformat()),
                    last_updated=plat_data.get("last_updated", datetime.now().isoformat()),
                )

            # Parse submissions
            for sub_data in data.get("submissions", []):
                self._submissions.append(Submission(
                    submission_id=sub_data["submission_id"],
                    platform=Platform(sub_data["platform"]),
                    program_name=sub_data["program_name"],
                    title=sub_data["title"],
                    severity=sub_data["severity"],
                    status=SubmissionStatus(sub_data["status"]),
                    submitted_at=sub_data["submitted_at"],
                    resolved_at=sub_data.get("resolved_at"),
                    bounty_amount=sub_data.get("bounty_amount", 0.0),
                    signal_change=sub_data.get("signal_change", 0),
                    impact_change=sub_data.get("impact_change", 0),
                    vrt_category=sub_data.get("vrt_category", ""),
                    notes=sub_data.get("notes", ""),
                ))

            # Parse milestones
            for mile_data in data.get("milestones", []):
                self._milestones.append(Milestone(
                    name=mile_data["name"],
                    description=mile_data["description"],
                    target_value=mile_data["target_value"],
                    current_value=mile_data.get("current_value", 0),
                    metric=mile_data["metric"],
                    achieved=mile_data.get("achieved", False),
                    achieved_at=mile_data.get("achieved_at"),
                ))

        except Exception as e:
            print(f"[ReputationTracker] Error loading data: {e}")
            self._initialize_default_data()

    def _initialize_default_data(self) -> None:
        """Initialize with default data structure."""
        # Initialize HackerOne reputation
        self._reputations[Platform.HACKERONE] = PlatformReputation(
            platform=Platform.HACKERONE,
            signal_score=0,
            impact_score=0,
            rank=None,
            percentile=100.0,
            total_submissions=0,
            accepted_submissions=0,
            duplicate_submissions=0,
            informative_submissions=0,
            na_submissions=0,
            total_bounties=0.0,
            average_bounty=0.0,
            programs_participated=0,
            private_invites=0,
            joined_at=datetime.now().isoformat(),
            last_updated=datetime.now().isoformat(),
        )

        # Initialize milestones
        for name, desc, target, metric in self.DEFAULT_MILESTONES:
            self._milestones.append(Milestone(
                name=name,
                description=desc,
                target_value=target,
                current_value=0,
                metric=metric,
            ))

    def _save_data(self) -> None:
        """Save reputation data to file."""
        self.data_file.parent.mkdir(parents=True, exist_ok=True)

        data = {
            "reputations": [rep.to_dict() for rep in self._reputations.values()],
            "submissions": [sub.to_dict() for sub in self._submissions],
            "milestones": [m.to_dict() for m in self._milestones],
            "last_saved": datetime.now().isoformat(),
        }

        self.data_file.write_text(json.dumps(data, indent=2))

    def record_submission(
        self,
        platform: Platform,
        program_name: str,
        title: str,
        severity: str,
        vrt_category: str,
        submission_id: Optional[str] = None,
    ) -> Submission:
        """
        Record a new submission.

        Args:
            platform: Target platform
            program_name: Program name
            title: Vulnerability title
            severity: Severity level
            vrt_category: VRT category
            submission_id: External submission ID

        Returns:
            Created Submission object
        """
        sub_id = submission_id or f"SF-{len(self._submissions) + 1:04d}"

        submission = Submission(
            submission_id=sub_id,
            platform=platform,
            program_name=program_name,
            title=title,
            severity=severity,
            status=SubmissionStatus.PENDING,
            submitted_at=datetime.now().isoformat(),
            resolved_at=None,
            bounty_amount=0.0,
            signal_change=0,
            impact_change=0,
            vrt_category=vrt_category,
        )

        self._submissions.append(submission)

        # Update reputation
        if platform in self._reputations:
            self._reputations[platform].total_submissions += 1
            self._reputations[platform].last_updated = datetime.now().isoformat()

        self._update_milestones()
        self._save_data()

        return submission

    def update_submission_status(
        self,
        submission_id: str,
        status: SubmissionStatus,
        bounty_amount: float = 0.0,
        signal_change: int = 0,
        impact_change: int = 0,
    ) -> Optional[Submission]:
        """
        Update submission status.

        Args:
            submission_id: Submission ID to update
            status: New status
            bounty_amount: Bounty earned (if any)
            signal_change: Signal score change
            impact_change: Impact score change

        Returns:
            Updated Submission or None if not found
        """
        for sub in self._submissions:
            if sub.submission_id == submission_id:
                sub.status = status
                sub.bounty_amount = bounty_amount
                sub.signal_change = signal_change
                sub.impact_change = impact_change

                if status in (SubmissionStatus.ACCEPTED, SubmissionStatus.RESOLVED):
                    sub.resolved_at = datetime.now().isoformat()

                # Update reputation
                if sub.platform in self._reputations:
                    rep = self._reputations[sub.platform]
                    rep.signal_score += signal_change
                    rep.impact_score += impact_change
                    rep.total_bounties += bounty_amount
                    rep.last_updated = datetime.now().isoformat()

                    if status == SubmissionStatus.ACCEPTED or status == SubmissionStatus.RESOLVED:
                        rep.accepted_submissions += 1
                    elif status == SubmissionStatus.DUPLICATE:
                        rep.duplicate_submissions += 1
                    elif status == SubmissionStatus.INFORMATIVE:
                        rep.informative_submissions += 1
                    elif status == SubmissionStatus.NOT_APPLICABLE:
                        rep.na_submissions += 1

                    # Recalculate average bounty
                    if rep.accepted_submissions > 0:
                        rep.average_bounty = rep.total_bounties / rep.accepted_submissions

                self._update_milestones()
                self._save_data()
                return sub

        return None

    def _update_milestones(self) -> None:
        """Update milestone progress based on current stats."""
        h1_rep = self._reputations.get(Platform.HACKERONE)
        if not h1_rep:
            return

        bounty_count = len([s for s in self._submissions if s.bounty_amount > 0])

        metric_values = {
            "signal": h1_rep.signal_score,
            "accepted_submissions": h1_rep.accepted_submissions,
            "total_submissions": h1_rep.total_submissions,
            "total_bounties": h1_rep.total_bounties,
            "bounty_count": bounty_count,
            "private_invites": h1_rep.private_invites,
            "rank_milestone": (11000 - (h1_rep.rank or 10000)) if h1_rep.rank else 0,
        }

        for milestone in self._milestones:
            if milestone.achieved:
                continue

            current = metric_values.get(milestone.metric, 0)
            milestone.current_value = int(current) if isinstance(current, float) else current

            if milestone.current_value >= milestone.target_value:
                milestone.achieved = True
                milestone.achieved_at = datetime.now().isoformat()

    def get_reputation(self, platform: Platform = Platform.HACKERONE) -> Optional[PlatformReputation]:
        """Get reputation for a platform."""
        return self._reputations.get(platform)

    def get_all_reputations(self) -> dict[Platform, PlatformReputation]:
        """Get all platform reputations."""
        return self._reputations.copy()

    def get_submissions(
        self,
        platform: Optional[Platform] = None,
        status: Optional[SubmissionStatus] = None,
        days: Optional[int] = None,
    ) -> list[Submission]:
        """
        Get submissions with optional filters.

        Args:
            platform: Filter by platform
            status: Filter by status
            days: Only include submissions from last N days

        Returns:
            List of matching submissions
        """
        result = self._submissions.copy()

        if platform:
            result = [s for s in result if s.platform == platform]

        if status:
            result = [s for s in result if s.status == status]

        if days:
            cutoff = datetime.now() - timedelta(days=days)
            cutoff_str = cutoff.isoformat()
            result = [s for s in result if s.submitted_at >= cutoff_str]

        return result

    def get_milestones(self, include_achieved: bool = True) -> list[Milestone]:
        """Get milestones."""
        if include_achieved:
            return self._milestones.copy()
        return [m for m in self._milestones if not m.achieved]

    def get_recommendations(
        self,
        max_results: int = 5,
        tech_filter: Optional[list[str]] = None,
    ) -> list[ProgramRecommendation]:
        """
        Get program recommendations for reputation building.

        Analyzes current reputation level and suggests optimal targets
        for building signal score and earning private invites.

        Args:
            max_results: Maximum recommendations to return
            tech_filter: Technology preferences

        Returns:
            List of ProgramRecommendation objects
        """
        tech_filter = tech_filter or ["python", "ai"]
        recommendations: list[ProgramRecommendation] = []

        h1_rep = self._reputations.get(Platform.HACKERONE)
        signal = h1_rep.signal_score if h1_rep else 0

        # Recommend based on current signal level
        if signal < 10:
            # Newcomer: Start with VDPs
            recommendations.append(ProgramRecommendation(
                program_name="Internet Archive",
                program_handle="internet_archive",
                platform=Platform.HACKERONE,
                reason="VDP with Python tech stack - excellent for building initial reputation",
                priority=5,
                expected_signal_gain=7,
                estimated_difficulty="medium",
                tech_match=["python", "flask", "django"],
            ))
            recommendations.append(ProgramRecommendation(
                program_name="U.S. DoD VDP",
                program_handle="dod_vdp",
                platform=Platform.HACKERONE,
                reason="High-profile VDP - builds credibility for private invites",
                priority=4,
                expected_signal_gain=7,
                estimated_difficulty="hard",
                tech_match=["general"],
            ))

        if signal < 50:
            # Working toward Silver
            recommendations.append(ProgramRecommendation(
                program_name="GitLab",
                program_handle="gitlab",
                platform=Platform.HACKERONE,
                reason="Large attack surface with Python components - good for multiple findings",
                priority=4,
                expected_signal_gain=7,
                estimated_difficulty="medium",
                tech_match=["python", "ruby", "go"],
            ))

        if signal >= 10:
            # Ready for paid bounties
            recommendations.append(ProgramRecommendation(
                program_name="Hugging Face",
                program_handle="huggingface",
                platform=Platform.HACKERONE,
                reason="AI/ML focus with Python - aligned with Sentinel Factory expertise",
                priority=5,
                expected_signal_gain=7,
                estimated_difficulty="medium",
                tech_match=["python", "ai", "transformers"],
            ))

        if signal >= 50:
            # Silver tier - target private invites
            recommendations.append(ProgramRecommendation(
                program_name="High-Value Targets",
                program_handle="various",
                platform=Platform.HACKERONE,
                reason="Focus on quality over quantity - aim for Critical/High findings",
                priority=4,
                expected_signal_gain=10,
                estimated_difficulty="hard",
                tech_match=["python", "ai"],
                notes="At Signal 50+, focus on fewer, higher-quality reports",
            ))

        # Sort by priority and filter
        recommendations.sort(key=lambda r: r.priority, reverse=True)

        return recommendations[:max_results]

    def get_analytics(self, days: int = 30) -> dict[str, Any]:
        """
        Get analytics for reputation progress.

        Args:
            days: Analysis period in days

        Returns:
            Analytics dictionary
        """
        recent_subs = self.get_submissions(days=days)

        accepted = [s for s in recent_subs if s.is_successful]
        duplicates = [s for s in recent_subs if s.status == SubmissionStatus.DUPLICATE]
        bounty_subs = [s for s in recent_subs if s.bounty_amount > 0]

        total_bounty = sum(s.bounty_amount for s in recent_subs)
        total_signal = sum(s.signal_change for s in recent_subs)

        h1_rep = self._reputations.get(Platform.HACKERONE)

        return {
            "period_days": days,
            "submissions": len(recent_subs),
            "accepted": len(accepted),
            "duplicates": len(duplicates),
            "acceptance_rate": round((len(accepted) / len(recent_subs) * 100) if recent_subs else 0, 1),
            "duplicate_rate": round((len(duplicates) / len(recent_subs) * 100) if recent_subs else 0, 1),
            "bounties_earned": total_bounty,
            "bounty_count": len(bounty_subs),
            "signal_gained": total_signal,
            "current_signal": h1_rep.signal_score if h1_rep else 0,
            "current_tier": h1_rep.tier.display if h1_rep else "Unknown",
            "next_tier": h1_rep.next_tier.display if h1_rep and h1_rep.next_tier else None,
            "signal_to_next": h1_rep.signal_to_next_tier if h1_rep else 0,
            "milestones_achieved": len([m for m in self._milestones if m.achieved]),
            "milestones_remaining": len([m for m in self._milestones if not m.achieved]),
        }

    def get_status(self) -> dict:
        """Get current tracker status."""
        h1_rep = self._reputations.get(Platform.HACKERONE)

        return {
            "platforms_tracked": len(self._reputations),
            "total_submissions": len(self._submissions),
            "hackerone": {
                "signal": h1_rep.signal_score if h1_rep else 0,
                "tier": h1_rep.tier.display if h1_rep else "Unknown",
                "acceptance_rate": round(h1_rep.acceptance_rate, 1) if h1_rep else 0,
                "total_bounties": h1_rep.total_bounties if h1_rep else 0,
            } if h1_rep else None,
            "milestones": {
                "achieved": len([m for m in self._milestones if m.achieved]),
                "total": len(self._milestones),
            },
            "data_file": str(self.data_file),
            "last_updated": h1_rep.last_updated if h1_rep else None,
        }

    def generate_progress_report(self) -> str:
        """Generate a markdown progress report."""
        h1_rep = self._reputations.get(Platform.HACKERONE)
        analytics = self.get_analytics(days=30)
        recs = self.get_recommendations(max_results=3)

        # Milestone progress
        achieved = [m for m in self._milestones if m.achieved]
        in_progress = sorted(
            [m for m in self._milestones if not m.achieved],
            key=lambda m: m.progress_percent,
            reverse=True
        )[:3]

        milestone_rows = ""
        for m in in_progress:
            bar_filled = int(m.progress_percent / 10)
            bar_empty = 10 - bar_filled
            bar = "█" * bar_filled + "░" * bar_empty
            milestone_rows += f"| {m.name} | {bar} {m.progress_percent:.0f}% |\n"

        rec_rows = ""
        for r in recs:
            rec_rows += f"| {r.program_name} | {'★' * r.priority}{'☆' * (5-r.priority)} | {r.reason[:50]}... |\n"

        return f"""# Reputation Progress Report

> **Generated:** {datetime.now().isoformat()}
> **Platform:** HackerOne
> **Period:** Last 30 days

---

## Current Status

| Metric | Value |
|--------|-------|
| Signal Score | {h1_rep.signal_score if h1_rep else 0} |
| Tier | {h1_rep.tier.display if h1_rep else 'Unknown'} |
| Next Tier | {h1_rep.next_tier.display if h1_rep and h1_rep.next_tier else 'Max'} |
| Signal to Next | {h1_rep.signal_to_next_tier if h1_rep else 0} |
| Total Bounties | ${h1_rep.total_bounties:,.2f if h1_rep else 0} |
| Acceptance Rate | {h1_rep.acceptance_rate:.1f}% if h1_rep else 0 |

---

## 30-Day Analytics

| Metric | Value |
|--------|-------|
| Submissions | {analytics['submissions']} |
| Accepted | {analytics['accepted']} |
| Duplicates | {analytics['duplicates']} |
| Bounties Earned | ${analytics['bounties_earned']:,.2f} |
| Signal Gained | +{analytics['signal_gained']} |

---

## Milestone Progress

| Milestone | Progress |
|-----------|----------|
{milestone_rows}

**Achieved:** {len(achieved)}/{len(self._milestones)} milestones

---

## Recommended Targets

| Program | Priority | Reason |
|---------|----------|--------|
{rec_rows}

---

*Generated by Agent-Builder Factory v1.0 - Reputation Tracker*
"""


# CLI interface
def main():
    """Run Reputation Tracker from command line."""
    project_root = Path.cwd()

    print("=" * 60)
    print("REPUTATION TRACKER - Mission C Analytics")
    print("=" * 60)

    tracker = ReputationTracker(project_root=project_root)

    status = tracker.get_status()
    print(f"\n[Status]")
    if status.get("hackerone"):
        h1 = status["hackerone"]
        print(f"  HackerOne Signal: {h1['signal']} ({h1['tier']})")
        print(f"  Acceptance Rate: {h1['acceptance_rate']}%")
        print(f"  Total Bounties: ${h1['total_bounties']:,.2f}")

    print(f"\n[Milestones]")
    print(f"  Achieved: {status['milestones']['achieved']}/{status['milestones']['total']}")

    print(f"\n[Recommendations]")
    for rec in tracker.get_recommendations(max_results=3):
        print(f"  - {rec.program_name} (Priority: {'★' * rec.priority})")
        print(f"    {rec.reason}")

    print("\n" + "=" * 60)


if __name__ == "__main__":
    main()
