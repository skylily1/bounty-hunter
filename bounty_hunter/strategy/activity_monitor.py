"""
Activity Monitor - Detects new activity on watched programs.

Checks watched programs for new commits and generates alerts.
Designed for manual invocation or cron jobs - no daemon required.

Key features:
- Checks all watched programs for new commits
- Compares against last-known commit SHA
- Generates alerts with risk scoring
- Rate-limit aware (spaces out API calls)
"""

from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Optional

from bounty_hunter.strategy.hunt_types import CommitInfo, FreshnessSignal
from bounty_hunter.strategy.freshness import FreshnessAnalyzer, GitHubClient
from bounty_hunter.strategy.watchlist import Watchlist, WatchedProgram
from bounty_hunter.strategy.commit_classifier import (
    CommitClassifier,
    ClassificationLog,
    ClassificationResult,
    RiskLevel,
)

logger = logging.getLogger(__name__)


@dataclass
class ActivityAlert:
    """Alert for new activity on a watched program."""

    program_id: str
    program_name: str
    platform: str

    # Activity details
    new_commits: int
    most_recent_commit: Optional[CommitInfo] = None
    hours_since_last_check: float = 0.0

    # Risk analysis (from CommitClassifier)
    risk_level: str = "MEDIUM"  # LOW, MEDIUM, HIGH, CRITICAL
    risk_score: float = 0.0
    confidence: float = 0.0
    pattern_hits: list[str] = field(default_factory=list)
    keyword_hits: list[str] = field(default_factory=list)
    security_sensitive_files: list[str] = field(default_factory=list)

    # Classification details
    classification: Optional[ClassificationResult] = None

    # Recommendation
    priority: str = "MEDIUM"  # Maps to risk_level
    recommendation: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "program_id": self.program_id,
            "program_name": self.program_name,
            "platform": self.platform,
            "new_commits": self.new_commits,
            "most_recent_commit": self.most_recent_commit.to_dict() if self.most_recent_commit else None,
            "hours_since_last_check": self.hours_since_last_check,
            "risk_level": self.risk_level,
            "risk_score": self.risk_score,
            "confidence": self.confidence,
            "pattern_hits": self.pattern_hits,
            "keyword_hits": self.keyword_hits,
            "security_sensitive_files": self.security_sensitive_files,
            "classification": self.classification.to_dict() if self.classification else None,
            "priority": self.priority,
            "recommendation": self.recommendation,
        }


@dataclass
class MonitorResult:
    """Result of checking all watched programs."""

    checked_at: datetime = field(default_factory=datetime.now)
    programs_checked: int = 0
    programs_with_activity: int = 0
    alerts: list[ActivityAlert] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "checked_at": self.checked_at.isoformat(),
            "programs_checked": self.programs_checked,
            "programs_with_activity": self.programs_with_activity,
            "alerts": [a.to_dict() for a in self.alerts],
            "errors": self.errors,
        }


class ActivityMonitor:
    """
    Monitors watched programs for new activity.

    Checks GitHub repos for new commits since last check,
    analyzes them for security relevance, and generates alerts.
    """

    def __init__(
        self,
        data_dir: Optional[Path] = None,
        github_token: Optional[str] = None,
        pattern_tracker: Optional[Any] = None,
        log_classifications: bool = True,
    ):
        self.data_dir = data_dir or Path(".agent-builder/hunt")
        self.watchlist = Watchlist(data_dir=self.data_dir)
        self.github = GitHubClient(token=github_token)
        self.freshness_analyzer = FreshnessAnalyzer(
            github_token=github_token,
            pattern_tracker=pattern_tracker,
        )

        # Commit classifier for smart risk assessment
        self.classifier = CommitClassifier(pattern_tracker=pattern_tracker)

        # Classification log for precision tracking
        self.log_classifications = log_classifications
        self.classification_log = ClassificationLog(
            db_path=self.data_dir / "classifications.db"
        ) if log_classifications else None

        logger.info(f"ActivityMonitor initialized, {self.watchlist.count()} programs watched")

    async def check_all(self) -> MonitorResult:
        """
        Check all watched programs for new activity.

        Returns:
            MonitorResult with alerts for programs with new activity
        """
        result = MonitorResult()
        watched = self.watchlist.list_all()

        if not watched:
            logger.info("[monitor] No programs on watchlist")
            return result

        logger.info(f"[monitor] Checking {len(watched)} watched programs")

        for program in watched:
            try:
                alert = await self._check_program(program)
                result.programs_checked += 1

                if alert:
                    result.alerts.append(alert)
                    result.programs_with_activity += 1

                    # Update watchlist with activity
                    self.watchlist.mark_activity(
                        program.program_id,
                        alert.new_commits,
                        alert.recommendation,
                    )

                # Update last checked time
                self.watchlist.update_check_time(program.program_id)

                # Rate limiting: small delay between checks
                await asyncio.sleep(0.5)

            except Exception as e:
                error_msg = f"Error checking {program.name}: {e}"
                logger.warning(f"[monitor] {error_msg}")
                result.errors.append(error_msg)

        logger.info(
            f"[monitor] Check complete: {result.programs_checked} checked, "
            f"{result.programs_with_activity} with new activity"
        )

        return result

    async def _check_program(self, program: WatchedProgram) -> Optional[ActivityAlert]:
        """
        Check a single program for new activity.

        Uses CommitClassifier for smart risk assessment.

        Returns:
            ActivityAlert if new activity found, None otherwise
        """
        if not program.github_repos:
            return None

        repo = program.github_repos[0]

        # Extract owner/repo from URL if needed
        if repo.startswith("http"):
            parts = repo.rstrip("/").split("/")
            repo = f"{parts[-2]}/{parts[-1]}"

        # Fetch recent commits (use 365-day window for activity monitoring)
        commits = await self.github.get_recent_commits(repo, limit=10, since_days=365)

        if not commits:
            return None

        # Check if we have new commits since last check
        latest = commits[0]
        new_commits = []

        if program.last_commit_sha:
            # Find commits newer than our last known
            for commit in commits:
                if commit.sha == program.last_commit_sha:
                    break
                new_commits.append(commit)
        else:
            # First check - just note the latest
            new_commits = []

        # Update last known commit
        self.watchlist.update_last_commit(
            program.program_id,
            latest.sha,
            latest.timestamp,
        )

        if not new_commits:
            return None

        # Classify commits using CommitClassifier
        all_classifications: list[ClassificationResult] = []
        all_pattern_hits = []
        all_keyword_hits = []
        all_sensitive_files = []
        highest_risk_level = RiskLevel.LOW

        for commit in new_commits[:5]:  # Limit analysis
            # Get files changed for this commit
            commit.changed_files = await self.github.get_commit_files(repo, commit.sha)

            # Infer languages for pattern matching
            languages = self._infer_languages(commit.changed_files)

            # Fetch diff for detailed analysis (if few commits)
            if len(new_commits) <= 3:
                diff = await self.github.get_commit_diff(repo, commit.sha)
                if diff:
                    classification = self.classifier.classify_with_diff(
                        commit, diff, languages
                    )
                else:
                    classification = self.classifier.classify(commit, languages)
            else:
                # Skip diff for many commits (save API calls)
                classification = self.classifier.classify(commit, languages)

            all_classifications.append(classification)

            # Aggregate results
            all_pattern_hits.extend(classification.pattern_matches)
            all_keyword_hits.extend(classification.keyword_hits)
            all_sensitive_files.extend(classification.sensitive_files)

            if classification.risk_level > highest_risk_level:
                highest_risk_level = classification.risk_level

            # Log classification
            if self.classification_log:
                commit_id = f"{program.program_id}:{commit.sha}"
                self.classification_log.log_classification(
                    commit_id=commit_id,
                    result=classification,
                    program_id=program.program_id,
                    repo=repo,
                    commit_sha=commit.sha,
                    commit_summary=commit.summary,
                )

        # Use highest classification as the alert's classification
        best_classification = max(all_classifications, key=lambda c: c.raw_score)

        # Calculate hours since last check
        hours_since = 0.0
        if program.last_checked:
            delta = datetime.now() - program.last_checked
            hours_since = delta.total_seconds() / 3600

        # Generate recommendation based on risk level
        recommendation = self._generate_recommendation(
            program.name,
            new_commits,
            best_classification.raw_score,
            all_pattern_hits,
            all_sensitive_files,
        )

        return ActivityAlert(
            program_id=program.program_id,
            program_name=program.name,
            platform=program.platform.value,
            new_commits=len(new_commits),
            most_recent_commit=new_commits[0] if new_commits else None,
            hours_since_last_check=hours_since,
            risk_level=highest_risk_level.value.upper(),
            risk_score=best_classification.raw_score,
            confidence=best_classification.confidence,
            pattern_hits=list(set(all_pattern_hits))[:10],
            keyword_hits=list(set(all_keyword_hits))[:10],
            security_sensitive_files=list(set(all_sensitive_files))[:10],
            classification=best_classification,
            priority=highest_risk_level.value.upper(),
            recommendation=recommendation,
        )

    def _infer_languages(self, files: list[str]) -> list[str]:
        """Infer languages from file extensions."""
        languages = set()
        ext_map = {
            ".sol": "solidity",
            ".py": "python",
            ".js": "javascript",
            ".ts": "typescript",
            ".go": "go",
            ".rs": "rust",
            ".rb": "ruby",
            ".java": "java",
        }

        for f in files:
            for ext, lang in ext_map.items():
                if f.endswith(ext):
                    languages.add(lang)

        return list(languages) or ["unknown"]

    def _calculate_priority(
        self,
        new_commits: int,
        risk_score: float,
        pattern_hits: int,
        sensitive_files: int,
    ) -> str:
        """Calculate alert priority."""
        score = 0

        # Commit volume
        if new_commits >= 10:
            score += 2
        elif new_commits >= 5:
            score += 1

        # Risk score
        if risk_score >= 0.7:
            score += 3
        elif risk_score >= 0.4:
            score += 2
        elif risk_score > 0:
            score += 1

        # Pattern hits (strong signal)
        if pattern_hits >= 3:
            score += 3
        elif pattern_hits >= 1:
            score += 2

        # Sensitive files
        if sensitive_files >= 5:
            score += 2
        elif sensitive_files >= 1:
            score += 1

        # Map to priority
        if score >= 7:
            return "CRITICAL"
        elif score >= 5:
            return "HIGH"
        elif score >= 3:
            return "MEDIUM"
        else:
            return "LOW"

    def _generate_recommendation(
        self,
        program_name: str,
        new_commits: list[CommitInfo],
        risk_score: float,
        pattern_hits: list[str],
        sensitive_files: list[str],
    ) -> str:
        """Generate a recommendation message."""
        parts = []

        parts.append(f"{len(new_commits)} new commit(s) detected in {program_name}.")

        if pattern_hits:
            parts.append(f"Our patterns matched: {', '.join(pattern_hits[:3])}.")
            parts.append("HIGH PRIORITY: Scan immediately.")
        elif sensitive_files:
            parts.append(f"Security-sensitive files changed: {', '.join(sensitive_files[:3])}.")
            parts.append("Consider scanning soon.")
        elif risk_score > 0.3:
            parts.append("Commit messages suggest opportunity.")
        else:
            parts.append("Routine changes detected.")

        return " ".join(parts)

    async def check_single(self, program_id: str) -> Optional[ActivityAlert]:
        """
        Check a single program for new activity.

        Args:
            program_id: Program ID or name

        Returns:
            ActivityAlert if new activity, None otherwise
        """
        program = self.watchlist.get(program_id)
        if not program:
            logger.warning(f"[monitor] Program not found: {program_id}")
            return None

        return await self._check_program(program)

    def get_pending_alerts(self) -> list[WatchedProgram]:
        """Get programs with unacknowledged activity."""
        return self.watchlist.get_programs_with_activity()

    def acknowledge_alert(self, program_id: str) -> bool:
        """
        Acknowledge an alert (clear the activity flag).

        Args:
            program_id: Program ID or name

        Returns:
            True if alert was cleared, False if not found
        """
        program = self.watchlist.get(program_id)
        if program:
            self.watchlist.clear_activity(program.program_id)
            return True
        return False


async def run_activity_check(
    github_token: Optional[str] = None,
) -> MonitorResult:
    """
    Convenience function to run activity check.

    Args:
        github_token: GitHub token for higher rate limits

    Returns:
        MonitorResult with alerts
    """
    monitor = ActivityMonitor(github_token=github_token)
    return await monitor.check_all()
