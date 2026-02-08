"""
Freshness Analyzer - On-demand commit risk analysis.

Analyzes recent repository activity for security-relevant changes.
This is the "secret weapon" - we use our own patterns to score
commit diffs for opportunity signals.

Key features:
- Smart keyword scoring (refactor=high, fix=low)
- Security-sensitive path detection
- Pattern matching on diffs (the killer feature)
- Rate-limit-aware diff fetching
"""

from __future__ import annotations

import asyncio
import logging
import re
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Optional

from bounty_hunter.strategy.hunt_types import (
    CommitInfo,
    FreshnessSignal,
    ProgramSignal,
)

logger = logging.getLogger(__name__)


# =============================================================================
# Keyword Scoring
# =============================================================================

# Keywords that indicate NEW attack surface (high opportunity)
OPPORTUNITY_KEYWORDS: dict[str, float] = {
    # High opportunity (new attack surface)
    "refactor": 0.4,
    "rewrite": 0.4,
    "redesign": 0.4,
    "new": 0.3,
    "add": 0.3,
    "implement": 0.3,
    "migrate": 0.3,
    "upgrade": 0.25,
    "replace": 0.25,

    # Medium opportunity (changes to critical areas)
    "auth": 0.2,
    "authentication": 0.2,
    "authorization": 0.2,
    "permission": 0.2,
    "access": 0.15,
    "token": 0.2,
    "session": 0.2,
    "jwt": 0.2,
    "oauth": 0.2,
    "payment": 0.2,
    "billing": 0.2,
    "transfer": 0.2,  # DeFi
    "withdraw": 0.2,  # DeFi
    "deposit": 0.15,  # DeFi
    "swap": 0.15,     # DeFi
    "stake": 0.15,    # DeFi
    "admin": 0.15,
    "owner": 0.15,
    "privilege": 0.15,
    "crypto": 0.15,
    "encrypt": 0.15,
    "decrypt": 0.15,
    "sign": 0.15,
    "verify": 0.15,
    "validate": 0.1,

    # Low/Negative (might be already fixed)
    "fix": -0.1,      # Someone else found it
    "patch": -0.1,
    "hotfix": -0.15,
    "security": 0.0,  # Ambiguous - could be fix or feature
    "vulnerability": -0.2,  # Definitely already found
    "cve": -0.3,      # Known CVE being patched
    "exploit": -0.2,
}

# Paths that are security-sensitive
SECURITY_SENSITIVE_PATTERNS = [
    r"auth",
    r"login",
    r"session",
    r"token",
    r"permission",
    r"access",
    r"admin",
    r"payment",
    r"billing",
    r"transfer",
    r"withdraw",
    r"crypto",
    r"sign",
    r"verify",
    r"hash",
    r"sql",
    r"query",
    r"database",
    r"secret",
    r"key",
    r"password",
    r"credential",
    r"api",
    r"webhook",
    r"callback",
    r"proxy",
    r"oracle",      # DeFi
    r"flash",       # Flash loans
    r"reentrancy",  # Smart contracts
    r"delegate",    # Smart contracts
]


# =============================================================================
# GitHub Client (Minimal)
# =============================================================================

class GitHubClient:
    """
    Minimal GitHub API client for fetching commit data.

    Uses unauthenticated API (60 req/hour) or token (5000 req/hour).
    """

    def __init__(self, token: Optional[str] = None):
        self.token = token
        self.base_url = "https://api.github.com"
        self._rate_limit_remaining = 60

    async def get_recent_commits(
        self,
        repo: str,
        limit: int = 10,
        since_days: int = 7,
    ) -> list[CommitInfo]:
        """
        Fetch recent commits from a repository.

        Args:
            repo: Repository in "owner/repo" format
            limit: Max commits to return
            since_days: Only commits from last N days

        Returns:
            List of CommitInfo objects
        """
        try:
            import aiohttp
        except ImportError:
            logger.warning("aiohttp not installed, cannot fetch commits")
            return []

        since = (datetime.now() - timedelta(days=since_days)).isoformat()
        url = f"{self.base_url}/repos/{repo}/commits"
        params = {"since": since, "per_page": limit}

        headers = {"Accept": "application/vnd.github.v3+json"}
        if self.token:
            headers["Authorization"] = f"token {self.token}"

        try:
            async with aiohttp.ClientSession() as session:
                async with session.get(url, params=params, headers=headers) as resp:
                    if resp.status == 403:
                        logger.warning(f"GitHub rate limit exceeded for {repo}")
                        return []
                    if resp.status != 200:
                        logger.warning(f"GitHub API error {resp.status} for {repo}")
                        return []

                    data = await resp.json()

                    commits = []
                    for item in data[:limit]:
                        commit = item.get("commit", {})
                        commits.append(CommitInfo(
                            sha=item.get("sha", "")[:8],
                            summary=commit.get("message", "").split("\n")[0][:100],
                            repo_url=f"https://github.com/{repo}",
                            author=commit.get("author", {}).get("name", "unknown"),
                            timestamp=datetime.fromisoformat(
                                commit.get("author", {}).get("date", "").replace("Z", "+00:00")
                            ) if commit.get("author", {}).get("date") else datetime.now(),
                            changed_files=[],  # Populated separately if needed
                        ))

                    return commits

        except Exception as e:
            logger.warning(f"Failed to fetch commits for {repo}: {e}")
            return []

    async def get_commit_diff(self, repo: str, sha: str) -> Optional[str]:
        """
        Fetch the diff for a specific commit.

        Args:
            repo: Repository in "owner/repo" format
            sha: Commit SHA

        Returns:
            Diff content as string, or None on error
        """
        try:
            import aiohttp
        except ImportError:
            return None

        url = f"{self.base_url}/repos/{repo}/commits/{sha}"
        headers = {
            "Accept": "application/vnd.github.v3.diff",
        }
        if self.token:
            headers["Authorization"] = f"token {self.token}"

        try:
            async with aiohttp.ClientSession() as session:
                async with session.get(url, headers=headers) as resp:
                    if resp.status != 200:
                        return None

                    # Limit diff size to avoid memory issues
                    content = await resp.text()
                    if len(content) > 100000:  # 100KB limit
                        content = content[:100000]

                    return content

        except Exception as e:
            logger.warning(f"Failed to fetch diff for {repo}@{sha}: {e}")
            return None

    async def get_commit_files(self, repo: str, sha: str) -> list[str]:
        """
        Fetch the list of files changed in a commit.

        Args:
            repo: Repository in "owner/repo" format
            sha: Commit SHA

        Returns:
            List of file paths
        """
        try:
            import aiohttp
        except ImportError:
            return []

        url = f"{self.base_url}/repos/{repo}/commits/{sha}"
        headers = {"Accept": "application/vnd.github.v3+json"}
        if self.token:
            headers["Authorization"] = f"token {self.token}"

        try:
            async with aiohttp.ClientSession() as session:
                async with session.get(url, headers=headers) as resp:
                    if resp.status != 200:
                        return []

                    data = await resp.json()
                    files = data.get("files", [])
                    return [f.get("filename", "") for f in files]

        except Exception as e:
            logger.warning(f"Failed to fetch files for {repo}@{sha}: {e}")
            return []


# =============================================================================
# Freshness Analyzer
# =============================================================================

class FreshnessAnalyzer:
    """
    Analyzes recent repository activity for opportunity signals.

    Key features:
    - Smart keyword scoring (refactor=high, fix=negative)
    - Security-sensitive path detection
    - Pattern matching on diffs (the killer feature)
    """

    def __init__(
        self,
        github_token: Optional[str] = None,
        pattern_tracker: Optional[Any] = None,
    ):
        self.github = GitHubClient(token=github_token)
        self.pattern_tracker = pattern_tracker
        self._reliable_patterns: dict[str, list] = {}

        # Load reliable patterns if tracker available
        if pattern_tracker:
            self._load_reliable_patterns()

    def _load_reliable_patterns(self) -> None:
        """Load patterns with precision >= 0.85 by language."""
        try:
            patterns = self.pattern_tracker.get_all_patterns()
            for pattern in patterns:
                stats = self.pattern_tracker.get_pattern_stats(pattern.id)
                if stats and stats.precision >= 0.85:
                    lang = getattr(pattern, 'language', 'unknown')
                    if lang not in self._reliable_patterns:
                        self._reliable_patterns[lang] = []
                    self._reliable_patterns[lang].append(pattern)
        except Exception as e:
            logger.warning(f"Failed to load patterns: {e}")

    async def analyze(
        self,
        program: ProgramSignal,
        max_commits: int = 5,
        fetch_diffs: bool = True,
    ) -> FreshnessSignal:
        """
        Analyze repository freshness for a program.

        Args:
            program: The bounty program to analyze
            max_commits: Max commits to analyze
            fetch_diffs: Whether to fetch full diffs for pattern matching

        Returns:
            FreshnessSignal with risk score and boost multiplier
        """
        if not program.github_repos:
            return FreshnessSignal(
                program_id=program.program_id,
                has_recent_activity=False,
            )

        # Analyze first repo (primary)
        repo = program.github_repos[0]

        # Extract owner/repo from URL if full URL
        if repo.startswith("http"):
            # https://github.com/owner/repo -> owner/repo
            parts = repo.rstrip("/").split("/")
            repo = f"{parts[-2]}/{parts[-1]}"

        # Fetch recent commits
        commits = await self.github.get_recent_commits(repo, limit=max_commits)

        if not commits:
            return FreshnessSignal(
                program_id=program.program_id,
                has_recent_activity=False,
            )

        # Score commits
        total_risk = 0.0
        all_pattern_hits = []
        security_files = []

        # Only fetch diffs for interesting commits (save API calls)
        interesting_commits = [
            c for c in commits
            if self._score_keywords(c.summary) > 0
        ]

        for commit in commits:
            # 1. Keyword scoring
            keyword_score = self._score_keywords(commit.summary)

            # 2. Fetch files for this commit
            commit.changed_files = await self.github.get_commit_files(repo, commit.sha)

            # 3. Path heuristics
            path_score = 0.0
            for path in commit.changed_files:
                if self._is_security_sensitive_path(path):
                    path_score += 0.2
                    security_files.append(path)

            # 4. Pattern matching on diff (if enabled and interesting)
            pattern_score = 0.0
            if fetch_diffs and commit in interesting_commits[:3]:
                diff = await self.github.get_commit_diff(repo, commit.sha)
                if diff:
                    commit.diff_content = diff
                    hits = self._scan_diff_for_patterns(diff, program.scope_languages)
                    all_pattern_hits.extend(hits)
                    pattern_score = len(hits) * 0.3

            total_risk += keyword_score + path_score + pattern_score

        risk_score = min(1.0, max(0.0, total_risk))

        # Calculate boost multiplier
        most_recent = commits[0]
        age_hours = most_recent.age_hours

        # Freshness boost: decays over 1 week (168 hours)
        freshness_boost = max(0, 0.5 * (1 - age_hours / 168))

        # Pattern hit boost: up to 0.5x
        pattern_boost = min(0.5, len(all_pattern_hits) * 0.1)

        boost_multiplier = 1.0 + freshness_boost + pattern_boost

        return FreshnessSignal(
            program_id=program.program_id,
            has_recent_activity=True,
            most_recent_commit=most_recent,
            commit_age_hours=age_hours,
            risk_score=risk_score,
            pattern_hits=all_pattern_hits[:10],  # Limit for display
            security_sensitive_files=list(set(security_files))[:10],
            boost_multiplier=boost_multiplier,
        )

    def _score_keywords(self, text: str) -> float:
        """
        Score text for opportunity keywords.

        Returns positive score for opportunity indicators,
        negative for already-fixed indicators.
        """
        text_lower = text.lower()
        score = 0.0

        for keyword, weight in OPPORTUNITY_KEYWORDS.items():
            if keyword in text_lower:
                score += weight

        return score

    def _is_security_sensitive_path(self, path: str) -> bool:
        """Check if a file path is in a security-sensitive area."""
        path_lower = path.lower()
        return any(
            re.search(pattern, path_lower)
            for pattern in SECURITY_SENSITIVE_PATTERNS
        )

    def _scan_diff_for_patterns(
        self,
        diff: str,
        languages: list[str],
    ) -> list[str]:
        """
        Scan diff content against our reliable patterns.

        This is the killer feature - if our patterns match the diff,
        we know this change is relevant to vulnerabilities we detect.
        """
        hits = []

        # If we have a pattern tracker with reliable patterns
        for lang in languages:
            lang_lower = lang.lower()
            patterns = self._reliable_patterns.get(lang_lower, [])

            for pattern in patterns:
                try:
                    regex = getattr(pattern, 'regex', None) or getattr(pattern, 'pattern', None)
                    if regex and re.search(regex, diff):
                        pattern_name = getattr(pattern, 'name', pattern.id)
                        hits.append(f"{lang}:{pattern_name}")
                except Exception:
                    continue

        # Fallback: Use built-in security patterns if no tracker
        if not self._reliable_patterns:
            hits.extend(self._scan_with_builtin_patterns(diff, languages))

        return hits

    def _scan_with_builtin_patterns(
        self,
        diff: str,
        languages: list[str],
    ) -> list[str]:
        """
        Scan with built-in security patterns when PatternTracker unavailable.
        """
        hits = []

        # Solidity patterns
        if any(lang.lower() in ["solidity", "sol"] for lang in languages):
            solidity_patterns = [
                (r"\.call\s*\{", "reentrancy-call"),
                (r"\.delegatecall\s*\(", "delegatecall"),
                (r"tx\.origin", "tx-origin"),
                (r"selfdestruct\s*\(", "selfdestruct"),
                (r"block\.(timestamp|number)", "block-dependency"),
            ]
            for regex, name in solidity_patterns:
                if re.search(regex, diff):
                    hits.append(f"solidity:{name}")

        # Python patterns
        if any(lang.lower() in ["python", "py"] for lang in languages):
            python_patterns = [
                (r"subprocess\.(call|run|Popen)", "command-injection"),
                (r"os\.system\s*\(", "os-system"),
                (r"eval\s*\(", "eval"),
                (r"exec\s*\(", "exec"),
                (r"pickle\.loads?\s*\(", "pickle-deserialize"),
                (r"yaml\.load\s*\(", "yaml-unsafe"),
            ]
            for regex, name in python_patterns:
                if re.search(regex, diff):
                    hits.append(f"python:{name}")

        # JavaScript patterns
        if any(lang.lower() in ["javascript", "js", "typescript", "ts"] for lang in languages):
            js_patterns = [
                (r"innerHTML\s*=", "xss-innerhtml"),
                (r"eval\s*\(", "eval"),
                (r"document\.write\s*\(", "document-write"),
                (r"child_process", "command-injection"),
            ]
            for regex, name in js_patterns:
                if re.search(regex, diff):
                    hits.append(f"javascript:{name}")

        return hits


async def analyze_freshness(
    program: ProgramSignal,
    github_token: Optional[str] = None,
) -> FreshnessSignal:
    """
    Convenience function to analyze freshness for a program.

    Args:
        program: The bounty program to analyze
        github_token: Optional GitHub token for higher rate limits

    Returns:
        FreshnessSignal with risk score and boost multiplier
    """
    analyzer = FreshnessAnalyzer(github_token=github_token)
    return await analyzer.analyze(program)
