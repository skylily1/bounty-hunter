"""
Commit Classifier - Smart filtering for commit risk assessment.

Classifies commits into risk levels (LOW, MEDIUM, HIGH, CRITICAL) based on:
1. Keyword scoring (refactor=high, fix=negative)
2. Security-sensitive file path detection
3. Pattern matching on diff content

Includes logging for precision tracking and feedback loop.
"""

from __future__ import annotations

import json
import logging
import re
import sqlite3
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from pathlib import Path
from typing import Any, Optional

from bounty_hunter.strategy.hunt_types import CommitInfo

logger = logging.getLogger(__name__)


# =============================================================================
# Risk Levels
# =============================================================================

class RiskLevel(Enum):
    """Classification risk levels for commits."""
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    def __lt__(self, other: "RiskLevel") -> bool:
        order = {RiskLevel.LOW: 0, RiskLevel.MEDIUM: 1, RiskLevel.HIGH: 2, RiskLevel.CRITICAL: 3}
        return order[self] < order[other]

    def __le__(self, other: "RiskLevel") -> bool:
        return self == other or self < other

    def __gt__(self, other: "RiskLevel") -> bool:
        return not self <= other

    def __ge__(self, other: "RiskLevel") -> bool:
        return not self < other


# =============================================================================
# Keyword Scoring (imported from freshness.py for consistency)
# =============================================================================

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
    "transfer": 0.2,
    "withdraw": 0.2,
    "deposit": 0.15,
    "swap": 0.15,
    "stake": 0.15,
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
    "fix": -0.1,
    "patch": -0.1,
    "hotfix": -0.15,
    "security": 0.0,
    "vulnerability": -0.2,
    "cve": -0.3,
    "exploit": -0.2,
}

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
    r"oracle",
    r"flash",
    r"reentrancy",
    r"delegate",
]


# =============================================================================
# Built-in Pattern Matching
# =============================================================================

BUILTIN_PATTERNS: dict[str, list[tuple[str, str, float]]] = {
    # (regex, name, weight)
    "solidity": [
        (r"\.call\s*\{", "reentrancy-call", 0.5),
        (r"\.delegatecall\s*\(", "delegatecall", 0.5),
        (r"tx\.origin", "tx-origin", 0.4),
        (r"selfdestruct\s*\(", "selfdestruct", 0.4),
        (r"block\.(timestamp|number)", "block-dependency", 0.3),
        (r"assembly\s*\{", "inline-assembly", 0.3),
        (r"abi\.encodePacked", "hash-collision", 0.3),
    ],
    "python": [
        (r"subprocess\.(call|run|Popen)", "command-injection", 0.5),
        (r"os\.system\s*\(", "os-system", 0.5),
        (r"eval\s*\(", "eval", 0.4),
        (r"exec\s*\(", "exec", 0.4),
        (r"pickle\.loads?\s*\(", "pickle-deserialize", 0.5),
        (r"yaml\.load\s*\([^,)]+\)", "yaml-unsafe", 0.4),
        (r"__import__\s*\(", "dynamic-import", 0.3),
        (r"cursor\.execute\s*\([^,)]*%", "sql-injection", 0.5),
    ],
    "javascript": [
        (r"innerHTML\s*=", "xss-innerhtml", 0.4),
        (r"eval\s*\(", "eval", 0.4),
        (r"document\.write\s*\(", "document-write", 0.4),
        (r"child_process", "command-injection", 0.5),
        (r"dangerouslySetInnerHTML", "xss-react", 0.4),
    ],
    "rust": [
        (r"unsafe\s*\{", "unsafe-block", 0.3),
        (r"std::mem::transmute", "transmute", 0.5),
        (r"\.unwrap\(\)", "unwrap-panic", 0.2),
    ],
    "go": [
        (r"os/exec", "command-exec", 0.4),
        (r"text/template", "template-injection", 0.3),
        (r"unsafe\.Pointer", "unsafe-pointer", 0.4),
    ],
}


# =============================================================================
# Classification Result
# =============================================================================

@dataclass
class ClassificationResult:
    """Result of commit classification."""

    risk_level: RiskLevel
    confidence: float  # 0.0 - 1.0
    raw_score: float   # Unbounded score before level mapping

    # Contributing factors
    keyword_score: float = 0.0
    keyword_hits: list[str] = field(default_factory=list)
    path_score: float = 0.0
    sensitive_files: list[str] = field(default_factory=list)
    pattern_score: float = 0.0
    pattern_matches: list[str] = field(default_factory=list)

    # Explanation for human review
    explanation: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "risk_level": self.risk_level.value,
            "confidence": self.confidence,
            "raw_score": self.raw_score,
            "keyword_score": self.keyword_score,
            "keyword_hits": self.keyword_hits,
            "path_score": self.path_score,
            "sensitive_files": self.sensitive_files,
            "pattern_score": self.pattern_score,
            "pattern_matches": self.pattern_matches,
            "explanation": self.explanation,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ClassificationResult":
        return cls(
            risk_level=RiskLevel(data["risk_level"]),
            confidence=data["confidence"],
            raw_score=data["raw_score"],
            keyword_score=data.get("keyword_score", 0.0),
            keyword_hits=data.get("keyword_hits", []),
            path_score=data.get("path_score", 0.0),
            sensitive_files=data.get("sensitive_files", []),
            pattern_score=data.get("pattern_score", 0.0),
            pattern_matches=data.get("pattern_matches", []),
            explanation=data.get("explanation", ""),
        )


# =============================================================================
# Commit Classifier
# =============================================================================

class CommitClassifier:
    """
    Classifies commits into risk levels based on multiple signals.

    Uses keyword scoring, file path analysis, and pattern matching
    to determine if a commit is worth investigating.
    """

    # Thresholds for risk level mapping
    THRESHOLDS = {
        RiskLevel.LOW: 0.0,
        RiskLevel.MEDIUM: 0.3,
        RiskLevel.HIGH: 0.6,
        RiskLevel.CRITICAL: 0.9,
    }

    def __init__(self, pattern_tracker: Optional[Any] = None):
        """
        Initialize the classifier.

        Args:
            pattern_tracker: Optional PatternTracker for reliable patterns
        """
        self.pattern_tracker = pattern_tracker
        self._reliable_patterns: dict[str, list] = {}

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
            logger.debug(f"Loaded {sum(len(p) for p in self._reliable_patterns.values())} reliable patterns")
        except Exception as e:
            logger.warning(f"Failed to load patterns: {e}")

    def classify(
        self,
        commit: CommitInfo,
        languages: Optional[list[str]] = None,
    ) -> ClassificationResult:
        """
        Classify a commit based on summary and file paths.

        Args:
            commit: The commit to classify
            languages: Optional list of languages for pattern matching

        Returns:
            ClassificationResult with risk level and explanation
        """
        # 1. Keyword scoring
        keyword_score, keyword_hits = self._score_keywords(commit.summary)

        # 2. File path analysis
        path_score, sensitive_files = self._score_paths(commit.changed_files)

        # Calculate total score (no diff available)
        total_score = keyword_score + path_score

        # Map to risk level
        risk_level = self._score_to_level(total_score)

        # Calculate confidence (lower without diff analysis)
        confidence = min(0.7, 0.3 + abs(total_score) * 0.4)

        # Generate explanation
        explanation = self._generate_explanation(
            commit, keyword_hits, sensitive_files, [], total_score
        )

        return ClassificationResult(
            risk_level=risk_level,
            confidence=confidence,
            raw_score=total_score,
            keyword_score=keyword_score,
            keyword_hits=keyword_hits,
            path_score=path_score,
            sensitive_files=sensitive_files,
            pattern_score=0.0,
            pattern_matches=[],
            explanation=explanation,
        )

    def classify_with_diff(
        self,
        commit: CommitInfo,
        diff: str,
        languages: Optional[list[str]] = None,
    ) -> ClassificationResult:
        """
        Classify a commit with full diff analysis.

        This is more accurate but requires an API call to fetch the diff.

        Args:
            commit: The commit to classify
            diff: The diff content
            languages: Languages for pattern matching

        Returns:
            ClassificationResult with risk level and explanation
        """
        languages = languages or self._infer_languages(commit.changed_files)

        # 1. Keyword scoring
        keyword_score, keyword_hits = self._score_keywords(commit.summary)

        # 2. File path analysis
        path_score, sensitive_files = self._score_paths(commit.changed_files)

        # 3. Pattern matching on diff
        pattern_score, pattern_matches = self._score_patterns(diff, languages)

        # Calculate total score
        total_score = keyword_score + path_score + pattern_score

        # Map to risk level
        risk_level = self._score_to_level(total_score)

        # Calculate confidence (higher with diff analysis)
        base_confidence = 0.5
        if pattern_matches:
            base_confidence += 0.3  # Pattern hits increase confidence
        if sensitive_files:
            base_confidence += 0.1
        confidence = min(0.95, base_confidence + abs(total_score) * 0.2)

        # Generate explanation
        explanation = self._generate_explanation(
            commit, keyword_hits, sensitive_files, pattern_matches, total_score
        )

        return ClassificationResult(
            risk_level=risk_level,
            confidence=confidence,
            raw_score=total_score,
            keyword_score=keyword_score,
            keyword_hits=keyword_hits,
            path_score=path_score,
            sensitive_files=sensitive_files,
            pattern_score=pattern_score,
            pattern_matches=pattern_matches,
            explanation=explanation,
        )

    def _score_keywords(self, text: str) -> tuple[float, list[str]]:
        """Score text for opportunity keywords."""
        text_lower = text.lower()
        score = 0.0
        hits = []

        for keyword, weight in OPPORTUNITY_KEYWORDS.items():
            if keyword in text_lower:
                score += weight
                if weight > 0:
                    hits.append(f"{keyword}(+{weight})")
                elif weight < 0:
                    hits.append(f"{keyword}({weight})")

        return score, hits

    def _score_paths(self, paths: list[str]) -> tuple[float, list[str]]:
        """Score file paths for security sensitivity."""
        score = 0.0
        sensitive = []

        for path in paths:
            path_lower = path.lower()
            for pattern in SECURITY_SENSITIVE_PATTERNS:
                if re.search(pattern, path_lower):
                    score += 0.2
                    sensitive.append(path)
                    break  # Only count each file once

        return min(score, 1.0), sensitive[:10]  # Cap at 1.0

    def _score_patterns(self, diff: str, languages: list[str]) -> tuple[float, list[str]]:
        """Score diff against security patterns."""
        score = 0.0
        matches = []

        # First check reliable patterns from tracker
        for lang in languages:
            lang_lower = lang.lower()
            patterns = self._reliable_patterns.get(lang_lower, [])

            for pattern in patterns:
                try:
                    regex = getattr(pattern, 'regex', None) or getattr(pattern, 'pattern', None)
                    if regex and re.search(regex, diff):
                        pattern_name = getattr(pattern, 'name', pattern.id)
                        matches.append(f"{lang}:{pattern_name}")
                        score += 0.4  # Reliable pattern hit
                except Exception:
                    continue

        # Then check builtin patterns
        for lang in languages:
            lang_lower = lang.lower()
            # Map common variations
            if lang_lower in ["sol"]:
                lang_lower = "solidity"
            elif lang_lower in ["py"]:
                lang_lower = "python"
            elif lang_lower in ["js", "ts", "typescript"]:
                lang_lower = "javascript"

            patterns = BUILTIN_PATTERNS.get(lang_lower, [])
            for regex, name, weight in patterns:
                try:
                    if re.search(regex, diff):
                        match_name = f"{lang_lower}:{name}"
                        if match_name not in matches:  # Avoid duplicates
                            matches.append(match_name)
                            score += weight
                except Exception:
                    continue

        return score, matches[:10]

    def _score_to_level(self, score: float) -> RiskLevel:
        """Map raw score to risk level."""
        if score >= self.THRESHOLDS[RiskLevel.CRITICAL]:
            return RiskLevel.CRITICAL
        elif score >= self.THRESHOLDS[RiskLevel.HIGH]:
            return RiskLevel.HIGH
        elif score >= self.THRESHOLDS[RiskLevel.MEDIUM]:
            return RiskLevel.MEDIUM
        else:
            return RiskLevel.LOW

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
            ".php": "php",
        }

        for f in files:
            for ext, lang in ext_map.items():
                if f.endswith(ext):
                    languages.add(lang)

        return list(languages) or ["unknown"]

    def _generate_explanation(
        self,
        commit: CommitInfo,
        keyword_hits: list[str],
        sensitive_files: list[str],
        pattern_matches: list[str],
        total_score: float,
    ) -> str:
        """Generate human-readable explanation."""
        parts = []

        if pattern_matches:
            parts.append(f"Pattern matches: {', '.join(pattern_matches[:3])}")

        if keyword_hits:
            positive = [h for h in keyword_hits if "(+" in h]
            if positive:
                parts.append(f"Keywords: {', '.join(h.split('(')[0] for h in positive[:3])}")

        if sensitive_files:
            parts.append(f"Sensitive files: {', '.join(sensitive_files[:2])}")

        if not parts:
            if total_score <= 0:
                parts.append("No significant risk indicators")
            else:
                parts.append("Minor risk indicators detected")

        return ". ".join(parts) + f" (score: {total_score:.2f})"


# =============================================================================
# Classification Log (SQLite)
# =============================================================================

class ClassificationLog:
    """
    SQLite-based log for tracking classification outcomes.

    Enables precision measurement and feedback loop.
    """

    def __init__(self, db_path: Optional[Path] = None):
        """
        Initialize the classification log.

        Args:
            db_path: Path to SQLite database. Defaults to .agent-builder/hunt/classifications.db
        """
        self.db_path = db_path or Path(".agent-builder/hunt/classifications.db")
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _init_schema(self) -> None:
        """Create database schema if not exists."""
        with sqlite3.connect(self.db_path) as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS classifications (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    commit_id TEXT NOT NULL,
                    program_id TEXT,
                    repo TEXT,
                    commit_sha TEXT,
                    commit_summary TEXT,
                    risk_level TEXT NOT NULL,
                    confidence REAL,
                    raw_score REAL,
                    classification_json TEXT,
                    classified_at TEXT NOT NULL,

                    -- Outcome tracking
                    led_to_finding INTEGER DEFAULT NULL,
                    finding_id TEXT,
                    outcome_recorded_at TEXT,

                    -- Metadata
                    acknowledged INTEGER DEFAULT 0,
                    notes TEXT
                )
            """)
            conn.execute("""
                CREATE INDEX IF NOT EXISTS idx_classifications_risk_level
                ON classifications(risk_level)
            """)
            conn.execute("""
                CREATE INDEX IF NOT EXISTS idx_classifications_program
                ON classifications(program_id)
            """)
            conn.execute("""
                CREATE INDEX IF NOT EXISTS idx_classifications_outcome
                ON classifications(led_to_finding)
            """)
            conn.commit()

    def log_classification(
        self,
        commit_id: str,
        result: ClassificationResult,
        program_id: Optional[str] = None,
        repo: Optional[str] = None,
        commit_sha: Optional[str] = None,
        commit_summary: Optional[str] = None,
    ) -> int:
        """
        Log a classification result.

        Args:
            commit_id: Unique identifier for the commit
            result: The classification result
            program_id: Optional program identifier
            repo: Optional repository name
            commit_sha: Optional commit SHA
            commit_summary: Optional commit message

        Returns:
            Database row ID
        """
        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.execute("""
                INSERT INTO classifications (
                    commit_id, program_id, repo, commit_sha, commit_summary,
                    risk_level, confidence, raw_score, classification_json,
                    classified_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                commit_id,
                program_id,
                repo,
                commit_sha,
                commit_summary,
                result.risk_level.value,
                result.confidence,
                result.raw_score,
                json.dumps(result.to_dict()),
                datetime.now().isoformat(),
            ))
            conn.commit()
            return cursor.lastrowid

    def record_outcome(
        self,
        commit_id: str,
        led_to_finding: bool,
        finding_id: Optional[str] = None,
        notes: Optional[str] = None,
    ) -> bool:
        """
        Record whether a classified commit led to a real finding.

        Args:
            commit_id: The commit identifier
            led_to_finding: Whether the commit led to a security finding
            finding_id: Optional ID of the finding
            notes: Optional notes about the outcome

        Returns:
            True if updated, False if commit not found
        """
        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.execute("""
                UPDATE classifications
                SET led_to_finding = ?,
                    finding_id = ?,
                    outcome_recorded_at = ?,
                    notes = COALESCE(?, notes)
                WHERE commit_id = ?
            """, (
                1 if led_to_finding else 0,
                finding_id,
                datetime.now().isoformat(),
                notes,
                commit_id,
            ))
            conn.commit()
            return cursor.rowcount > 0

    def get_precision_stats(self) -> dict[str, dict[str, Any]]:
        """
        Get precision statistics by risk level.

        Returns:
            Dict mapping risk level to stats (total, with_outcome, led_to_finding, precision)
        """
        stats = {}

        with sqlite3.connect(self.db_path) as conn:
            for level in RiskLevel:
                row = conn.execute("""
                    SELECT
                        COUNT(*) as total,
                        SUM(CASE WHEN led_to_finding IS NOT NULL THEN 1 ELSE 0 END) as with_outcome,
                        SUM(CASE WHEN led_to_finding = 1 THEN 1 ELSE 0 END) as findings
                    FROM classifications
                    WHERE risk_level = ?
                """, (level.value,)).fetchone()

                total, with_outcome, findings = row
                # Handle None values from SUM on empty result sets
                total = total or 0
                with_outcome = with_outcome or 0
                findings = findings or 0
                precision = findings / with_outcome if with_outcome > 0 else None

                stats[level.value] = {
                    "total": total,
                    "with_outcome": with_outcome,
                    "led_to_finding": findings,
                    "precision": precision,
                }

        return stats

    def get_recent_classifications(
        self,
        limit: int = 50,
        risk_level: Optional[RiskLevel] = None,
        program_id: Optional[str] = None,
    ) -> list[dict[str, Any]]:
        """
        Get recent classifications.

        Args:
            limit: Max number of results
            risk_level: Optional filter by risk level
            program_id: Optional filter by program

        Returns:
            List of classification records
        """
        query = "SELECT * FROM classifications WHERE 1=1"
        params = []

        if risk_level:
            query += " AND risk_level = ?"
            params.append(risk_level.value)

        if program_id:
            query += " AND program_id = ?"
            params.append(program_id)

        query += " ORDER BY classified_at DESC LIMIT ?"
        params.append(limit)

        with sqlite3.connect(self.db_path) as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute(query, params).fetchall()
            return [dict(row) for row in rows]

    def get_unacknowledged(
        self,
        min_risk_level: RiskLevel = RiskLevel.HIGH,
    ) -> list[dict[str, Any]]:
        """
        Get classifications that haven't been acknowledged.

        Args:
            min_risk_level: Minimum risk level to include

        Returns:
            List of unacknowledged classification records
        """
        # Map risk levels to numeric values for comparison
        level_order = {
            RiskLevel.LOW.value: 0,
            RiskLevel.MEDIUM.value: 1,
            RiskLevel.HIGH.value: 2,
            RiskLevel.CRITICAL.value: 3,
        }
        min_order = level_order[min_risk_level.value]

        with sqlite3.connect(self.db_path) as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute("""
                SELECT * FROM classifications
                WHERE acknowledged = 0
                ORDER BY classified_at DESC
            """).fetchall()

            # Filter by risk level
            return [
                dict(row) for row in rows
                if level_order.get(row["risk_level"], 0) >= min_order
            ]

    def acknowledge(self, commit_id: str) -> bool:
        """Mark a classification as acknowledged."""
        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.execute("""
                UPDATE classifications
                SET acknowledged = 1
                WHERE commit_id = ?
            """, (commit_id,))
            conn.commit()
            return cursor.rowcount > 0

    def count_by_level(self, since_days: int = 7) -> dict[str, int]:
        """
        Count classifications by level in the last N days.

        Args:
            since_days: Number of days to look back

        Returns:
            Dict mapping risk level to count
        """
        since = datetime.now().replace(hour=0, minute=0, second=0, microsecond=0)
        since = since.isoformat()

        counts = {level.value: 0 for level in RiskLevel}

        with sqlite3.connect(self.db_path) as conn:
            rows = conn.execute("""
                SELECT risk_level, COUNT(*) as count
                FROM classifications
                WHERE classified_at >= date('now', ?)
                GROUP BY risk_level
            """, (f"-{since_days} days",)).fetchall()

            for risk_level, count in rows:
                counts[risk_level] = count

        return counts
