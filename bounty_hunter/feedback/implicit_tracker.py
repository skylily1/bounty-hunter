"""
Implicit Feedback Tracker - Signal-to-Noise Measurement

This module passively collects "implicit feedback" signals that measure
the system's effectiveness without requiring explicit user input:

1. **Finding Survival Rate**: If a finding's code location is modified in
   the final merge, it was likely a true positive. If unchanged, likely false.

2. **Pattern Performance**: Aggregate survival rates per pattern to identify
   which patterns have high precision vs. high noise.

3. **Language Performance**: Track which languages have the best/worst
   signal-to-noise ratios.

The data enables:
- Automatic pattern tuning (lower weight for noisy patterns)
- Confidence scoring for findings
- Evidence for the "Superhuman Coder" vision

Database Schema:
    findings (id, pattern_id, file_path, line, severity, pr_number, created_at)
    feedback (finding_id, feedback_type, evidence, created_at)
    pattern_stats (pattern_id, total, true_positive, false_positive, precision)
"""

from __future__ import annotations

import json
import logging
import math
import sqlite3
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from pathlib import Path
from typing import Literal, Optional
import hashlib

# Try to import scipy for Beta distribution, fall back to approximation
try:
    from scipy import stats as scipy_stats
    HAS_SCIPY = True
except ImportError:
    HAS_SCIPY = False

logger = logging.getLogger(__name__)


class FeedbackType(Enum):
    """Types of implicit feedback signals."""
    # The code at the finding location was modified in the final merge
    LIKELY_TRUE_POSITIVE = "likely_true_positive"

    # The code at the finding location was NOT modified (unchanged)
    LIKELY_FALSE_POSITIVE = "likely_false_positive"

    # The finding was in a file that was entirely removed
    FILE_DELETED = "file_deleted"

    # The finding was explicitly dismissed via UI/CLI
    USER_DISMISSED = "user_dismissed"

    # The finding was explicitly confirmed via UI/CLI
    USER_CONFIRMED = "user_confirmed"

    # The finding was auto-fixed by the system
    AUTO_FIXED = "auto_fixed"

    # Unknown/inconclusive
    UNKNOWN = "unknown"


@dataclass
class TrackedFinding:
    """A finding that's being tracked for feedback."""
    id: str
    pattern_id: str
    file_path: str
    line: int
    severity: str
    language: str
    pr_number: Optional[str] = None
    commit_sha: Optional[str] = None
    code_hash: str = ""  # Hash of the code at finding location
    created_at: str = ""
    feedback_type: Optional[FeedbackType] = None
    feedback_evidence: str = ""

    def __post_init__(self):
        if not self.created_at:
            self.created_at = datetime.now().isoformat()


@dataclass
class PatternStats:
    """Aggregate statistics for a pattern."""
    pattern_id: str
    total_findings: int = 0
    true_positives: int = 0
    false_positives: int = 0
    unknown: int = 0

    @property
    def precision(self) -> float:
        """Calculate precision (TP / (TP + FP))."""
        confirmed = self.true_positives + self.false_positives
        if confirmed == 0:
            return 0.5  # Unknown, assume 50%
        return self.true_positives / confirmed

    @property
    def noise_ratio(self) -> float:
        """Calculate noise ratio (FP / total)."""
        if self.total_findings == 0:
            return 0.0
        return self.false_positives / self.total_findings


@dataclass
class BayesianPatternStats:
    """Pattern statistics with Bayesian confidence intervals.

    Uses Beta distribution for rigorous precision estimation:
    - Confidence intervals capture uncertainty from sample size
    - Human verdicts weighted 100%, high-confidence LLM verdicts 30%
    - Tier decisions based on CI bounds, not point estimates
    - Temporal decay: recent verdicts count more than old ones

    Example:
        stats = BayesianPatternStats("SOL-RET-002", human_tp=90, human_fp=10)
        print(stats.precision)           # 0.90
        print(stats.confidence_interval) # (0.83, 0.95)
        print(stats.tier_decision())     # "llm_verify" (CI_low=0.83 < 0.90)

        # With temporal decay
        stats_decayed = stats.with_decay(decayed_human_tp=85.2, decayed_human_fp=9.1)
        print(stats_decayed.precision)   # Slightly different due to decay
    """
    pattern_id: str

    # Counts by source (human = ground truth, LLM = provisional)
    human_tp: int = 0
    human_fp: int = 0
    llm_tp: int = 0
    llm_fp: int = 0

    # Temporal tracking
    last_updated: str = ""
    created_at: str = ""

    # Priors (uninformative Beta(1,1) by default)
    prior_alpha: float = 1.0
    prior_beta: float = 1.0

    # LLM weight factor (0.3 = LLM verdicts count as 30% of human verdicts)
    llm_weight: float = 0.3

    # Temporal decay: half-life in days (90 = verdicts lose half weight every 90 days)
    # Set to 0 to disable decay (use raw counts)
    decay_half_life_days: float = 90.0

    # Decayed counts (computed from verdict timestamps, not stored in DB)
    # These override the raw counts when set
    decayed_human_tp: Optional[float] = None
    decayed_human_fp: Optional[float] = None
    decayed_llm_tp: Optional[float] = None
    decayed_llm_fp: Optional[float] = None

    def __post_init__(self):
        if not self.created_at:
            self.created_at = datetime.now().isoformat()
        if not self.last_updated:
            self.last_updated = self.created_at

    @property
    def effective_human_tp(self) -> float:
        """Human TPs with temporal decay applied (if available)."""
        return self.decayed_human_tp if self.decayed_human_tp is not None else float(self.human_tp)

    @property
    def effective_human_fp(self) -> float:
        """Human FPs with temporal decay applied (if available)."""
        return self.decayed_human_fp if self.decayed_human_fp is not None else float(self.human_fp)

    @property
    def effective_llm_tp(self) -> float:
        """LLM TPs with temporal decay applied (if available)."""
        return self.decayed_llm_tp if self.decayed_llm_tp is not None else float(self.llm_tp)

    @property
    def effective_llm_fp(self) -> float:
        """LLM FPs with temporal decay applied (if available)."""
        return self.decayed_llm_fp if self.decayed_llm_fp is not None else float(self.llm_fp)

    @property
    def sample_size(self) -> int:
        """Effective sample size (human + weighted LLM), with decay if available."""
        human_n = self.effective_human_tp + self.effective_human_fp
        llm_n = self.effective_llm_tp + self.effective_llm_fp
        return int(human_n + self.llm_weight * llm_n)

    @property
    def human_sample_size(self) -> int:
        """Human-only sample size (with decay if available)."""
        return int(self.effective_human_tp + self.effective_human_fp)

    @property
    def weighted_tp(self) -> float:
        """Human TPs count full, LLM TPs count at llm_weight (with decay)."""
        return self.effective_human_tp + self.llm_weight * self.effective_llm_tp

    @property
    def weighted_fp(self) -> float:
        """Human FPs count full, LLM FPs count at llm_weight (with decay)."""
        return self.effective_human_fp + self.llm_weight * self.effective_llm_fp

    @property
    def has_decay(self) -> bool:
        """True if temporal decay values have been computed."""
        return self.decayed_human_tp is not None

    @property
    def alpha(self) -> float:
        """Posterior alpha parameter (prior + weighted TP)."""
        return self.prior_alpha + self.weighted_tp

    @property
    def beta(self) -> float:
        """Posterior beta parameter (prior + weighted FP)."""
        return self.prior_beta + self.weighted_fp

    @property
    def precision(self) -> float:
        """Expected precision (mean of Beta posterior).

        Returns value between 0 and 1.
        With uninformative prior and no data, returns 0.5.
        """
        return self.alpha / (self.alpha + self.beta)

    @property
    def variance(self) -> float:
        """Variance of the precision estimate.

        Higher variance = less confident in the precision estimate.
        """
        a, b = self.alpha, self.beta
        return (a * b) / ((a + b) ** 2 * (a + b + 1))

    @property
    def std_dev(self) -> float:
        """Standard deviation of precision estimate."""
        return math.sqrt(self.variance)

    @property
    def confidence_interval(self) -> tuple[float, float]:
        """95% credible interval for precision.

        Uses scipy.stats.beta if available, otherwise uses
        normal approximation (less accurate for small samples).
        """
        if HAS_SCIPY:
            dist = scipy_stats.beta(self.alpha, self.beta)
            return (dist.ppf(0.025), dist.ppf(0.975))
        else:
            # Normal approximation fallback (less accurate for small n)
            # CI = mean ± 1.96 * std_dev, clamped to [0, 1]
            mean = self.precision
            margin = 1.96 * self.std_dev
            return (max(0.0, mean - margin), min(1.0, mean + margin))

    @property
    def ci_width(self) -> float:
        """Width of confidence interval (uncertainty measure).

        Smaller = more confident. Use this to prioritize uncertain patterns
        for active learning.
        """
        ci = self.confidence_interval
        return ci[1] - ci[0]

    def tier_decision(
        self,
        auto_accept_threshold: float = 0.90,
        auto_reject_threshold: float = 0.10,
        min_samples: int = 50,
    ) -> Literal["auto_accept", "auto_reject", "llm_verify"]:
        """Decide tier based on confidence interval bounds.

        This is the key insight: use CI bounds, not point estimates.
        A pattern needs CI_lower > threshold to auto-accept, meaning
        we're CONFIDENT it's good, not just hopeful.

        Args:
            auto_accept_threshold: CI lower bound must exceed this (default 0.90)
            auto_reject_threshold: CI upper bound must be below this (default 0.10)
            min_samples: Minimum samples before making auto-decisions (default 50)

        Returns:
            "auto_accept": Pattern is reliably accurate, skip LLM
            "auto_reject": Pattern is reliably noise, skip LLM
            "llm_verify": Uncertain, needs LLM verification
        """
        ci_low, ci_high = self.confidence_interval

        # Not enough data - always verify
        if self.sample_size < min_samples:
            return "llm_verify"

        # Lower bound of CI > threshold - confident it's good
        if ci_low > auto_accept_threshold:
            return "auto_accept"

        # Upper bound of CI < threshold - confident it's noise
        if ci_high < auto_reject_threshold:
            return "auto_reject"

        return "llm_verify"

    def update(
        self,
        is_tp: bool,
        source: Literal["human", "llm"],
        llm_confidence: float = 0.0,
    ) -> None:
        """Bayesian update with new evidence.

        Args:
            is_tp: True if true positive, False if false positive
            source: "human" for ground truth, "llm" for provisional
            llm_confidence: LLM confidence (only update if >= 0.85)
        """
        if source == "human":
            if is_tp:
                self.human_tp += 1
            else:
                self.human_fp += 1
        elif source == "llm" and llm_confidence >= 0.85:
            # Only learn from high-confidence LLM verdicts
            if is_tp:
                self.llm_tp += 1
            else:
                self.llm_fp += 1
        # Low-confidence LLM verdicts don't update stats

        self.last_updated = datetime.now().isoformat()

    def to_dict(self) -> dict:
        """Convert to dictionary for JSON serialization."""
        ci = self.confidence_interval
        result = {
            "pattern_id": self.pattern_id,
            "human_tp": self.human_tp,
            "human_fp": self.human_fp,
            "llm_tp": self.llm_tp,
            "llm_fp": self.llm_fp,
            "precision": round(self.precision, 4),
            "ci_low": round(ci[0], 4),
            "ci_high": round(ci[1], 4),
            "ci_width": round(self.ci_width, 4),
            "sample_size": self.sample_size,
            "tier": self.tier_decision(),
            "last_updated": self.last_updated,
        }
        # Include decay info if available
        if self.has_decay:
            result["decayed"] = True
            result["decay_half_life_days"] = self.decay_half_life_days
            result["effective_human_tp"] = round(self.effective_human_tp, 2)
            result["effective_human_fp"] = round(self.effective_human_fp, 2)
        return result

    def with_decay(
        self,
        decayed_human_tp: float,
        decayed_human_fp: float,
        decayed_llm_tp: float = 0.0,
        decayed_llm_fp: float = 0.0,
    ) -> "BayesianPatternStats":
        """Create a copy with decayed counts applied.

        The decayed counts are computed externally from verdict timestamps
        and passed in. This returns a new stats object that uses the
        decayed values for all precision/CI calculations.

        Args:
            decayed_human_tp: Time-weighted human true positive count
            decayed_human_fp: Time-weighted human false positive count
            decayed_llm_tp: Time-weighted LLM true positive count
            decayed_llm_fp: Time-weighted LLM false positive count

        Returns:
            New BayesianPatternStats with decay applied
        """
        return BayesianPatternStats(
            pattern_id=self.pattern_id,
            human_tp=self.human_tp,
            human_fp=self.human_fp,
            llm_tp=self.llm_tp,
            llm_fp=self.llm_fp,
            last_updated=self.last_updated,
            created_at=self.created_at,
            prior_alpha=self.prior_alpha,
            prior_beta=self.prior_beta,
            llm_weight=self.llm_weight,
            decay_half_life_days=self.decay_half_life_days,
            decayed_human_tp=decayed_human_tp,
            decayed_human_fp=decayed_human_fp,
            decayed_llm_tp=decayed_llm_tp,
            decayed_llm_fp=decayed_llm_fp,
        )

    @staticmethod
    def compute_decay_weight(
        verdict_timestamp: str,
        reference_time: Optional[datetime] = None,
        half_life_days: float = 90.0,
    ) -> float:
        """Compute exponential decay weight for a verdict.

        Recent verdicts get weight close to 1.0, old verdicts approach 0.

        Args:
            verdict_timestamp: ISO format timestamp of the verdict
            reference_time: Time to measure from (default: now)
            half_life_days: Days until verdict loses half its weight

        Returns:
            Weight between 0 and 1 (1 = now, 0.5 = at half-life, etc.)

        Example:
            # Verdict from 90 days ago with 90-day half-life
            weight = compute_decay_weight("2025-11-01T00:00:00", half_life_days=90)
            # weight ≈ 0.5

            # Verdict from today
            weight = compute_decay_weight(datetime.now().isoformat())
            # weight ≈ 1.0
        """
        if not verdict_timestamp:
            return 1.0  # No timestamp = assume recent

        if reference_time is None:
            reference_time = datetime.now()

        try:
            # Parse ISO format timestamp
            verdict_time = datetime.fromisoformat(verdict_timestamp.replace("Z", "+00:00"))
            # Make naive if reference is naive
            if reference_time.tzinfo is None and verdict_time.tzinfo is not None:
                verdict_time = verdict_time.replace(tzinfo=None)

            age_days = (reference_time - verdict_time).total_seconds() / 86400
            if age_days < 0:
                return 1.0  # Future timestamp, treat as now

            # Exponential decay: weight = 0.5^(age / half_life)
            # This gives: age=0 → 1.0, age=half_life → 0.5, age=2*half_life → 0.25
            decay_rate = math.log(2) / half_life_days
            return math.exp(-decay_rate * age_days)
        except (ValueError, TypeError):
            return 1.0  # Invalid timestamp = assume recent

    @classmethod
    def from_row(cls, row: tuple) -> "BayesianPatternStats":
        """Create from database row."""
        return cls(
            pattern_id=row[0],
            human_tp=row[1] or 0,
            human_fp=row[2] or 0,
            llm_tp=row[3] or 0,
            llm_fp=row[4] or 0,
            prior_alpha=row[5] or 1.0,
            prior_beta=row[6] or 1.0,
            created_at=row[7] or "",
            last_updated=row[8] or "",
        )


@dataclass
class FixOutcome:
    """Tracks the outcome of a fix attempt through validation gates.

    Used to learn which patterns produce fixable findings and which
    consistently fail at specific stages.
    """
    finding_id: str
    pattern_id: str
    fix_generated: bool
    fix_applied: bool

    # Validation gates (in order of execution)
    syntax_valid: Optional[bool] = None      # py_compile / solc --check
    imports_valid: Optional[bool] = None     # try importing the module
    types_valid: Optional[bool] = None       # mypy / tsc --noEmit
    tests_pass: Optional[bool] = None        # pytest / forge test

    # Final result after rescan
    rescan_result: str = ""  # "resolved" | "partial" | "unchanged" | "worse"

    # Failure details
    failure_stage: str = ""   # "syntax" | "import" | "type" | "test" | "rescan"
    failure_message: str = ""

    # Metadata for analysis
    language: str = ""
    fix_confidence: float = 0.0
    rag_used: bool = False
    timestamp: str = ""

    def __post_init__(self):
        if not self.timestamp:
            self.timestamp = datetime.now().isoformat()

    @property
    def validation_passed(self) -> bool:
        """True if all validation gates passed."""
        return all([
            self.syntax_valid is True,
            self.imports_valid is True,
            self.types_valid is True,
            self.tests_pass is True,
        ])

    @property
    def fix_successful(self) -> bool:
        """True if fix was applied and resolved the finding."""
        return self.fix_applied and self.rescan_result == "resolved"


class FeedbackStore:
    """SQLite-backed storage for implicit feedback data."""

    def __init__(self, db_path: Path):
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _init_db(self) -> None:
        """Initialize database schema."""
        conn = sqlite3.connect(str(self.db_path))
        try:
            conn.executescript("""
                CREATE TABLE IF NOT EXISTS findings (
                    id TEXT PRIMARY KEY,
                    pattern_id TEXT NOT NULL,
                    file_path TEXT NOT NULL,
                    line INTEGER NOT NULL,
                    severity TEXT NOT NULL,
                    language TEXT NOT NULL,
                    pr_number TEXT,
                    commit_sha TEXT,
                    code_hash TEXT,
                    verdict TEXT,
                    scan_id TEXT,
                    confidence REAL,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS feedback (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    finding_id TEXT NOT NULL,
                    feedback_type TEXT NOT NULL,
                    evidence TEXT,
                    created_at TEXT NOT NULL,
                    FOREIGN KEY (finding_id) REFERENCES findings(id)
                );

                CREATE TABLE IF NOT EXISTS pattern_stats (
                    pattern_id TEXT PRIMARY KEY,
                    total_findings INTEGER DEFAULT 0,
                    true_positives INTEGER DEFAULT 0,
                    false_positives INTEGER DEFAULT 0,
                    unknown INTEGER DEFAULT 0,
                    last_updated TEXT
                );

                CREATE INDEX IF NOT EXISTS idx_findings_pattern ON findings(pattern_id);
                CREATE INDEX IF NOT EXISTS idx_findings_pr ON findings(pr_number);
                CREATE INDEX IF NOT EXISTS idx_findings_file ON findings(file_path);
                -- Note: idx_findings_scan created in _migrate_columns after scan_id column exists
                CREATE INDEX IF NOT EXISTS idx_feedback_finding ON feedback(finding_id);

                CREATE TABLE IF NOT EXISTS fix_outcomes (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    finding_id TEXT NOT NULL,
                    pattern_id TEXT NOT NULL,
                    fix_generated INTEGER NOT NULL,
                    fix_applied INTEGER NOT NULL,
                    syntax_valid INTEGER,
                    imports_valid INTEGER,
                    types_valid INTEGER,
                    tests_pass INTEGER,
                    rescan_result TEXT,
                    failure_stage TEXT,
                    failure_message TEXT,
                    language TEXT,
                    fix_confidence REAL,
                    rag_used INTEGER DEFAULT 0,
                    timestamp TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_fix_outcomes_finding ON fix_outcomes(finding_id);
                CREATE INDEX IF NOT EXISTS idx_fix_outcomes_pattern ON fix_outcomes(pattern_id);
                CREATE INDEX IF NOT EXISTS idx_fix_outcomes_language ON fix_outcomes(language);

                -- Bayesian pattern stats with human/LLM split
                CREATE TABLE IF NOT EXISTS bayesian_pattern_stats (
                    pattern_id TEXT PRIMARY KEY,
                    human_tp INTEGER DEFAULT 0,
                    human_fp INTEGER DEFAULT 0,
                    llm_tp INTEGER DEFAULT 0,
                    llm_fp INTEGER DEFAULT 0,
                    prior_alpha REAL DEFAULT 1.0,
                    prior_beta REAL DEFAULT 1.0,
                    created_at TEXT,
                    last_updated TEXT
                );

                CREATE INDEX IF NOT EXISTS idx_bayesian_pattern ON bayesian_pattern_stats(pattern_id);

                -- Enhanced finding verdicts with source tracking
                CREATE TABLE IF NOT EXISTS finding_verdicts (
                    finding_id TEXT PRIMARY KEY,
                    pattern_id TEXT,
                    file_path TEXT,
                    line INTEGER,
                    code_hash TEXT,
                    llm_verdict TEXT,
                    llm_confidence REAL,
                    llm_reasoning TEXT,
                    human_verdict TEXT,
                    human_source TEXT,
                    human_timestamp TEXT,
                    tier_decision TEXT,
                    skip_llm INTEGER DEFAULT 0,
                    spot_checked INTEGER DEFAULT 0,
                    spot_check_agreed INTEGER,
                    created_at TEXT
                );

                CREATE INDEX IF NOT EXISTS idx_verdicts_pattern ON finding_verdicts(pattern_id);
                CREATE INDEX IF NOT EXISTS idx_verdicts_created ON finding_verdicts(created_at);
            """)
            # Migrate existing databases: add new columns if missing
            self._migrate_columns(conn)
            conn.commit()
        finally:
            conn.close()

    def _migrate_columns(self, conn: sqlite3.Connection) -> None:
        """Add new columns to existing databases (safe to call repeatedly)."""
        existing = {
            row[1] for row in conn.execute("PRAGMA table_info(findings)").fetchall()
        }
        for col, col_type in [
            ("verdict", "TEXT"),
            ("scan_id", "TEXT"),
            ("confidence", "REAL"),
        ]:
            if col not in existing:
                conn.execute(f"ALTER TABLE findings ADD COLUMN {col} {col_type}")
                logger.info("Migrated findings table: added column %s", col)

        # Create index on scan_id after ensuring column exists
        if "scan_id" in existing or "scan_id" not in existing:
            # Always try to create the index (IF NOT EXISTS handles duplicates)
            try:
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_findings_scan ON findings(scan_id)"
                )
            except sqlite3.OperationalError:
                pass  # Column might still not exist in edge cases

    def track_finding(self, finding: TrackedFinding) -> None:
        """Track a new finding for feedback collection."""
        conn = sqlite3.connect(str(self.db_path))
        try:
            conn.execute("""
                INSERT OR REPLACE INTO findings
                (id, pattern_id, file_path, line, severity, language, pr_number, commit_sha, code_hash, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                finding.id,
                finding.pattern_id,
                finding.file_path,
                finding.line,
                finding.severity,
                finding.language,
                finding.pr_number,
                finding.commit_sha,
                finding.code_hash,
                finding.created_at,
            ))
            conn.commit()
        finally:
            conn.close()

    def record_feedback(
        self,
        finding_id: str,
        feedback_type: FeedbackType,
        evidence: str = "",
    ) -> None:
        """Record feedback for a finding."""
        conn = sqlite3.connect(str(self.db_path))
        try:
            # Insert feedback
            conn.execute("""
                INSERT INTO feedback (finding_id, feedback_type, evidence, created_at)
                VALUES (?, ?, ?, ?)
            """, (finding_id, feedback_type.value, evidence, datetime.now().isoformat()))

            # Get pattern_id for the finding
            cursor = conn.execute(
                "SELECT pattern_id FROM findings WHERE id = ?",
                (finding_id,)
            )
            row = cursor.fetchone()
            if row:
                pattern_id = row[0]
                self._update_pattern_stats(conn, pattern_id, feedback_type)

            conn.commit()
        finally:
            conn.close()

    def _update_pattern_stats(
        self,
        conn: sqlite3.Connection,
        pattern_id: str,
        feedback_type: FeedbackType,
    ) -> None:
        """Update aggregate pattern statistics."""
        # Ensure pattern exists
        conn.execute("""
            INSERT OR IGNORE INTO pattern_stats (pattern_id, total_findings, true_positives, false_positives, unknown, last_updated)
            VALUES (?, 0, 0, 0, 0, ?)
        """, (pattern_id, datetime.now().isoformat()))

        # Update counts
        if feedback_type in (FeedbackType.LIKELY_TRUE_POSITIVE, FeedbackType.USER_CONFIRMED, FeedbackType.AUTO_FIXED):
            conn.execute("""
                UPDATE pattern_stats
                SET true_positives = true_positives + 1, last_updated = ?
                WHERE pattern_id = ?
            """, (datetime.now().isoformat(), pattern_id))
        elif feedback_type in (FeedbackType.LIKELY_FALSE_POSITIVE, FeedbackType.USER_DISMISSED):
            conn.execute("""
                UPDATE pattern_stats
                SET false_positives = false_positives + 1, last_updated = ?
                WHERE pattern_id = ?
            """, (datetime.now().isoformat(), pattern_id))
        else:
            conn.execute("""
                UPDATE pattern_stats
                SET unknown = unknown + 1, last_updated = ?
                WHERE pattern_id = ?
            """, (datetime.now().isoformat(), pattern_id))

    def get_findings_for_pr(self, pr_number: str) -> list[TrackedFinding]:
        """Get all findings associated with a PR."""
        conn = sqlite3.connect(str(self.db_path))
        try:
            cursor = conn.execute("""
                SELECT id, pattern_id, file_path, line, severity, language, pr_number, commit_sha, code_hash, created_at
                FROM findings
                WHERE pr_number = ?
            """, (pr_number,))

            findings = []
            for row in cursor:
                findings.append(TrackedFinding(
                    id=row[0],
                    pattern_id=row[1],
                    file_path=row[2],
                    line=row[3],
                    severity=row[4],
                    language=row[5],
                    pr_number=row[6],
                    commit_sha=row[7],
                    code_hash=row[8],
                    created_at=row[9],
                ))
            return findings
        finally:
            conn.close()

    def get_pattern_stats(self, pattern_id: str) -> Optional[PatternStats]:
        """Get statistics for a specific pattern."""
        conn = sqlite3.connect(str(self.db_path))
        try:
            cursor = conn.execute("""
                SELECT pattern_id, total_findings, true_positives, false_positives, unknown
                FROM pattern_stats
                WHERE pattern_id = ?
            """, (pattern_id,))

            row = cursor.fetchone()
            if row:
                return PatternStats(
                    pattern_id=row[0],
                    total_findings=row[1],
                    true_positives=row[2],
                    false_positives=row[3],
                    unknown=row[4],
                )
            return None
        finally:
            conn.close()

    def get_all_pattern_stats(self) -> list[PatternStats]:
        """Get statistics for all patterns."""
        conn = sqlite3.connect(str(self.db_path))
        try:
            cursor = conn.execute("""
                SELECT pattern_id, total_findings, true_positives, false_positives, unknown
                FROM pattern_stats
                ORDER BY (false_positives * 1.0 / NULLIF(true_positives + false_positives, 0)) DESC
            """)

            stats = []
            for row in cursor:
                stats.append(PatternStats(
                    pattern_id=row[0],
                    total_findings=row[1],
                    true_positives=row[2],
                    false_positives=row[3],
                    unknown=row[4],
                ))
            return stats
        finally:
            conn.close()

    # =========================================================================
    # Bayesian Pattern Stats (Phase 1 of Brain Scoring System)
    # =========================================================================

    def get_bayesian_stats(self, pattern_id: str) -> Optional[BayesianPatternStats]:
        """Get Bayesian statistics for a specific pattern.

        Returns stats with confidence intervals and tier decisions.
        """
        conn = sqlite3.connect(str(self.db_path))
        try:
            cursor = conn.execute("""
                SELECT pattern_id, human_tp, human_fp, llm_tp, llm_fp,
                       prior_alpha, prior_beta, created_at, last_updated
                FROM bayesian_pattern_stats
                WHERE pattern_id = ?
            """, (pattern_id,))

            row = cursor.fetchone()
            if row:
                return BayesianPatternStats.from_row(row)
            return None
        finally:
            conn.close()

    def get_all_bayesian_stats(self) -> list[BayesianPatternStats]:
        """Get Bayesian statistics for all patterns.

        Returns list sorted by sample size (descending).
        """
        conn = sqlite3.connect(str(self.db_path))
        try:
            cursor = conn.execute("""
                SELECT pattern_id, human_tp, human_fp, llm_tp, llm_fp,
                       prior_alpha, prior_beta, created_at, last_updated
                FROM bayesian_pattern_stats
                ORDER BY (human_tp + human_fp + llm_tp + llm_fp) DESC
            """)

            return [BayesianPatternStats.from_row(row) for row in cursor]
        finally:
            conn.close()

    def get_decayed_bayesian_stats(
        self,
        pattern_id: str,
        half_life_days: float = 90.0,
        reference_time: Optional[datetime] = None,
    ) -> Optional[BayesianPatternStats]:
        """Get Bayesian stats with temporal decay applied.

        Queries the finding_verdicts table to compute time-weighted counts.
        Recent verdicts count more than old ones using exponential decay.

        Args:
            pattern_id: Pattern to get stats for
            half_life_days: Days until verdict loses half its weight (default 90)
            reference_time: Time to measure from (default: now)

        Returns:
            BayesianPatternStats with decayed counts, or None if no stats
        """
        # First get the base stats
        base_stats = self.get_bayesian_stats(pattern_id)
        if not base_stats:
            return None

        if reference_time is None:
            reference_time = datetime.now()

        conn = sqlite3.connect(str(self.db_path))
        try:
            # Query all verdicts for this pattern with timestamps
            cursor = conn.execute("""
                SELECT
                    CASE WHEN human_verdict IS NOT NULL THEN human_verdict
                         ELSE llm_verdict END as verdict,
                    CASE WHEN human_verdict IS NOT NULL THEN 'human'
                         ELSE 'llm' END as source,
                    llm_confidence,
                    COALESCE(human_timestamp, created_at) as timestamp
                FROM finding_verdicts
                WHERE pattern_id = ?
                  AND (human_verdict IS NOT NULL OR (llm_verdict IS NOT NULL AND llm_confidence >= 0.85))
            """, (pattern_id,))

            # Compute decayed counts
            decayed_human_tp = 0.0
            decayed_human_fp = 0.0
            decayed_llm_tp = 0.0
            decayed_llm_fp = 0.0

            for row in cursor:
                verdict, source, llm_conf, timestamp = row
                is_tp = verdict in ("REAL", "TRUE_POSITIVE", "NEEDS_REVIEW")

                # Compute decay weight
                weight = BayesianPatternStats.compute_decay_weight(
                    timestamp, reference_time, half_life_days
                )

                if source == "human":
                    if is_tp:
                        decayed_human_tp += weight
                    else:
                        decayed_human_fp += weight
                elif source == "llm":
                    if is_tp:
                        decayed_llm_tp += weight
                    else:
                        decayed_llm_fp += weight

            # If no verdicts in finding_verdicts, use the raw counts
            # (they may come from old pattern_stats or seeded data)
            if decayed_human_tp == 0 and decayed_human_fp == 0 and decayed_llm_tp == 0 and decayed_llm_fp == 0:
                # No verdict-level data, apply decay to aggregate counts
                # using last_updated as the timestamp for all
                weight = BayesianPatternStats.compute_decay_weight(
                    base_stats.last_updated, reference_time, half_life_days
                )
                decayed_human_tp = base_stats.human_tp * weight
                decayed_human_fp = base_stats.human_fp * weight
                decayed_llm_tp = base_stats.llm_tp * weight
                decayed_llm_fp = base_stats.llm_fp * weight

            # Return stats with decay applied
            return base_stats.with_decay(
                decayed_human_tp=decayed_human_tp,
                decayed_human_fp=decayed_human_fp,
                decayed_llm_tp=decayed_llm_tp,
                decayed_llm_fp=decayed_llm_fp,
            )
        finally:
            conn.close()

    def get_all_decayed_bayesian_stats(
        self,
        half_life_days: float = 90.0,
        reference_time: Optional[datetime] = None,
    ) -> list[BayesianPatternStats]:
        """Get decayed Bayesian stats for all patterns.

        Args:
            half_life_days: Days until verdict loses half its weight
            reference_time: Time to measure from (default: now)

        Returns:
            List of BayesianPatternStats with decay applied, sorted by sample size
        """
        base_stats_list = self.get_all_bayesian_stats()
        decayed_stats = []

        for base_stats in base_stats_list:
            decayed = self.get_decayed_bayesian_stats(
                base_stats.pattern_id, half_life_days, reference_time
            )
            if decayed:
                decayed_stats.append(decayed)

        return sorted(decayed_stats, key=lambda s: s.sample_size, reverse=True)

    def update_bayesian_stats(
        self,
        pattern_id: str,
        is_tp: bool,
        source: Literal["human", "llm"],
        llm_confidence: float = 0.0,
    ) -> BayesianPatternStats:
        """Update Bayesian stats with a new verdict.

        Args:
            pattern_id: Pattern that was verified
            is_tp: True if true positive, False if false positive
            source: "human" for ground truth, "llm" for provisional
            llm_confidence: Required if source is "llm" (only updates if >= 0.85)

        Returns:
            Updated BayesianPatternStats
        """
        conn = sqlite3.connect(str(self.db_path))
        try:
            now = datetime.now().isoformat()

            # Ensure row exists
            conn.execute("""
                INSERT OR IGNORE INTO bayesian_pattern_stats
                (pattern_id, human_tp, human_fp, llm_tp, llm_fp,
                 prior_alpha, prior_beta, created_at, last_updated)
                VALUES (?, 0, 0, 0, 0, 1.0, 1.0, ?, ?)
            """, (pattern_id, now, now))

            # Determine which column to update
            if source == "human":
                col = "human_tp" if is_tp else "human_fp"
                conn.execute(f"""
                    UPDATE bayesian_pattern_stats
                    SET {col} = {col} + 1, last_updated = ?
                    WHERE pattern_id = ?
                """, (now, pattern_id))
            elif source == "llm" and llm_confidence >= 0.85:
                col = "llm_tp" if is_tp else "llm_fp"
                conn.execute(f"""
                    UPDATE bayesian_pattern_stats
                    SET {col} = {col} + 1, last_updated = ?
                    WHERE pattern_id = ?
                """, (now, pattern_id))
            # Low-confidence LLM verdicts don't update stats

            conn.commit()

            # Return updated stats
            cursor = conn.execute("""
                SELECT pattern_id, human_tp, human_fp, llm_tp, llm_fp,
                       prior_alpha, prior_beta, created_at, last_updated
                FROM bayesian_pattern_stats
                WHERE pattern_id = ?
            """, (pattern_id,))
            row = cursor.fetchone()
            return BayesianPatternStats.from_row(row) if row else BayesianPatternStats(pattern_id)
        finally:
            conn.close()

    def seed_bayesian_stats(
        self,
        pattern_id: str,
        human_tp: int = 0,
        human_fp: int = 0,
        llm_tp: int = 0,
        llm_fp: int = 0,
    ) -> None:
        """Seed Bayesian stats with initial data (e.g., from benchmarks).

        Use this to ship with pre-computed stats from DVDefi benchmark
        so new users get the benefit of our testing immediately.
        """
        conn = sqlite3.connect(str(self.db_path))
        try:
            now = datetime.now().isoformat()
            conn.execute("""
                INSERT OR REPLACE INTO bayesian_pattern_stats
                (pattern_id, human_tp, human_fp, llm_tp, llm_fp,
                 prior_alpha, prior_beta, created_at, last_updated)
                VALUES (?, ?, ?, ?, ?, 1.0, 1.0, ?, ?)
            """, (pattern_id, human_tp, human_fp, llm_tp, llm_fp, now, now))
            conn.commit()
        finally:
            conn.close()

    def get_bayesian_tier_decisions(
        self,
        auto_accept_threshold: float = 0.90,
        auto_reject_threshold: float = 0.10,
        min_samples: int = 50,
    ) -> dict[str, Literal["auto_accept", "auto_reject", "llm_verify"]]:
        """Get tier decisions for all patterns.

        Returns dict mapping pattern_id to tier decision.
        Use this to batch-load tier decisions at scan start.
        """
        all_stats = self.get_all_bayesian_stats()
        return {
            s.pattern_id: s.tier_decision(auto_accept_threshold, auto_reject_threshold, min_samples)
            for s in all_stats
        }

    def record_finding_verdict(
        self,
        finding_id: str,
        pattern_id: str,
        file_path: str,
        line: int,
        code_hash: str,
        llm_verdict: Optional[str] = None,
        llm_confidence: float = 0.0,
        llm_reasoning: str = "",
        human_verdict: Optional[str] = None,
        human_source: str = "",
        tier_decision: str = "",
        skip_llm: bool = False,
    ) -> None:
        """Record a finding verdict with source tracking.

        This is the primary method for recording verdicts that update
        the Bayesian pattern stats.
        """
        conn = sqlite3.connect(str(self.db_path))
        try:
            now = datetime.now().isoformat()

            # Insert or update finding verdict
            conn.execute("""
                INSERT OR REPLACE INTO finding_verdicts
                (finding_id, pattern_id, file_path, line, code_hash,
                 llm_verdict, llm_confidence, llm_reasoning,
                 human_verdict, human_source, human_timestamp,
                 tier_decision, skip_llm, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                finding_id, pattern_id, file_path, line, code_hash,
                llm_verdict, llm_confidence, llm_reasoning,
                human_verdict, human_source, now if human_verdict else None,
                tier_decision, 1 if skip_llm else 0, now,
            ))

            # Update Bayesian stats if we have a verdict
            if human_verdict:
                is_tp = human_verdict in ("REAL", "TRUE_POSITIVE")
                self._update_bayesian_in_conn(conn, pattern_id, is_tp, "human", 1.0)
            elif llm_verdict and llm_confidence >= 0.85:
                is_tp = llm_verdict in ("REAL", "NEEDS_REVIEW")
                self._update_bayesian_in_conn(conn, pattern_id, is_tp, "llm", llm_confidence)

            conn.commit()
        finally:
            conn.close()

    def _update_bayesian_in_conn(
        self,
        conn: sqlite3.Connection,
        pattern_id: str,
        is_tp: bool,
        source: str,
        confidence: float,
    ) -> None:
        """Internal: update Bayesian stats within an existing connection."""
        now = datetime.now().isoformat()

        # Ensure row exists
        conn.execute("""
            INSERT OR IGNORE INTO bayesian_pattern_stats
            (pattern_id, human_tp, human_fp, llm_tp, llm_fp,
             prior_alpha, prior_beta, created_at, last_updated)
            VALUES (?, 0, 0, 0, 0, 1.0, 1.0, ?, ?)
        """, (pattern_id, now, now))

        if source == "human":
            col = "human_tp" if is_tp else "human_fp"
        elif source == "llm" and confidence >= 0.85:
            col = "llm_tp" if is_tp else "llm_fp"
        else:
            return  # Don't update for low-confidence LLM

        conn.execute(f"""
            UPDATE bayesian_pattern_stats
            SET {col} = {col} + 1, last_updated = ?
            WHERE pattern_id = ?
        """, (now, pattern_id))

    def migrate_to_bayesian_stats(self) -> int:
        """Migrate existing pattern_stats to bayesian_pattern_stats.

        Treats all existing data as LLM verdicts (conservative).
        Returns number of patterns migrated.
        """
        conn = sqlite3.connect(str(self.db_path))
        try:
            now = datetime.now().isoformat()

            # Get existing stats
            cursor = conn.execute("""
                SELECT pattern_id, true_positives, false_positives
                FROM pattern_stats
                WHERE true_positives > 0 OR false_positives > 0
            """)

            migrated = 0
            for row in cursor:
                pattern_id, tp, fp = row

                # Check if already migrated
                existing = conn.execute(
                    "SELECT 1 FROM bayesian_pattern_stats WHERE pattern_id = ?",
                    (pattern_id,)
                ).fetchone()

                if not existing:
                    # Insert as LLM stats (conservative - treat historical data as LLM)
                    conn.execute("""
                        INSERT INTO bayesian_pattern_stats
                        (pattern_id, human_tp, human_fp, llm_tp, llm_fp,
                         prior_alpha, prior_beta, created_at, last_updated)
                        VALUES (?, 0, 0, ?, ?, 1.0, 1.0, ?, ?)
                    """, (pattern_id, tp, fp, now, now))
                    migrated += 1

            conn.commit()
            logger.info("Migrated %d patterns to bayesian_pattern_stats", migrated)
            return migrated
        finally:
            conn.close()

    def get_prior_verdicts(
        self,
        pattern_id: str,
        file_path: str,
        line: int,
        code_hash: str,
    ) -> Optional[dict]:
        """
        Get prior verdict for same pattern + location + code.

        Used for memory-based deduplication: skip re-verification of
        known false positives, auto-confirm known real findings.

        Args:
            pattern_id: Pattern that matched
            file_path: File containing the finding
            line: Line number (approximate matching with ±5 lines)
            code_hash: Hash of the code at finding location

        Returns:
            Dict with verdict, confidence, scan_id if found, else None
        """
        conn = sqlite3.connect(str(self.db_path))
        try:
            # Exact match by code_hash takes priority (same code, definitive)
            cursor = conn.execute("""
                SELECT verdict, confidence, scan_id
                FROM findings
                WHERE pattern_id = ? AND file_path = ? AND code_hash = ?
                ORDER BY created_at DESC
                LIMIT 1
            """, (pattern_id, file_path, code_hash))

            row = cursor.fetchone()
            if row:
                return {
                    "verdict": row[0],
                    "confidence": row[1],
                    "scan_id": row[2],
                    "match_type": "exact_code_hash",
                }

            # Fallback: same pattern + file + nearby line (within ±5 lines)
            cursor = conn.execute("""
                SELECT verdict, confidence, scan_id, line
                FROM findings
                WHERE pattern_id = ? AND file_path = ? AND ABS(line - ?) <= 5
                ORDER BY created_at DESC
                LIMIT 1
            """, (pattern_id, file_path, line))

            row = cursor.fetchone()
            if row:
                return {
                    "verdict": row[0],
                    "confidence": row[1],
                    "scan_id": row[2],
                    "match_type": "nearby_line",
                    "matched_line": row[3],
                }

            return None
        finally:
            conn.close()

    def record_fix_generation(
        self,
        finding_id: str,
        pattern_id: str,
        language: str,
        rag_used: bool,
        fix_generated: bool = True,
    ) -> None:
        """
        Record that a fix was generated for learning.

        Tracks fix generation outcomes to learn which patterns/languages
        benefit from RAG and which generate reliable fixes.
        """
        conn = sqlite3.connect(str(self.db_path))
        try:
            # Ensure fix_outcomes table exists (Phase 9)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS fix_outcomes (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    finding_id TEXT,
                    pattern_id TEXT,
                    language TEXT,
                    rag_used INTEGER,
                    fix_generated INTEGER,
                    fix_applied INTEGER DEFAULT 0,
                    fix_verified INTEGER DEFAULT 0,
                    timestamp TEXT
                )
            """)

            conn.execute("""
                INSERT INTO fix_outcomes
                (finding_id, pattern_id, language, rag_used, fix_generated, timestamp)
                VALUES (?, ?, ?, ?, ?, ?)
            """, (
                finding_id,
                pattern_id,
                language,
                1 if rag_used else 0,
                1 if fix_generated else 0,
                datetime.now().isoformat(),
            ))
            conn.commit()
        finally:
            conn.close()

    def track_finding_with_verdict(
        self,
        finding_id: str,
        pattern_id: str,
        file_path: str,
        line: int,
        severity: str,
        language: str,
        verdict: str,
        confidence: float = 0.0,
        scan_id: str = "",
        code_hash: str = "",
    ) -> None:
        """Record a finding and its LLM verdict in one call.

        This is the primary recording method for the unified pipeline.
        Called inside the scanner at verdict time — before filtering.
        """
        conn = sqlite3.connect(str(self.db_path))
        try:
            conn.execute("""
                INSERT OR REPLACE INTO findings
                (id, pattern_id, file_path, line, severity, language,
                 verdict, confidence, scan_id, code_hash, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                finding_id, pattern_id, file_path, line, severity, language,
                verdict, confidence, scan_id, code_hash,
                datetime.now().isoformat(),
            ))

            # Update pattern_stats
            if verdict in ("REAL", "NEEDS_REVIEW"):
                feedback_type = FeedbackType.LIKELY_TRUE_POSITIVE
            elif verdict == "FALSE_POSITIVE":
                feedback_type = FeedbackType.LIKELY_FALSE_POSITIVE
            else:
                feedback_type = FeedbackType.UNKNOWN

            self._ensure_pattern_stats(conn, pattern_id)
            self._update_pattern_stats(conn, pattern_id, feedback_type)

            conn.commit()
        finally:
            conn.close()

    def _ensure_pattern_stats(self, conn: sqlite3.Connection, pattern_id: str) -> None:
        """Ensure a pattern_stats row exists for this pattern_id."""
        conn.execute("""
            INSERT OR IGNORE INTO pattern_stats
            (pattern_id, total_findings, true_positives, false_positives, unknown, last_updated)
            VALUES (?, 0, 0, 0, 0, ?)
        """, (pattern_id, datetime.now().isoformat()))

    def should_skip_rule(self, rule_id: str, min_findings: int = 10, max_precision: float = 0.2) -> bool:
        """Return True if this rule is known noise for this project.

        A rule is skipped when it has been seen at least `min_findings` times
        and its precision (TP / (TP + FP)) is below `max_precision`.
        """
        conn = sqlite3.connect(str(self.db_path))
        try:
            cursor = conn.execute(
                "SELECT total_findings, true_positives, false_positives FROM pattern_stats WHERE pattern_id = ?",
                (rule_id,),
            )
            row = cursor.fetchone()
            if not row:
                return False
            total, tp, fp = row
            confirmed = tp + fp
            if confirmed < min_findings:
                return False
            precision = tp / confirmed if confirmed > 0 else 0.5
            return precision < max_precision
        finally:
            conn.close()

    def get_known_findings(self, file_path: str, min_confidence: float = 0.7) -> list[dict]:
        """Return confirmed true positives for a file path.

        Used for injecting project context into the LLM verification prompt.
        """
        conn = sqlite3.connect(str(self.db_path))
        try:
            cursor = conn.execute("""
                SELECT id, pattern_id, line, severity, verdict, confidence, scan_id, created_at
                FROM findings
                WHERE file_path = ? AND verdict = 'REAL' AND confidence >= ?
                ORDER BY created_at DESC
            """, (file_path, min_confidence))
            return [
                {
                    "id": row[0], "pattern_id": row[1], "line": row[2],
                    "severity": row[3], "verdict": row[4], "confidence": row[5],
                    "scan_id": row[6], "created_at": row[7],
                }
                for row in cursor
            ]
        finally:
            conn.close()

    def get_noisy_rules(self, min_findings: int = 5, max_precision: float = 0.3) -> list[PatternStats]:
        """Return all rules with low precision for this project.

        Used for building the project context section in the LLM prompt.
        """
        conn = sqlite3.connect(str(self.db_path))
        try:
            cursor = conn.execute("""
                SELECT pattern_id, total_findings, true_positives, false_positives, unknown
                FROM pattern_stats
                WHERE (true_positives + false_positives) >= ?
                ORDER BY (true_positives * 1.0 / NULLIF(true_positives + false_positives, 0)) ASC
            """, (min_findings,))
            results = []
            for row in cursor:
                stats = PatternStats(
                    pattern_id=row[0], total_findings=row[1],
                    true_positives=row[2], false_positives=row[3], unknown=row[4],
                )
                if stats.precision < max_precision:
                    results.append(stats)
            return results
        finally:
            conn.close()

    def increment_total(self, pattern_id: str) -> None:
        """Increment total findings count for a pattern."""
        conn = sqlite3.connect(str(self.db_path))
        try:
            conn.execute("""
                INSERT INTO pattern_stats (pattern_id, total_findings, true_positives, false_positives, unknown, last_updated)
                VALUES (?, 1, 0, 0, 0, ?)
                ON CONFLICT(pattern_id) DO UPDATE SET
                    total_findings = total_findings + 1,
                    last_updated = ?
            """, (pattern_id, datetime.now().isoformat(), datetime.now().isoformat()))
            conn.commit()
        finally:
            conn.close()

    # =========================================================================
    # Fix Outcome Tracking
    # =========================================================================

    def record_fix_outcome(self, outcome: FixOutcome) -> None:
        """Record the outcome of a fix attempt.

        Tracks which validation gate failed (if any) and the final rescan result.
        This data enables learning which patterns produce fixable findings.
        """
        conn = sqlite3.connect(str(self.db_path))
        try:
            conn.execute("""
                INSERT INTO fix_outcomes
                (finding_id, pattern_id, fix_generated, fix_applied,
                 syntax_valid, imports_valid, types_valid, tests_pass,
                 rescan_result, failure_stage, failure_message,
                 language, fix_confidence, rag_used, timestamp)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                outcome.finding_id,
                outcome.pattern_id,
                int(outcome.fix_generated),
                int(outcome.fix_applied),
                None if outcome.syntax_valid is None else int(outcome.syntax_valid),
                None if outcome.imports_valid is None else int(outcome.imports_valid),
                None if outcome.types_valid is None else int(outcome.types_valid),
                None if outcome.tests_pass is None else int(outcome.tests_pass),
                outcome.rescan_result,
                outcome.failure_stage,
                outcome.failure_message,
                outcome.language,
                outcome.fix_confidence,
                int(outcome.rag_used),
                outcome.timestamp,
            ))
            conn.commit()
        finally:
            conn.close()

    def get_pattern_fix_stats(self, pattern_id: Optional[str] = None) -> list[dict]:
        """Get aggregated fix success statistics by pattern.

        Returns stats like:
        - Total fix attempts
        - Syntax pass rate
        - Type check pass rate
        - Test pass rate
        - Overall fix success rate (resolved on rescan)

        Args:
            pattern_id: If provided, only return stats for this pattern.
                       If None, return stats for all patterns.
        """
        conn = sqlite3.connect(str(self.db_path))
        try:
            query = """
                SELECT
                    pattern_id,
                    COUNT(*) as total_attempts,
                    SUM(fix_generated) as fixes_generated,
                    SUM(syntax_valid) as syntax_pass,
                    SUM(imports_valid) as imports_pass,
                    SUM(types_valid) as types_pass,
                    SUM(tests_pass) as tests_pass,
                    SUM(CASE WHEN rescan_result = 'resolved' THEN 1 ELSE 0 END) as resolved,
                    SUM(CASE WHEN rescan_result = 'partial' THEN 1 ELSE 0 END) as partial,
                    SUM(CASE WHEN rescan_result = 'unchanged' THEN 1 ELSE 0 END) as unchanged,
                    SUM(CASE WHEN rescan_result = 'worse' THEN 1 ELSE 0 END) as worse,
                    AVG(fix_confidence) as avg_confidence
                FROM fix_outcomes
            """
            params: tuple = ()
            if pattern_id:
                query += " WHERE pattern_id = ?"
                params = (pattern_id,)
            query += " GROUP BY pattern_id ORDER BY total_attempts DESC"

            cursor = conn.execute(query, params)
            results = []
            for row in cursor:
                total = row[1] or 1  # Avoid division by zero
                results.append({
                    "pattern_id": row[0],
                    "total_attempts": row[1],
                    "fixes_generated": row[2] or 0,
                    "syntax_pass": row[3] or 0,
                    "imports_pass": row[4] or 0,
                    "types_pass": row[5] or 0,
                    "tests_pass": row[6] or 0,
                    "resolved": row[7] or 0,
                    "partial": row[8] or 0,
                    "unchanged": row[9] or 0,
                    "worse": row[10] or 0,
                    "avg_confidence": row[11] or 0.0,
                    # Computed rates
                    "syntax_rate": (row[3] or 0) / total,
                    "types_rate": (row[5] or 0) / total,
                    "tests_rate": (row[6] or 0) / total,
                    "success_rate": (row[7] or 0) / total,
                })
            return results
        finally:
            conn.close()

    def get_fix_outcomes_for_finding(self, finding_id: str) -> list[FixOutcome]:
        """Get all fix attempts for a specific finding."""
        conn = sqlite3.connect(str(self.db_path))
        try:
            cursor = conn.execute("""
                SELECT finding_id, pattern_id, fix_generated, fix_applied,
                       syntax_valid, imports_valid, types_valid, tests_pass,
                       rescan_result, failure_stage, failure_message,
                       language, fix_confidence, rag_used, timestamp
                FROM fix_outcomes
                WHERE finding_id = ?
                ORDER BY timestamp DESC
            """, (finding_id,))

            outcomes = []
            for row in cursor:
                outcomes.append(FixOutcome(
                    finding_id=row[0],
                    pattern_id=row[1],
                    fix_generated=bool(row[2]),
                    fix_applied=bool(row[3]),
                    syntax_valid=None if row[4] is None else bool(row[4]),
                    imports_valid=None if row[5] is None else bool(row[5]),
                    types_valid=None if row[6] is None else bool(row[6]),
                    tests_pass=None if row[7] is None else bool(row[7]),
                    rescan_result=row[8] or "",
                    failure_stage=row[9] or "",
                    failure_message=row[10] or "",
                    language=row[11] or "",
                    fix_confidence=row[12] or 0.0,
                    rag_used=bool(row[13]),
                    timestamp=row[14] or "",
                ))
            return outcomes
        finally:
            conn.close()

    def get_failure_breakdown(self) -> dict:
        """Get breakdown of failures by stage across all patterns.

        Returns counts like:
        {
            "syntax": 42,
            "import": 15,
            "type": 28,
            "test": 35,
            "rescan": 10,
            "none": 70  # Succeeded
        }
        """
        conn = sqlite3.connect(str(self.db_path))
        try:
            cursor = conn.execute("""
                SELECT
                    failure_stage,
                    COUNT(*) as count
                FROM fix_outcomes
                GROUP BY failure_stage
            """)
            breakdown = {"syntax": 0, "import": 0, "type": 0, "test": 0, "rescan": 0, "none": 0}
            for row in cursor:
                stage = row[0] or "none"
                if stage in breakdown:
                    breakdown[stage] = row[1]
                elif stage == "":
                    breakdown["none"] = row[1]
            return breakdown
        finally:
            conn.close()

    def should_skip_fixing(
        self,
        pattern_id: str,
        min_attempts: int = 5,
        max_success_rate: float = 0.05,
    ) -> bool:
        """Return True if fixes for this pattern consistently fail.

        A pattern is skipped for fixing when it has been attempted at least
        `min_attempts` times and its success rate is below `max_success_rate`.
        """
        stats = self.get_pattern_fix_stats(pattern_id)
        if not stats:
            return False
        s = stats[0]
        if s["total_attempts"] < min_attempts:
            return False
        return s["success_rate"] < max_success_rate


def compute_code_hash(content: str, line: int, context_lines: int = 3) -> str:
    """Compute a hash of the code around a specific line."""
    lines = content.split("\n")
    start = max(0, line - 1 - context_lines)
    end = min(len(lines), line + context_lines)
    context = "\n".join(lines[start:end])
    return hashlib.sha256(context.encode()).hexdigest()[:16]


def analyze_pr_merge(
    store: FeedbackStore,
    pr_number: str,
    merged_diff: str,
    modified_files: set[str],
) -> dict:
    """
    Analyze a merged PR to determine implicit feedback for tracked findings.

    Args:
        store: FeedbackStore instance
        pr_number: The PR number that was merged
        merged_diff: The final diff of the merged changes
        modified_files: Set of files that were modified in the merge

    Returns:
        dict with counts of each feedback type
    """
    findings = store.get_findings_for_pr(pr_number)

    results = {
        "total": len(findings),
        "likely_true_positive": 0,
        "likely_false_positive": 0,
        "unknown": 0,
    }

    for finding in findings:
        # Check if the file was modified
        if finding.file_path in modified_files:
            # Check if the specific line was in the diff
            if _line_in_diff(merged_diff, finding.file_path, finding.line):
                feedback_type = FeedbackType.LIKELY_TRUE_POSITIVE
                evidence = f"Line {finding.line} modified in merge"
                results["likely_true_positive"] += 1
            else:
                # File modified but not this specific line
                feedback_type = FeedbackType.UNKNOWN
                evidence = "File modified but not this line"
                results["unknown"] += 1
        else:
            # File not modified - likely false positive
            feedback_type = FeedbackType.LIKELY_FALSE_POSITIVE
            evidence = "File unchanged in merge"
            results["likely_false_positive"] += 1

        store.record_feedback(finding.id, feedback_type, evidence)

    return results


def _line_in_diff(diff: str, file_path: str, line: int) -> bool:
    """Check if a specific line number appears in the diff for a file."""
    # Simple heuristic: look for the file and nearby line numbers
    # This is a simplified version - a full implementation would parse
    # the unified diff format properly

    in_file = False
    for diff_line in diff.split("\n"):
        if diff_line.startswith("+++") and file_path in diff_line:
            in_file = True
        elif diff_line.startswith("+++"):
            in_file = False
        elif in_file and diff_line.startswith("@@"):
            # Parse @@ -old,count +new,count @@
            try:
                parts = diff_line.split()
                new_range = parts[2]  # +new,count
                new_start = int(new_range.split(",")[0][1:])
                new_count = int(new_range.split(",")[1]) if "," in new_range else 1

                if new_start <= line <= new_start + new_count:
                    return True
            except (IndexError, ValueError):
                pass

    return False


# Convenience functions for common operations

def get_default_store() -> FeedbackStore:
    """Get the default (user-global) feedback store."""
    db_path = Path.home() / ".agent-builder" / "feedback.db"
    return FeedbackStore(db_path)


def get_project_store(project_root: str | Path) -> FeedbackStore:
    """Get the project-scoped feedback store.

    Each project has its own feedback database so learning is isolated.
    The database is stored at {project_root}/.agent-builder/feedback.db.
    """
    db_path = Path(project_root) / ".agent-builder" / "feedback.db"
    return FeedbackStore(db_path)


def track_scan_findings(
    findings: list[dict],
    pr_number: Optional[str] = None,
    commit_sha: Optional[str] = None,
) -> int:
    """
    Track findings from a scan for implicit feedback collection.

    Call this after running a scan to start tracking the findings.
    Returns the number of findings tracked.
    """
    from agent_builder.core.language_detector import detect_language

    store = get_default_store()
    tracked = 0

    for finding in findings:
        finding_id = finding.get("id", "")
        if not finding_id:
            continue

        pattern_id = finding.get("pattern_id", finding.get("pattern", finding.get("type", "")))
        file_path = finding.get("file", "")
        line = finding.get("line", 0)
        severity = finding.get("severity", "MEDIUM")
        language = detect_language(file_path) if file_path else "unknown"

        tracked_finding = TrackedFinding(
            id=finding_id,
            pattern_id=pattern_id,
            file_path=file_path,
            line=line,
            severity=severity,
            language=language,
            pr_number=pr_number,
            commit_sha=commit_sha,
        )

        store.track_finding(tracked_finding)
        store.increment_total(pattern_id)
        tracked += 1

    logger.info("Tracked %d findings for feedback collection", tracked)
    return tracked


def record_user_feedback(
    finding_id: str,
    is_valid: bool,
    reason: str = "",
) -> None:
    """
    Record explicit user feedback on a finding.

    Args:
        finding_id: The finding ID
        is_valid: True if user confirms it's a real issue, False if dismissing
        reason: Optional reason for the feedback
    """
    store = get_default_store()
    feedback_type = FeedbackType.USER_CONFIRMED if is_valid else FeedbackType.USER_DISMISSED
    store.record_feedback(finding_id, feedback_type, reason)


def get_pattern_precision(pattern_id: str) -> float:
    """Get the current precision score for a pattern."""
    store = get_default_store()
    stats = store.get_pattern_stats(pattern_id)
    return stats.precision if stats else 0.5


def get_noisy_patterns(min_findings: int = 10, max_precision: float = 0.5) -> list[PatternStats]:
    """
    Get patterns that have high noise (low precision).

    Args:
        min_findings: Minimum findings to consider (for statistical significance)
        max_precision: Maximum precision threshold (patterns below this are noisy)

    Returns:
        List of noisy patterns sorted by precision (ascending)
    """
    store = get_default_store()
    all_stats = store.get_all_pattern_stats()

    noisy = [
        s for s in all_stats
        if s.total_findings >= min_findings and s.precision < max_precision
    ]

    return sorted(noisy, key=lambda s: s.precision)


# =============================================================================
# Bayesian Stats Convenience Functions
# =============================================================================

def get_bayesian_precision(pattern_id: str) -> tuple[float, tuple[float, float]]:
    """Get Bayesian precision with confidence interval for a pattern.

    Returns:
        Tuple of (precision, (ci_low, ci_high))
    """
    store = get_default_store()
    stats = store.get_bayesian_stats(pattern_id)
    if stats:
        return stats.precision, stats.confidence_interval
    return 0.5, (0.0, 1.0)  # Uninformative prior


def get_pattern_tier(pattern_id: str) -> Literal["auto_accept", "auto_reject", "llm_verify"]:
    """Get tier decision for a pattern based on Bayesian stats.

    Returns "llm_verify" if pattern has no stats (safe default).
    """
    store = get_default_store()
    stats = store.get_bayesian_stats(pattern_id)
    if stats:
        return stats.tier_decision()
    return "llm_verify"


def record_human_verdict(
    finding_id: str,
    pattern_id: str,
    is_tp: bool,
    file_path: str = "",
    line: int = 0,
) -> BayesianPatternStats:
    """Record a human verdict and update Bayesian stats.

    This is the primary way to record ground truth from human reviewers.
    Human verdicts count 100% toward pattern stats.

    Returns:
        Updated BayesianPatternStats for the pattern
    """
    store = get_default_store()

    # Update Bayesian stats
    stats = store.update_bayesian_stats(pattern_id, is_tp, "human")

    # Also record in finding_verdicts table
    store.record_finding_verdict(
        finding_id=finding_id,
        pattern_id=pattern_id,
        file_path=file_path,
        line=line,
        code_hash="",
        human_verdict="REAL" if is_tp else "FALSE_POSITIVE",
        human_source="explicit",
    )

    logger.info(
        "Human verdict recorded: %s=%s, pattern %s precision: %.1f%% (n=%d)",
        finding_id, "TP" if is_tp else "FP",
        pattern_id, stats.precision * 100, stats.sample_size
    )

    return stats


def seed_benchmark_stats(benchmark_data: dict[str, dict]) -> int:
    """Seed Bayesian stats from benchmark data.

    Args:
        benchmark_data: Dict of pattern_id -> {human_tp, human_fp, llm_tp, llm_fp}

    Returns:
        Number of patterns seeded

    Example:
        seed_benchmark_stats({
            "SOL-RET-002": {"human_tp": 62, "human_fp": 38},
            "SOL-AC-003": {"human_tp": 12, "human_fp": 288},
        })
    """
    store = get_default_store()
    seeded = 0

    for pattern_id, data in benchmark_data.items():
        store.seed_bayesian_stats(
            pattern_id=pattern_id,
            human_tp=data.get("human_tp", 0),
            human_fp=data.get("human_fp", 0),
            llm_tp=data.get("llm_tp", 0),
            llm_fp=data.get("llm_fp", 0),
        )
        seeded += 1

    logger.info("Seeded %d patterns with benchmark data", seeded)
    return seeded


# =============================================================================
# Rich Review Interface (Phase 5 of Brain Scoring System)
# =============================================================================

@dataclass
class ReviewContext:
    """Rich context for human review of a finding.

    Provides all information a human needs to make an informed decision:
    - Finding details (file, line, code, severity)
    - Pattern statistics (precision, confidence interval, tier)
    - Historical context (similar findings, past verdicts)
    - Recommendation from the system
    """
    finding_id: str
    pattern_id: str
    file_path: str
    line: int
    severity: str

    # Code context
    code_snippet: str = ""
    code_lines: list = field(default_factory=list)  # [(line_num, code), ...]

    # Pattern statistics
    pattern_precision: float = 0.5
    pattern_ci_low: float = 0.0
    pattern_ci_high: float = 1.0
    pattern_sample_size: int = 0
    pattern_tier: str = "llm_verify"
    pattern_has_decay: bool = False

    # Historical context
    similar_findings_count: int = 0
    similar_tp_count: int = 0
    similar_fp_count: int = 0
    prior_verdict: Optional[str] = None
    prior_verdict_confidence: float = 0.0

    # LLM verdict (if available)
    llm_verdict: str = ""
    llm_confidence: float = 0.0
    llm_reasoning: str = ""

    # Recommendation
    recommendation: str = ""
    confidence_label: str = ""  # "high", "medium", "low"

    @property
    def pattern_precision_pct(self) -> str:
        """Pattern precision as percentage string."""
        return f"{self.pattern_precision * 100:.0f}%"

    @property
    def pattern_ci_str(self) -> str:
        """Pattern confidence interval as string."""
        return f"{self.pattern_ci_low * 100:.0f}%-{self.pattern_ci_high * 100:.0f}%"

    @property
    def similar_precision(self) -> float:
        """Precision of similar findings (TP / (TP + FP))."""
        total = self.similar_tp_count + self.similar_fp_count
        return self.similar_tp_count / total if total > 0 else 0.5

    @property
    def system_recommendation(self) -> str:
        """System recommendation based on pattern stats and LLM verdict."""
        if self.pattern_tier == "auto_accept":
            return "LIKELY REAL - Pattern has high historical precision"
        elif self.pattern_tier == "auto_reject":
            return "LIKELY FALSE POSITIVE - Pattern has low historical precision"
        elif self.llm_verdict in ("REAL", "NEEDS_REVIEW") and self.llm_confidence >= 0.8:
            return f"LIKELY REAL - LLM confidence {self.llm_confidence:.0%}"
        elif self.llm_verdict == "FALSE_POSITIVE" and self.llm_confidence >= 0.8:
            return f"LIKELY FALSE POSITIVE - LLM confidence {self.llm_confidence:.0%}"
        else:
            return "UNCERTAIN - Manual review recommended"

    def to_dict(self) -> dict:
        """Convert to dictionary for JSON serialization."""
        return {
            "finding_id": self.finding_id,
            "pattern_id": self.pattern_id,
            "file_path": self.file_path,
            "line": self.line,
            "severity": self.severity,
            "code_snippet": self.code_snippet,
            "pattern_precision": self.pattern_precision,
            "pattern_ci": [self.pattern_ci_low, self.pattern_ci_high],
            "pattern_sample_size": self.pattern_sample_size,
            "pattern_tier": self.pattern_tier,
            "similar_findings_count": self.similar_findings_count,
            "similar_tp_count": self.similar_tp_count,
            "similar_fp_count": self.similar_fp_count,
            "prior_verdict": self.prior_verdict,
            "llm_verdict": self.llm_verdict,
            "llm_confidence": self.llm_confidence,
            "llm_reasoning": self.llm_reasoning,
            "recommendation": self.recommendation,
            "system_recommendation": self.system_recommendation,
        }


def get_review_context(
    finding: dict,
    store: Optional[FeedbackStore] = None,
    source_code: Optional[str] = None,
    context_lines: int = 5,
) -> ReviewContext:
    """Get rich context for reviewing a finding.

    This is the primary function for Phase 5 of the Brain Scoring System.
    It provides all information a human needs to make an informed decision.

    Args:
        finding: Finding dict with id, pattern_id, file, line, etc.
        store: FeedbackStore for historical data (default: project store)
        source_code: Optional source code content (if not provided, reads from file)
        context_lines: Number of lines to show around the finding (default 5)

    Returns:
        ReviewContext with rich context for review

    Example:
        context = get_review_context(finding, store)
        print(f"Pattern precision: {context.pattern_precision_pct}")
        print(f"CI: {context.pattern_ci_str}")
        print(f"Recommendation: {context.system_recommendation}")
    """
    finding_id = finding.get("id", "")
    pattern_id = finding.get("pattern_id", finding.get("pattern", ""))
    file_path = finding.get("file", "")
    line = finding.get("line", 0)
    severity = finding.get("severity", "MEDIUM")

    # Initialize context
    context = ReviewContext(
        finding_id=finding_id,
        pattern_id=pattern_id,
        file_path=file_path,
        line=line,
        severity=severity,
        llm_verdict=finding.get("verdict", ""),
        llm_confidence=finding.get("confidence", 0.0),
        llm_reasoning=finding.get("verdict_reasoning", ""),
        recommendation=finding.get("recommendation", ""),
    )

    # Get code snippet
    if source_code:
        context.code_snippet, context.code_lines = _extract_code_context(
            source_code, line, context_lines
        )
    elif file_path and Path(file_path).exists():
        try:
            source_code = Path(file_path).read_text()
            context.code_snippet, context.code_lines = _extract_code_context(
                source_code, line, context_lines
            )
        except Exception:
            pass

    # Get pattern statistics
    if store is None:
        try:
            store = get_default_store()
        except Exception:
            pass

    if store and pattern_id:
        try:
            # Get decayed Bayesian stats
            stats = store.get_decayed_bayesian_stats(pattern_id)
            if stats:
                context.pattern_precision = stats.precision
                ci = stats.confidence_interval
                context.pattern_ci_low = ci[0]
                context.pattern_ci_high = ci[1]
                context.pattern_sample_size = stats.sample_size
                context.pattern_tier = stats.tier_decision()
                context.pattern_has_decay = stats.has_decay
            else:
                # Fall back to raw stats
                stats = store.get_bayesian_stats(pattern_id)
                if stats:
                    context.pattern_precision = stats.precision
                    ci = stats.confidence_interval
                    context.pattern_ci_low = ci[0]
                    context.pattern_ci_high = ci[1]
                    context.pattern_sample_size = stats.sample_size
                    context.pattern_tier = stats.tier_decision()
        except Exception:
            pass

        try:
            # Get similar findings history
            similar = _get_similar_findings(store, pattern_id, file_path)
            context.similar_findings_count = similar["total"]
            context.similar_tp_count = similar["tp"]
            context.similar_fp_count = similar["fp"]
        except Exception:
            pass

        try:
            # Check for prior verdict on this exact location
            if file_path and line:
                prior = store.get_prior_verdicts(
                    pattern_id, file_path, line, ""
                )
                if prior:
                    context.prior_verdict = prior.get("verdict")
                    context.prior_verdict_confidence = prior.get("confidence", 0.0)
        except Exception:
            pass

    # Set confidence label
    if context.llm_confidence >= 0.8:
        context.confidence_label = "high"
    elif context.llm_confidence >= 0.5:
        context.confidence_label = "medium"
    else:
        context.confidence_label = "low"

    return context


def _extract_code_context(
    source_code: str,
    line: int,
    context_lines: int = 5,
) -> tuple[str, list]:
    """Extract code snippet around a line.

    Returns:
        Tuple of (formatted snippet, list of (line_num, code) tuples)
    """
    lines = source_code.split("\n")
    start = max(0, line - 1 - context_lines)
    end = min(len(lines), line + context_lines)

    code_lines = []
    snippet_parts = []
    for i in range(start, end):
        line_num = i + 1
        code = lines[i] if i < len(lines) else ""
        code_lines.append((line_num, code))

        # Highlight the target line
        if line_num == line:
            snippet_parts.append(f">>> {line_num:4d} | {code}")
        else:
            snippet_parts.append(f"    {line_num:4d} | {code}")

    return "\n".join(snippet_parts), code_lines


def _get_similar_findings(
    store: FeedbackStore,
    pattern_id: str,
    file_path: str,
) -> dict:
    """Get statistics on similar findings (same pattern or same file)."""
    conn = sqlite3.connect(str(store.db_path))
    try:
        # Count verdicts for this pattern
        cursor = conn.execute("""
            SELECT verdict, COUNT(*) as cnt
            FROM findings
            WHERE pattern_id = ?
            GROUP BY verdict
        """, (pattern_id,))

        total = 0
        tp = 0
        fp = 0
        for row in cursor:
            verdict, count = row
            total += count
            if verdict in ("REAL", "NEEDS_REVIEW"):
                tp += count
            elif verdict == "FALSE_POSITIVE":
                fp += count

        return {"total": total, "tp": tp, "fp": fp}
    finally:
        conn.close()


def record_review_verdict(
    finding_id: str,
    pattern_id: str,
    is_tp: bool,
    reviewer: str = "human",
    reason: str = "",
    file_path: str = "",
    line: int = 0,
    store: Optional[FeedbackStore] = None,
) -> BayesianPatternStats:
    """Record a human review verdict and update Bayesian stats.

    This is the primary function for recording human verdicts during review.
    It updates both the finding record and the pattern's Bayesian statistics.

    Args:
        finding_id: The finding ID being reviewed
        pattern_id: The pattern that matched
        is_tp: True if reviewer confirms this is a real issue
        reviewer: Identifier for the reviewer (default "human")
        reason: Optional explanation for the verdict
        file_path: File path of the finding
        line: Line number of the finding
        store: FeedbackStore instance (default: default store)

    Returns:
        Updated BayesianPatternStats for the pattern
    """
    if store is None:
        store = get_default_store()

    # Record feedback with FeedbackType
    feedback_type = FeedbackType.USER_CONFIRMED if is_tp else FeedbackType.USER_DISMISSED
    evidence = f"reviewed by {reviewer}"
    if reason:
        evidence += f": {reason}"
    store.record_feedback(finding_id, feedback_type, evidence)

    # Update Bayesian stats (human verdicts count 100%)
    stats = store.update_bayesian_stats(pattern_id, is_tp, "human")

    # Also record in finding_verdicts for detailed tracking
    store.record_finding_verdict(
        finding_id=finding_id,
        pattern_id=pattern_id,
        file_path=file_path,
        line=line,
        code_hash="",
        human_verdict="REAL" if is_tp else "FALSE_POSITIVE",
        human_source=reviewer,
    )

    logger.info(
        "Review verdict: %s=%s by %s, pattern %s precision now %.1f%% (n=%d)",
        finding_id,
        "REAL" if is_tp else "FP",
        reviewer,
        pattern_id,
        stats.precision * 100,
        stats.sample_size,
    )

    return stats
