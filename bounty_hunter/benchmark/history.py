"""
Benchmark History System — Brain-Integrated Tracking

Tracks all benchmark runs with brain state snapshots to measure learning effectiveness.

Features:
- Full run history with metrics (precision, recall, F1)
- Brain snapshots before/after each run (auto-accept/reject counts)
- Pattern-level results for detailed analysis
- Multi-run comparison with vuln coverage matrix
- Trend visualization for regression detection

Storage: ~/.agent-builder/benchmarks/history.db

Usage:
    from bounty_hunter.benchmark.history import get_default_store

    store = get_default_store()
    run_id = store.save_result(experiment_result, config)
    runs = store.get_runs_for_repo("ethernaut", limit=10)
    comparison = store.compare_runs_multi(["BENCH-A", "BENCH-B", "BENCH-C"])
"""

from __future__ import annotations

import logging
import sqlite3
import subprocess
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import TYPE_CHECKING, Optional

if TYPE_CHECKING:
    from .config import BenchmarkConfig
    from .runner import ExperimentResult

logger = logging.getLogger(__name__)


# =============================================================================
# Data Classes
# =============================================================================


@dataclass
class RunSummary:
    """Summary of a benchmark run for list views."""

    run_id: str
    repo_name: str
    timestamp: datetime
    scan_mode: str
    llm_model: Optional[str]
    precision: float
    recall: float
    f1_score: float
    total_findings: int
    true_positives: int
    false_positives: int
    false_negatives: int
    duration_seconds: float
    status: str
    # Brain state
    brain_auto_accept: int = 0
    brain_auto_reject: int = 0
    patterns_seeded: int = 0


@dataclass
class BrainGrowthPoint:
    """Brain learning state at a point in time."""

    timestamp: datetime
    auto_accept_count: int
    auto_reject_count: int
    llm_verify_count: int
    total_patterns: int
    episodic_verdicts: int


@dataclass
class TrendPoint:
    """Single point in a metric trend."""

    timestamp: datetime
    value: float
    run_id: str


@dataclass
class VulnCoverageMatrix:
    """Which vulns were detected by which runs."""

    all_vulns: list[str]
    coverage: dict[str, list[str]]  # vuln_id -> list of run_ids that caught it
    all_runs: list[str]  # Vulns caught by every run
    missed_by_some: list[str]  # Caught by some but not all
    missed_by_all: list[str]  # No run caught these


@dataclass
class MultiRunComparison:
    """Result of comparing multiple benchmark runs."""

    runs: list[dict]  # Full run data with deltas
    baseline_id: str
    vuln_matrix: VulnCoverageMatrix
    best_f1_run: str
    best_precision_run: str
    best_recall_run: str


# =============================================================================
# Benchmark History Store
# =============================================================================


class BenchmarkHistoryStore:
    """SQLite-backed storage for benchmark results with brain integration."""

    DEFAULT_PATH = Path.home() / ".agent-builder" / "benchmarks" / "history.db"

    def __init__(self, db_path: Optional[Path] = None):
        self.db_path = db_path or self.DEFAULT_PATH
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _init_db(self) -> None:
        """Initialize database schema."""
        conn = sqlite3.connect(str(self.db_path))
        try:
            conn.executescript("""
                -- Main benchmark run record
                CREATE TABLE IF NOT EXISTS benchmark_runs (
                    run_id TEXT PRIMARY KEY,
                    repo_name TEXT NOT NULL,
                    repo_path TEXT,
                    ground_truth_file TEXT,
                    agent_builder_version TEXT,
                    agent_builder_commit TEXT,
                    llm_model TEXT,
                    scan_mode TEXT,
                    timestamp TEXT NOT NULL,
                    duration_seconds REAL,
                    total_findings INTEGER,
                    status TEXT,
                    error_message TEXT
                );

                -- Aggregate metrics for each run
                CREATE TABLE IF NOT EXISTS run_metrics (
                    run_id TEXT PRIMARY KEY,
                    true_positives INTEGER,
                    false_positives INTEGER,
                    false_negatives INTEGER,
                    precision REAL,
                    recall REAL,
                    f1_score REAL,
                    token_usage INTEGER,
                    FOREIGN KEY (run_id) REFERENCES benchmark_runs(run_id)
                );

                -- Per-pattern results within a run
                CREATE TABLE IF NOT EXISTS pattern_results (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    run_id TEXT NOT NULL,
                    pattern_id TEXT NOT NULL,
                    true_positives INTEGER,
                    false_positives INTEGER,
                    precision REAL,
                    FOREIGN KEY (run_id) REFERENCES benchmark_runs(run_id)
                );

                -- Brain state snapshot at benchmark time
                CREATE TABLE IF NOT EXISTS brain_snapshots (
                    run_id TEXT PRIMARY KEY,
                    -- Before seeding
                    total_patterns_tracked INTEGER,
                    patterns_with_auto_accept INTEGER,
                    patterns_with_auto_reject INTEGER,
                    patterns_needing_llm INTEGER,
                    episodic_verdicts_total INTEGER,
                    episodic_projects_count INTEGER,
                    -- After seeding
                    patterns_seeded_this_run INTEGER,
                    new_auto_accept_count INTEGER,
                    new_auto_reject_count INTEGER,
                    FOREIGN KEY (run_id) REFERENCES benchmark_runs(run_id)
                );

                -- Vuln coverage tracking (which vulns detected in which run)
                CREATE TABLE IF NOT EXISTS vuln_coverage (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    run_id TEXT NOT NULL,
                    vuln_id TEXT NOT NULL,
                    detected INTEGER NOT NULL,
                    finding_id TEXT,
                    FOREIGN KEY (run_id) REFERENCES benchmark_runs(run_id)
                );

                -- Indexes for common queries
                CREATE INDEX IF NOT EXISTS idx_runs_repo ON benchmark_runs(repo_name);
                CREATE INDEX IF NOT EXISTS idx_runs_timestamp ON benchmark_runs(timestamp);
                CREATE INDEX IF NOT EXISTS idx_runs_repo_timestamp
                    ON benchmark_runs(repo_name, timestamp);
                CREATE INDEX IF NOT EXISTS idx_pattern_results_run
                    ON pattern_results(run_id);
                CREATE INDEX IF NOT EXISTS idx_pattern_results_pattern
                    ON pattern_results(pattern_id);
                CREATE INDEX IF NOT EXISTS idx_vuln_coverage_run
                    ON vuln_coverage(run_id);
                CREATE INDEX IF NOT EXISTS idx_vuln_coverage_vuln
                    ON vuln_coverage(vuln_id);
            """)
            conn.commit()
        finally:
            conn.close()

    # =========================================================================
    # Save Methods
    # =========================================================================

    def save_result(
        self,
        result: "ExperimentResult",
        config: "BenchmarkConfig",
        auto_seed: bool = True,
    ) -> str:
        """
        Save benchmark result with brain snapshot.

        1. Snapshot current brain state
        2. Save benchmark metrics
        3. Optionally seed feedback store
        4. Snapshot post-seeding state

        Returns: run_id
        """
        run_id = f"BENCH-{uuid.uuid4().hex[:8].upper()}"
        timestamp = datetime.now(timezone.utc).isoformat()

        # 1. Capture pre-seeding brain state
        pre_brain = self._snapshot_brain_state()

        conn = sqlite3.connect(str(self.db_path))
        try:
            # 2. Save run record
            conn.execute(
                """
                INSERT INTO benchmark_runs (
                    run_id, repo_name, repo_path, ground_truth_file,
                    agent_builder_version, agent_builder_commit, llm_model,
                    scan_mode, timestamp, duration_seconds, total_findings,
                    status, error_message
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    run_id,
                    config.target.name,
                    str(config.target.path),
                    str(config.target.ground_truth),
                    self._get_version(),
                    self._get_commit(),
                    getattr(result, "llm_model", None),
                    result.experiment_id,
                    timestamp,
                    result.duration_seconds,
                    len(result.findings),
                    result.status,
                    result.error,
                ),
            )

            # 3. Save metrics
            conn.execute(
                """
                INSERT INTO run_metrics (
                    run_id, true_positives, false_positives, false_negatives,
                    precision, recall, f1_score, token_usage
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    run_id,
                    result.comparison.tp_count,
                    result.comparison.fp_count,
                    result.comparison.fn_count,
                    result.comparison.precision,
                    result.comparison.recall,
                    result.comparison.f1_score,
                    result.token_usage,
                ),
            )

            # 4. Save per-pattern results
            pattern_stats = self._aggregate_pattern_stats(result)
            for pattern_id, stats in pattern_stats.items():
                conn.execute(
                    """
                    INSERT INTO pattern_results (
                        run_id, pattern_id, true_positives, false_positives, precision
                    ) VALUES (?, ?, ?, ?, ?)
                    """,
                    (
                        run_id,
                        pattern_id,
                        stats["tp"],
                        stats["fp"],
                        stats["precision"],
                    ),
                )

            # 5. Save vuln coverage
            for match in result.comparison.true_positives:
                conn.execute(
                    """
                    INSERT INTO vuln_coverage (run_id, vuln_id, detected, finding_id)
                    VALUES (?, ?, 1, ?)
                    """,
                    (run_id, match.matched_vuln.id, match.finding.get("id")),
                )
            for vuln in result.comparison.false_negatives:
                conn.execute(
                    """
                    INSERT INTO vuln_coverage (run_id, vuln_id, detected, finding_id)
                    VALUES (?, ?, 0, NULL)
                    """,
                    (run_id, vuln.id),
                )

            # 6. Seed brain if requested
            seeding_result = None
            if auto_seed and result.audit_file:
                try:
                    from .seeder import seed_from_benchmark

                    seeding_result = seed_from_benchmark(
                        audit_path=result.audit_file,
                        ground_truth_path=config.target.ground_truth,
                    )
                except Exception as e:
                    logger.warning("Failed to seed brain: %s", e)

            # 7. Capture post-seeding brain state
            post_brain = self._snapshot_brain_state()

            # 8. Save brain snapshot
            conn.execute(
                """
                INSERT INTO brain_snapshots (
                    run_id, total_patterns_tracked, patterns_with_auto_accept,
                    patterns_with_auto_reject, patterns_needing_llm,
                    episodic_verdicts_total, episodic_projects_count,
                    patterns_seeded_this_run, new_auto_accept_count, new_auto_reject_count
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    run_id,
                    pre_brain["total"],
                    pre_brain["auto_accept"],
                    pre_brain["auto_reject"],
                    pre_brain["llm_verify"],
                    pre_brain["episodic_verdicts"],
                    pre_brain["episodic_projects"],
                    seeding_result.patterns_seeded if seeding_result else 0,
                    post_brain["auto_accept"] - pre_brain["auto_accept"],
                    post_brain["auto_reject"] - pre_brain["auto_reject"],
                ),
            )

            conn.commit()
            logger.info("Saved benchmark run %s for %s", run_id, config.target.name)
            return run_id

        except Exception as e:
            conn.rollback()
            logger.error("Failed to save benchmark result: %s", e)
            raise
        finally:
            conn.close()

    def _aggregate_pattern_stats(self, result: "ExperimentResult") -> dict:
        """Aggregate TP/FP counts by pattern from findings."""
        stats: dict[str, dict] = {}

        # Count TPs by pattern
        for match in result.comparison.true_positives:
            pattern_id = match.finding.get("pattern_id", "unknown")
            if pattern_id not in stats:
                stats[pattern_id] = {"tp": 0, "fp": 0}
            stats[pattern_id]["tp"] += 1

        # Count FPs by pattern
        for finding in result.comparison.false_positives:
            pattern_id = finding.get("pattern_id", "unknown")
            if pattern_id not in stats:
                stats[pattern_id] = {"tp": 0, "fp": 0}
            stats[pattern_id]["fp"] += 1

        # Calculate precision
        for pattern_id, data in stats.items():
            total = data["tp"] + data["fp"]
            data["precision"] = data["tp"] / total if total > 0 else 0.0

        return stats

    def _snapshot_brain_state(self) -> dict:
        """Capture current state of feedback store and episodic memory."""
        result = {
            "total": 0,
            "auto_accept": 0,
            "auto_reject": 0,
            "llm_verify": 0,
            "episodic_verdicts": 0,
            "episodic_projects": 0,
        }

        try:
            from bounty_hunter.feedback.implicit_tracker import get_default_store

            store = get_default_store()
            all_patterns = store.get_all_bayesian_stats()

            for pattern_id, stats in all_patterns.items():
                result["total"] += 1
                tier = stats.tier_decision() if hasattr(stats, "tier_decision") else "unknown"
                if tier == "auto_accept":
                    result["auto_accept"] += 1
                elif tier == "auto_reject":
                    result["auto_reject"] += 1
                else:
                    result["llm_verify"] += 1

        except Exception as e:
            logger.debug("Could not snapshot feedback store: %s", e)

        try:
            from agent_builder.memory.episodic import get_default_memory

            memory = get_default_memory()
            mem_stats = memory.get_stats()
            result["episodic_verdicts"] = mem_stats.get("total_verdicts", 0)
            result["episodic_projects"] = mem_stats.get("projects_count", 0)
        except Exception as e:
            logger.debug("Could not snapshot episodic memory: %s", e)

        return result

    def _get_version(self) -> str:
        """Get agent-builder version."""
        try:
            from importlib.metadata import version

            return version("agent-builder")
        except Exception:
            return "dev"

    def _get_commit(self) -> Optional[str]:
        """Get current git commit hash."""
        try:
            result = subprocess.run(
                ["git", "rev-parse", "--short", "HEAD"],
                capture_output=True,
                text=True,
                timeout=5,
            )
            if result.returncode == 0:
                return result.stdout.strip()
        except Exception:
            pass
        return None

    # =========================================================================
    # Query Methods
    # =========================================================================

    def get_runs_for_repo(self, repo_name: str, limit: int = 50) -> list[RunSummary]:
        """Get historical runs for a repository, newest first."""
        conn = sqlite3.connect(str(self.db_path))
        try:
            cursor = conn.execute(
                """
                SELECT
                    r.run_id, r.repo_name, r.timestamp, r.scan_mode, r.llm_model,
                    m.precision, m.recall, m.f1_score, r.total_findings,
                    m.true_positives, m.false_positives, m.false_negatives,
                    r.duration_seconds, r.status,
                    b.patterns_with_auto_accept, b.patterns_with_auto_reject,
                    b.patterns_seeded_this_run
                FROM benchmark_runs r
                LEFT JOIN run_metrics m ON r.run_id = m.run_id
                LEFT JOIN brain_snapshots b ON r.run_id = b.run_id
                WHERE r.repo_name = ?
                ORDER BY r.timestamp DESC
                LIMIT ?
                """,
                (repo_name, limit),
            )

            runs = []
            for row in cursor.fetchall():
                runs.append(
                    RunSummary(
                        run_id=row[0],
                        repo_name=row[1],
                        timestamp=datetime.fromisoformat(row[2]) if row[2] else datetime.now(),
                        scan_mode=row[3] or "",
                        llm_model=row[4],
                        precision=row[5] or 0.0,
                        recall=row[6] or 0.0,
                        f1_score=row[7] or 0.0,
                        total_findings=row[8] or 0,
                        true_positives=row[9] or 0,
                        false_positives=row[10] or 0,
                        false_negatives=row[11] or 0,
                        duration_seconds=row[12] or 0.0,
                        status=row[13] or "unknown",
                        brain_auto_accept=row[14] or 0,
                        brain_auto_reject=row[15] or 0,
                        patterns_seeded=row[16] or 0,
                    )
                )
            return runs
        finally:
            conn.close()

    def get_all_repos(self) -> list[str]:
        """Get list of all repositories with benchmark history."""
        conn = sqlite3.connect(str(self.db_path))
        try:
            cursor = conn.execute(
                "SELECT DISTINCT repo_name FROM benchmark_runs ORDER BY repo_name"
            )
            return [row[0] for row in cursor.fetchall()]
        finally:
            conn.close()

    def get_metrics_trend(
        self,
        repo_name: str,
        metric: str = "precision",
        days: int = 30,
    ) -> list[TrendPoint]:
        """Get time series of a metric for trend visualization."""
        conn = sqlite3.connect(str(self.db_path))
        try:
            cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()
            cursor = conn.execute(
                f"""
                SELECT r.timestamp, m.{metric}, r.run_id
                FROM benchmark_runs r
                JOIN run_metrics m ON r.run_id = m.run_id
                WHERE r.repo_name = ?
                  AND r.timestamp >= ?
                  AND r.status = 'success'
                ORDER BY r.timestamp
                """,
                (repo_name, cutoff),
            )

            return [
                TrendPoint(
                    timestamp=datetime.fromisoformat(row[0]),
                    value=row[1] or 0.0,
                    run_id=row[2],
                )
                for row in cursor.fetchall()
            ]
        finally:
            conn.close()

    def get_brain_growth(self, days: int = 90) -> list[BrainGrowthPoint]:
        """Track how many patterns reached auto-tier over time."""
        conn = sqlite3.connect(str(self.db_path))
        try:
            cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()
            cursor = conn.execute(
                """
                SELECT
                    r.timestamp,
                    b.patterns_with_auto_accept,
                    b.patterns_with_auto_reject,
                    b.patterns_needing_llm,
                    b.total_patterns_tracked,
                    b.episodic_verdicts_total
                FROM benchmark_runs r
                JOIN brain_snapshots b ON r.run_id = b.run_id
                WHERE r.timestamp >= ?
                ORDER BY r.timestamp
                """,
                (cutoff,),
            )

            return [
                BrainGrowthPoint(
                    timestamp=datetime.fromisoformat(row[0]),
                    auto_accept_count=row[1] or 0,
                    auto_reject_count=row[2] or 0,
                    llm_verify_count=row[3] or 0,
                    total_patterns=row[4] or 0,
                    episodic_verdicts=row[5] or 0,
                )
                for row in cursor.fetchall()
            ]
        finally:
            conn.close()

    # =========================================================================
    # Multi-Run Comparison
    # =========================================================================

    def compare_runs_multi(
        self,
        run_ids: list[str],
        baseline: Optional[str] = None,
    ) -> MultiRunComparison:
        """Compare multiple runs with deltas from baseline."""
        baseline_id = baseline or run_ids[0]

        # Get full data for each run
        runs_data = []
        for run_id in run_ids:
            run_data = self._get_run_full(run_id)
            if run_data:
                runs_data.append(run_data)

        if not runs_data:
            raise ValueError("No valid runs found")

        # Find baseline
        baseline_data = next(
            (r for r in runs_data if r["run_id"] == baseline_id), runs_data[0]
        )

        # Calculate deltas from baseline
        for run in runs_data:
            if run["run_id"] == baseline_data["run_id"]:
                run["is_baseline"] = True
                run["deltas"] = {}
            else:
                run["is_baseline"] = False
                run["deltas"] = {
                    "precision": run["precision"] - baseline_data["precision"],
                    "recall": run["recall"] - baseline_data["recall"],
                    "f1": run["f1_score"] - baseline_data["f1_score"],
                    "auto_accept": run["brain_auto_accept"]
                    - baseline_data["brain_auto_accept"],
                    "auto_reject": run["brain_auto_reject"]
                    - baseline_data["brain_auto_reject"],
                }

        # Build vuln coverage matrix
        vuln_matrix = self._build_vuln_matrix(run_ids)

        # Find best runs
        best_f1 = max(runs_data, key=lambda r: r["f1_score"])["run_id"]
        best_precision = max(runs_data, key=lambda r: r["precision"])["run_id"]
        best_recall = max(runs_data, key=lambda r: r["recall"])["run_id"]

        return MultiRunComparison(
            runs=runs_data,
            baseline_id=baseline_data["run_id"],
            vuln_matrix=vuln_matrix,
            best_f1_run=best_f1,
            best_precision_run=best_precision,
            best_recall_run=best_recall,
        )

    def _get_run_full(self, run_id: str) -> Optional[dict]:
        """Get complete run data including metrics and brain state."""
        conn = sqlite3.connect(str(self.db_path))
        try:
            cursor = conn.execute(
                """
                SELECT
                    r.run_id, r.repo_name, r.timestamp, r.scan_mode, r.llm_model,
                    r.duration_seconds, r.total_findings, r.status,
                    m.true_positives, m.false_positives, m.false_negatives,
                    m.precision, m.recall, m.f1_score,
                    b.patterns_with_auto_accept, b.patterns_with_auto_reject,
                    b.patterns_seeded_this_run
                FROM benchmark_runs r
                LEFT JOIN run_metrics m ON r.run_id = m.run_id
                LEFT JOIN brain_snapshots b ON r.run_id = b.run_id
                WHERE r.run_id = ?
                """,
                (run_id,),
            )

            row = cursor.fetchone()
            if not row:
                return None

            return {
                "run_id": row[0],
                "repo_name": row[1],
                "timestamp": row[2],
                "scan_mode": row[3] or "",
                "llm_model": row[4] or "-",
                "duration_seconds": row[5] or 0.0,
                "total_findings": row[6] or 0,
                "status": row[7] or "unknown",
                "true_positives": row[8] or 0,
                "false_positives": row[9] or 0,
                "false_negatives": row[10] or 0,
                "precision": row[11] or 0.0,
                "recall": row[12] or 0.0,
                "f1_score": row[13] or 0.0,
                "brain_auto_accept": row[14] or 0,
                "brain_auto_reject": row[15] or 0,
                "patterns_seeded": row[16] or 0,
            }
        finally:
            conn.close()

    def _build_vuln_matrix(self, run_ids: list[str]) -> VulnCoverageMatrix:
        """Build coverage matrix: which vulns detected by which runs."""
        conn = sqlite3.connect(str(self.db_path))
        try:
            # Get all vulns and their detection status per run
            placeholders = ",".join("?" * len(run_ids))
            cursor = conn.execute(
                f"""
                SELECT vuln_id, run_id, detected
                FROM vuln_coverage
                WHERE run_id IN ({placeholders})
                """,
                run_ids,
            )

            # Build coverage dict
            coverage: dict[str, list[str]] = {}
            all_vulns: set[str] = set()

            for vuln_id, run_id, detected in cursor.fetchall():
                all_vulns.add(vuln_id)
                if vuln_id not in coverage:
                    coverage[vuln_id] = []
                if detected:
                    coverage[vuln_id].append(run_id)

            # Categorize vulns
            all_vulns_list = sorted(all_vulns)
            all_runs: list[str] = []
            missed_by_some: list[str] = []
            missed_by_all: list[str] = []

            for vuln_id in all_vulns_list:
                detecting_runs = coverage.get(vuln_id, [])
                if len(detecting_runs) == len(run_ids):
                    all_runs.append(vuln_id)
                elif len(detecting_runs) == 0:
                    missed_by_all.append(vuln_id)
                else:
                    missed_by_some.append(vuln_id)

            return VulnCoverageMatrix(
                all_vulns=all_vulns_list,
                coverage=coverage,
                all_runs=all_runs,
                missed_by_some=missed_by_some,
                missed_by_all=missed_by_all,
            )
        finally:
            conn.close()

    # =========================================================================
    # Vuln Diff
    # =========================================================================

    def vulns_diff(self, run_id_a: str, run_id_b: str) -> dict:
        """
        Show vulns that differ between two runs.

        Returns dict with:
            - only_in_a: vulns detected only in first run
            - only_in_b: vulns detected only in second run
            - in_both: vulns detected in both runs
            - a_count, b_count: total detected counts
        """
        conn = sqlite3.connect(str(self.db_path))
        try:
            cursor_a = conn.execute(
                "SELECT vuln_id FROM vuln_coverage WHERE run_id = ? AND detected = 1",
                (run_id_a,),
            )
            vulns_a = {row[0] for row in cursor_a.fetchall()}

            cursor_b = conn.execute(
                "SELECT vuln_id FROM vuln_coverage WHERE run_id = ? AND detected = 1",
                (run_id_b,),
            )
            vulns_b = {row[0] for row in cursor_b.fetchall()}

            return {
                "only_in_a": sorted(vulns_a - vulns_b),
                "only_in_b": sorted(vulns_b - vulns_a),
                "in_both": sorted(vulns_a & vulns_b),
                "a_count": len(vulns_a),
                "b_count": len(vulns_b),
            }
        finally:
            conn.close()

    # =========================================================================
    # Regression Detection
    # =========================================================================

    def detect_regression(
        self,
        repo_name: str,
        metric: str = "precision",
        threshold: float = 0.05,
        window_size: int = 5,
    ) -> list[dict]:
        """
        Detect metric regression using simple comparison.

        Compares average of recent window to previous window.
        Returns alerts for significant regressions.

        Args:
            repo_name: Repository to check
            metric: Metric to check (precision, recall, f1_score)
            threshold: Minimum drop to alert on (0.05 = 5%)
            window_size: Number of runs in each window

        Returns list of alerts with:
            - metric: which metric regressed
            - previous_avg: average of previous window
            - current_avg: average of recent window
            - delta: change (negative = regression)
            - is_significant: True if delta exceeds threshold
        """
        conn = sqlite3.connect(str(self.db_path))
        try:
            cursor = conn.execute(
                f"""
                SELECT r.run_id, m.{metric}
                FROM benchmark_runs r
                JOIN run_metrics m ON r.run_id = m.run_id
                WHERE r.repo_name = ? AND r.status = 'success'
                ORDER BY r.timestamp DESC
                LIMIT ?
                """,
                (repo_name, window_size * 2),
            )
            rows = cursor.fetchall()

            if len(rows) < window_size * 2:
                return []  # Not enough data

            # Split into recent and previous windows
            recent = [row[1] for row in rows[:window_size]]
            previous = [row[1] for row in rows[window_size:]]

            recent_avg = sum(recent) / len(recent) if recent else 0
            previous_avg = sum(previous) / len(previous) if previous else 0
            delta = recent_avg - previous_avg

            alerts = []
            # Only alert on degradation (negative delta)
            if delta < 0 and abs(delta) >= threshold:
                alerts.append(
                    {
                        "metric": metric,
                        "previous_avg": previous_avg,
                        "current_avg": recent_avg,
                        "delta": delta,
                        "is_significant": True,
                        "run_ids": (rows[0][0], rows[-1][0]),
                    }
                )

            return alerts
        finally:
            conn.close()

    # =========================================================================
    # FP Pattern Analysis
    # =========================================================================

    def get_fp_patterns(
        self,
        repo_name: str,
        min_fp: int = 3,
        limit: int = 20,
    ) -> list[dict]:
        """
        Get patterns with most false positives for tuning.

        Args:
            repo_name: Repository to analyze
            min_fp: Minimum FP count to include
            limit: Max patterns to return

        Returns list of patterns with:
            - pattern_id: Pattern identifier
            - total_fp: Total false positives across runs
            - total_tp: Total true positives across runs
            - run_count: Number of runs with this pattern
            - precision: TP / (TP + FP)
        """
        conn = sqlite3.connect(str(self.db_path))
        try:
            cursor = conn.execute(
                """
                SELECT
                    pr.pattern_id,
                    SUM(pr.false_positives) as total_fp,
                    SUM(pr.true_positives) as total_tp,
                    COUNT(DISTINCT pr.run_id) as run_count
                FROM pattern_results pr
                JOIN benchmark_runs r ON pr.run_id = r.run_id
                WHERE r.repo_name = ?
                GROUP BY pr.pattern_id
                HAVING total_fp >= ?
                ORDER BY total_fp DESC
                LIMIT ?
                """,
                (repo_name, min_fp, limit),
            )

            patterns = []
            for row in cursor.fetchall():
                total_fp = row[1] or 0
                total_tp = row[2] or 0
                total = total_fp + total_tp
                patterns.append(
                    {
                        "pattern_id": row[0],
                        "total_fp": total_fp,
                        "total_tp": total_tp,
                        "run_count": row[3] or 0,
                        "precision": total_tp / total if total > 0 else 0.0,
                    }
                )

            return patterns
        finally:
            conn.close()

    # =========================================================================
    # Utility Methods
    # =========================================================================

    def get_run_count(self, repo_name: Optional[str] = None) -> int:
        """Get total number of benchmark runs."""
        conn = sqlite3.connect(str(self.db_path))
        try:
            if repo_name:
                cursor = conn.execute(
                    "SELECT COUNT(*) FROM benchmark_runs WHERE repo_name = ?",
                    (repo_name,),
                )
            else:
                cursor = conn.execute("SELECT COUNT(*) FROM benchmark_runs")
            return cursor.fetchone()[0]
        finally:
            conn.close()

    def prune_old_runs(
        self,
        keep_days: Optional[int] = None,
        keep_runs: Optional[int] = None,
        repo_name: Optional[str] = None,
    ) -> int:
        """Prune old benchmark runs. Returns count of deleted runs."""
        conn = sqlite3.connect(str(self.db_path))
        deleted = 0
        try:
            if keep_days:
                cutoff = (datetime.now(timezone.utc) - timedelta(days=keep_days)).isoformat()
                if repo_name:
                    cursor = conn.execute(
                        """
                        SELECT run_id FROM benchmark_runs
                        WHERE repo_name = ? AND timestamp < ?
                        """,
                        (repo_name, cutoff),
                    )
                else:
                    cursor = conn.execute(
                        "SELECT run_id FROM benchmark_runs WHERE timestamp < ?",
                        (cutoff,),
                    )
                run_ids = [row[0] for row in cursor.fetchall()]

            elif keep_runs and repo_name:
                cursor = conn.execute(
                    """
                    SELECT run_id FROM benchmark_runs
                    WHERE repo_name = ?
                    ORDER BY timestamp DESC
                    LIMIT -1 OFFSET ?
                    """,
                    (repo_name, keep_runs),
                )
                run_ids = [row[0] for row in cursor.fetchall()]
            else:
                return 0

            # Delete related records first (foreign key constraints)
            for run_id in run_ids:
                conn.execute("DELETE FROM run_metrics WHERE run_id = ?", (run_id,))
                conn.execute("DELETE FROM pattern_results WHERE run_id = ?", (run_id,))
                conn.execute("DELETE FROM brain_snapshots WHERE run_id = ?", (run_id,))
                conn.execute("DELETE FROM vuln_coverage WHERE run_id = ?", (run_id,))
                conn.execute("DELETE FROM benchmark_runs WHERE run_id = ?", (run_id,))
                deleted += 1

            conn.commit()
            return deleted
        finally:
            conn.close()


# =============================================================================
# Module-Level Functions
# =============================================================================

_default_store: Optional[BenchmarkHistoryStore] = None


def get_default_store() -> BenchmarkHistoryStore:
    """Get the default history store instance (singleton)."""
    global _default_store
    if _default_store is None:
        _default_store = BenchmarkHistoryStore()
    return _default_store


def render_ascii_trend(
    data: list[TrendPoint],
    metric: str,
    height: int = 8,
    width: int = 60,
) -> str:
    """Render ASCII sparkline chart for terminal output."""
    if not data:
        return "No data"

    values = [p.value for p in data]
    min_val = min(values)
    max_val = max(values)
    range_val = max_val - min_val or 0.01

    def normalize(v: float) -> int:
        return int((v - min_val) / range_val * (height - 1))

    lines = []
    lines.append(f"  {metric.title()} Trend ({len(data)} runs)")
    lines.append("")

    # Build chart rows
    for row in range(height - 1, -1, -1):
        y_val = min_val + (row / (height - 1)) * range_val
        label = f"{y_val:5.0%} │"

        row_chars = []
        for point in data:
            norm = normalize(point.value)
            if norm == row:
                row_chars.append("●")
            elif norm > row:
                row_chars.append("│")
            else:
                row_chars.append(" ")

        # Compress if too wide
        if len(row_chars) > width:
            step = len(row_chars) / width
            row_chars = [row_chars[int(i * step)] for i in range(width)]

        lines.append(label + "".join(row_chars))

    # X-axis
    chart_width = min(len(data), width)
    lines.append("      └" + "─" * chart_width)

    # Date labels
    if data:
        first_date = data[0].timestamp.strftime("%b %d")
        last_date = data[-1].timestamp.strftime("%b %d")
        padding = chart_width - len(first_date) - len(last_date)
        lines.append(f"       {first_date}" + " " * max(0, padding) + last_date)

    return "\n".join(lines)
