"""
Unified Automation Orchestrator - Connects all Deal Flow components.

Orchestrates: Collector → Analyst → Auto-Audit → Report → Notify
"""

from __future__ import annotations

import asyncio
import logging
import sqlite3
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Optional, Any

from bounty_hunter.db.bounty_db import ensure_bounty_db
from bounty_hunter.db.collector_worker import CollectorWorker
from bounty_hunter.db.analyst_worker import AnalystWorker
from bounty_hunter.db.notifications import get_notification_manager

logger = logging.getLogger(__name__)


@dataclass
class AutomationConfig:
    """Configuration for the automation orchestrator."""

    # Analyst thresholds
    auto_audit_ev_threshold: float = 100.0
    auto_audit_prob_threshold: float = 0.15
    max_concurrent_audits: int = 2
    analyst_quick_mode: bool = True
    analyst_limit: int = 50

    # Report settings
    report_output_dir: Path = Path("reports")
    enable_notifications: bool = True

    # Audit settings
    auto_audit_quick_mode: bool = True
    max_audit_retries: int = 3
    retry_backoff_base_seconds: int = 300
    analyst_interval_seconds: int = 600
    audit_check_interval_seconds: int = 60

    # Self-healing pipeline settings (NEW)
    auto_fix_enabled: bool = True
    auto_fix_severity_threshold: str = "HIGH"  # CRITICAL, HIGH, MEDIUM, LOW
    auto_fix_max_per_audit: int = 5
    auto_fix_skip_tests: bool = False
    auto_verify_enabled: bool = True
    record_learning_events: bool = True


class AutomationOrchestrator:
    """
    Unified orchestrator for the full automation pipeline.

    Pipeline:
    1. CollectorWorker fetches bounties from platforms
    2. AnalystWorker scores and ranks opportunities
    3. High-EV targets queued for auto-audit
    4. Reports generated on completion
    5. Notifications sent for findings
    """

    def __init__(
        self,
        db_path: Path,
        config: Optional[AutomationConfig] = None,
        collector: Optional[Any] = None,
        analyst: Optional[Any] = None,
    ):
        self.db_path = Path(db_path)
        self.config = config or AutomationConfig()

        # Accept Protocol-typed instances or lazy-create defaults
        self._collector: Optional[Any] = collector
        self._analyst: Optional[Any] = analyst
        self._notifier = get_notification_manager()
        self._scheduler: Optional[Any] = None

        self._running = False
        self._thread: Optional[threading.Thread] = None
        self._stop_event = threading.Event()
        self._active_audits = 0
        self._audit_lock = threading.Lock()

        ensure_bounty_db(self.db_path)
        ensure_automation_db(self.db_path)

    @property
    def collector(self) -> CollectorWorker:
        if not self._collector:
            self._collector = CollectorWorker(self.db_path)
        return self._collector

    @property
    def analyst(self) -> AnalystWorker:
        if not self._analyst:
            self._analyst = AnalystWorker(self.db_path)
        return self._analyst

    def start(self) -> None:
        """Start the full automation pipeline."""
        if self._running:
            logger.warning("Orchestrator already running")
            return

        self._running = True
        self._stop_event.clear()

        self.collector.start()
        logger.info("Collector daemon started")

        self._thread = threading.Thread(
            target=self._orchestration_loop,
            name="automation-orchestrator",
            daemon=True,
        )
        self._thread.start()
        logger.info("Automation orchestrator started")

    def stop(self) -> None:
        """Stop all automation services."""
        self._running = False
        self._stop_event.set()

        if self._collector:
            self._collector.stop()

        if self._thread:
            self._thread.join(timeout=5.0)
            self._thread = None

        logger.info("Automation orchestrator stopped")

    def _orchestration_loop(self) -> None:
        """Main orchestration loop."""
        last_analyst_run = 0.0

        while not self._stop_event.is_set():
            now = time.monotonic()

            if now - last_analyst_run >= self.config.analyst_interval_seconds:
                try:
                    asyncio.run(self._run_analyst_cycle())
                    last_analyst_run = now
                except Exception as exc:
                    logger.exception("Analyst cycle failed: %s", exc)

            try:
                asyncio.run(self._process_audit_queue())
            except Exception as exc:
                logger.exception("Audit queue processing failed: %s", exc)

            self._stop_event.wait(self.config.audit_check_interval_seconds)

    async def _run_analyst_cycle(self) -> None:
        """Run analyst and queue high-EV opportunities."""
        run_id = _log_automation_run_start(self.db_path, "analysis")
        logger.info("Running analyst cycle")

        try:
            opportunities = await self.analyst.analyze_all(
                quick_mode=self.config.analyst_quick_mode,
                limit=self.config.analyst_limit,
            )
        except Exception as exc:
            _log_automation_run_end(self.db_path, run_id, 0, "error", str(exc))
            raise

        queued = 0
        for opp in opportunities:
            ev = opp.get("expected_value_usd", 0)
            prob = opp.get("probability_score", 0)

            if ev >= self.config.auto_audit_ev_threshold and prob >= self.config.auto_audit_prob_threshold:
                if self._queue_for_audit(opp):
                    queued += 1

        logger.info(
            "Analyst cycle complete: %d analyzed, %d queued for audit",
            len(opportunities),
            queued,
        )
        _log_automation_run_end(self.db_path, run_id, len(opportunities), "success", None)

    def _queue_for_audit(self, opportunity: dict[str, Any]) -> bool:
        """Queue an opportunity for auto-audit."""
        conn = sqlite3.connect(self.db_path)
        try:
            cursor = conn.execute(
                """
                INSERT OR IGNORE INTO auto_audit_queue
                (opportunity_id, name, expected_value_usd, probability_score, queued_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    opportunity.get("id"),
                    opportunity.get("name"),
                    opportunity.get("expected_value_usd"),
                    opportunity.get("probability_score"),
                    datetime.now().isoformat(),
                ),
            )
            conn.commit()
            return cursor.rowcount > 0
        finally:
            conn.close()

    async def _process_audit_queue(self) -> None:
        """Process queued audits."""
        available = self.config.max_concurrent_audits - self._active_audits
        if available <= 0:
            return

        for _ in range(available):
            row = _reserve_next_guided_audit(self.db_path)
            if row:
                self._spawn_guided_audit_worker(dict(row))
                continue

            row = _reserve_next_audit(self.db_path)
            if not row:
                return

            self._spawn_audit_worker(dict(row))

    def _spawn_audit_worker(self, queued_item: dict[str, Any]) -> None:
        def runner() -> None:
            with self._audit_lock:
                self._active_audits += 1
            try:
                asyncio.run(self._run_auto_audit(queued_item))
            finally:
                with self._audit_lock:
                    self._active_audits = max(0, self._active_audits - 1)

        thread = threading.Thread(
            target=runner,
            name=f"auto-audit-{queued_item.get('opportunity_id', 'unknown')}",
            daemon=True,
        )
        thread.start()

    def _spawn_guided_audit_worker(self, queued_item: dict[str, Any]) -> None:
        def runner() -> None:
            with self._audit_lock:
                self._active_audits += 1
            try:
                asyncio.run(self._run_guided_audit(queued_item))
            finally:
                with self._audit_lock:
                    self._active_audits = max(0, self._active_audits - 1)

        thread = threading.Thread(
            target=runner,
            name=f"guided-audit-{queued_item.get('id', 'unknown')}",
            daemon=True,
        )
        thread.start()

    async def _run_auto_audit(self, queued_item: dict[str, Any]) -> None:
        """
        Run an automated security audit with self-healing pipeline.

        Flow: Audit → Fix → Verify → Learn → Report
        """
        from agent_builder.hive.report_generator import BountyReportGenerator
        from agent_builder.hive.orchestrator import HiveOrchestrator
        from agent_builder.hive.activity_tracker import get_activity_tracker

        opp_id = queued_item["opportunity_id"]
        name = queued_item["name"]
        logger.info("Starting auto-audit for %s", name)

        conn = sqlite3.connect(self.db_path)
        try:
            conn.row_factory = sqlite3.Row
            opp = conn.execute(
                "SELECT * FROM alpha_opportunities WHERE id = ?",
                (opp_id,),
            ).fetchone()

            if not opp:
                self._mark_audit_failed(opp_id, "Opportunity not found")
                logger.warning("Opportunity not found: %s", opp_id)
                return

            source = conn.execute(
                f"SELECT * FROM {opp['source_table']} WHERE id = ?",
                (opp["source_id"],),
            ).fetchone()
        finally:
            conn.close()

        target_url = source.get("url") if source else name

        try:
            tracker = get_activity_tracker()
            tracker.start_activity("AutomationOrchestrator", "auto_audit", target_url)
            max_rounds = 1 if self.config.auto_audit_quick_mode else 3
            hive = HiveOrchestrator(
                project_root=Path.cwd(),
                max_rounds=max_rounds,
                enable_cyber_twin=not self.config.auto_audit_quick_mode,
            )
            try:
                result = await hive.run_security_case(
                    Path(target_url),
                    context={"target_url": target_url},
                    fast_mode=self.config.auto_audit_quick_mode,
                )
            finally:
                hive.close()
                tracker.end_activity("AutomationOrchestrator")

            findings = result.get("findings", [])
            fix_result = None
            verify_result = None

            # === SELF-HEALING PIPELINE ===
            if findings and self.config.auto_fix_enabled:
                fix_result, verify_result = await self._run_self_healing_pipeline(
                    target_url, findings, opp_id
                )

            # === GENERATE REPORT ===
            generator = BountyReportGenerator(self.config.report_output_dir)

            # Enhance result with fix/verify data
            if fix_result:
                result["fix_result"] = {
                    "patches_applied": fix_result.patches_applied,
                    "patches_verified": fix_result.patches_verified,
                    "evidence_report": fix_result.evidence_report_path,
                }
            if verify_result:
                result["verification"] = verify_result

            report_path = await generator.generate(name, opp_id, result)

            summary = generator.summarize_result(name, result)
            counts = generator.count_severities(result)

            # Add fix stats to summary
            if fix_result and fix_result.patches_applied > 0:
                summary += f" | Fixed: {fix_result.patches_verified}/{fix_result.patches_applied}"

            _mark_audit_completed(self.db_path, opp_id, report_path, summary, counts)

            # === RECORD LEARNING EVENTS ===
            if self.config.record_learning_events and fix_result:
                await self._record_learning_events(opp_id, name, findings, fix_result)

            if self.config.enable_notifications:
                self._notifier.send_audit_complete(
                    project_id=name,
                    findings_count=counts["total"],
                    critical_count=counts["critical"],
                    high_count=counts["high"],
                )

            logger.info(
                "Auto-audit complete for %s: %d findings, %d fixed, report: %s",
                name,
                len(findings),
                fix_result.patches_verified if fix_result else 0,
                report_path,
            )
        except Exception as exc:
            logger.exception("Auto-audit failed for %s: %s", name, exc)
            self._mark_audit_failed(opp_id, str(exc))

    async def _run_self_healing_pipeline(
        self,
        target_url: str,
        findings: list[dict[str, Any]],
        opp_id: str,
    ) -> tuple[Any, Optional[dict[str, Any]]]:
        """
        Run the self-healing pipeline: Fix → Verify.

        Returns:
            Tuple of (FixPipelineResult, verification_summary)
        """
        from agent_builder.workflows.fix_pipeline import run_fix_pipeline
        from agent_builder.workflows.target_resolver import resolve_target, is_git_url

        logger.info("Starting self-healing pipeline for %d findings", len(findings))

        # Resolve target to local path
        if is_git_url(target_url):
            resolved = resolve_target(target_url, shallow=True, timeout=300)
            if resolved.error:
                logger.warning("Cannot resolve target for fixing: %s", resolved.error)
                return None, None
            project_path = resolved.project_path
        else:
            project_path = Path(target_url)
            if not project_path.exists():
                logger.warning("Target path does not exist: %s", target_url)
                return None, None

        # Filter findings by severity threshold
        severity_order = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
        threshold_idx = severity_order.index(self.config.auto_fix_severity_threshold)
        fixable_findings = [
            f for f in findings
            if f.get("severity", "").upper() in severity_order[:threshold_idx + 1]
        ]

        if not fixable_findings:
            logger.info("No findings at or above %s severity", self.config.auto_fix_severity_threshold)
            return None, None

        # Limit number of fixes
        if len(fixable_findings) > self.config.auto_fix_max_per_audit:
            logger.info(
                "Limiting fixes to %d (found %d)",
                self.config.auto_fix_max_per_audit,
                len(fixable_findings),
            )
            fixable_findings = fixable_findings[:self.config.auto_fix_max_per_audit]

        # Run fix pipeline with verification
        try:
            fix_result = await run_fix_pipeline(
                project_path=project_path,
                findings=fixable_findings,
                skip_tests=self.config.auto_fix_skip_tests,
                skip_verification=not self.config.auto_verify_enabled,
                generate_evidence=True,
                evidence_dir=self.config.report_output_dir / "evidence",
            )

            verify_summary = {
                "total_findings": len(findings),
                "fixable_findings": len(fixable_findings),
                "patches_applied": fix_result.patches_applied,
                "patches_verified": fix_result.patches_verified,
                "patches_reverted": fix_result.patches_reverted,
                "still_vulnerable": fix_result.patches_still_vulnerable,
                "success_rate": (
                    fix_result.patches_verified / fix_result.patches_applied * 100
                    if fix_result.patches_applied > 0 else 0
                ),
            }

            logger.info(
                "Self-healing complete: %d/%d patches verified",
                fix_result.patches_verified,
                fix_result.patches_applied,
            )

            return fix_result, verify_summary

        except Exception as exc:
            logger.exception("Self-healing pipeline failed: %s", exc)
            return None, None

    async def _record_learning_events(
        self,
        opp_id: str,
        name: str,
        findings: list[dict[str, Any]],
        fix_result: Any,
    ) -> None:
        """Record learning events from the audit+fix cycle."""
        try:
            from agent_builder.hive.retrospective import HiveRetrospective, LearningType

            retrospective = HiveRetrospective(output_dir=self.config.report_output_dir / "retrospectives")

            # Record successful fixes as learning events
            for detail in fix_result.fix_details:
                finding_id = detail.get("finding_id", "")
                status = detail.get("status", "")

                if status == "applied" and detail.get("verified", False):
                    # Successful fix - positive learning
                    retrospective.record_learning(
                        learning_type=LearningType.PATTERN_LEARNED,
                        description=f"Successfully fixed {finding_id} in {name}",
                        context={
                            "opportunity_id": opp_id,
                            "finding_id": finding_id,
                            "target": name,
                            "fix_verified": True,
                        },
                    )
                elif status == "reverted" or detail.get("still_vulnerable", False):
                    # Failed fix - negative learning
                    retrospective.record_learning(
                        learning_type=LearningType.FALSE_POSITIVE,
                        description=f"Fix failed for {finding_id} in {name}",
                        context={
                            "opportunity_id": opp_id,
                            "finding_id": finding_id,
                            "target": name,
                            "fix_verified": False,
                            "reason": detail.get("error", "Fix did not resolve vulnerability"),
                        },
                    )

            logger.info("Recorded %d learning events", len(fix_result.fix_details))

        except Exception as exc:
            logger.warning("Failed to record learning events: %s", exc)

    async def _run_guided_audit(self, queued_item: dict[str, Any]) -> None:
        """Run a guided audit from the manual queue."""
        from agent_builder.hive.orchestrator import HiveOrchestrator
        from agent_builder.hive.activity_tracker import get_activity_tracker

        queue_id = queued_item["id"]
        governance_id = queued_item["governance_id"]
        name, target = _resolve_guided_target(self.db_path, queued_item)

        if not target:
            _mark_guided_audit_failed(self.db_path, queue_id, "Target not found")
            return

        try:
            tracker = get_activity_tracker()
            tracker.start_activity("AutomationOrchestrator", "guided_audit", target)
            hive = HiveOrchestrator(
                project_root=Path.cwd(),
                max_rounds=1 if self.config.auto_audit_quick_mode else 3,
                enable_cyber_twin=not self.config.auto_audit_quick_mode,
            )
            try:
                finding_id = governance_id.removeprefix("GOV-") if governance_id else None
                result = await hive.run_security_case(
                    Path(str(target)),
                    finding_id=finding_id,
                    context={"target": target, "queue_id": queue_id},
                    fast_mode=self.config.auto_audit_quick_mode,
                )
            finally:
                hive.close()
                tracker.end_activity("AutomationOrchestrator")

            findings_count = len(result.get("findings") or [])
            generator = BountyReportGenerator(self.config.report_output_dir)
            report_path = await generator.generate(name, queued_item["target_id"], result)
            _record_audit_history(self.db_path, queued_item, target, findings_count, report_path)
            _mark_guided_audit_completed(self.db_path, queue_id)
            logger.info("Guided audit complete for %s", name)
        except Exception as exc:
            logger.exception("Guided audit failed: %s", exc)
            _mark_guided_audit_failed(self.db_path, queue_id, str(exc))

    def _mark_audit_failed(self, opp_id: str, error: str) -> None:
        conn = sqlite3.connect(self.db_path)
        try:
            row = conn.execute(
                "SELECT attempts FROM auto_audit_queue WHERE opportunity_id = ?",
                (opp_id,),
            ).fetchone()
            attempts = (row[0] if row else 0) + 1
            retry_seconds = min(
                3600,
                (2 ** attempts) * self.config.retry_backoff_base_seconds,
            )
            retry_at = datetime.now() + timedelta(seconds=retry_seconds)
            status = "failed" if attempts >= self.config.max_audit_retries else "retry"

            conn.execute(
                """
                UPDATE auto_audit_queue
                SET status = ?,
                    completed_at = ?,
                    attempts = ?,
                    next_retry_at = ?,
                    last_error_at = ?,
                    error_message = ?
                WHERE opportunity_id = ?
                """,
                (
                    status,
                    datetime.now().isoformat(),
                    attempts,
                    retry_at.isoformat() if status == "retry" else None,
                    datetime.now().isoformat(),
                    error[:500],
                    opp_id,
                ),
            )
            conn.commit()
        finally:
            conn.close()


def ensure_automation_db(db_path: Path) -> None:
    """Create automation-specific tables."""
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(db_path)
    try:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS auto_audit_queue (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                opportunity_id TEXT NOT NULL,
                name TEXT NOT NULL,
                expected_value_usd REAL,
                probability_score REAL,
                queued_at TEXT NOT NULL,
                started_at TEXT,
                completed_at TEXT,
                status TEXT DEFAULT 'queued',
                report_path TEXT,
                report_summary TEXT,
                findings_count INTEGER DEFAULT 0,
                critical_count INTEGER DEFAULT 0,
                high_count INTEGER DEFAULT 0,
                attempts INTEGER DEFAULT 0,
                next_retry_at TEXT,
                last_error_at TEXT,
                error_message TEXT,
                UNIQUE(opportunity_id)
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS automation_runs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                started_at TEXT NOT NULL,
                finished_at TEXT,
                phase TEXT NOT NULL,
                records_processed INTEGER DEFAULT 0,
                status TEXT DEFAULT 'running',
                error_message TEXT
            )
            """
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_auto_audit_status ON auto_audit_queue(status)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_auto_audit_ev ON auto_audit_queue(expected_value_usd DESC)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_auto_audit_retry ON auto_audit_queue(next_retry_at)"
        )
        conn.commit()
    finally:
        conn.close()


def _reserve_next_guided_audit(db_path: Path) -> Optional[sqlite3.Row]:
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    try:
        row = conn.execute(
            """
            SELECT * FROM audit_queue
            WHERE status = 'pending'
            ORDER BY created_at ASC
            LIMIT 1
            """
        ).fetchone()
        if not row:
            return None

        conn.execute(
            """
            UPDATE audit_queue
            SET status = 'running', started_at = ?
            WHERE id = ?
            """,
            (datetime.now().isoformat(), row["id"]),
        )
        conn.commit()
        return conn.execute(
            "SELECT * FROM audit_queue WHERE id = ?",
            (row["id"],),
        ).fetchone()
    finally:
        conn.close()


def _resolve_guided_target(
    db_path: Path,
    queued_item: dict[str, Any],
) -> tuple[str, Optional[str]]:
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    try:
        target_id = queued_item["target_id"]
        target_type = queued_item["target_type"]
        source = queued_item["source"]

        if source == "alpha":
            opp = conn.execute(
                "SELECT * FROM alpha_opportunities WHERE id = ?",
                (target_id,),
            ).fetchone()
            if not opp:
                return ("", None)

            source_row = conn.execute(
                f"SELECT * FROM {opp['source_table']} WHERE id = ?",
                (opp["source_id"],),
            ).fetchone()

            name = opp["name"]
            if not source_row:
                return (name, None)

            if target_type == "code":
                target = (source_row["repo_url"] if "repo_url" in source_row.keys() else None) or (
                    source_row["url"] if "url" in source_row.keys() else None
                )
            else:
                target = (source_row["url"] if "url" in source_row.keys() else None) or (
                    source_row["program_url"] if "program_url" in source_row.keys() else None
                )
            return (name, target)

        target_row = conn.execute(
            "SELECT * FROM targets WHERE id = ?",
            (target_id,),
        ).fetchone()
        if not target_row:
            return ("", None)

        name = target_row["name"]
        if target_type == "code":
            target = (target_row["local_path"] if "local_path" in target_row.keys() else None) or (
                target_row["repo_url"] if "repo_url" in target_row.keys() else None
            )
        else:
            target = (target_row["target_url"] if "target_url" in target_row.keys() else None) or (
                target_row["program_url"] if "program_url" in target_row.keys() else None
            )
        return (name, target)
    finally:
        conn.close()


def _mark_guided_audit_completed(db_path: Path, queue_id: int) -> None:
    conn = sqlite3.connect(db_path)
    try:
        conn.execute(
            """
            UPDATE audit_queue
            SET status = 'completed', completed_at = ?
            WHERE id = ?
            """,
            (datetime.now().isoformat(), queue_id),
        )
        conn.commit()
    finally:
        conn.close()


def _mark_guided_audit_failed(db_path: Path, queue_id: int, error: str) -> None:
    conn = sqlite3.connect(db_path)
    try:
        conn.execute(
            """
            UPDATE audit_queue
            SET status = 'failed',
                completed_at = ?,
                error_message = ?
            WHERE id = ?
            """,
            (datetime.now().isoformat(), error[:500], queue_id),
        )
        conn.commit()
    finally:
        conn.close()


def _record_audit_history(
    db_path: Path,
    queued_item: dict[str, Any],
    target: str,
    findings_count: int,
    report_path: Optional[Path],
) -> None:
    conn = sqlite3.connect(db_path)
    try:
        conn.execute(
            """
            INSERT OR REPLACE INTO audit_history
            (id, target_id, target_url, audit_type, scope_hash, started_at, completed_at, status, findings_count, execution_id, report_path)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                f"AUD-{queued_item['id']}",
                queued_item["target_id"],
                target,
                queued_item["target_type"],
                queued_item.get("scope_hash"),
                queued_item.get("started_at"),
                datetime.now().isoformat(),
                "completed",
                findings_count,
                None,
                str(report_path) if report_path else None,
            ),
        )
        conn.commit()
    finally:
        conn.close()


def _reserve_next_audit(db_path: Path) -> Optional[sqlite3.Row]:
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    try:
        now = datetime.now().isoformat()
        row = conn.execute(
            """
            SELECT * FROM auto_audit_queue
            WHERE status IN ('queued', 'retry')
            AND (next_retry_at IS NULL OR next_retry_at <= ?)
            ORDER BY expected_value_usd DESC, queued_at ASC
            LIMIT 1
            """,
            (now,),
        ).fetchone()
        if not row:
            return None

        conn.execute(
            """
            UPDATE auto_audit_queue
            SET status = 'running', started_at = ?
            WHERE id = ?
            """,
            (now, row["id"]),
        )
        conn.commit()
        return row
    finally:
        conn.close()


def _mark_audit_completed(
    db_path: Path,
    opp_id: str,
    report_path: Path,
    summary: str,
    counts: dict[str, int],
) -> None:
    conn = sqlite3.connect(db_path)
    try:
        conn.execute(
            """
            UPDATE auto_audit_queue
            SET status = 'completed',
                completed_at = ?,
                report_path = ?,
                report_summary = ?,
                findings_count = ?,
                critical_count = ?,
                high_count = ?
            WHERE opportunity_id = ?
            """,
            (
                datetime.now().isoformat(),
                str(report_path),
                summary,
                counts["total"],
                counts["critical"],
                counts["high"],
                opp_id,
            ),
        )
        conn.execute(
            """
            UPDATE alpha_opportunities
            SET status = 'audited'
            WHERE id = ?
            """,
            (opp_id,),
        )
        conn.commit()
    finally:
        conn.close()



def _log_automation_run_start(db_path: Path, phase: str) -> int:
    conn = sqlite3.connect(db_path)
    try:
        cursor = conn.execute(
            """
            INSERT INTO automation_runs (started_at, phase, status)
            VALUES (?, ?, 'running')
            """,
            (datetime.now().isoformat(), phase),
        )
        conn.commit()
        return int(cursor.lastrowid)
    finally:
        conn.close()


def _log_automation_run_end(
    db_path: Path,
    run_id: int,
    records_processed: int,
    status: str,
    error_message: Optional[str],
) -> None:
    conn = sqlite3.connect(db_path)
    try:
        conn.execute(
            """
            UPDATE automation_runs
            SET finished_at = ?, records_processed = ?, status = ?, error_message = ?
            WHERE id = ?
            """,
            (datetime.now().isoformat(), records_processed, status, error_message, run_id),
        )
        conn.commit()
    finally:
        conn.close()


_orchestrator: Optional[AutomationOrchestrator] = None
_orchestrator_lock = threading.Lock()


def get_orchestrator(
    db_path: Optional[Path] = None,
    config: Optional[AutomationConfig] = None,
) -> AutomationOrchestrator:
    """Get or create the singleton orchestrator."""
    global _orchestrator

    with _orchestrator_lock:
        if _orchestrator is None:
            db = db_path or (Path.home() / ".agent-builder" / "bounty.db")
            _orchestrator = AutomationOrchestrator(db, config)

    return _orchestrator


def reset_orchestrator() -> None:
    """Reset the singleton."""
    global _orchestrator
    with _orchestrator_lock:
        if _orchestrator:
            _orchestrator.stop()
        _orchestrator = None
