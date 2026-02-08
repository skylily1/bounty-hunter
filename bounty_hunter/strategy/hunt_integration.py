"""
Hunt Integration - Wires Hunt Engine to KnowledgeGraph, ChaosAgent, and Heal Pipeline

End-to-end flow:
1. Hunt detects HIGH+ activity on a watched program
2. Clone/update the repository
3. Index changed files into KnowledgeGraph
4. On CRITICAL alerts, trigger ChaosAgent on changed files
5. Feed Chaos findings to the Heal pipeline

Usage:
    from bounty_hunter.strategy.hunt_integration import HuntIntegrationPipeline

    pipeline = HuntIntegrationPipeline(work_dir=Path("/tmp/hunt-work"))
    result = await pipeline.process_alert(alert)
"""

from __future__ import annotations

import asyncio
import logging
import shutil
import subprocess
import tempfile
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Optional

from bounty_hunter.strategy.activity_monitor import ActivityAlert
from bounty_hunter.strategy.commit_classifier import RiskLevel

logger = logging.getLogger(__name__)


@dataclass
class IntegrationResult:
    """Result of processing an alert through the integration pipeline."""

    alert_id: str
    program_name: str
    risk_level: str

    # Pipeline stages completed
    cloned: bool = False
    indexed: bool = False
    chaos_run: bool = False
    heal_triggered: bool = False

    # Metrics
    files_indexed: int = 0
    functions_indexed: int = 0
    chaos_targets: int = 0
    chaos_crashes: int = 0
    findings_generated: int = 0
    fixes_applied: int = 0

    # Timing
    started_at: datetime = field(default_factory=datetime.now)
    completed_at: Optional[datetime] = None
    duration_ms: float = 0.0

    # Details
    repo_path: Optional[Path] = None
    errors: list[str] = field(default_factory=list)
    findings: list[dict] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "alert_id": self.alert_id,
            "program_name": self.program_name,
            "risk_level": self.risk_level,
            "cloned": self.cloned,
            "indexed": self.indexed,
            "chaos_run": self.chaos_run,
            "heal_triggered": self.heal_triggered,
            "files_indexed": self.files_indexed,
            "functions_indexed": self.functions_indexed,
            "chaos_targets": self.chaos_targets,
            "chaos_crashes": self.chaos_crashes,
            "findings_generated": self.findings_generated,
            "fixes_applied": self.fixes_applied,
            "started_at": self.started_at.isoformat(),
            "completed_at": self.completed_at.isoformat() if self.completed_at else None,
            "duration_ms": self.duration_ms,
            "repo_path": str(self.repo_path) if self.repo_path else None,
            "errors": self.errors,
            "findings": self.findings,
        }


class HuntIntegrationPipeline:
    """
    Integrates Hunt alerts with KnowledgeGraph, ChaosAgent, and Heal pipeline.

    Thresholds:
    - HIGH+: Clone repo, index into KnowledgeGraph
    - CRITICAL: Additionally run ChaosAgent, trigger Heal if findings
    """

    # Risk level thresholds for each stage
    INDEX_THRESHOLD = RiskLevel.HIGH      # Index repos at HIGH+
    CHAOS_THRESHOLD = RiskLevel.CRITICAL  # Run chaos at CRITICAL only

    def __init__(
        self,
        work_dir: Optional[Path] = None,
        cleanup_on_complete: bool = False,
        chaos_target_limit: int = 10,
        skip_heal: bool = False,
    ):
        """
        Initialize the integration pipeline.

        Args:
            work_dir: Directory for cloned repos (uses temp if not provided)
            cleanup_on_complete: Remove cloned repos after processing
            chaos_target_limit: Max targets for chaos testing
            skip_heal: Skip the heal pipeline (for testing)
        """
        self.work_dir = work_dir or Path(tempfile.gettempdir()) / "hunt-integration"
        self.work_dir.mkdir(parents=True, exist_ok=True)
        self.cleanup_on_complete = cleanup_on_complete
        self.chaos_target_limit = chaos_target_limit
        self.skip_heal = skip_heal

        logger.info(f"HuntIntegrationPipeline initialized, work_dir={self.work_dir}")

    async def process_alert(
        self,
        alert: ActivityAlert,
        force_chaos: bool = False,
    ) -> IntegrationResult:
        """
        Process a Hunt alert through the integration pipeline.

        Args:
            alert: The activity alert to process
            force_chaos: Force chaos testing even if below threshold

        Returns:
            IntegrationResult with pipeline outcomes
        """
        import time
        start_time = time.perf_counter()

        result = IntegrationResult(
            alert_id=f"{alert.program_id}:{alert.most_recent_commit.sha[:8]}" if alert.most_recent_commit else alert.program_id,
            program_name=alert.program_name,
            risk_level=alert.risk_level,
        )

        try:
            alert_level = RiskLevel(alert.risk_level.lower())
        except ValueError:
            alert_level = RiskLevel.LOW

        logger.info(f"[integration] Processing alert: {result.alert_id} (level={alert_level.value})")

        # Determine which stages to run
        should_index = alert_level >= self.INDEX_THRESHOLD
        should_chaos = force_chaos or alert_level >= self.CHAOS_THRESHOLD

        if not should_index:
            logger.info(f"[integration] Alert level {alert_level.value} below INDEX threshold {self.INDEX_THRESHOLD.value}, skipping")
            result.completed_at = datetime.now()
            result.duration_ms = (time.perf_counter() - start_time) * 1000
            return result

        # Stage 1: Clone repository
        try:
            repo_path = await self._clone_repo(alert)
            result.cloned = True
            result.repo_path = repo_path
            logger.info(f"[integration] Cloned to {repo_path}")
        except Exception as e:
            result.errors.append(f"Clone failed: {e}")
            logger.error(f"[integration] Clone failed: {e}")
            result.completed_at = datetime.now()
            result.duration_ms = (time.perf_counter() - start_time) * 1000
            return result

        # Stage 2: Index into KnowledgeGraph
        try:
            index_result = await self._index_repo(repo_path, alert)
            result.indexed = True
            result.files_indexed = index_result.get("files", 0)
            result.functions_indexed = index_result.get("functions", 0)
            logger.info(f"[integration] Indexed {result.files_indexed} files, {result.functions_indexed} functions")
        except Exception as e:
            result.errors.append(f"Indexing failed: {e}")
            logger.warning(f"[integration] Indexing failed: {e}")
            # Continue to chaos even if indexing fails

        # Stage 3: Run ChaosAgent (if threshold met)
        if should_chaos:
            try:
                chaos_result = await self._run_chaos(repo_path, alert)
                result.chaos_run = True
                result.chaos_targets = chaos_result.get("targets", 0)
                result.chaos_crashes = chaos_result.get("crashes", 0)
                result.findings = chaos_result.get("findings", [])
                result.findings_generated = len(result.findings)
                logger.info(f"[integration] Chaos: {result.chaos_targets} targets, {result.chaos_crashes} crashes, {result.findings_generated} findings")
            except Exception as e:
                result.errors.append(f"Chaos failed: {e}")
                logger.warning(f"[integration] Chaos failed: {e}")

        # Stage 4: Feed to Heal pipeline (if findings)
        if result.findings and not self.skip_heal:
            try:
                heal_result = await self._run_heal(repo_path, result.findings)
                result.heal_triggered = True
                result.fixes_applied = heal_result.get("fixes", 0)
                logger.info(f"[integration] Heal: {result.fixes_applied} fixes applied")
            except Exception as e:
                result.errors.append(f"Heal failed: {e}")
                logger.warning(f"[integration] Heal failed: {e}")

        # Cleanup
        if self.cleanup_on_complete and repo_path.exists():
            try:
                shutil.rmtree(repo_path)
                logger.info(f"[integration] Cleaned up {repo_path}")
            except Exception as e:
                logger.warning(f"[integration] Cleanup failed: {e}")

        result.completed_at = datetime.now()
        result.duration_ms = (time.perf_counter() - start_time) * 1000

        logger.info(
            f"[integration] Complete: {result.alert_id} - "
            f"indexed={result.indexed}, chaos={result.chaos_run}, heal={result.heal_triggered}, "
            f"findings={result.findings_generated}, duration={result.duration_ms:.0f}ms"
        )

        return result

    async def _clone_repo(self, alert: ActivityAlert) -> Path:
        """Clone or update the repository for the alert."""
        # Get repo URL from the alert's commit info
        if alert.most_recent_commit and alert.most_recent_commit.repo_url:
            repo_url = alert.most_recent_commit.repo_url
        else:
            # Construct from program info
            repo_url = f"https://github.com/{alert.program_id}"

        # Normalize repo URL
        if not repo_url.startswith("http"):
            repo_url = f"https://github.com/{repo_url}"

        # Create work directory for this repo
        repo_name = repo_url.rstrip("/").split("/")[-1].replace(".git", "")
        repo_path = self.work_dir / f"{alert.program_id.replace('/', '_')}_{repo_name}"

        if repo_path.exists():
            # Update existing clone
            logger.info(f"[clone] Updating existing clone: {repo_path}")
            proc = await asyncio.create_subprocess_exec(
                "git", "pull", "--ff-only",
                cwd=repo_path,
                stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.PIPE,
            )
            _, stderr = await proc.communicate()
            if proc.returncode != 0:
                logger.warning(f"[clone] Pull failed, re-cloning: {stderr.decode()}")
                shutil.rmtree(repo_path)
            else:
                return repo_path

        # Fresh clone
        logger.info(f"[clone] Cloning {repo_url} to {repo_path}")
        proc = await asyncio.create_subprocess_exec(
            "git", "clone", "--depth", "50", repo_url, str(repo_path),
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.PIPE,
        )
        _, stderr = await proc.communicate()

        if proc.returncode != 0:
            raise RuntimeError(f"Clone failed: {stderr.decode()}")

        return repo_path

    async def _index_repo(self, repo_path: Path, alert: ActivityAlert) -> dict[str, int]:
        """Index the repository into the KnowledgeGraph."""
        from agent_builder.knowledge.graph_store import ProjectKnowledgeGraph
        from agent_builder.knowledge.graph_builder import GraphBuilder

        # Initialize graph for this project
        graph = ProjectKnowledgeGraph(project_root=repo_path)
        builder = GraphBuilder(graph)

        # Get list of changed files from the alert
        changed_files = []
        if alert.most_recent_commit:
            changed_files = alert.most_recent_commit.changed_files or []

        # Index the repository
        if changed_files:
            # Incremental update for changed files only
            changed_paths = [repo_path / f for f in changed_files]
            build_result = await builder.incremental_update(changed_paths)
        else:
            # Full index if no specific files
            build_result = await builder.index_project(repo_path)

        return {
            "files": build_result.files_indexed,
            "functions": build_result.functions_indexed,
            "imports": build_result.imports_indexed,
        }

    async def _run_chaos(self, repo_path: Path, alert: ActivityAlert) -> dict[str, Any]:
        """Run ChaosAgent on the repository."""
        from agent_builder.agents.chaos_agent import ChaosAgent, ChaosMode

        # Create chaos agent for this project
        agent = ChaosAgent(
            project_root=repo_path,
            mode=ChaosMode.LLM_FUZZ,
            use_knowledge_graph=True,
        )

        # Build target filter from changed files
        target_filter = None
        if alert.most_recent_commit and alert.most_recent_commit.changed_files:
            # Filter to directories containing changed files
            changed_dirs = set()
            for f in alert.most_recent_commit.changed_files:
                parts = Path(f).parts
                if len(parts) > 1:
                    changed_dirs.add(parts[0])
            if changed_dirs:
                target_filter = "|".join(changed_dirs)

        # Run chaos testing
        result = await agent.run(
            target_filter=target_filter,
            limit=self.chaos_target_limit,
            generate_findings=True,
        )

        return {
            "targets": result.targets_tested,
            "crashes": result.crashes,
            "findings": result.findings,
            "security_violations": result.security_violations,
        }

    async def _run_heal(self, repo_path: Path, findings: list[dict]) -> dict[str, int]:
        """Feed findings to the Heal pipeline."""
        from agent_builder.workflows.fix_pipeline import run_fix_pipeline

        # Run the fix pipeline
        result = await run_fix_pipeline(
            project_path=repo_path,
            findings=findings,
            skip_tests=True,  # Don't run tests for external repos
        )

        return {
            "fixes": len([f for f in result.fixes if f.get("status") == "success"]) if hasattr(result, 'fixes') else 0,
            "verified": result.verified if hasattr(result, 'verified') else False,
        }


async def process_alerts_batch(
    alerts: list[ActivityAlert],
    work_dir: Optional[Path] = None,
    parallel: int = 2,
) -> list[IntegrationResult]:
    """
    Process multiple alerts through the integration pipeline.

    Args:
        alerts: List of alerts to process
        work_dir: Working directory for clones
        parallel: Number of parallel processes

    Returns:
        List of integration results
    """
    pipeline = HuntIntegrationPipeline(work_dir=work_dir)

    # Process in batches to limit concurrency
    results = []
    for i in range(0, len(alerts), parallel):
        batch = alerts[i:i + parallel]
        batch_results = await asyncio.gather(
            *[pipeline.process_alert(alert) for alert in batch],
            return_exceptions=True,
        )
        for r in batch_results:
            if isinstance(r, Exception):
                logger.error(f"[batch] Alert processing failed: {r}")
            else:
                results.append(r)

    return results
