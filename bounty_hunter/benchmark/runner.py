"""Experiment runner for benchmark harness."""

import json
import logging
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from .comparator import ComparisonResult, compare_findings_to_ground_truth
from .config import ExperimentConfig
from .ground_truth import GroundTruth

logger = logging.getLogger(__name__)


@dataclass
class ExperimentResult:
    """Result of running a single experiment."""

    experiment_id: str
    experiment_name: str
    findings: list[dict] = field(default_factory=list)
    comparison: ComparisonResult = field(default_factory=ComparisonResult)
    duration_seconds: float = 0.0
    token_usage: int = 0
    status: str = "pending"  # "success", "failed", "timeout"
    error: Optional[str] = None
    audit_file: Optional[Path] = None


def run_experiment(
    target_path: Path,
    experiment: ExperimentConfig,
    ground_truth: GroundTruth,
    output_dir: Optional[Path] = None,
) -> ExperimentResult:
    """Run a single audit experiment and compare results."""
    start_time = time.time()

    # Create output dir if needed
    if output_dir:
        output_dir.mkdir(parents=True, exist_ok=True)

    # Build audit command - use same Python interpreter as current process
    cmd = [
        sys.executable,
        "-m",
        "agent_builder.cli.main",
        "audit",
        str(target_path),
        "--scan-mode",
        experiment.scan_mode,
        "--format",
        "json",
    ]

    # Add LLM options
    if experiment.llm:
        cmd.extend(["--llm", experiment.llm])
    if experiment.ollama_model:
        cmd.extend(["--llm-model", experiment.ollama_model])

    # Add confidence threshold
    if experiment.confidence_threshold:
        cmd.extend(["--min-confidence", str(experiment.confidence_threshold)])

    # Disable adversarial if not wanted (speeds up patterns-only benchmarks)
    if not experiment.adversarial:
        cmd.append("--no-adversarial")

    logger.info("Running experiment %s: %s", experiment.id, " ".join(cmd))

    try:
        # Run audit
        result = subprocess.run(
            cmd,
            capture_output=True,
            timeout=experiment.timeout,
            text=True,
            cwd=str(Path.cwd()),
        )

        duration = time.time() - start_time

        # Check for subprocess errors
        if result.returncode != 0:
            error_msg = result.stderr[:1000] if result.stderr else "Unknown error"
            logger.error("Experiment %s failed (exit %d): %s",
                        experiment.id, result.returncode, error_msg)
            return ExperimentResult(
                experiment_id=experiment.id,
                experiment_name=experiment.name,
                findings=[],
                comparison=ComparisonResult(
                    false_negatives=list(ground_truth.vulnerabilities)
                ),
                duration_seconds=duration,
                status="failed",
                error=f"Exit code {result.returncode}: {error_msg}",
            )

        # Find audit files created AFTER we started (avoids picking up old files)
        # Check both current directory and ~/.agent-builder/audit/
        search_dirs = [
            Path.cwd(),  # Current directory (where CLI writes by default)
            Path.home() / ".agent-builder" / "audit",  # Legacy location
        ]

        # Filter to files modified after start_time
        audit_files = []
        for search_dir in search_dirs:
            if search_dir.exists():
                for f in search_dir.glob("audit-AUDIT-*.json"):
                    if f.stat().st_mtime >= start_time:
                        audit_files.append(f)

        # Sort by mtime descending (most recent first)
        audit_files.sort(key=lambda p: p.stat().st_mtime, reverse=True)

        if audit_files:
            latest_audit = audit_files[0]
            logger.info("Found audit file: %s", latest_audit.name)

            with open(latest_audit) as f:
                audit_result = json.load(f)

            findings = audit_result.get("findings", [])
            logger.info("Loaded %d findings from audit file", len(findings))

            # Compare to ground truth
            comparison = compare_findings_to_ground_truth(findings, ground_truth)

            return ExperimentResult(
                experiment_id=experiment.id,
                experiment_name=experiment.name,
                findings=findings,
                comparison=comparison,
                duration_seconds=duration,
                token_usage=audit_result.get("token_usage", 0),
                status="success",
                audit_file=latest_audit,
            )
        else:
            # No audit file found - check output for clues
            logger.error("No audit file found for experiment %s", experiment.id)
            logger.debug("stdout: %s", result.stdout[:500] if result.stdout else "empty")
            logger.debug("stderr: %s", result.stderr[:500] if result.stderr else "empty")

            return ExperimentResult(
                experiment_id=experiment.id,
                experiment_name=experiment.name,
                findings=[],
                comparison=ComparisonResult(
                    false_negatives=list(ground_truth.vulnerabilities)
                ),
                duration_seconds=duration,
                status="failed",
                error=f"No audit file created. stdout: {result.stdout[:200] if result.stdout else 'none'}",
            )

    except subprocess.TimeoutExpired:
        logger.error("Experiment %s timed out after %ds", experiment.id, experiment.timeout)
        return ExperimentResult(
            experiment_id=experiment.id,
            experiment_name=experiment.name,
            findings=[],
            comparison=ComparisonResult(
                false_negatives=list(ground_truth.vulnerabilities)
            ),
            duration_seconds=experiment.timeout,
            status="timeout",
            error=f"Experiment timed out after {experiment.timeout}s",
        )

    except Exception as e:
        logger.exception("Experiment %s failed with exception", experiment.id)
        return ExperimentResult(
            experiment_id=experiment.id,
            experiment_name=experiment.name,
            findings=[],
            comparison=ComparisonResult(
                false_negatives=list(ground_truth.vulnerabilities)
            ),
            duration_seconds=time.time() - start_time,
            status="failed",
            error=str(e),
        )


def run_benchmark(
    target_path: Path,
    experiments: list[ExperimentConfig],
    ground_truth: GroundTruth,
    output_dir: Optional[Path] = None,
    progress_callback=None,
) -> list[ExperimentResult]:
    """Run all experiments in benchmark config."""
    results = []

    for i, experiment in enumerate(experiments):
        if progress_callback:
            progress_callback(i, len(experiments), experiment)

        result = run_experiment(target_path, experiment, ground_truth, output_dir)
        results.append(result)

    return results
