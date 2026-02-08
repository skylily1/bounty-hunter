"""Seed Bayesian pattern stats from benchmark results.

This module implements Phase 6 of the Brain Scoring System:
Label findings against ground truth and seed pattern precision stats.
"""

import json
import logging
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from .comparator import compare_findings_to_ground_truth
from .ground_truth import GroundTruth, load_ground_truth

logger = logging.getLogger(__name__)


@dataclass
class PatternVerdicts:
    """Aggregated verdicts for a single pattern."""

    pattern_id: str
    true_positives: int = 0
    false_positives: int = 0
    findings: list[dict] = field(default_factory=list)

    @property
    def total(self) -> int:
        return self.true_positives + self.false_positives

    @property
    def precision(self) -> float:
        return self.true_positives / self.total if self.total > 0 else 0.5


@dataclass
class SeedingResult:
    """Result of seeding operation."""

    patterns_seeded: int
    total_findings_labeled: int
    total_tp: int
    total_fp: int
    pattern_stats: dict[str, PatternVerdicts] = field(default_factory=dict)

    @property
    def overall_precision(self) -> float:
        total = self.total_tp + self.total_fp
        return self.total_tp / total if total > 0 else 0.0


def load_audit_findings(audit_path: Path) -> list[dict]:
    """Load findings from an audit JSON file."""
    with open(audit_path) as f:
        data = json.load(f)

    findings = data.get("findings", [])
    logger.info("Loaded %d findings from %s", len(findings), audit_path.name)
    return findings


def label_findings(
    findings: list[dict],
    ground_truth: GroundTruth,
) -> dict[str, PatternVerdicts]:
    """Label findings as TP/FP and aggregate by pattern.

    Args:
        findings: List of finding dicts from audit JSON
        ground_truth: Ground truth with known vulnerabilities

    Returns:
        Dict mapping pattern_id to PatternVerdicts
    """
    # Use comparator to classify findings
    comparison = compare_findings_to_ground_truth(findings, ground_truth)

    # Aggregate by pattern_id
    pattern_verdicts: dict[str, PatternVerdicts] = defaultdict(
        lambda: PatternVerdicts(pattern_id="")
    )

    # Process true positives
    for matched in comparison.true_positives:
        finding = matched.finding
        pattern_id = _extract_pattern_id(finding)
        if not pattern_id:
            continue

        if pattern_verdicts[pattern_id].pattern_id == "":
            pattern_verdicts[pattern_id].pattern_id = pattern_id

        pattern_verdicts[pattern_id].true_positives += 1
        pattern_verdicts[pattern_id].findings.append(finding)

    # Process false positives
    for finding in comparison.false_positives:
        pattern_id = _extract_pattern_id(finding)
        if not pattern_id:
            continue

        if pattern_verdicts[pattern_id].pattern_id == "":
            pattern_verdicts[pattern_id].pattern_id = pattern_id

        pattern_verdicts[pattern_id].false_positives += 1
        pattern_verdicts[pattern_id].findings.append(finding)

    logger.info(
        "Labeled %d findings: %d TP, %d FP across %d patterns",
        len(findings),
        comparison.tp_count,
        comparison.fp_count,
        len(pattern_verdicts),
    )

    return dict(pattern_verdicts)


def _extract_pattern_id(finding: dict) -> str:
    """Extract pattern_id from a finding.

    Handles different field names used by different scanners.
    """
    # Try common field names
    pattern_id = finding.get("pattern_id", "")
    if pattern_id:
        return pattern_id

    # Slither uses 'check' field
    check = finding.get("check", "")
    if check:
        return f"slither:{check}"

    # Semgrep uses 'rule_id'
    rule_id = finding.get("rule_id", "")
    if rule_id:
        return f"semgrep:{rule_id}"

    # Fall back to source + title hash
    source = finding.get("source", "unknown")
    title = finding.get("title", "")
    if title:
        # Create a stable ID from source and title
        return f"{source}:{title[:50]}"

    return ""


def seed_from_benchmark(
    audit_path: Path,
    ground_truth_path: Path,
    feedback_store=None,
    dry_run: bool = False,
) -> SeedingResult:
    """Seed Bayesian pattern stats from benchmark results.

    This is the main entry point for Phase 6 of the Brain Scoring System.

    Args:
        audit_path: Path to audit JSON file with findings
        ground_truth_path: Path to ground truth YAML file
        feedback_store: FeedbackStore instance (uses default if None)
        dry_run: If True, don't actually seed, just return what would be seeded

    Returns:
        SeedingResult with statistics about what was seeded
    """
    # Load data
    findings = load_audit_findings(audit_path)
    ground_truth = load_ground_truth(ground_truth_path)

    # Label findings
    pattern_verdicts = label_findings(findings, ground_truth)

    # Calculate totals
    total_tp = sum(pv.true_positives for pv in pattern_verdicts.values())
    total_fp = sum(pv.false_positives for pv in pattern_verdicts.values())

    result = SeedingResult(
        patterns_seeded=0,
        total_findings_labeled=total_tp + total_fp,
        total_tp=total_tp,
        total_fp=total_fp,
        pattern_stats=pattern_verdicts,
    )

    if dry_run:
        logger.info("Dry run - not seeding stats")
        return result

    # Get or create feedback store
    if feedback_store is None:
        from bounty_hunter.feedback.implicit_tracker import get_default_store
        feedback_store = get_default_store()

    # Seed each pattern
    seeded_count = 0
    for pattern_id, verdicts in pattern_verdicts.items():
        if verdicts.total == 0:
            continue

        try:
            # Seed as "benchmark" data - counts toward human stats
            # since benchmark ground truth is human-curated
            feedback_store.seed_bayesian_stats(
                pattern_id=pattern_id,
                human_tp=verdicts.true_positives,
                human_fp=verdicts.false_positives,
            )
            seeded_count += 1
            logger.debug(
                "Seeded %s: %d TP, %d FP (%.1f%% precision)",
                pattern_id,
                verdicts.true_positives,
                verdicts.false_positives,
                verdicts.precision * 100,
            )
        except Exception as e:
            logger.warning("Failed to seed %s: %s", pattern_id, e)

    result.patterns_seeded = seeded_count
    logger.info(
        "Seeded %d patterns with %d TP, %d FP (%.1f%% overall precision)",
        seeded_count,
        total_tp,
        total_fp,
        result.overall_precision * 100,
    )

    return result


def seed_from_multiple_benchmarks(
    audit_paths: list[Path],
    ground_truth_path: Path,
    feedback_store=None,
    dry_run: bool = False,
) -> SeedingResult:
    """Seed from multiple benchmark runs.

    Aggregates findings from multiple audits before seeding.
    Useful when you have multiple benchmark runs to combine.
    """
    ground_truth = load_ground_truth(ground_truth_path)

    # Aggregate all findings
    all_findings = []
    for audit_path in audit_paths:
        findings = load_audit_findings(audit_path)
        all_findings.extend(findings)

    logger.info(
        "Loaded %d total findings from %d audit files",
        len(all_findings),
        len(audit_paths),
    )

    # Label and aggregate
    pattern_verdicts = label_findings(all_findings, ground_truth)

    # Calculate totals
    total_tp = sum(pv.true_positives for pv in pattern_verdicts.values())
    total_fp = sum(pv.false_positives for pv in pattern_verdicts.values())

    result = SeedingResult(
        patterns_seeded=0,
        total_findings_labeled=total_tp + total_fp,
        total_tp=total_tp,
        total_fp=total_fp,
        pattern_stats=pattern_verdicts,
    )

    if dry_run:
        return result

    # Get or create feedback store
    if feedback_store is None:
        from bounty_hunter.feedback.implicit_tracker import get_default_store
        feedback_store = get_default_store()

    # Seed each pattern
    seeded_count = 0
    for pattern_id, verdicts in pattern_verdicts.items():
        if verdicts.total == 0:
            continue

        try:
            feedback_store.seed_bayesian_stats(
                pattern_id=pattern_id,
                human_tp=verdicts.true_positives,
                human_fp=verdicts.false_positives,
            )
            seeded_count += 1
        except Exception as e:
            logger.warning("Failed to seed %s: %s", pattern_id, e)

    result.patterns_seeded = seeded_count
    return result


def get_pattern_summary(pattern_verdicts: dict[str, PatternVerdicts]) -> str:
    """Generate a human-readable summary of pattern stats."""
    lines = ["Pattern Precision Summary (from benchmark labeling):", ""]

    # Sort by precision (worst first)
    sorted_patterns = sorted(
        pattern_verdicts.values(),
        key=lambda pv: (pv.precision, -pv.total),
    )

    # Group by precision tier
    low_precision = [p for p in sorted_patterns if p.precision < 0.2]
    medium_precision = [p for p in sorted_patterns if 0.2 <= p.precision < 0.6]
    high_precision = [p for p in sorted_patterns if p.precision >= 0.6]

    if low_precision:
        lines.append("## Low Precision (< 20%) - Candidates for auto-reject:")
        for pv in low_precision[:10]:
            lines.append(
                f"  {pv.pattern_id}: {pv.precision*100:.0f}% "
                f"({pv.true_positives} TP, {pv.false_positives} FP)"
            )
        if len(low_precision) > 10:
            lines.append(f"  ... and {len(low_precision) - 10} more")
        lines.append("")

    if high_precision:
        lines.append("## High Precision (≥ 60%) - Candidates for auto-accept:")
        for pv in high_precision[:10]:
            lines.append(
                f"  {pv.pattern_id}: {pv.precision*100:.0f}% "
                f"({pv.true_positives} TP, {pv.false_positives} FP)"
            )
        if len(high_precision) > 10:
            lines.append(f"  ... and {len(high_precision) - 10} more")
        lines.append("")

    if medium_precision:
        lines.append("## Medium Precision (20-60%) - Need LLM verification:")
        for pv in medium_precision[:10]:
            lines.append(
                f"  {pv.pattern_id}: {pv.precision*100:.0f}% "
                f"({pv.true_positives} TP, {pv.false_positives} FP)"
            )
        if len(medium_precision) > 10:
            lines.append(f"  ... and {len(medium_precision) - 10} more")

    return "\n".join(lines)
