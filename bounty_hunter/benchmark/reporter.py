"""Report generation for benchmark results."""

from collections import Counter
from datetime import datetime
from pathlib import Path

from .ground_truth import GroundTruth, load_ground_truth
from .runner import ExperimentResult


def generate_terminal_summary(
    results: list[ExperimentResult],
    ground_truth: GroundTruth,
) -> str:
    """Generate terminal-friendly summary."""
    lines = [
        "",
        "═" * 70,
        "",
        "SUMMARY",
        "─" * 70,
        f"{'Experiment':<20} {'Findings':>8} {'TP':>5} {'FP':>5} {'FN':>5} {'Prec':>7} {'Recall':>7}",
    ]

    best_f1 = max((r.comparison.f1_score for r in results), default=0)

    for r in results:
        star = " ★" if r.comparison.f1_score == best_f1 and best_f1 > 0 else ""
        lines.append(
            f"  {r.experiment_name[:18]:<18} {len(r.findings):>8} "
            f"{r.comparison.tp_count:>5} {r.comparison.fp_count:>5} "
            f"{r.comparison.fn_count:>5} {r.comparison.precision:>6.0%} "
            f"{r.comparison.recall:>6.0%}{star}"
        )

    return "\n".join(lines)


def generate_report(
    target_name: str,
    target_path: Path,
    ground_truth: GroundTruth,
    results: list[ExperimentResult],
    output_dir: Path,
) -> Path:
    """Generate markdown benchmark report."""
    lines = [
        f"# Benchmark Report: {target_name}",
        "",
        f"**Date**: {datetime.now().strftime('%Y-%m-%d %H:%M')}",
        f"**Target**: `{target_path}`",
        f"**Ground Truth**: {len(ground_truth.vulnerabilities)} known vulnerabilities",
        "",
        "## Summary",
        "",
        "| Experiment | Findings | TP | FP | FN | Precision | Recall | F1 | Time |",
        "|------------|----------|----|----|----|-----------|--------|-----|------|",
    ]

    best_f1 = max((r.comparison.f1_score for r in results), default=0)

    for r in results:
        is_best = r.comparison.f1_score == best_f1 and best_f1 > 0
        star = " **★**" if is_best else ""
        status_icon = "✓" if r.status == "success" else "✗"
        lines.append(
            f"| {r.experiment_name} {status_icon} | {len(r.findings)} | "
            f"{r.comparison.tp_count} | {r.comparison.fp_count} | "
            f"{r.comparison.fn_count} | {r.comparison.precision:.0%} | "
            f"{r.comparison.recall:.0%} | {r.comparison.f1_score:.0%}{star} | "
            f"{r.duration_seconds:.0f}s |"
        )

    # Ground truth coverage section
    lines.extend([
        "",
        "## Ground Truth Coverage",
        "",
        "| Vulnerability | " + " | ".join(r.experiment_id for r in results) + " |",
        "|---------------|" + "|".join("---" for _ in results) + "|",
    ])

    for vuln in ground_truth.vulnerabilities:
        row = f"| {vuln.id} |"
        for r in results:
            detected = any(
                tp.matched_vuln.id == vuln.id for tp in r.comparison.true_positives
            )
            row += " ✓ |" if detected else " ✗ |"
        lines.append(row)

    # Best coverage stats
    best_recall_result = max(results, key=lambda r: r.comparison.recall)
    detected_count = len(ground_truth.vulnerabilities) - best_recall_result.comparison.fn_count
    lines.extend([
        "",
        f"**Best Coverage**: {best_recall_result.experiment_name} "
        f"({detected_count}/{len(ground_truth.vulnerabilities)} = {best_recall_result.comparison.recall:.0%})",
    ])

    # False positive analysis
    lines.extend([
        "",
        "## False Positive Analysis",
        "",
        "| Pattern | FP Count | Files Affected |",
        "|---------|----------|----------------|",
    ])

    # Aggregate FP patterns across all experiments
    fp_patterns: Counter = Counter()
    fp_files: dict[str, set] = {}
    for r in results:
        for fp in r.comparison.false_positives:
            pattern = fp.get("pattern_id", fp.get("rule_id", "unknown"))
            fp_patterns[pattern] += 1
            if pattern not in fp_files:
                fp_files[pattern] = set()
            fp_files[pattern].add(fp.get("file", "unknown"))

    for pattern, count in fp_patterns.most_common(10):
        files = len(fp_files.get(pattern, set()))
        lines.append(f"| {pattern} | {count} | {files} |")

    # Recommendations
    lines.extend([
        "",
        "## Recommendations",
        "",
    ])

    # Find best for different criteria
    if results:
        best_precision = max(results, key=lambda r: r.comparison.precision)
        best_recall = max(results, key=lambda r: r.comparison.recall)
        fastest = min(results, key=lambda r: r.duration_seconds)

        lines.append(
            f"- **Best Precision**: {best_precision.experiment_name} "
            f"({best_precision.comparison.precision:.0%})"
        )
        lines.append(
            f"- **Best Recall**: {best_recall.experiment_name} "
            f"({best_recall.comparison.recall:.0%})"
        )
        lines.append(
            f"- **Fastest**: {fastest.experiment_name} "
            f"({fastest.duration_seconds:.0f}s)"
        )

    # Failed experiments
    failed = [r for r in results if r.status != "success"]
    if failed:
        lines.extend([
            "",
            "## Failed Experiments",
            "",
        ])
        for r in failed:
            lines.append(f"- **{r.experiment_name}**: {r.status} - {r.error}")

    # Write report
    output_dir.mkdir(parents=True, exist_ok=True)
    report_path = output_dir / "report.md"
    report_path.write_text("\n".join(lines))

    return report_path
