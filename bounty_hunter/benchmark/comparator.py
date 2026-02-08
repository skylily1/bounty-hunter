"""TP/FP/FN calculation by comparing findings to ground truth."""

import fnmatch
from dataclasses import dataclass, field
from typing import Optional

from .ground_truth import GroundTruth, Vulnerability


@dataclass
class MatchedFinding:
    """A finding matched to ground truth."""

    finding: dict
    matched_vuln: Vulnerability


@dataclass
class ComparisonResult:
    """Result of comparing findings to ground truth."""

    true_positives: list[MatchedFinding] = field(default_factory=list)
    false_positives: list[dict] = field(default_factory=list)
    false_negatives: list[Vulnerability] = field(default_factory=list)
    excluded_vulns: list[Vulnerability] = field(default_factory=list)  # Not code-detectable

    @property
    def tp_count(self) -> int:
        return len(self.true_positives)

    @property
    def fp_count(self) -> int:
        return len(self.false_positives)

    @property
    def fn_count(self) -> int:
        return len(self.false_negatives)

    @property
    def precision(self) -> float:
        """TP / (TP + FP)"""
        total = self.tp_count + self.fp_count
        return self.tp_count / total if total > 0 else 0.0

    @property
    def recall(self) -> float:
        """TP / (TP + FN)"""
        total = self.tp_count + self.fn_count
        return self.tp_count / total if total > 0 else 0.0

    @property
    def f1_score(self) -> float:
        """Harmonic mean of precision and recall."""
        p, r = self.precision, self.recall
        return 2 * p * r / (p + r) if (p + r) > 0 else 0.0


def _normalize_path(path: str) -> str:
    """Normalize file path for comparison."""
    # Remove leading ./ and normalize slashes
    path = path.replace("\\", "/")
    if path.startswith("./"):
        path = path[2:]
    return path


def _is_in_safe_pattern(file_path: str, safe_patterns: list[str]) -> bool:
    """Check if file matches any safe pattern (test/lib/script)."""
    normalized = _normalize_path(file_path)
    for pattern in safe_patterns:
        if fnmatch.fnmatch(normalized, pattern):
            return True
    return False


def _finding_matches_vuln(finding: dict, vuln: Vulnerability) -> bool:
    """Check if a finding matches a ground truth vulnerability."""
    finding_file = _normalize_path(finding.get("file", ""))
    vuln_file = _normalize_path(vuln.file)

    # Check if files match (allow partial match for nested paths)
    if not (finding_file.endswith(vuln_file) or vuln_file.endswith(finding_file)):
        # Try exact filename match
        if finding_file.split("/")[-1] != vuln_file.split("/")[-1]:
            return False

    # Check if line is within range
    finding_line = finding.get("line", 0)
    if isinstance(finding_line, str):
        try:
            finding_line = int(finding_line)
        except ValueError:
            finding_line = 0

    start, end = vuln.line_range
    # Allow some tolerance (findings might be a few lines off)
    tolerance = 10
    if start - tolerance <= finding_line <= end + tolerance:
        return True

    return False


def compare_findings_to_ground_truth(
    findings: list[dict],
    ground_truth: GroundTruth,
) -> ComparisonResult:
    """Compare audit findings against known vulnerabilities.

    Classification:
    - TRUE POSITIVE: Finding matches a ground truth vulnerability
    - FALSE POSITIVE: Finding in safe_files OR no ground truth match
    - FALSE NEGATIVE: Ground truth vuln with no matching finding (code-detectable only)
    - EXCLUDED: Ground truth vuln marked as not code-detectable
    """
    result = ComparisonResult()

    # Separate code-detectable vs non-detectable vulns
    detectable_vulns = [v for v in ground_truth.vulnerabilities if v.code_detectable]
    non_detectable_vulns = [v for v in ground_truth.vulnerabilities if not v.code_detectable]

    # Track excluded vulns
    result.excluded_vulns = non_detectable_vulns

    # Track which vulns have been matched
    matched_vuln_ids: set[str] = set()

    for finding in findings:
        finding_file = finding.get("file", "")

        # Skip findings in safe patterns (test files, libs, etc.)
        if _is_in_safe_pattern(finding_file, ground_truth.safe_patterns):
            result.false_positives.append(finding)
            continue

        # Try to match to a ground truth vulnerability (only code-detectable ones)
        matched = False
        for vuln in detectable_vulns:
            if _finding_matches_vuln(finding, vuln):
                result.true_positives.append(
                    MatchedFinding(finding=finding, matched_vuln=vuln)
                )
                matched_vuln_ids.add(vuln.id)
                matched = True
                break

        if not matched:
            result.false_positives.append(finding)

    # Find false negatives (code-detectable vulns with no matching finding)
    for vuln in detectable_vulns:
        if vuln.id not in matched_vuln_ids:
            result.false_negatives.append(vuln)

    return result
