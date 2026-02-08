"""Benchmarking harness for agent-builder scanner accuracy measurement."""

from .config import BenchmarkConfig, ExperimentConfig, load_config
from .ground_truth import GroundTruth, Vulnerability, load_ground_truth
from .comparator import ComparisonResult, compare_findings_to_ground_truth
from .runner import ExperimentResult, run_experiment, run_benchmark
from .reporter import generate_report
from .seeder import (
    PatternVerdicts,
    SeedingResult,
    label_findings,
    seed_from_benchmark,
    seed_from_multiple_benchmarks,
    get_pattern_summary,
)
from .history import (
    BenchmarkHistoryStore,
    RunSummary,
    BrainGrowthPoint,
    TrendPoint,
    VulnCoverageMatrix,
    MultiRunComparison,
    get_default_store,
    render_ascii_trend,
)
from .tuning import (
    TuningRecommendation,
    TUNING_VARIABLES,
    DECISION_TREE,
    get_tuning_guide,
    generate_recommendations_from_fp_patterns,
)
from .action_store import (
    TuningActionStore,
    TuningActionRecord,
    TuningSessionRecord,
    TuningOutcomeRecord,
    get_action_store,
)

__all__ = [
    "BenchmarkConfig",
    "ExperimentConfig",
    "load_config",
    "GroundTruth",
    "Vulnerability",
    "load_ground_truth",
    "ComparisonResult",
    "compare_findings_to_ground_truth",
    "ExperimentResult",
    "run_experiment",
    "run_benchmark",
    "generate_report",
    # Seeder (Phase 6)
    "PatternVerdicts",
    "SeedingResult",
    "label_findings",
    "seed_from_benchmark",
    "seed_from_multiple_benchmarks",
    "get_pattern_summary",
    # History (Phase 7)
    "BenchmarkHistoryStore",
    "RunSummary",
    "BrainGrowthPoint",
    "TrendPoint",
    "VulnCoverageMatrix",
    "MultiRunComparison",
    "get_default_store",
    "render_ascii_trend",
    # Tuning (Phase 8)
    "TuningRecommendation",
    "TUNING_VARIABLES",
    "DECISION_TREE",
    "get_tuning_guide",
    "generate_recommendations_from_fp_patterns",
    # Action Memory (Phase 9)
    "TuningActionStore",
    "TuningActionRecord",
    "TuningSessionRecord",
    "TuningOutcomeRecord",
    "get_action_store",
]
