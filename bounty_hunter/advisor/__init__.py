"""
Advisor Module

The In-App Advisor system that provides intelligent, memory-backed
recommendations to users.

Key Components:
- AdvisorAgent: Queries memory, generates recommendations
- UnifiedReporter: Records outcomes for learning loop
- Types: AdvisorOption, AdvisorResponse, ExecutionOutcome

Usage:
    from bounty_hunter.advisor import get_advisor, get_reporter

    # Get advice
    advisor = get_advisor(project_path)
    response = advisor.advise(query)

    # Record outcome (ALL execution paths must do this)
    reporter = get_reporter(project_path)
    reporter.report(outcome)
"""

from .types import (
    AdvisorOption,
    AdvisorOutcome,
    AdvisorQuery,
    AdvisorResponse,
    ConfidenceLevel,
    MemoryInsight,
    RecommendationType,
)
from .agent import (
    AdvisorAgent,
    get_advisor,
    quick_advise,
)
from .reporter import (
    ExecutionOutcome,
    ExecutionSource,
    OutcomeStatus,
    UnifiedReporter,
    get_reporter,
    report_outcome,
)

__all__ = [
    # Types
    "AdvisorOption",
    "AdvisorOutcome",
    "AdvisorQuery",
    "AdvisorResponse",
    "ConfidenceLevel",
    "MemoryInsight",
    "RecommendationType",
    # Agent
    "AdvisorAgent",
    "get_advisor",
    "quick_advise",
    # Reporter
    "ExecutionOutcome",
    "ExecutionSource",
    "OutcomeStatus",
    "UnifiedReporter",
    "get_reporter",
    "report_outcome",
]
