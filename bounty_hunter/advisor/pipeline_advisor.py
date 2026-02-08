"""
Pipeline Advisor — Diagnose pipeline failures and recommend fixes.

The Pipeline Advisor is to Pipeline Observability what TuningAdvisor is to
Benchmark History:
- Observability = passive tracking (what happened)
- Advisor = active analysis (why it failed, how to fix, learn from it)

Features:
- Diagnoses failures: Identify root cause from error messages and patterns
- Recommends fixes: Prioritized, actionable suggestions
- Learns from outcomes: Track which fixes worked
- Detects cascades: Find upstream failures that caused downstream issues
- Check environment: Verify all tools are installed

Usage:
    from bounty_hunter.advisor.pipeline_advisor import PipelineAdvisor

    advisor = PipelineAdvisor()
    analysis = advisor.analyze(health_report)

    for diagnosis in analysis.diagnoses:
        print(f"Step {diagnosis.step_id}: {diagnosis.error}")
        for fix in diagnosis.suggested_fixes:
            print(f"  - {fix}")
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Any, Optional

from agent_builder.observability.models import (
    PhaseResult,
    PipelineHealthReport,
    PipelineStep,
    StepStatus,
)

logger = logging.getLogger(__name__)


# =============================================================================
# Knowledge Base Data Classes
# =============================================================================


@dataclass
class FailurePattern:
    """Pattern for matching failure types."""

    keywords: list[str]  # Error message keywords
    causes: list[str]  # Likely root causes
    fixes: list[str]  # Ordered by likelihood of success
    prevention: str  # How to prevent in future
    docs_link: Optional[str] = None


@dataclass
class StepKnowledge:
    """Deep knowledge about a pipeline step."""

    id: str
    name: str
    what_it_does: str
    dependencies: list[str]  # Steps that must succeed first
    outputs: list[str]  # What this step produces

    # Performance
    typical_duration_ms: int
    scales_with: str  # "files", "findings", "batches", "constant"
    performance_notes: str

    # Failures
    failure_patterns: list[FailurePattern] = field(default_factory=list)

    # Environment
    requires: list[str] = field(default_factory=list)  # External deps
    env_vars: list[str] = field(default_factory=list)  # Relevant env vars


# =============================================================================
# Diagnosis Data Classes
# =============================================================================


@dataclass
class Diagnosis:
    """Diagnosis of a pipeline failure."""

    step_id: str
    step_name: str
    error: str
    root_causes: list[str]
    suggested_fixes: list[str]
    priority: int  # 1=critical, 2=high, 3=medium
    confidence: float  # 0-1, how confident we are in diagnosis
    cascading_effects: list[str]  # Steps that failed because of this
    docs_link: Optional[str] = None
    historical_success_rate: Optional[float] = None  # If we've tried this fix before


@dataclass
class PipelineAnalysis:
    """Complete analysis of a pipeline run."""

    audit_id: str
    diagnoses: list[Diagnosis] = field(default_factory=list)
    primary_issue: Optional[Diagnosis] = None
    environment_issues: list[str] = field(default_factory=list)
    performance_issues: list[str] = field(default_factory=list)
    suggested_recipe: Optional[str] = None  # Multi-step fix recipe


# =============================================================================
# Knowledge Base
# =============================================================================


class PipelineKnowledgeBase:
    """Complete knowledge about the scan-fix pipeline."""

    def __init__(self) -> None:
        self.steps = self._build_step_knowledge()
        self.environment = self._build_environment_knowledge()
        self.cascades = self._build_cascade_knowledge()
        self.recipes = self._build_fix_recipes()

    def _build_step_knowledge(self) -> dict[str, StepKnowledge]:
        """Build knowledge for all pipeline steps."""
        return {
            # ─────────────────────────────────────────────────────────────
            # External Scanners
            # ─────────────────────────────────────────────────────────────
            "2.2": StepKnowledge(
                id="2.2",
                name="Bandit (Python)",
                what_it_does=(
                    "Static security analyzer for Python code. "
                    "Uses AST analysis to find common security issues. "
                    "Checks for: SQL injection, shell injection, hardcoded passwords, "
                    "weak crypto, unsafe deserialization, etc."
                ),
                dependencies=["1.1"],  # Language detection
                outputs=["findings"],
                typical_duration_ms=5000,
                scales_with="files",
                performance_notes="Fast. Linear with file count. Rarely times out.",
                requires=["bandit"],
                failure_patterns=[
                    FailurePattern(
                        keywords=["command not found", "bandit: not found", "No module named"],
                        causes=["Bandit not installed"],
                        fixes=[
                            "pip install bandit",
                            "pipx install bandit",
                            "brew install bandit (macOS)",
                        ],
                        prevention="Add bandit to dev dependencies",
                        docs_link="https://bandit.readthedocs.io/en/latest/start.html",
                    ),
                    FailurePattern(
                        keywords=["SyntaxError", "invalid syntax"],
                        causes=["Python 2 code scanned with Python 3 bandit", "Invalid Python file"],
                        fixes=[
                            "Exclude file: --bandit-exclude path/to/file.py",
                            "Fix syntax error in the file",
                        ],
                        prevention="Ensure all Python files are valid syntax",
                    ),
                ],
            ),
            "2.3": StepKnowledge(
                id="2.3",
                name="Semgrep",
                what_it_does=(
                    "Multi-language static analysis using pattern matching. "
                    "Supports custom rules via YAML. Very flexible. "
                    "Default rulesets: p/security-audit, p/owasp-top-ten."
                ),
                dependencies=["1.1"],
                outputs=["findings"],
                typical_duration_ms=5000,
                scales_with="files",
                performance_notes="Fast. May slow with large rulesets.",
                requires=["semgrep"],
                failure_patterns=[
                    FailurePattern(
                        keywords=["command not found", "semgrep: not found"],
                        causes=["Semgrep not installed"],
                        fixes=[
                            "pip install semgrep",
                            "brew install semgrep (macOS)",
                            "Download from https://semgrep.dev/docs/getting-started/",
                        ],
                        prevention="Add semgrep to dev dependencies",
                        docs_link="https://semgrep.dev/docs/",
                    ),
                    FailurePattern(
                        keywords=["Invalid rule", "YAML", "parse error"],
                        causes=["Custom rule syntax error", "Corrupted ruleset"],
                        fixes=[
                            "Validate rules: semgrep --validate --config rules/",
                            "Use default rulesets: --semgrep-config auto",
                        ],
                        prevention="Test custom rules before adding",
                    ),
                    FailurePattern(
                        keywords=["timeout", "timed out"],
                        causes=["Very large codebase", "Complex regex in rules"],
                        fixes=[
                            "Increase timeout: --semgrep-timeout 600",
                            "Exclude large generated files",
                            "Split scan by directory",
                        ],
                        prevention="Exclude node_modules, vendor, generated files",
                    ),
                ],
            ),
            "2.4": StepKnowledge(
                id="2.4",
                name="Slither (Solidity)",
                what_it_does=(
                    "Solidity static analyzer using SSA-based intermediate representation. "
                    "80+ built-in detectors for common vulnerabilities. "
                    "Understands Solidity semantics deeply."
                ),
                dependencies=["1.1"],
                outputs=["findings"],
                typical_duration_ms=30000,
                scales_with="files",
                performance_notes=(
                    "Scales O(n²) with contract complexity. "
                    "Large contracts (>1000 lines) can take minutes. "
                    "Inheritance chains increase analysis time."
                ),
                requires=["slither", "solc"],
                env_vars=["SOLC_VERSION"],
                failure_patterns=[
                    FailurePattern(
                        keywords=["command not found", "slither: not found"],
                        causes=["Slither not installed"],
                        fixes=[
                            "pip install slither-analyzer",
                            "pipx install slither-analyzer",
                        ],
                        prevention="Add slither-analyzer to dev dependencies",
                        docs_link="https://github.com/crytic/slither",
                    ),
                    FailurePattern(
                        keywords=["solc", "version", "pragma", "compiler"],
                        causes=[
                            "Contract pragma doesn't match installed solc",
                            "solc not installed",
                            "Multiple solc versions needed",
                        ],
                        fixes=[
                            "Install solc-select: pip install solc-select",
                            "Install version: solc-select install 0.8.20",
                            "Set version: solc-select use 0.8.20",
                            "Or set SOLC_VERSION=0.8.20",
                        ],
                        prevention="Pin solc version in project config",
                        docs_link="https://github.com/crytic/solc-select",
                    ),
                    FailurePattern(
                        keywords=["timeout", "timed out", "killed"],
                        causes=[
                            "Very large contracts",
                            "Complex inheritance",
                            "Too many external calls",
                        ],
                        fixes=[
                            "Increase timeout: --slither-timeout 600",
                            "Disable slow detectors: --slither-exclude reentrancy-eth,reentrancy-no-eth",
                            "Split contracts into smaller files",
                            "Exclude test/mock contracts",
                        ],
                        prevention="Keep contracts under 500 lines each",
                    ),
                    FailurePattern(
                        keywords=["import", "not found", "Source", "ParserError"],
                        causes=[
                            "Missing dependencies",
                            "Incorrect import paths",
                            "node_modules not installed",
                        ],
                        fixes=[
                            "Install deps: npm install / forge install",
                            "Set remappings in foundry.toml or remappings.txt",
                            "Use: slither . --solc-remaps '@openzeppelin=node_modules/@openzeppelin'",
                        ],
                        prevention="Ensure 'npm install' or 'forge install' before scan",
                    ),
                ],
            ),
            "2.5": StepKnowledge(
                id="2.5",
                name="Mythril (Solidity)",
                what_it_does=(
                    "Symbolic execution engine for EVM bytecode. "
                    "Finds: reentrancy, integer overflow, unchecked calls. "
                    "Very thorough but slow."
                ),
                dependencies=["1.1"],
                outputs=["findings"],
                typical_duration_ms=120000,  # 2+ minutes typical
                scales_with="files",
                performance_notes=(
                    "VERY SLOW. 2-10 minutes per contract is normal. "
                    "Explores all execution paths symbolically. "
                    "Often disabled for speed."
                ),
                requires=["myth"],
                failure_patterns=[
                    FailurePattern(
                        keywords=["command not found", "myth: not found"],
                        causes=["Mythril not installed"],
                        fixes=[
                            "pip install mythril",
                            "docker pull mythril/myth",
                        ],
                        prevention="Consider disabling if speed matters",
                        docs_link="https://github.com/ConsenSys/mythril",
                    ),
                    FailurePattern(
                        keywords=["timeout", "timed out", "exceeded"],
                        causes=["Contract too complex", "Default timeout too short"],
                        fixes=[
                            "Increase timeout: --mythril-timeout 600",
                            "Reduce execution depth: --mythril-max-depth 10",
                            "Disable Mythril: --disable-scanner mythril",
                        ],
                        prevention="Only use for critical contracts",
                    ),
                    FailurePattern(
                        keywords=["solc", "compiler", "version"],
                        causes=["Same as Slither - solc version mismatch"],
                        fixes=["See Slither solc fixes above"],
                        prevention="Pin solc version",
                    ),
                ],
            ),
            # ─────────────────────────────────────────────────────────────
            # LLM Steps
            # ─────────────────────────────────────────────────────────────
            "5.4": StepKnowledge(
                id="5.4",
                name="LLM Verification",
                what_it_does=(
                    "Claude analyzes each finding against source code. "
                    "Filters false positives, adds recommendations. "
                    "Batched: 5 findings per LLM call."
                ),
                dependencies=["3.6", "4.7"],  # Source read, tiered verification
                outputs=["verified_findings", "verdicts", "recommendations"],
                typical_duration_ms=15000,  # Per batch
                scales_with="batches",
                performance_notes=(
                    "~15 seconds per batch of 5 findings. "
                    "100 findings = 20 batches = ~5 minutes. "
                    "Rate limits can cause delays."
                ),
                requires=["claude"],
                env_vars=["ANTHROPIC_API_KEY"],
                failure_patterns=[
                    FailurePattern(
                        keywords=["timeout", "timed out", "deadline exceeded"],
                        causes=[
                            "LLM response too slow",
                            "Network issues",
                            "Overloaded API",
                        ],
                        fixes=[
                            "Resume from checkpoint: agent-builder audit --resume",
                            "Increase timeout: --llm-timeout 120",
                            "Reduce batch size: --batch-size 3",
                            "Add delay between batches: --batch-delay 5",
                        ],
                        prevention="Use tiered verification to reduce LLM calls",
                    ),
                    FailurePattern(
                        keywords=["rate limit", "429", "too many requests"],
                        causes=[
                            "API rate limit hit",
                            "Too many concurrent requests",
                        ],
                        fixes=[
                            "Wait 60 seconds and resume",
                            "Add batch delay: --batch-delay 10",
                            "Use smaller batches: --batch-size 2",
                        ],
                        prevention="Enable tiered verification, use Bayesian auto-accept",
                    ),
                    FailurePattern(
                        keywords=["API key", "authentication", "unauthorized", "401"],
                        causes=[
                            "Missing or invalid API key",
                            "Expired API key",
                        ],
                        fixes=[
                            "Set key: export ANTHROPIC_API_KEY=sk-...",
                            "Check key is valid at console.anthropic.com",
                            "Use Claude CLI: claude --version",
                        ],
                        prevention="Store key in .env or secrets manager",
                    ),
                    FailurePattern(
                        keywords=["JSON", "parse", "invalid", "Expecting"],
                        causes=[
                            "LLM returned malformed JSON",
                            "Response truncated",
                        ],
                        fixes=[
                            "Retry the batch",
                            "Reduce batch size to get shorter responses",
                        ],
                        prevention="Use structured output prompts",
                    ),
                ],
            ),
            "6.2": StepKnowledge(
                id="6.2",
                name="Adversarial LLM",
                what_it_does=(
                    "Second-pass LLM that challenges findings. "
                    "Tries to prove findings are false positives. "
                    "Downgrades low-confidence to INFO severity."
                ),
                dependencies=["5.4"],
                outputs=["adversarial_verdicts", "downgraded_findings"],
                typical_duration_ms=12000,  # Per batch
                scales_with="batches",
                performance_notes="Similar to 5.4 but slightly faster prompts.",
                requires=["claude"],
                failure_patterns=[
                    FailurePattern(
                        keywords=["timeout", "rate limit", "JSON"],
                        causes=["Same as LLM Verification (5.4)"],
                        fixes=["See step 5.4 fixes"],
                        prevention="Same as 5.4",
                    ),
                ],
            ),
            "7.4": StepKnowledge(
                id="7.4",
                name="Fix Generation LLM",
                what_it_does=(
                    "Claude generates code fixes for verified findings. "
                    "Uses RAG context for language-specific patterns. "
                    "Batched: 5 findings per call."
                ),
                dependencies=["5.4", "7.2", "7.3"],  # Verification, RAG
                outputs=["fixed_code", "fix_confidence"],
                typical_duration_ms=20000,  # Per batch (longer than verification)
                scales_with="batches",
                performance_notes=(
                    "~20 seconds per batch (generating code is slower). "
                    "Fix validation adds overhead. "
                    "RAG lookup adds 0.5s per batch."
                ),
                requires=["claude"],
                failure_patterns=[
                    FailurePattern(
                        keywords=["timeout", "rate limit"],
                        causes=["Same as 5.4"],
                        fixes=["See step 5.4 fixes"],
                        prevention="Same as 5.4",
                    ),
                    FailurePattern(
                        keywords=["empty fix", "no fix generated", "fix_error"],
                        causes=[
                            "LLM couldn't understand the code",
                            "Finding too vague",
                            "Context too large/truncated",
                        ],
                        fixes=[
                            "Individual retry: agent-builder fix --finding-id XXX",
                            "Provide more context manually",
                        ],
                        prevention="Ensure findings have good recommendations",
                    ),
                    FailurePattern(
                        keywords=["syntax error", "SyntaxError", "validation failed"],
                        causes=[
                            "LLM generated invalid code",
                            "Wrong language syntax",
                        ],
                        fixes=[
                            "Fix will be marked as error, won't be applied",
                            "Manually fix the code",
                            "Regenerate with more context",
                        ],
                        prevention="RAG helps, but LLM can still hallucinate",
                    ),
                ],
            ),
            # ─────────────────────────────────────────────────────────────
            # Memory/Store Steps
            # ─────────────────────────────────────────────────────────────
            "1.3": StepKnowledge(
                id="1.3",
                name="Feedback Store Init",
                what_it_does=(
                    "Loads project-scoped feedback store (SQLite). "
                    "Contains: pattern stats, prior verdicts, known FPs. "
                    "Enables learning from past scans."
                ),
                dependencies=[],
                outputs=["feedback_store"],
                typical_duration_ms=200,
                scales_with="constant",
                performance_notes="Fast. Just opens SQLite connection.",
                requires=[],
                failure_patterns=[
                    FailurePattern(
                        keywords=["permission", "denied", "read-only", "locked"],
                        causes=[
                            "Database file locked by another process",
                            "No write permission to ~/.agent-builder/",
                        ],
                        fixes=[
                            "Check permissions: ls -la ~/.agent-builder/data/",
                            "Kill other agent-builder processes",
                            "Fix permissions: chmod 755 ~/.agent-builder/data/",
                        ],
                        prevention="Don't run multiple audits on same project",
                    ),
                    FailurePattern(
                        keywords=["corrupt", "malformed", "database disk image"],
                        causes=["SQLite database corrupted"],
                        fixes=[
                            "Delete and recreate: rm ~/.agent-builder/data/feedback.db",
                            "Loses learning history but fixes the issue",
                        ],
                        prevention="Ensure clean shutdown of audits",
                    ),
                ],
            ),
            "4.4": StepKnowledge(
                id="4.4",
                name="Tiered: Ensemble Agreement",
                what_it_does=(
                    "If 3+ scanners find same issue at same location, "
                    "auto-accept without LLM verification. "
                    "Speeds up verification significantly."
                ),
                dependencies=["3.2"],  # Deduplication
                outputs=["ensemble_accepted"],
                typical_duration_ms=20,
                scales_with="findings",
                performance_notes="Very fast. Just counting scanner agreement.",
                requires=[],
                failure_patterns=[
                    FailurePattern(
                        keywords=["disabled", "new codebase", "not enough"],
                        causes=[
                            "Ensemble disabled for new codebases (<100 verdicts)",
                            "Not enough scanners running to get 3+ agreement",
                        ],
                        fixes=[
                            "Run more benchmarks to build history",
                            "Enable more scanners",
                            "Lower threshold: --ensemble-min 2",
                        ],
                        prevention="Run benchmarks on known-vulnerable repos first",
                    ),
                ],
            ),
        }

    def _build_environment_knowledge(self) -> dict[str, Any]:
        """Knowledge about environment setup."""
        return {
            "python": {
                "min_version": "3.10",
                "check": "python --version",
                "common_issues": [
                    "Wrong Python version",
                    "Missing pip packages",
                    "Virtual environment not activated",
                ],
            },
            "solidity": {
                "required": ["solc", "slither"],
                "optional": ["mythril", "echidna"],
                "check": "solc --version && slither --version",
                "common_issues": [
                    "solc version mismatch",
                    "Missing node_modules",
                    "Incorrect remappings",
                ],
            },
            "rust": {
                "required": ["cargo", "rustc"],
                "optional": ["cargo-audit", "clippy"],
                "check": "cargo --version",
                "common_issues": [
                    "Outdated toolchain",
                    "Missing Cargo.lock",
                ],
            },
            "llm": {
                "required": ["claude"],
                "check": "claude --version",
                "env_vars": ["ANTHROPIC_API_KEY"],
                "common_issues": [
                    "API key not set",
                    "Rate limiting",
                    "Network issues",
                ],
            },
        }

    def _build_cascade_knowledge(self) -> dict[str, list[str]]:
        """Knowledge about failure cascades."""
        return {
            # If step X fails, these downstream steps will also fail
            "1.1": ["2.2", "2.3", "2.4", "2.5", "2.7", "2.8", "2.9", "2.10"],  # Language detection
            "1.3": ["4.1", "4.2", "4.5", "4.6", "5.5", "7.7"],  # Feedback store
            "2.4": [],  # Slither failure doesn't cascade (other scanners continue)
            "3.6": ["5.4", "6.2", "7.4"],  # Source read → all LLM steps
            "5.4": ["6.2", "7.4"],  # LLM verify → adversarial, fixes
        }

    def _build_fix_recipes(self) -> dict[str, dict[str, Any]]:
        """Common fix recipes for multi-step problems."""
        return {
            "fresh_solidity_setup": {
                "problem": "Solidity scanning completely broken",
                "steps": [
                    "pip install solc-select slither-analyzer",
                    "solc-select install 0.8.20",
                    "solc-select use 0.8.20",
                    "npm install  # or: forge install",
                    "slither . --print human-summary  # test",
                ],
            },
            "llm_rate_limit_recovery": {
                "problem": "LLM calls failing due to rate limits",
                "steps": [
                    "Wait 60 seconds",
                    "Resume: agent-builder audit --resume",
                    "If persists, add delay: --batch-delay 10",
                ],
            },
            "clean_slate": {
                "problem": "Everything is broken, start fresh",
                "steps": [
                    "rm -rf ~/.agent-builder/data/*.db",
                    "agent-builder init",
                    "agent-builder audit ./project --scan-mode patterns  # fast test",
                ],
            },
        }

    def get_step(self, step_id: str) -> Optional[StepKnowledge]:
        """Get knowledge for a step."""
        return self.steps.get(step_id)

    def match_failure(self, step_id: str, error: str) -> list[FailurePattern]:
        """Find matching failure patterns for an error."""
        step = self.steps.get(step_id)
        if not step:
            return []

        matches = []
        error_lower = error.lower()

        for pattern in step.failure_patterns:
            if any(kw.lower() in error_lower for kw in pattern.keywords):
                matches.append(pattern)

        return matches

    def get_cascade_effects(self, failed_step: str) -> list[str]:
        """Get steps that will fail if this step fails."""
        return self.cascades.get(failed_step, [])


# =============================================================================
# Pipeline Advisor
# =============================================================================


class PipelineAdvisor:
    """Agent that diagnoses pipeline failures and recommends fixes."""

    AGENT_ID = "pipeline-advisor"
    AGENT_NAME = "Pipeline Advisor"

    def __init__(self, use_brain: bool = True) -> None:
        self.knowledge = PipelineKnowledgeBase()
        self.use_brain = use_brain
        self._brain_bridge = None

    @property
    def brain(self):
        """Lazy-load BrainBridge."""
        if self._brain_bridge is None and self.use_brain:
            try:
                from bounty_hunter.brain import get_brain_bridge
                self._brain_bridge = get_brain_bridge()
            except Exception as e:
                logger.warning(f"Failed to initialize BrainBridge: {e}")
                self.use_brain = False
        return self._brain_bridge

    def analyze(self, report: PipelineHealthReport) -> PipelineAnalysis:
        """Analyze a pipeline health report and diagnose issues."""
        analysis = PipelineAnalysis(audit_id=report.audit_id)

        # Check for environment issues (always run)
        analysis.environment_issues = self._check_environment(report)

        # Check for performance issues (always run)
        analysis.performance_issues = self._check_performance(report)

        # Find failed steps
        failed_steps: list[PipelineStep] = []
        for phase in report.phases:
            for step in phase.steps:
                if step.status in (StepStatus.FAILED, StepStatus.PARTIAL):
                    failed_steps.append(step)

        if not failed_steps:
            return analysis

        # Diagnose each failure
        for step in failed_steps:
            diagnosis = self._diagnose_step(step, report)
            if diagnosis:
                analysis.diagnoses.append(diagnosis)

        # Find primary issue (first in cascade chain)
        analysis.primary_issue = self._find_primary_issue(analysis.diagnoses)

        # Suggest a recipe if applicable
        analysis.suggested_recipe = self._suggest_recipe(analysis)

        return analysis

    def _diagnose_step(
        self,
        step: PipelineStep,
        report: PipelineHealthReport,
    ) -> Optional[Diagnosis]:
        """Diagnose a single step failure."""
        error = step.errors[0] if step.errors else "Unknown error"

        # Match against known failure patterns
        patterns = self.knowledge.match_failure(step.id, error)

        # Check brain for similar past failures
        brain_fixes: list[str] = []
        historical_success_rate: Optional[float] = None
        if self.brain:
            try:
                similar = self.brain.recall_similar_failures(
                    f"{step.name} {error}",
                    limit=3,
                )
                # Extract fixes that worked
                for past in similar:
                    if past.get("fix_succeeded") and past.get("fix_applied"):
                        fix = past["fix_applied"]
                        if fix not in brain_fixes:
                            brain_fixes.append(fix)
                # Calculate success rate from brain
                succeeded = sum(1 for p in similar if p.get("fix_succeeded"))
                if similar:
                    historical_success_rate = succeeded / len(similar)
            except Exception as e:
                logger.debug(f"Brain recall failed: {e}")

        if patterns:
            best_match = patterns[0]  # First match is usually best

            # Combine brain fixes with pattern fixes (brain fixes first if they worked)
            suggested_fixes = brain_fixes + [
                f for f in best_match.fixes if f not in brain_fixes
            ]

            return Diagnosis(
                step_id=step.id,
                step_name=step.name,
                error=error,
                root_causes=best_match.causes,
                suggested_fixes=suggested_fixes or best_match.fixes,
                priority=1 if step.id in ("5.4", "6.2", "7.4") else 2,
                confidence=0.9 if patterns else 0.5,
                cascading_effects=self.knowledge.get_cascade_effects(step.id),
                docs_link=best_match.docs_link,
                historical_success_rate=historical_success_rate,
            )

        # No pattern match - check brain for suggestions
        suggested_fixes = brain_fixes or [
            f"Check logs for {step.name}",
            "Try running with --verbose",
            "Report issue with error message",
        ]

        return Diagnosis(
            step_id=step.id,
            step_name=step.name,
            error=error,
            root_causes=["Unknown - error not in knowledge base"],
            suggested_fixes=suggested_fixes,
            priority=2,
            confidence=0.5 if brain_fixes else 0.3,  # Higher if brain has suggestions
            cascading_effects=self.knowledge.get_cascade_effects(step.id),
            historical_success_rate=historical_success_rate,
        )

    def _find_primary_issue(self, diagnoses: list[Diagnosis]) -> Optional[Diagnosis]:
        """Find the root cause among multiple failures."""
        if not diagnoses:
            return None

        # Build cascade graph
        caused_by: dict[str, str] = {}
        for d in diagnoses:
            for effect in d.cascading_effects:
                caused_by[effect] = d.step_id

        # Find diagnosis not caused by another failed step
        for d in diagnoses:
            if d.step_id not in caused_by:
                return d

        # Fallback: highest priority
        return min(diagnoses, key=lambda d: d.priority)

    def _check_environment(self, report: PipelineHealthReport) -> list[str]:
        """Check for environment-level issues."""
        issues = []

        # Check scanner availability
        for scanner in report.scanners_skipped:
            if scanner in ("slither", "semgrep", "bandit"):  # Critical scanners
                issues.append(f"{scanner} not installed (recommended scanner)")

        # Check LLM availability
        if report.llm_calls_attempted == 0:
            # Check if LLM steps were supposed to run
            for phase in report.phases:
                for step in phase.steps:
                    if step.id == "5.4" and step.status != StepStatus.SKIPPED:
                        issues.append("Claude CLI not available - LLM features disabled")
                        break

        return issues

    def _check_performance(self, report: PipelineHealthReport) -> list[str]:
        """Check for performance issues."""
        issues = []

        for phase in report.phases:
            for step in phase.steps:
                if step.is_regression and step.duration_percentile:
                    issues.append(
                        f"{step.name} is {step.duration_percentile:.0f}th percentile "
                        f"(usually takes {step.historical_avg_ms}ms, took {step.duration_ms}ms)"
                    )

        if report.llm_success_rate < 0.8:
            issues.append(
                f"LLM success rate is {report.llm_success_rate:.0%} "
                f"({report.llm_calls_failed} failures, {report.llm_calls_timed_out} timeouts)"
            )

        return issues

    def _suggest_recipe(self, analysis: PipelineAnalysis) -> Optional[str]:
        """Suggest a multi-step fix recipe if applicable."""
        if not analysis.primary_issue:
            return None

        # Check for known recipes
        error = analysis.primary_issue.error.lower()

        if "solc" in error or "slither" in error:
            return "fresh_solidity_setup"

        if "rate limit" in error:
            return "llm_rate_limit_recovery"

        if len(analysis.diagnoses) > 3:
            return "clean_slate"

        return None

    def get_recipe(self, recipe_name: str) -> Optional[dict[str, Any]]:
        """Get a fix recipe by name."""
        return self.knowledge.recipes.get(recipe_name)

    def record_diagnosis_to_brain(
        self,
        analysis: PipelineAnalysis,
        fix_applied: Optional[str] = None,
        fix_succeeded: Optional[bool] = None,
        recipe_used: Optional[str] = None,
    ) -> list[str]:
        """Record diagnoses to the brain for future learning.

        Returns list of episode IDs created.
        """
        if not self.brain:
            return []

        episode_ids = []
        try:
            from bounty_hunter.brain.bridge import DiagnosisEvent

            for diagnosis in analysis.diagnoses:
                event = DiagnosisEvent(
                    audit_id=analysis.audit_id,
                    step_id=diagnosis.step_id,
                    step_name=diagnosis.step_name,
                    error=diagnosis.error,
                    root_causes=diagnosis.root_causes,
                    suggested_fixes=diagnosis.suggested_fixes,
                    fix_applied=fix_applied,
                    fix_succeeded=fix_succeeded,
                    recipe_used=recipe_used,
                )
                episode_id = self.brain.record_diagnosis(event)
                episode_ids.append(episode_id)
                logger.debug(f"Recorded diagnosis to brain: {episode_id}")

        except Exception as e:
            logger.warning(f"Failed to record diagnosis to brain: {e}")

        return episode_ids

    def record_fix_outcome(
        self,
        step_id: str,
        step_name: str,
        fix_description: str,
        succeeded: bool,
        error_context: str = "",
    ) -> Optional[str]:
        """Record a fix outcome to the brain.

        Returns episode ID if successful.
        """
        if not self.brain:
            return None

        try:
            return self.brain.record_pipeline_fix_outcome(
                step_id=step_id,
                step_name=step_name,
                fix_description=fix_description,
                succeeded=succeeded,
                error_context=error_context,
            )
        except Exception as e:
            logger.warning(f"Failed to record fix outcome to brain: {e}")
            return None


# =============================================================================
# Helper functions
# =============================================================================


def get_latest_report() -> Optional[PipelineHealthReport]:
    """Get the most recent pipeline health report.

    Looks in .agent-builder/reports/ for the latest report JSON.
    """
    from pathlib import Path
    import json

    # Check project-local reports first
    reports_dir = Path(".agent-builder/reports")
    if not reports_dir.exists():
        # Try global reports
        home = Path.home()
        reports_dir = home / ".agent-builder" / "reports"

    if not reports_dir.exists():
        return None

    # Find most recent report file
    report_files = sorted(
        reports_dir.glob("health-*.json"),
        key=lambda p: p.stat().st_mtime,
        reverse=True,
    )

    if not report_files:
        return None

    return load_health_report_from_file(report_files[0])


def load_health_report(audit_id: str) -> Optional[PipelineHealthReport]:
    """Load a health report by audit ID."""
    from pathlib import Path

    # Check project-local reports first
    reports_dir = Path(".agent-builder/reports")
    if not reports_dir.exists():
        home = Path.home()
        reports_dir = home / ".agent-builder" / "reports"

    if not reports_dir.exists():
        return None

    # Look for matching file
    for report_file in reports_dir.glob("health-*.json"):
        if audit_id in report_file.name:
            return load_health_report_from_file(report_file)

    return None


def load_health_report_from_file(path: Path) -> Optional[PipelineHealthReport]:
    """Load a health report from a JSON file."""
    import json
    from datetime import datetime

    try:
        with open(path) as f:
            data = json.load(f)

        # Convert to PipelineHealthReport
        report = PipelineHealthReport(
            audit_id=data.get("audit_id", "unknown"),
            started_at=datetime.fromisoformat(data["started_at"]) if data.get("started_at") else datetime.now(),
        )

        # Load phases
        for phase_data in data.get("phases", []):
            phase = PhaseResult(
                id=phase_data.get("id", ""),
                name=phase_data.get("name", ""),
            )
            for step_data in phase_data.get("steps", []):
                step = PipelineStep(
                    id=step_data.get("id", ""),
                    name=step_data.get("name", ""),
                    phase=phase.name,
                    status=StepStatus(step_data.get("status", "pending")),
                    processed=step_data.get("processed", 0),
                    failed=step_data.get("failed", 0),
                    duration_ms=step_data.get("duration_ms", 0),
                    errors=step_data.get("errors", []),
                    is_regression=step_data.get("is_regression", False),
                )
                phase.steps.append(step)
            report.phases.append(phase)

        # Load other fields
        report.llm_calls_attempted = data.get("llm_calls_attempted", 0)
        report.llm_calls_succeeded = data.get("llm_calls_succeeded", 0)
        report.llm_calls_failed = data.get("llm_calls_failed", 0)
        report.llm_calls_timed_out = data.get("llm_calls_timed_out", 0)
        report.scanners_skipped = data.get("scanners_skipped", [])

        return report

    except Exception as e:
        logger.warning(f"Failed to load health report from {path}: {e}")
        return None
