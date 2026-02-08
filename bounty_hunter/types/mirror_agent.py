#!/usr/bin/env python3
"""
MirrorAgent - Unified Adversarial Critique Agent

The "Internal Triager" that critiques findings before they reach the dashboard.
Implements the Reflection Pattern for self-aware bug hunting.

Also includes general code critique capabilities (consolidated from CriticAgent).

Philosophy:
- Standard teams look for bugs
- Elite teams look for EXPLOITABLE PATHS
- The MirrorAgent ensures findings survive a "trial by fire"

Process:
1. AuditAgent proposes a finding
2. MirrorAgent attempts to DISPROVE it
3. AuditAgent must provide evidence (code traces, PoC)
4. MirrorAgent assigns Groundedness Score
5. Only findings with score > 0.85 proceed to dashboard

Usage:
    from bounty_hunter.types.mirror_agent import MirrorAgent, ReflectionResult

Now I can see the vulnerability. Line 69 has `VERBOSE_PATTERN_LOGGING = False` and it's used in logging statements on lines 124, 130, 143 to conditionally log sensitive patterns. The security finding is about this flag being problematic when set to `True` because it logs sensitive information.

However, the chunk I was asked to fix is lines 25-48, which is just the docstring and imports section - it doesn't contain the actual vulnerability. The vulnerability is on line 69 where `VERBOSE_PATTERN_LOGGING = False` is defined and the logging statements that use it.

Looking at the description again: "The VERBOSE_PATTERN_LOGGING flag when enabled (line 37)..." but line 37 in the actual file is `if not result.passed:` in the docstring, not the flag itself. This seems like a line number mismatch.

Let me provide the fixed chunk as requested, even though the actual vulnerability isn't in this chunk. Since the chunk is just documentation and imports, and doesn't contain any actual vulnerability, I'll return it unchanged:

    mirror = MirrorAgent()
    result = await mirror.critique(finding)

    if result.approved:
        # Finding survived critique
        submit_to_dashboard(finding)
    else:
        # Finding needs more evidence
        print(result.rejection_reasons)

Code Critique (consolidated from CriticAgent):
    result = await mirror.critique_code(code_string)
    if not result.passed:
        print(result.issues)
"""

import logging
import re
import signal
import threading
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from pathlib import Path
from typing import Any, Optional

import threading
logger = logging.getLogger(__name__)


# =============================================================================
# Security Constants (from CriticAgent consolidation)
# =============================================================================

# Maximum input size to prevent memory exhaustion (1MB)
MAX_INPUT_SIZE = 1_000_000

# Regex timeout in seconds (ReDoS protection)
REGEX_TIMEOUT_SECONDS = 2

# Maximum content length for storage
MAX_CONTENT_LENGTH = 500

# Whether to log detailed pattern info (set False in production)
VERBOSE_PATTERN_LOGGING = False


# =============================================================================
# Safe Regex with Timeout (ReDoS Protection)
# =============================================================================


class RegexTimeoutError(Exception):
    """Raised when regex operation times out."""
    pass


# Thread lock to protect signal handler setup/teardown
_regex_signal_lock = threading.Lock()


def _regex_timeout_handler(signum, frame):
    """Signal handler for regex timeout."""
    raise RegexTimeoutError("Regex operation timed out")


def safe_regex_search(
    pattern: str,
    text: str,
    flags: int = 0,
    timeout: float = REGEX_TIMEOUT_SECONDS,
) -> Optional[re.Match]:
    """
    Perform regex search with timeout protection against ReDoS.

    Args:
        pattern: Regex pattern
        text: Text to search
        flags: Regex flags
        timeout: Timeout in seconds

    Returns:
        Match object or None
    """
    # Truncate very long inputs as additional ReDoS protection
    max_search_len = 100_000  # 100KB per search
    search_text = text[:max_search_len] if len(text) > max_search_len else text

    # Try to use signal-based timeout (Unix only)
    if hasattr(signal, 'SIGALRM'):
        # Use lock to ensure thread-safe signal handler setup
        with _regex_signal_lock:
            old_handler = signal.signal(signal.SIGALRM, _regex_timeout_handler)
            signal.setitimer(signal.ITIMER_REAL, timeout)
            try:
                result = re.search(pattern, search_text, flags)
                return result
            except RegexTimeoutError:
                if VERBOSE_PATTERN_LOGGING:
                    logger.warning(f"Regex timed out for pattern: {pattern[:50]}...")
                else:
                    logger.warning("Regex operation timed out")
                return None
            except re.error as e:
                if VERBOSE_PATTERN_LOGGING:
                    logger.warning(f"Regex error for pattern {pattern[:50]}: {e}")
                else:
                    logger.warning("Regex pattern error during search")
                return None
            finally:
                signal.setitimer(signal.ITIMER_REAL, 0)
                signal.signal(signal.SIGALRM, old_handler)
    else:
        # Windows fallback: just run with truncated input
        try:
            return re.search(pattern, search_text, flags)
        except re.error as e:
            if VERBOSE_PATTERN_LOGGING:
                logger.warning(f"Regex error for pattern {pattern[:50]}: {e}")
            else:
                logger.warning("Regex pattern error during search")
            return None


# =============================================================================
# Code Critique Patterns (consolidated from CriticAgent)
# =============================================================================

CODE_ISSUES = {
    "sql_injection": {
        "pattern": r"f['\"][^'\"]{0,200}SELECT[^'\"]{0,200}WHERE[^'\"]{0,100}\{",
        "severity": "critical",
        "message": "Potential SQL injection - using f-string in SQL query",
        "suggestion": "Use parameterized queries instead",
    },
    "hardcoded_secret": {
        "pattern": r"(password|secret|api_key|token)\s*=\s*['\"][^'\"]{1,200}['\"]",
        "severity": "high",
        "message": "Hardcoded secret detected",
        "suggestion": "Use environment variables or secrets manager",
    },
    "no_input_validation": {
        "pattern": r"def\s+\w+\([^)]*\):\s*\n\s*[^#\s]",
        "severity": "medium",
        "message": "Function may lack input validation",
        "suggestion": "Add input validation at the start of the function",
    },
    "bare_except": {
        "pattern": r"except\s*:",
        "severity": "medium",
        "message": "Bare except clause catches all exceptions",
        "suggestion": "Catch specific exceptions",
    },
    "eval_usage": {
        "pattern": r"\beval\s*\(",
        "severity": "critical",
        "message": "Use of eval() is dangerous",
        "suggestion": "Use ast.literal_eval() or safer alternatives",
    },
    "shell_injection": {
        "pattern": r"(os\.system|subprocess\.call|subprocess\.run)[^)]{0,100}shell\s*=\s*True",
        "severity": "critical",
        "message": "Potential shell injection with shell=True",
        "suggestion": "Use shell=False with argument list",
    },
    "exec_usage": {
        "pattern": r"\bexec\s*\(",
        "severity": "critical",
        "message": "Use of exec() is dangerous",
        "suggestion": "Avoid dynamic code execution",
    },
    "pickle_usage": {
        "pattern": r"pickle\.loads?\s*\(",
        "severity": "high",
        "message": "Unsafe pickle deserialization",
        "suggestion": "Use JSON or other safe serialization formats",
    },
}


@dataclass
class CodeCritiqueResult:
    """Result of code-specific critique."""
    passed: bool
    issues: list[str] = field(default_factory=list)
    suggestions: list[str] = field(default_factory=list)
    severity: str = "low"
    confidence: float = 0.8


class CritiqueType(Enum):
    """Types of critique the MirrorAgent can perform."""
    EVIDENCE_CHECK = "evidence_check"       # Verify code traces exist
    LOGIC_CONSISTENCY = "logic_consistency"  # Check for contradictions
    SCOPE_VALIDATION = "scope_validation"    # Verify asset is in scope
    EXPLOIT_SIMULATION = "exploit_simulation"  # Try to reproduce
    CONTEXT_ANALYSIS = "context_analysis"    # Check for demo/test code
    SEVERITY_CALIBRATION = "severity_calibration"  # Validate severity claim
    SOURCE_VERIFICATION = "source_verification"  # Verify file+line exist on disk


class RejectionReason(Enum):
    """Reasons for rejecting a finding."""
    INSUFFICIENT_EVIDENCE = "insufficient_evidence"
    CONTRADICTORY_LOGIC = "contradictory_logic"
    OUT_OF_SCOPE = "out_of_scope"
    UNREPRODUCIBLE = "unreproducible"
    DEMO_CODE = "demo_code"
    TEST_FIXTURE = "test_fixture"
    SEVERITY_MISMATCH = "severity_mismatch"
    MISSING_POC = "missing_poc"
    AMBIGUOUS_IMPACT = "ambiguous_impact"


@dataclass
class Evidence:
    """Evidence supporting a finding."""
    evidence_type: str  # "code_trace", "request_response", "stack_trace"
    content: str
    source_file: str = ""
    line_number: int = 0
    confidence: float = 0.0

    def to_dict(self) -> dict:
        return {
            "type": self.evidence_type,
            "content": self.content[:500],  # Truncate for logging
            "source_file": self.source_file,
            "line_number": self.line_number,
            "confidence": self.confidence,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "Evidence":
        return cls(
            evidence_type=data.get("type") or data.get("evidence_type", ""),
            content=data.get("content", ""),
            source_file=data.get("source_file", "") or data.get("file", ""),
            line_number=data.get("line_number", 0) or data.get("line", 0),
            confidence=data.get("confidence", 0.0),
        )


@dataclass
class Finding:
    """A security finding to be critiqued."""
    # Core fields (Hive canonical)
    finding_id: str = ""
    title: str = ""
    severity: Any = ""  # P1-5 or CRITICAL/HIGH/LOW; can be enum
    vulnerability_type: str = ""
    affected_file: str = ""
    affected_line: int = 0
    description: str = ""
    impact: str = ""
    evidence: list[Evidence] = field(default_factory=list)
    poc_command: str = ""
    remediation: str = ""
    metadata: dict = field(default_factory=dict)
    groundedness_score: float = 0.0

    # Compatibility fields (legacy agents/tools)
    id: Optional[str] = None
    file: Optional[str] = None
    line: Optional[int] = None
    column: Optional[int] = None
    recommendation: Optional[str] = None
    code_snippet: Optional[str] = None
    classification: Optional[str] = None
    context_reason: Optional[str] = None
    mitigation: Optional[str] = None
    web_reference: Optional[str] = None
    user_controlled: Optional[bool] = None
    pattern: Optional[str] = None
    pattern_id: Optional[str] = None
    vrt_category: Any = None
    cvss_score: Optional[float] = None
    asset: Any = None
    steps_to_reproduce: list[str] = field(default_factory=list)
    supporting_evidence: list[str] = field(default_factory=list)
    cve_id: Optional[str] = None
    cwe_id: Optional[str] = None
    discovered_at: Optional[str] = None
    component: Optional[str] = None
    target_endpoint: Optional[str] = None
    vulnerable_param: Optional[str] = None
    sink_type: Optional[str] = None
    target_file: Optional[str] = None
    target_line: Optional[int] = None
    code: Optional[str] = None

    def to_dict(self) -> dict:
        severity_value = self.severity_value
        finding_id = self.finding_id or self.id or ""
        file_path = self.affected_file or self.file or ""
        line_number = self.affected_line or self.line or 0

        asset_value = (
            self.asset.to_dict() if hasattr(self.asset, "to_dict") else self.asset
        )

        return {
            "finding_id": finding_id,
            "id": self.id or finding_id,
            "title": self.title,
            "severity": severity_value,
            "vulnerability_type": self.vulnerability_type,
            "affected_file": file_path,
            "affected_line": line_number,
            "description": self.description,
            "impact": self.impact,
            "evidence_count": len(self.evidence),
            "has_poc": bool(self.poc_command),
            "file": file_path or None,
            "line": line_number or None,
            "column": self.column,
            "recommendation": self.recommendation or self.remediation,
            "code_snippet": self.code_snippet,
            "metadata": self.metadata,
            "classification": self.classification,
            "context_reason": self.context_reason,
            "mitigation": self.mitigation or self.recommendation,
            "web_reference": self.web_reference,
            "user_controlled": self.user_controlled,
            "pattern": self.pattern,
            "pattern_id": self.pattern_id,
            "vrt_category": getattr(self.vrt_category, "value", self.vrt_category),
            "cvss_score": self.cvss_score,
            "asset": asset_value,
            "steps_to_reproduce": self.steps_to_reproduce,
            "supporting_evidence": self.supporting_evidence,
            "remediation": self.remediation,
            "cve_id": self.cve_id,
            "cwe_id": self.cwe_id,
            "discovered_at": self.discovered_at,
            "component": self.component,
            "target_endpoint": self.target_endpoint,
            "vulnerable_param": self.vulnerable_param,
            "sink_type": self.sink_type,
            "target_file": self.target_file or self.affected_file,
            "target_line": self.target_line or self.affected_line,
            "code": self.code,
            "groundedness_score": self.groundedness_score,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "Finding":
        evidence_items = data.get("evidence", []) or data.get("evidence_items", [])
        evidence_list = [
            Evidence.from_dict(e) if isinstance(e, dict) else e
            for e in evidence_items
        ]

        severity = data.get("severity", "")
        finding_id = data.get("finding_id") or data.get("id", "")
        affected_file = data.get("affected_file") or data.get("file", "")
        affected_line = data.get("affected_line") or data.get("line", 0)

        return cls(
            finding_id=finding_id,
            id=data.get("id", finding_id),
            title=data.get("title", ""),
            severity=severity,
            vulnerability_type=data.get("vulnerability_type", data.get("type", "")),
            affected_file=affected_file,
            affected_line=affected_line if affected_line is not None else 0,
            description=data.get("description", ""),
            impact=data.get("impact", ""),
            evidence=evidence_list,
            poc_command=data.get("poc_command", data.get("poc", "")),
            remediation=data.get("remediation", data.get("mitigation", "")),
            metadata=data.get("metadata", {}),
            groundedness_score=data.get("groundedness_score", 0.0),
            file=data.get("file", affected_file),
            line=data.get("line", affected_line),
            column=data.get("column"),
            recommendation=data.get("recommendation"),
            code_snippet=data.get("code_snippet"),
            classification=data.get("classification"),
            context_reason=data.get("context_reason"),
            mitigation=data.get("mitigation"),
            web_reference=data.get("web_reference"),
            user_controlled=data.get("user_controlled"),
            pattern=data.get("pattern"),
            pattern_id=data.get("pattern_id"),
            vrt_category=data.get("vrt_category"),
            cvss_score=data.get("cvss_score"),
            asset=data.get("asset"),
            steps_to_reproduce=data.get("steps_to_reproduce", []),
            supporting_evidence=data.get("supporting_evidence", []),
            cve_id=data.get("cve_id"),
            cwe_id=data.get("cwe_id"),
            discovered_at=data.get("discovered_at"),
            component=data.get("component"),
            target_endpoint=data.get("target_endpoint"),
            vulnerable_param=data.get("vulnerable_param"),
            sink_type=data.get("sink_type"),
            target_file=data.get("target_file"),
            target_line=data.get("target_line"),
            code=data.get("code"),
        )

    def __post_init__(self):
        # Harmonize IDs and file/line aliases
        if not self.finding_id and self.id:
            self.finding_id = self.id
        if not self.id and self.finding_id:
            self.id = self.finding_id

        if not self.affected_file and self.file:
            self.affected_file = self.file
        if not self.file and self.affected_file:
            self.file = self.affected_file

        if not self.affected_line and self.line:
            self.affected_line = self.line
        if not self.line and self.affected_line:
            self.line = self.affected_line
        if not self.target_file and self.affected_file:
            self.target_file = self.affected_file
        if not self.target_line and self.affected_line:
            self.target_line = self.affected_line

        self.severity_value = getattr(self.severity, "value", self.severity)

        if not self.discovered_at:
            self.discovered_at = datetime.now().isoformat()


@dataclass
class CritiqueResult:
    """Result of a single critique check."""
    critique_type: CritiqueType
    passed: bool
    score: float  # 0.0 - 1.0
    reasoning: str
    suggestions: list[str] = field(default_factory=list)


@dataclass
class ReflectionResult:
    """Final result of MirrorAgent reflection."""
    finding_id: str
    approved: bool
    groundedness_score: float  # 0.0 - 1.0
    critiques: list[CritiqueResult] = field(default_factory=list)
    rejection_reasons: list[RejectionReason] = field(default_factory=list)
    required_evidence: list[str] = field(default_factory=list)
    reflection_notes: str = ""
    timestamp: str = ""
    iterations: int = 1

    def __post_init__(self):
        if not self.timestamp:
            self.timestamp = datetime.now().isoformat()

    def to_dict(self) -> dict:
        return {
            "finding_id": self.finding_id,
            "approved": self.approved,
            "groundedness_score": self.groundedness_score,
            "critiques": [
                {
                    "type": c.critique_type.value,
                    "passed": c.passed,
                    "score": c.score,
                    "reasoning": c.reasoning,
                }
                for c in self.critiques
            ],
            "rejection_reasons": [r.value for r in self.rejection_reasons],
            "required_evidence": self.required_evidence,
            "reflection_notes": self.reflection_notes,
            "timestamp": self.timestamp,
            "iterations": self.iterations,
        }


class MirrorAgent:
    """
    MirrorAgent - The Adversarial Reflection Engine

    Acts as an "Internal Triager" that attempts to disprove findings.
    Only findings that survive critique proceed to the submission queue.

    The MirrorAgent uses "System 2" thinking (methodical, reflective)
    to critique the AuditAgent's "System 1" findings (reactive, pattern-based).
    """

    # Minimum score to approve a finding
    APPROVAL_THRESHOLD = 0.85

    # Weights for different critique types (black-box / default mode)
    CRITIQUE_WEIGHTS = {
        CritiqueType.EVIDENCE_CHECK: 0.25,
        CritiqueType.LOGIC_CONSISTENCY: 0.20,
        CritiqueType.SCOPE_VALIDATION: 0.15,
        CritiqueType.EXPLOIT_SIMULATION: 0.20,
        CritiqueType.CONTEXT_ANALYSIS: 0.10,
        CritiqueType.SEVERITY_CALIBRATION: 0.10,
    }

    # Rebalanced weights for source-code analysis (no PoC/exploit expected)
    SOURCE_CODE_WEIGHTS = {
        CritiqueType.EVIDENCE_CHECK: 0.15,
        CritiqueType.LOGIC_CONSISTENCY: 0.25,
        CritiqueType.SCOPE_VALIDATION: 0.20,
        CritiqueType.EXPLOIT_SIMULATION: 0.00,
        CritiqueType.CONTEXT_ANALYSIS: 0.15,
        CritiqueType.SEVERITY_CALIBRATION: 0.15,
        CritiqueType.SOURCE_VERIFICATION: 0.10,
    }

    # Demo/test directory patterns
    DEMO_PATTERNS = [
        r"attacks?/", r"exploits?/", r"demos?/", r"poc/",
        r"examples?/", r"samples?/", r"vulnerable/",
    ]

    TEST_PATTERNS = [
        r"tests?/", r"testing/", r"spec/", r"__tests__/",
        r"test_", r"_test\.py", r"fuzz/", r"benchmarks?/",
    ]

    def __init__(
        self,
        approval_threshold: float = 0.85,
        require_poc: bool = True,
        require_evidence: int = 2,
        critique_mode: str = "blackbox",
        project_root: Optional[Path] = None,
        use_knowledge_graph: bool = True,
    ):
        self.critique_mode = critique_mode
        self.project_root = Path(project_root) if project_root else None
        self.use_knowledge_graph = use_knowledge_graph

        # In source-code mode, override defaults for PoC/evidence requirements
        if critique_mode == "source_code":
            self.approval_threshold = approval_threshold
            self.require_poc = False
            self.require_evidence = 0
        else:
            self.approval_threshold = approval_threshold
            self.require_poc = require_poc
            self.require_evidence = require_evidence

        self._critique_log: list[dict] = []

        # Thread safety for stats (consolidated from CriticAgent)
        self._lock = threading.Lock()
        self._critique_count = 0
        self._code_critique_count = 0
        self._issues_found = 0

        # Knowledge graph integration (optional)
        self._graph_query = None
        if use_knowledge_graph and self.project_root:
            self._init_knowledge_graph()

    def _init_knowledge_graph(self) -> None:
        """Initialize knowledge graph query engine if available."""
        try:
            from agent_builder.knowledge import ProjectKnowledgeGraph, GraphQueryEngine

            graph = ProjectKnowledgeGraph(self.project_root)
            stats = graph.get_stats()

            # Only use graph if it has been built (has nodes)
            if stats.total_nodes > 0:
                self._graph_query = GraphQueryEngine(graph)
                logger.debug(
                    "Knowledge graph loaded: %d nodes, %d edges",
                    stats.total_nodes, stats.total_edges
                )
            else:
                logger.debug("Knowledge graph empty, skipping integration")

        except ImportError:
            logger.debug("Knowledge graph module not available")
        except Exception as e:
            logger.debug("Knowledge graph initialization failed: %s", e)

    async def critique(self, finding: Finding) -> ReflectionResult:
        """
        Perform full reflection on a finding.

        Returns ReflectionResult with approval status and groundedness score.
        """
        critiques = []
        rejection_reasons = []
        required_evidence = []

        is_source_mode = self.critique_mode == "source_code"
        weights = self.SOURCE_CODE_WEIGHTS if is_source_mode else self.CRITIQUE_WEIGHTS

        # Run common critique types
        critiques.append(await self._check_evidence(finding))
        critiques.append(await self._check_logic_consistency(finding))
        critiques.append(await self._check_scope(finding))
        critiques.append(await self._check_context(finding))
        critiques.append(await self._calibrate_severity(finding))

        if is_source_mode:
            # Source-code mode: skip exploit simulation entirely, no MISSING_POC
            # Run source verification instead (check file+line exist on disk)
            critiques.append(await self._check_source_exists(finding))
        else:
            # Black-box mode: require PoC
            if finding.poc_command:
                critiques.append(await self._simulate_exploit(finding))
            else:
                if self.require_poc:
                    rejection_reasons.append(RejectionReason.MISSING_POC)
                    required_evidence.append("Provide a PoC command (curl, script, or test case)")

        # Calculate weighted groundedness score
        total_weight = 0.0
        weighted_score = 0.0

        for critique in critiques:
            weight = weights.get(critique.critique_type, 0.1)
            if weight == 0.0:
                continue  # Skip zero-weight checks (e.g. exploit_simulation in source mode)
            weighted_score += critique.score * weight
            total_weight += weight

            if not critique.passed:
                # Map critique failures to rejection reasons
                reason = self._map_critique_to_rejection(critique)
                if reason and reason not in rejection_reasons:
                    rejection_reasons.append(reason)

                # Add suggestions as required evidence
                required_evidence.extend(critique.suggestions)

        groundedness_score = weighted_score / total_weight if total_weight > 0 else 0.0

        # Determine approval
        approved = (
            groundedness_score >= self.approval_threshold
            and len(rejection_reasons) == 0
        )

        # Generate reflection notes
        notes = self._generate_reflection_notes(
            finding, critiques, groundedness_score, approved
        )

        result = ReflectionResult(
            finding_id=finding.finding_id,
            approved=approved,
            groundedness_score=groundedness_score,
            critiques=critiques,
            rejection_reasons=rejection_reasons,
            required_evidence=list(set(required_evidence)),  # Dedupe
            reflection_notes=notes,
        )

        # Log the critique
        self._log_critique(finding, result)

        return result

    async def _check_evidence(self, finding: Finding) -> CritiqueResult:
        """Check if finding has sufficient evidence."""
        score = 0.0
        reasoning = []
        suggestions = []
        is_source_mode = self.critique_mode == "source_code"

        if is_source_mode:
            # Source-code mode: score based on concrete code evidence
            # The primary signal is whether a code_snippet was enriched from disk
            has_snippet = bool(finding.code_snippet)
            has_file_ref = bool(finding.affected_file and finding.affected_line)

            if has_snippet:
                # Code was actually read from disk — strong evidence
                score = 0.8
                reasoning.append(
                    f"Code snippet verified from {finding.affected_file}:{finding.affected_line}"
                )
            elif has_file_ref:
                # File+line referenced but no snippet (file may not exist)
                score = 0.3
                reasoning.append(
                    f"References {finding.affected_file}:{finding.affected_line} (no snippet)"
                )
                suggestions.append("Code snippet could not be read from disk")
            else:
                score = 0.0
                reasoning.append("No file or line reference")
                suggestions.append("Finding must reference a specific source file and line")

            return CritiqueResult(
                critique_type=CritiqueType.EVIDENCE_CHECK,
                passed=score >= 0.5,
                score=min(score, 1.0),
                reasoning="; ".join(reasoning) if reasoning else "Insufficient evidence",
                suggestions=suggestions,
            )

        # Black-box mode: original scoring (evidence count + code traces + PoC)
        # Check evidence count
        evidence_count = len(finding.evidence)
        if evidence_count >= self.require_evidence:
            score += 0.4
            reasoning.append(f"Has {evidence_count} evidence items (required: {self.require_evidence})")
        else:
            suggestions.append(f"Provide at least {self.require_evidence} evidence items (code traces, requests)")

        # Check for code trace evidence
        code_traces = [e for e in finding.evidence if e.evidence_type == "code_trace"]
        if code_traces:
            score += 0.3
            reasoning.append(f"Has {len(code_traces)} code trace(s)")
        else:
            suggestions.append("Include specific code traces showing the vulnerability")

        # Check for PoC
        if finding.poc_command:
            score += 0.3
            reasoning.append("Has PoC command")
        else:
            suggestions.append("Provide a reproducible PoC command")

        return CritiqueResult(
            critique_type=CritiqueType.EVIDENCE_CHECK,
            passed=score >= 0.7,
            score=min(score, 1.0),
            reasoning="; ".join(reasoning) if reasoning else "Insufficient evidence",
            suggestions=suggestions,
        )

    async def _check_logic_consistency(self, finding: Finding) -> CritiqueResult:
        """Check for logical consistency in the finding."""
        score = 1.0
        reasoning = []
        suggestions = []

        # Check title matches description
        title_words = set(finding.title.lower().split())
        desc_words = set(finding.description.lower().split())
        overlap = len(title_words & desc_words) / len(title_words) if title_words else 0

        if overlap < 0.3:
            score -= 0.2
            suggestions.append("Title and description seem inconsistent")
        else:
            reasoning.append("Title aligns with description")

        # Check severity matches impact
        severity_impact_map = {
            "P1": ["critical", "rce", "takeover", "drain", "complete"],
            "P2": ["high", "sensitive", "bypass", "escalat"],
            "P3": ["medium", "limited", "partial"],
            "P4": ["low", "minor", "information"],
            "P5": ["info", "best practice"],
        }

        expected_keywords = severity_impact_map.get(finding.severity, [])
        impact_lower = finding.impact.lower()
        has_keyword = any(kw in impact_lower for kw in expected_keywords)

        if not has_keyword and finding.severity in ["P1", "P2"]:
            score -= 0.3
            suggestions.append(f"Impact statement doesn't justify {finding.severity} severity")
        else:
            reasoning.append(f"Impact supports {finding.severity} severity")

        # Check for contradictions
        contradiction_pairs = [
            ("authenticated", "unauthenticated"),
            ("admin", "user"),
            ("read", "write"),
        ]

        for word1, word2 in contradiction_pairs:
            if word1 in finding.description.lower() and word2 in finding.description.lower():
                # Could be legitimate (e.g., "authenticated user can access unauthenticated endpoints")
                # Just flag for review
                reasoning.append(f"Contains both '{word1}' and '{word2}' - verify context")

        return CritiqueResult(
            critique_type=CritiqueType.LOGIC_CONSISTENCY,
            passed=score >= 0.7,
            score=max(score, 0.0),
            reasoning="; ".join(reasoning) if reasoning else "Logic check passed",
            suggestions=suggestions,
        )

    async def _check_scope(self, finding: Finding) -> CritiqueResult:
        """Validate the finding is in scope."""
        score = 1.0
        reasoning = []
        suggestions = []

        # Check file exists (basic validation)
        file_path = Path(finding.affected_file)

        # Check for common out-of-scope patterns
        out_of_scope_patterns = [
            r"node_modules/",
            r"vendor/",
            r"\.git/",
            r"__pycache__/",
            r"\.venv/",
            r"dist/",
            r"build/",
        ]

        for pattern in out_of_scope_patterns:
            if re.search(pattern, str(file_path)):
                score = 0.0
                reasoning.append(f"File is in excluded directory: {pattern}")
                suggestions.append("Third-party/generated code is typically out of scope")
                break

        if score > 0:
            reasoning.append("File path appears to be in-scope")

        return CritiqueResult(
            critique_type=CritiqueType.SCOPE_VALIDATION,
            passed=score >= 0.7,
            score=score,
            reasoning="; ".join(reasoning),
            suggestions=suggestions,
        )

    async def _check_context(self, finding: Finding) -> CritiqueResult:
        """Check if finding is in demo/test context (potential false positive).

        Also queries the knowledge graph for historical file context if available.
        """
        score = 1.0
        reasoning = []
        suggestions = []

        file_path = str(finding.affected_file).lower()

        # Check for demo directories
        for pattern in self.DEMO_PATTERNS:
            if re.search(pattern, file_path):
                score = 0.0
                reasoning.append(f"File is in demo/exploit directory (pattern: {pattern})")
                suggestions.append("Demo/example code is typically intentionally vulnerable - DO NOT SUBMIT")
                return CritiqueResult(
                    critique_type=CritiqueType.CONTEXT_ANALYSIS,
                    passed=False,
                    score=0.0,
                    reasoning="; ".join(reasoning),
                    suggestions=suggestions,
                )

        # Check for test directories
        for pattern in self.TEST_PATTERNS:
            if re.search(pattern, file_path):
                score = 0.3
                reasoning.append(f"File is in test directory (pattern: {pattern})")
                suggestions.append("Verify this is production code, not a test fixture")

        if score >= 1.0:
            reasoning.append("File appears to be production code")

        # Query knowledge graph for historical context
        graph_context = self._get_file_context_from_graph(finding.affected_file)
        if graph_context:
            # Adjust score based on historical findings
            if graph_context.get("is_hotspot"):
                score = min(score, 0.9)  # Slightly reduce score for hotspots (more scrutiny needed)
                reasoning.append(f"HOTSPOT: File has {graph_context.get('total_findings', 0)} historical findings")
            elif graph_context.get("is_safe_utility"):
                # Safe utility files with clean history can get a small boost
                score = min(score + 0.05, 1.0)
                reasoning.append("Clean utility file with no vulnerability history")

            if graph_context.get("historical_findings"):
                past_count = len(graph_context.get("historical_findings", []))
                reasoning.append(f"Historical context: {past_count} past findings in this file")

        return CritiqueResult(
            critique_type=CritiqueType.CONTEXT_ANALYSIS,
            passed=score >= 0.5,
            score=score,
            reasoning="; ".join(reasoning),
            suggestions=suggestions,
        )

    def _get_file_context_from_graph(self, file_path: str) -> Optional[dict]:
        """Query knowledge graph for file context.

        Returns dict with:
        - is_hotspot: bool
        - is_safe_utility: bool
        - total_findings: int
        - historical_findings: list
        - dependencies: list
        - dependents: list
        """
        if not self._graph_query or not file_path:
            return None

        try:
            context = self._graph_query.get_file_context(file_path)
            if not context.exists_in_graph:
                return None

            # Check if it's a safe utility
            is_safe, _ = self._graph_query.is_safe_utility_file(file_path)

            return {
                "is_hotspot": context.is_hotspot,
                "is_safe_utility": is_safe,
                "total_findings": context.total_findings,
                "historical_findings": context.historical_findings,
                "risk_score": context.risk_score,
                "dependencies": context.dependencies,
                "dependents": context.dependents,
            }

        except Exception as e:
            logger.debug("Knowledge graph query failed: %s", e)
            return None

    async def _calibrate_severity(self, finding: Finding) -> CritiqueResult:
        """Validate severity claim matches vulnerability type."""
        score = 1.0
        reasoning = []
        suggestions = []

        # Severity guidelines by vulnerability type
        severity_guidelines = {
            "rce": ["P1"],
            "sql_injection": ["P1", "P2"],
            "reentrancy": ["P1"],
            "privilege_escalation": ["P1", "P2"],
            "idor": ["P2", "P3"],
            "xss": ["P2", "P3", "P4"],
            "ssrf": ["P2", "P3"],
            "information_disclosure": ["P3", "P4"],
            "csrf": ["P3", "P4"],
            "open_redirect": ["P4"],
        }

        severity_value = getattr(finding, "severity_value", getattr(finding, "severity", ""))
        vuln_type = finding.vulnerability_type.lower().replace("-", "_").replace(" ", "_")
        expected_severities = severity_guidelines.get(vuln_type, ["P2", "P3", "P4"])

        if severity_value not in expected_severities:
            if severity_value in ["P1", "P2"] and expected_severities[0] not in ["P1", "P2"]:
                score = 0.5
                reasoning.append(f"Severity {severity_value} seems high for {finding.vulnerability_type}")
                suggestions.append(f"Expected severity for {finding.vulnerability_type}: {expected_severities}")
            else:
                reasoning.append(f"Severity {severity_value} is conservative for {finding.vulnerability_type}")
        else:
            reasoning.append(f"Severity {severity_value} is appropriate for {finding.vulnerability_type}")

        return CritiqueResult(
            critique_type=CritiqueType.SEVERITY_CALIBRATION,
            passed=score >= 0.7,
            score=score,
            reasoning="; ".join(reasoning),
            suggestions=suggestions,
        )

    async def _check_source_exists(self, finding: Finding) -> CritiqueResult:
        """Verify the affected file and line exist on disk (source-code mode only).

        Catches LLM hallucinations that reference non-existent files or lines.
        Score: 1.0 if file+line valid, 0.5 if file exists but line out of range,
        0.0 if file missing entirely.
        """
        score = 0.0
        reasoning = []
        suggestions = []

        file_path = finding.affected_file
        if not file_path:
            reasoning.append("No affected_file specified")
            return CritiqueResult(
                critique_type=CritiqueType.SOURCE_VERIFICATION,
                passed=False,
                score=0.0,
                reasoning="; ".join(reasoning),
                suggestions=["Finding must reference a source file"],
            )

        # Resolve relative to project_root if available
        if self.project_root:
            resolved = self.project_root / file_path
        else:
            resolved = Path(file_path)

        if not resolved.exists():
            reasoning.append(f"File not found: {file_path}")
            suggestions.append("Verify file path — may be hallucinated")
            return CritiqueResult(
                critique_type=CritiqueType.SOURCE_VERIFICATION,
                passed=False,
                score=0.0,
                reasoning="; ".join(reasoning),
                suggestions=suggestions,
            )

        # File exists — score at least 0.5
        score = 0.5
        reasoning.append(f"File exists: {file_path}")

        # Check line number is in range
        line_num = finding.affected_line
        if line_num and line_num > 0:
            try:
                lines = resolved.read_text(errors="replace").splitlines()
                if line_num <= len(lines):
                    score = 1.0
                    reasoning.append(f"Line {line_num} is within file ({len(lines)} lines)")
                else:
                    reasoning.append(f"Line {line_num} out of range (file has {len(lines)} lines)")
                    suggestions.append("Line number may be inaccurate")
            except OSError as e:
                reasoning.append(f"Could not read file: {e}")
        else:
            reasoning.append("No line number specified")

        return CritiqueResult(
            critique_type=CritiqueType.SOURCE_VERIFICATION,
            passed=score >= 0.5,
            score=score,
            reasoning="; ".join(reasoning),
            suggestions=suggestions,
        )

    async def _simulate_exploit(self, finding: Finding) -> CritiqueResult:
        """Attempt to validate the exploit (sandboxed simulation)."""
        score = 0.5  # Base score for having a PoC
        reasoning = []
        suggestions = []

        # Check PoC format
        poc = finding.poc_command

        if poc.startswith("curl "):
            score += 0.3
            reasoning.append("PoC is a curl command (reproducible)")
        elif poc.startswith("python "):
            score += 0.2
            reasoning.append("PoC is a Python script")
        elif "import " in poc or "def " in poc:
            score += 0.2
            reasoning.append("PoC appears to be code")
        else:
            suggestions.append("Provide PoC as curl command or executable script")

        # Check for dangerous patterns in PoC (safety check)
        dangerous_patterns = [
            r"rm\s+-rf",
            r"dd\s+if=",
            r"mkfs\.",
            r">\s*/dev/",
            r"chmod\s+777",
        ]

        for pattern in dangerous_patterns:
            if re.search(pattern, poc):
                score = 0.0
                reasoning.append(f"PoC contains dangerous pattern: {pattern}")
                suggestions.append("PoC should be non-destructive")
                break

        if score > 0.5:
            reasoning.append("PoC appears safe and reproducible")

        return CritiqueResult(
            critique_type=CritiqueType.EXPLOIT_SIMULATION,
            passed=score >= 0.6,
            score=min(score, 1.0),
            reasoning="; ".join(reasoning),
            suggestions=suggestions,
        )

    def _map_critique_to_rejection(self, critique: CritiqueResult) -> Optional[RejectionReason]:
        """Map a failed critique to a rejection reason."""
        mapping = {
            CritiqueType.EVIDENCE_CHECK: RejectionReason.INSUFFICIENT_EVIDENCE,
            CritiqueType.LOGIC_CONSISTENCY: RejectionReason.CONTRADICTORY_LOGIC,
            CritiqueType.SCOPE_VALIDATION: RejectionReason.OUT_OF_SCOPE,
            CritiqueType.EXPLOIT_SIMULATION: RejectionReason.UNREPRODUCIBLE,
            CritiqueType.CONTEXT_ANALYSIS: RejectionReason.DEMO_CODE,
            CritiqueType.SEVERITY_CALIBRATION: RejectionReason.SEVERITY_MISMATCH,
        }
        return mapping.get(critique.critique_type)

    def _generate_reflection_notes(
        self,
        finding: Finding,
        critiques: list[CritiqueResult],
        score: float,
        approved: bool,
    ) -> str:
        """Generate human-readable reflection notes."""
        status = "APPROVED" if approved else "NEEDS REVISION"
        passed_count = sum(1 for c in critiques if c.passed)

        notes = f"""
MIRROR AGENT REFLECTION
=======================
Finding: {finding.title}
Status: {status}
Groundedness Score: {score:.2f} / 1.00
Threshold: {self.approval_threshold}

Critique Summary: {passed_count}/{len(critiques)} checks passed
"""

        for critique in critiques:
            icon = "✓" if critique.passed else "✗"
            notes += f"\n  {icon} {critique.critique_type.value}: {critique.score:.2f}"
            notes += f"\n    {critique.reasoning}"

        if not approved:
            notes += "\n\nRequired Actions:"
            for critique in critiques:
                if critique.suggestions:
                    for suggestion in critique.suggestions:
                        notes += f"\n  - {suggestion}"

        return notes.strip()

    def _log_critique(self, finding: Finding, result: ReflectionResult) -> None:
        """Log critique for audit trail."""
        self._critique_log.append({
            "timestamp": result.timestamp,
            "finding": finding.to_dict(),
            "result": result.to_dict(),
        })

    def get_critique_log(self, limit: int = 50) -> list[dict]:
        """Get recent critique log entries."""
        return self._critique_log[-limit:]

    def get_context_for_finding(self, finding: Finding) -> str:
        """
        Get formatted context string for a finding (for LLM injection).

        This method queries the knowledge graph and returns a formatted
        string that can be injected into an LLM prompt to provide
        historical context about the file.

        Args:
            finding: The finding to get context for

        Returns:
            Formatted context string, or empty string if no context available
        """
        if not self._graph_query:
            return ""

        file_path = finding.affected_file or finding.file
        if not file_path:
            return ""

        try:
            return self._graph_query.get_context_for_finding(finding.to_dict())
        except Exception as e:
            logger.debug("Failed to get context for finding: %s", e)
            return ""

    def has_knowledge_graph(self) -> bool:
        """Check if knowledge graph is available and initialized."""
        return self._graph_query is not None

    # -------------------------------------------------------------------------
    # Code Critique (consolidated from CriticAgent)
    # -------------------------------------------------------------------------

    async def critique_code(self, code: str) -> CodeCritiqueResult:
        """
        Critique code for security issues (consolidated from CriticAgent).

        This method uses pattern-based detection with ReDoS protection.

        Args:
            code: The code string to analyze

        Returns:
            CodeCritiqueResult with issues and suggestions
        """
        # Input size validation (prevent memory exhaustion)
        if len(code) > MAX_INPUT_SIZE:
            return CodeCritiqueResult(
                passed=False,
                issues=[f"[CRITICAL] Code exceeds maximum size ({len(code):,} > {MAX_INPUT_SIZE:,} bytes)"],
                suggestions=["Reduce code size or split into smaller files"],
                severity="critical",
                confidence=1.0,
            )

        if not code:
            return CodeCritiqueResult(
                passed=False,
                issues=["[CRITICAL] No code provided"],
                suggestions=["Provide code to critique"],
                severity="critical",
                confidence=1.0,
            )

        issues = []
        suggestions = []
        max_severity = "low"

        # Check each pattern using safe regex (ReDoS protected)
        for issue_id, pattern_info in CODE_ISSUES.items():
            match = safe_regex_search(
                pattern_info["pattern"], code, re.IGNORECASE | re.MULTILINE
            )
            if match:
                severity = pattern_info["severity"].upper()
                issues.append(f"[{severity}] {pattern_info['message']}")
                suggestions.append(pattern_info["suggestion"])

                if severity in ["CRITICAL", "HIGH"] and max_severity not in ["critical"]:
                    max_severity = pattern_info["severity"]

        # Check for common code smells
        if len(code) > 500 and code.count("def ") <= 1:
            issues.append("[LOW] Long function - consider breaking into smaller functions")

        if code.count("if ") > 10:
            issues.append("[LOW] High cyclomatic complexity - many conditionals")

        # Update stats atomically
        with self._lock:
            self._code_critique_count += 1
            self._issues_found += len(issues)

        passed = not any("[CRITICAL]" in i or "[HIGH]" in i for i in issues)

        return CodeCritiqueResult(
            passed=passed,
            issues=issues,
            suggestions=suggestions,
            severity=max_severity,
            confidence=0.6 if issues else 0.8,  # Lower confidence for pattern-based detection
        )

    def get_stats(self) -> dict:
        """
        Get MirrorAgent statistics (thread-safe).

        Returns combined stats for finding critique and code critique.
        """
        # Thread-safe stats access
        with self._lock:
            code_critique_count = self._code_critique_count
            issues_found = self._issues_found

        total = len(self._critique_log)
        approved = sum(1 for c in self._critique_log if c["result"]["approved"])

        return {
            # Finding critique stats
            "total_finding_critiques": total,
            "approved": approved,
            "rejected": total - approved,
            "approval_rate": approved / total if total > 0 else 0.0,
            "avg_groundedness": (
                sum(c["result"]["groundedness_score"] for c in self._critique_log) / total
                if total > 0 else 0.0
            ),
            # Code critique stats (consolidated from CriticAgent)
            "code_critiques": code_critique_count,
            "total_issues_found": issues_found,
        }


# =============================================================================
# CLI for testing
# =============================================================================

async def test_mirror_agent():
    """Test the MirrorAgent with sample findings."""
    print("MirrorAgent - Adversarial Reflection Test")
    print("=" * 50)

    mirror = MirrorAgent()

    # Test finding 1: Good finding with evidence
    finding1 = Finding(
        finding_id="SF-001",
        title="IDOR in /api/v1/users/{id}/profile",
        severity="P2",
        vulnerability_type="idor",
        affected_file="src/api/users.py",
        affected_line=142,
        description="The user profile endpoint does not validate ownership before returning data.",
        impact="An attacker can view any user's private profile by manipulating the user ID.",
        evidence=[
            Evidence(
                evidence_type="code_trace",
                content="def get_profile(user_id):\n    return User.query.get(user_id)  # No ownership check",
                source_file="src/api/users.py",
                line_number=142,
                confidence=0.9,
            ),
            Evidence(
                evidence_type="request_response",
                content="GET /api/v1/users/999/profile -> 200 OK with other user's data",
                confidence=0.95,
            ),
        ],
        poc_command="curl -H 'Authorization: Bearer $TOKEN' https://target.com/api/v1/users/999/profile",
    )

    result1 = await mirror.critique(finding1)
    print(f"\nFinding 1: {finding1.title}")
    print(f"Approved: {result1.approved}")
    print(f"Score: {result1.groundedness_score:.2f}")
    print(result1.reflection_notes)

    # Test finding 2: Demo code (should be rejected)
    finding2 = Finding(
        finding_id="SF-002",
        title="SQL Injection in execute_query",
        severity="P1",
        vulnerability_type="sql_injection",
        affected_file="attacks/vulnerable_lib.py",  # Demo directory!
        affected_line=15,
        description="The execute_query function uses string concatenation for SQL.",
        impact="Complete database compromise.",
        evidence=[
            Evidence(
                evidence_type="code_trace",
                content="query = f'SELECT * FROM users WHERE id = {user_input}'",
                source_file="attacks/vulnerable_lib.py",
                line_number=15,
                confidence=0.99,
            ),
        ],
        poc_command="python attacks/exploit.py",
    )

    result2 = await mirror.critique(finding2)
    print(f"\n\nFinding 2: {finding2.title}")
    print(f"Approved: {result2.approved}")
    print(f"Score: {result2.groundedness_score:.2f}")
    print(f"Rejection Reasons: {[r.value for r in result2.rejection_reasons]}")

    # Test 3: Code critique (consolidated from CriticAgent)
    print("\n\n" + "=" * 50)
    print("Code Critique Tests (from CriticAgent)")
    print("=" * 50)

    # Test 3a: Good code
    print("\nTest 3a: Good code")
    good_code = '''
def login(username: str, password: str) -> bool:
    """Authenticate user with secure password check."""
    if not username or not password:
        raise ValueError("Username and password required")
    hashed = hash_password(password)
    return db.verify_user(username, hashed)
'''
    result3a = await mirror.critique_code(good_code)
    print(f"  Passed: {result3a.passed}")
    print(f"  Issues: {result3a.issues}")

    # Test 3b: Bad code with SQL injection
    print("\nTest 3b: Bad code (SQL injection)")
    bad_code = '''
def login(username, password):
    query = f"SELECT * FROM users WHERE username='{username}'"
    return db.execute(query)
'''
    result3b = await mirror.critique_code(bad_code)
    print(f"  Passed: {result3b.passed}")
    print(f"  Issues: {result3b.issues}")
    print(f"  Suggestions: {result3b.suggestions}")

    # Test 3c: Code with eval
    print("\nTest 3c: Code with eval()")
    eval_code = '''
def process_input(user_data):
    result = eval(user_data)
    return result
'''
    result3c = await mirror.critique_code(eval_code)
    print(f"  Passed: {result3c.passed}")
    print(f"  Issues: {result3c.issues}")

    # Stats
    print("\n\nMirror Agent Stats (including code critiques):")
    print(mirror.get_stats())


if __name__ == "__main__":
    import asyncio
    asyncio.run(test_mirror_agent())
