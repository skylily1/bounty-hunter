"""
Security Proposals - Formal proposals for addressing coverage gaps.

A SecurityProposal represents a formal recommendation to implement new
detection capabilities. It includes:
- Business case (why this matters)
- Technical scope (what patterns to add)
- Effort estimation (based on knowledge graph analysis)
- Risk assessment

Proposals flow through the governance system before execution.
"""

from __future__ import annotations

import json
import logging
import uuid
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from pathlib import Path
from typing import Any, Optional

from bounty_hunter.strategy.types import (
    CoverageGap,
    PatternProposal,
    ThreatSeverity,
    VulnerabilityCategory,
)

logger = logging.getLogger(__name__)


class ProposalStatus(str, Enum):
    """Status of a security proposal."""

    DRAFT = "draft"  # Initial creation
    PENDING_REVIEW = "pending_review"  # Awaiting human approval
    APPROVED = "approved"  # Approved for implementation
    REJECTED = "rejected"  # Rejected by reviewer
    IN_PROGRESS = "in_progress"  # Currently being implemented
    COMPLETED = "completed"  # Implementation finished
    FAILED = "failed"  # Implementation failed


class ProposalPriority(str, Enum):
    """Priority level for proposals."""

    CRITICAL = "critical"  # Immediate action required
    HIGH = "high"  # Urgent, within 24h
    MEDIUM = "medium"  # Normal priority
    LOW = "low"  # Can wait


@dataclass
class EffortEstimate:
    """Estimated effort for implementing a proposal."""

    patterns_to_add: int = 0
    patterns_to_modify: int = 0
    test_cases_needed: int = 0
    estimated_hours: float = 0.0
    complexity: str = "medium"  # low, medium, high
    confidence: float = 0.5  # 0.0-1.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "patterns_to_add": self.patterns_to_add,
            "patterns_to_modify": self.patterns_to_modify,
            "test_cases_needed": self.test_cases_needed,
            "estimated_hours": self.estimated_hours,
            "complexity": self.complexity,
            "confidence": self.confidence,
        }


@dataclass
class RiskAssessment:
    """Risk assessment for implementing a proposal."""

    false_positive_risk: str = "medium"  # low, medium, high
    breaking_change_risk: str = "low"
    coverage_impact: str = "positive"  # positive, neutral, negative
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "false_positive_risk": self.false_positive_risk,
            "breaking_change_risk": self.breaking_change_risk,
            "coverage_impact": self.coverage_impact,
            "notes": self.notes,
        }


@dataclass
class SecurityProposal:
    """
    A formal proposal to address security coverage gaps.

    This is the bridge between intelligence gathering and execution.
    Proposals must be approved before the MetaOrchestrator can act on them.
    """

    id: str
    title: str
    status: ProposalStatus = ProposalStatus.DRAFT
    priority: ProposalPriority = ProposalPriority.MEDIUM

    # Business case
    executive_summary: str = ""
    business_justification: str = ""
    threat_context: str = ""  # What threats are we addressing?

    # Technical scope
    target_gaps: list[str] = field(default_factory=list)  # Gap IDs
    pattern_proposals: list[str] = field(default_factory=list)  # Proposal IDs
    affected_languages: list[str] = field(default_factory=list)
    affected_categories: list[str] = field(default_factory=list)

    # Estimation
    effort_estimate: Optional[EffortEstimate] = None
    risk_assessment: Optional[RiskAssessment] = None

    # Orchestrator instruction
    orchestrator_prompt: str = ""  # The prompt to send to MetaOrchestrator

    # Governance
    requires_approval: bool = True
    approved_by: Optional[str] = None
    approved_at: Optional[datetime] = None
    rejection_reason: str = ""

    # Metadata
    created_at: datetime = field(default_factory=datetime.now)
    updated_at: datetime = field(default_factory=datetime.now)
    created_by: str = "security_intel_agent"

    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary for storage/serialization."""
        return {
            "id": self.id,
            "title": self.title,
            "status": self.status.value,
            "priority": self.priority.value,
            "executive_summary": self.executive_summary,
            "business_justification": self.business_justification,
            "threat_context": self.threat_context,
            "target_gaps": self.target_gaps,
            "pattern_proposals": self.pattern_proposals,
            "affected_languages": self.affected_languages,
            "affected_categories": self.affected_categories,
            "effort_estimate": self.effort_estimate.to_dict() if self.effort_estimate else None,
            "risk_assessment": self.risk_assessment.to_dict() if self.risk_assessment else None,
            "orchestrator_prompt": self.orchestrator_prompt,
            "requires_approval": self.requires_approval,
            "approved_by": self.approved_by,
            "approved_at": self.approved_at.isoformat() if self.approved_at else None,
            "rejection_reason": self.rejection_reason,
            "created_at": self.created_at.isoformat(),
            "updated_at": self.updated_at.isoformat(),
            "created_by": self.created_by,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> SecurityProposal:
        """Create from dictionary."""
        effort = None
        if data.get("effort_estimate"):
            effort = EffortEstimate(**data["effort_estimate"])

        risk = None
        if data.get("risk_assessment"):
            risk = RiskAssessment(**data["risk_assessment"])

        return cls(
            id=data["id"],
            title=data["title"],
            status=ProposalStatus(data["status"]),
            priority=ProposalPriority(data["priority"]),
            executive_summary=data.get("executive_summary", ""),
            business_justification=data.get("business_justification", ""),
            threat_context=data.get("threat_context", ""),
            target_gaps=data.get("target_gaps", []),
            pattern_proposals=data.get("pattern_proposals", []),
            affected_languages=data.get("affected_languages", []),
            affected_categories=data.get("affected_categories", []),
            effort_estimate=effort,
            risk_assessment=risk,
            orchestrator_prompt=data.get("orchestrator_prompt", ""),
            requires_approval=data.get("requires_approval", True),
            approved_by=data.get("approved_by"),
            approved_at=datetime.fromisoformat(data["approved_at"]) if data.get("approved_at") else None,
            rejection_reason=data.get("rejection_reason", ""),
            created_at=datetime.fromisoformat(data["created_at"]) if data.get("created_at") else datetime.now(),
            updated_at=datetime.fromisoformat(data["updated_at"]) if data.get("updated_at") else datetime.now(),
            created_by=data.get("created_by", "unknown"),
        )


class ProposalStore:
    """
    Persistent storage for security proposals.

    Uses JSON files in .agent-builder/proposals/ for simplicity and
    human-readability.
    """

    def __init__(self, data_dir: Optional[Path] = None):
        """Initialize proposal store."""
        self.data_dir = data_dir or Path(".agent-builder/proposals")
        self.data_dir.mkdir(parents=True, exist_ok=True)

    def save(self, proposal: SecurityProposal) -> None:
        """Save a proposal to disk."""
        proposal.updated_at = datetime.now()
        file_path = self.data_dir / f"{proposal.id}.json"
        file_path.write_text(json.dumps(proposal.to_dict(), indent=2))
        logger.info(f"Saved proposal {proposal.id}")

    def load(self, proposal_id: str) -> Optional[SecurityProposal]:
        """Load a proposal by ID."""
        file_path = self.data_dir / f"{proposal_id}.json"
        if not file_path.exists():
            return None
        try:
            data = json.loads(file_path.read_text())
            return SecurityProposal.from_dict(data)
        except (json.JSONDecodeError, KeyError) as e:
            logger.error(f"Failed to load proposal {proposal_id}: {e}")
            return None

    def list_all(self, status: Optional[ProposalStatus] = None) -> list[SecurityProposal]:
        """List all proposals, optionally filtered by status."""
        proposals = []
        for file_path in self.data_dir.glob("*.json"):
            try:
                data = json.loads(file_path.read_text())
                proposal = SecurityProposal.from_dict(data)
                if status is None or proposal.status == status:
                    proposals.append(proposal)
            except (json.JSONDecodeError, KeyError):
                continue

        # Sort by priority and created date
        priority_order = {
            ProposalPriority.CRITICAL: 0,
            ProposalPriority.HIGH: 1,
            ProposalPriority.MEDIUM: 2,
            ProposalPriority.LOW: 3,
        }
        proposals.sort(key=lambda p: (priority_order.get(p.priority, 99), p.created_at))

        return proposals

    def delete(self, proposal_id: str) -> bool:
        """Delete a proposal."""
        file_path = self.data_dir / f"{proposal_id}.json"
        if file_path.exists():
            file_path.unlink()
            logger.info(f"Deleted proposal {proposal_id}")
            return True
        return False

    def get_pending(self) -> list[SecurityProposal]:
        """Get all proposals pending review."""
        return self.list_all(status=ProposalStatus.PENDING_REVIEW)

    def get_approved(self) -> list[SecurityProposal]:
        """Get all approved proposals ready for implementation."""
        return self.list_all(status=ProposalStatus.APPROVED)


class ProposalGenerator:
    """
    Generates security proposals from coverage gaps.

    Uses LLM to synthesize gaps and pattern proposals into formal
    business proposals with effort estimates.
    """

    def __init__(self, use_llm: bool = True):
        """Initialize proposal generator."""
        self.use_llm = use_llm

    async def generate_proposal(
        self,
        gaps: list[CoverageGap],
        pattern_proposals: list[PatternProposal],
    ) -> SecurityProposal:
        """
        Generate a security proposal from gaps and pattern proposals.

        Args:
            gaps: Coverage gaps to address
            pattern_proposals: Pattern proposals to implement

        Returns:
            SecurityProposal object
        """
        proposal_id = f"SEC-{uuid.uuid4().hex[:8].upper()}"

        # Collect metadata
        languages = set()
        categories = set()
        for gap in gaps:
            languages.update(gap.languages)
            categories.add(gap.category.value)

        # Determine priority based on gap severity
        max_severity = ThreatSeverity.LOW
        has_exploit = False
        for gap in gaps:
            if gap.severity == ThreatSeverity.CRITICAL:
                max_severity = ThreatSeverity.CRITICAL
            elif gap.severity == ThreatSeverity.HIGH and max_severity != ThreatSeverity.CRITICAL:
                max_severity = ThreatSeverity.HIGH
            if gap.exploit_in_wild:
                has_exploit = True

        priority = ProposalPriority.MEDIUM
        if max_severity == ThreatSeverity.CRITICAL or has_exploit:
            priority = ProposalPriority.CRITICAL
        elif max_severity == ThreatSeverity.HIGH:
            priority = ProposalPriority.HIGH

        # Generate content
        if self.use_llm:
            content = await self._generate_llm_content(gaps, pattern_proposals)
        else:
            content = self._generate_template_content(gaps, pattern_proposals)

        # Estimate effort
        effort = self._estimate_effort(gaps, pattern_proposals)

        # Assess risk
        risk = self._assess_risk(gaps, pattern_proposals)

        # Generate orchestrator prompt
        orchestrator_prompt = self._generate_orchestrator_prompt(
            gaps, pattern_proposals, list(languages), list(categories)
        )

        return SecurityProposal(
            id=proposal_id,
            title=content["title"],
            status=ProposalStatus.DRAFT,
            priority=priority,
            executive_summary=content["executive_summary"],
            business_justification=content["business_justification"],
            threat_context=content["threat_context"],
            target_gaps=[g.id for g in gaps],
            pattern_proposals=[p.id for p in pattern_proposals],
            affected_languages=list(languages),
            affected_categories=list(categories),
            effort_estimate=effort,
            risk_assessment=risk,
            orchestrator_prompt=orchestrator_prompt,
            requires_approval=True,
        )

    async def _generate_llm_content(
        self,
        gaps: list[CoverageGap],
        proposals: list[PatternProposal],
    ) -> dict[str, str]:
        """Generate proposal content using LLM."""
        gap_summaries = "\n".join([
            f"- {g.title}: {g.description[:100]}"
            for g in gaps[:5]
        ])

        proposal_summaries = "\n".join([
            f"- {p.title} ({p.language}): {p.description[:100]}"
            for p in proposals[:5]
        ])

        prompt = f"""Generate a security proposal for addressing the following coverage gaps.

Coverage Gaps:
{gap_summaries}

Proposed Patterns:
{proposal_summaries}

Generate:
1. A concise title (max 80 chars)
2. Executive summary (2-3 sentences for leadership)
3. Business justification (why this matters for security posture)
4. Threat context (what real-world threats does this address)

Return as JSON with keys: title, executive_summary, business_justification, threat_context"""

        try:
            from bounty_hunter.infra.claude_cli import call_claude_cli
            import re

            response = await call_claude_cli(prompt=prompt, timeout=60)

            json_match = re.search(r'\{[\s\S]*\}', response)
            if json_match:
                return json.loads(json_match.group())

        except Exception as e:
            logger.warning(f"LLM content generation failed: {e}")

        return self._generate_template_content(gaps, proposals)

    def _generate_template_content(
        self,
        gaps: list[CoverageGap],
        proposals: list[PatternProposal],
    ) -> dict[str, str]:
        """Generate proposal content using templates."""
        categories = set(g.category.value for g in gaps)
        languages = set()
        for g in gaps:
            languages.update(g.languages)

        title = f"Security Coverage Enhancement: {', '.join(sorted(categories)[:3])}"
        if len(title) > 80:
            title = title[:77] + "..."

        return {
            "title": title,
            "executive_summary": (
                f"Identified {len(gaps)} coverage gaps affecting {', '.join(sorted(languages)[:3])} "
                f"codebases. Proposing {len(proposals)} new detection patterns to address "
                f"emerging threats in {', '.join(sorted(categories)[:3])} categories."
            ),
            "business_justification": (
                f"Current pattern coverage is insufficient for recent vulnerability trends. "
                f"Adding these patterns will improve detection capability and reduce "
                f"exposure to known attack vectors."
            ),
            "threat_context": (
                f"Recent security intelligence indicates increased activity in "
                f"{', '.join(sorted(categories)[:3])} vulnerability categories. "
                f"Multiple CVEs and advisories have been published affecting "
                f"{', '.join(sorted(languages)[:3])} ecosystems."
            ),
        }

    def _estimate_effort(
        self,
        gaps: list[CoverageGap],
        proposals: list[PatternProposal],
    ) -> EffortEstimate:
        """Estimate implementation effort."""
        patterns_to_add = len(proposals)
        test_cases = patterns_to_add * 4  # ~4 test cases per pattern

        # Rough hours estimate
        hours_per_pattern = 2.0
        estimated_hours = patterns_to_add * hours_per_pattern

        complexity = "low"
        if patterns_to_add > 10:
            complexity = "high"
        elif patterns_to_add > 5:
            complexity = "medium"

        return EffortEstimate(
            patterns_to_add=patterns_to_add,
            patterns_to_modify=0,
            test_cases_needed=test_cases,
            estimated_hours=estimated_hours,
            complexity=complexity,
            confidence=0.6,
        )

    def _assess_risk(
        self,
        gaps: list[CoverageGap],
        proposals: list[PatternProposal],
    ) -> RiskAssessment:
        """Assess implementation risks."""
        notes = []

        # Check for low-confidence patterns
        low_confidence = [p for p in proposals if p.confidence < 0.5]
        if low_confidence:
            notes.append(f"{len(low_confidence)} patterns have low confidence scores")

        # Check for regex complexity
        complex_patterns = [p for p in proposals if len(p.pattern_regex) > 100]
        if complex_patterns:
            notes.append(f"{len(complex_patterns)} patterns have complex regex")

        fp_risk = "low"
        if low_confidence:
            fp_risk = "medium"
        if len(low_confidence) > len(proposals) / 2:
            fp_risk = "high"

        return RiskAssessment(
            false_positive_risk=fp_risk,
            breaking_change_risk="low",  # New patterns don't break existing
            coverage_impact="positive",
            notes=notes,
        )

    def _generate_orchestrator_prompt(
        self,
        gaps: list[CoverageGap],
        proposals: list[PatternProposal],
        languages: list[str],
        categories: list[str],
    ) -> str:
        """Generate the prompt for MetaOrchestrator."""
        return f"""Implement the following security pattern enhancements:

OBJECTIVE:
Add {len(proposals)} new vulnerability detection patterns to improve coverage
for {', '.join(categories[:3])} vulnerabilities in {', '.join(languages[:3])}.

PATTERNS TO ADD:
{chr(10).join([f"- {p.title}: {p.description[:80]}" for p in proposals[:10]])}

REQUIREMENTS:
1. Add patterns to the appropriate pattern files
2. Include test cases (true positives and false positives)
3. Update pattern tracker with new patterns
4. Run validation to ensure patterns work correctly

CONSTRAINTS:
- Maintain existing pattern structure and naming conventions
- Ensure patterns have adequate documentation
- Minimize false positive rate

This is an automated security enhancement from the Security Intelligence Layer."""
