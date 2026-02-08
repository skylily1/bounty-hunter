"""
Strategic Orchestrator - Top-level autonomous security intelligence loop.

The StrategicOrchestrator is the "CEO" of the security intelligence system.
It runs the complete cycle autonomously:
1. Scan security feeds for emerging threats
2. Identify coverage gaps
3. Generate pattern proposals
4. Create formal security proposal
5. Submit to governance for approval (BLOCKING)
6. On approval, execute via MetaOrchestrator
7. Track results and learn

All decisions are governed by the existing attestation framework.
Human approval is required before any code changes.
"""

from __future__ import annotations

import asyncio
import logging
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Optional

from bounty_hunter.infra.event_bus import (
    Event,
    EventBus,
    EventType,
    get_event_bus,
)
from bounty_hunter.strategy.proposals import (
    SecurityProposal,
    ProposalStatus,
    ProposalStore,
)
from bounty_hunter.strategy.security_intel_agent import SecurityIntelAgent

logger = logging.getLogger(__name__)


class CyclePhase:
    """Phases of the strategic cycle."""

    IDLE = "idle"
    SCANNING = "scanning"
    ANALYZING = "analyzing"
    PROPOSING = "proposing"
    AWAITING_APPROVAL = "awaiting_approval"
    EXECUTING = "executing"
    COMPLETED = "completed"
    FAILED = "failed"


@dataclass
class CycleResult:
    """Result of a strategic intelligence cycle."""

    cycle_id: str
    phase: str = CyclePhase.IDLE
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None

    # Scan results
    signals_ingested: int = 0
    clusters_found: int = 0
    reports_generated: int = 0

    # Gap analysis
    gaps_found: int = 0
    critical_gaps: int = 0
    high_gaps: int = 0

    # Proposal
    proposal_id: Optional[str] = None
    proposal_status: Optional[str] = None

    # Execution
    execution_success: bool = False
    files_generated: int = 0
    patterns_added: int = 0

    # Governance
    attestation_id: Optional[str] = None
    approved_by: Optional[str] = None
    approval_timestamp: Optional[datetime] = None

    # Status
    success: bool = False
    errors: list[str] = field(default_factory=list)
    events: list[dict] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "cycle_id": self.cycle_id,
            "phase": self.phase,
            "started_at": self.started_at.isoformat() if self.started_at else None,
            "completed_at": self.completed_at.isoformat() if self.completed_at else None,
            "signals_ingested": self.signals_ingested,
            "clusters_found": self.clusters_found,
            "gaps_found": self.gaps_found,
            "critical_gaps": self.critical_gaps,
            "proposal_id": self.proposal_id,
            "proposal_status": self.proposal_status,
            "execution_success": self.execution_success,
            "attestation_id": self.attestation_id,
            "approved_by": self.approved_by,
            "success": self.success,
            "errors": self.errors,
        }


@dataclass
class CycleConfig:
    """Configuration for a strategic cycle."""

    # Scan settings
    scan_days: int = 7
    signals_per_source: int = 50

    # API keys
    nvd_api_key: Optional[str] = None
    github_token: Optional[str] = None

    # Proposal settings
    max_proposals: int = 5
    auto_approve: bool = False  # CRITICAL: Default False for governance

    # Execution settings
    skip_security_scan: bool = False
    skip_deploy: bool = True

    # Timing
    approval_timeout_hours: int = 24
    poll_interval_seconds: int = 30


class StrategicOrchestrator:
    """
    Top-level orchestrator for autonomous security intelligence.

    This is the "brain" that coordinates the entire security intelligence
    pipeline, from threat detection to pattern implementation.

    CRITICAL: All proposals require human approval before execution.
    The orchestrator submits proposals to governance and waits for approval.
    """

    def __init__(
        self,
        project_root: Optional[Path] = None,
        event_bus: Optional[EventBus] = None,
        data_dir: Optional[Path] = None,
    ):
        """
        Initialize the strategic orchestrator.

        Args:
            project_root: Project root directory
            event_bus: EventBus for publishing events
            data_dir: Directory for data storage
        """
        self.project_root = Path(project_root) if project_root else Path.cwd()
        self.bus = event_bus or get_event_bus()
        self.data_dir = data_dir or Path(".agent-builder/strategy")
        self.data_dir.mkdir(parents=True, exist_ok=True)

        self._current_cycle: Optional[CycleResult] = None
        self._approval_received = asyncio.Event()

        # Subscribe to governance events
        self._setup_subscriptions()

        logger.info(f"StrategicOrchestrator initialized for {self.project_root}")

    def _setup_subscriptions(self) -> None:
        """Subscribe to relevant events."""
        # Listen for approval events
        self.bus.subscribe(EventType.APPROVAL_GRANTED, self._on_approval_received)
        self.bus.subscribe(EventType.WORKFLOW_COMPLETED, self._on_workflow_completed)
        self.bus.subscribe(EventType.WORKFLOW_FAILED, self._on_workflow_failed)

    async def run_strategic_cycle(
        self,
        config: Optional[CycleConfig] = None,
    ) -> CycleResult:
        """
        Run a complete strategic intelligence cycle.

        This is the main entry point. It:
        1. Scans security feeds for threats
        2. Identifies coverage gaps
        3. Generates proposals
        4. Creates formal security proposal
        5. Submits to governance (BLOCKS until approved)
        6. Executes approved proposal
        7. Returns results

        Args:
            config: Cycle configuration

        Returns:
            CycleResult with complete status
        """
        config = config or CycleConfig()
        cycle_id = f"cycle-{uuid.uuid4().hex[:8]}"

        self._current_cycle = CycleResult(
            cycle_id=cycle_id,
            phase=CyclePhase.IDLE,
            started_at=datetime.now(),
        )
        self._approval_received.clear()

        logger.info(f"[strategic] Starting cycle {cycle_id}")

        try:
            # Phase 1: Scan security feeds
            await self._phase_scan(config)

            # Phase 2: Analyze gaps
            await self._phase_analyze(config)

            # Check if we have actionable gaps
            if self._current_cycle.gaps_found == 0:
                logger.info("[strategic] No gaps found, cycle complete")
                self._current_cycle.phase = CyclePhase.COMPLETED
                self._current_cycle.success = True
                self._current_cycle.completed_at = datetime.now()
                return self._current_cycle

            # Phase 3: Generate proposal
            proposal = await self._phase_propose(config)

            if not proposal:
                logger.warning("[strategic] No proposal generated")
                self._current_cycle.phase = CyclePhase.COMPLETED
                self._current_cycle.success = True
                self._current_cycle.completed_at = datetime.now()
                return self._current_cycle

            # Phase 4: Submit to governance and wait for approval
            approved = await self._phase_governance(proposal, config)

            if not approved:
                logger.info("[strategic] Proposal not approved, cycle complete")
                self._current_cycle.phase = CyclePhase.COMPLETED
                self._current_cycle.success = True  # Not a failure, just not approved
                self._current_cycle.completed_at = datetime.now()
                return self._current_cycle

            # Phase 5: Execute approved proposal
            await self._phase_execute(proposal, config)

            # Complete
            self._current_cycle.phase = CyclePhase.COMPLETED
            self._current_cycle.success = self._current_cycle.execution_success
            self._current_cycle.completed_at = datetime.now()

        except Exception as e:
            self._current_cycle.phase = CyclePhase.FAILED
            self._current_cycle.errors.append(str(e))
            self._current_cycle.completed_at = datetime.now()
            logger.error(f"[strategic] Cycle failed: {e}")

        # Publish completion event
        await self._publish_cycle_event(
            EventType.WORKFLOW_COMPLETED if self._current_cycle.success else EventType.WORKFLOW_FAILED
        )

        return self._current_cycle

    async def _phase_scan(self, config: CycleConfig) -> None:
        """Phase 1: Scan security feeds."""
        self._current_cycle.phase = CyclePhase.SCANNING
        logger.info("[strategic] Phase 1: Scanning security feeds...")

        since = datetime.now() - timedelta(days=config.scan_days)

        agent = SecurityIntelAgent(
            nvd_api_key=config.nvd_api_key,
            github_token=config.github_token,
            data_dir=self.data_dir / "intel",
        )

        scan_result = await agent.scan_feeds(
            since=since,
            limit_per_source=config.signals_per_source,
        )

        self._current_cycle.signals_ingested = scan_result.signals_ingested
        self._current_cycle.clusters_found = scan_result.clusters_found
        self._current_cycle.reports_generated = scan_result.reports_generated

        self._current_cycle.events.append({
            "phase": "scan",
            "signals": scan_result.signals_ingested,
            "clusters": scan_result.clusters_found,
        })

        logger.info(
            f"[strategic] Scan complete: {scan_result.signals_ingested} signals, "
            f"{scan_result.clusters_found} clusters"
        )

    async def _phase_analyze(self, config: CycleConfig) -> None:
        """Phase 2: Analyze coverage gaps."""
        self._current_cycle.phase = CyclePhase.ANALYZING
        logger.info("[strategic] Phase 2: Analyzing coverage gaps...")

        agent = SecurityIntelAgent(
            data_dir=self.data_dir / "intel",
            use_llm=True,
        )

        gap_result = await agent.identify_coverage_gaps()

        self._current_cycle.gaps_found = gap_result.total_gaps
        self._current_cycle.critical_gaps = gap_result.critical_gaps
        self._current_cycle.high_gaps = gap_result.high_gaps

        self._current_cycle.events.append({
            "phase": "analyze",
            "gaps": gap_result.total_gaps,
            "critical": gap_result.critical_gaps,
            "coverage": gap_result.overall_coverage,
        })

        logger.info(
            f"[strategic] Analysis complete: {gap_result.total_gaps} gaps "
            f"({gap_result.critical_gaps} critical, {gap_result.high_gaps} high)"
        )

    async def _phase_propose(self, config: CycleConfig) -> Optional[SecurityProposal]:
        """Phase 3: Generate security proposal."""
        self._current_cycle.phase = CyclePhase.PROPOSING
        logger.info("[strategic] Phase 3: Generating security proposal...")

        agent = SecurityIntelAgent(
            data_dir=self.data_dir / "intel",
            use_llm=True,
        )

        # Get gaps and generate proposals
        gap_result = await agent.identify_coverage_gaps()
        proposal_batch = await agent.propose_patterns(
            gap_result.gaps,
            max_proposals=config.max_proposals,
        )

        if not gap_result.gaps or not proposal_batch.proposals:
            return None

        # Generate formal security proposal
        proposal = await agent.generate_security_proposal(
            gaps=gap_result.gaps,
            pattern_proposals=proposal_batch.proposals,
        )

        self._current_cycle.proposal_id = proposal.id
        self._current_cycle.proposal_status = proposal.status.value

        self._current_cycle.events.append({
            "phase": "propose",
            "proposal_id": proposal.id,
            "title": proposal.title,
            "priority": proposal.priority.value,
        })

        logger.info(f"[strategic] Proposal generated: {proposal.id} - {proposal.title}")

        return proposal

    async def _phase_governance(
        self,
        proposal: SecurityProposal,
        config: CycleConfig,
    ) -> bool:
        """
        Phase 4: Submit to governance and wait for approval.

        This is the critical governance gate. The cycle BLOCKS here until
        a human approves or rejects the proposal.

        Returns True if approved, False if rejected or timeout.
        """
        self._current_cycle.phase = CyclePhase.AWAITING_APPROVAL
        logger.info("[strategic] Phase 4: Submitting to governance...")

        # Create attestation for the proposal
        attestation_id = await self._create_strategic_attestation(proposal)
        self._current_cycle.attestation_id = attestation_id

        # Publish event to notify about pending approval
        await self._publish_approval_required_event(proposal, attestation_id)

        if config.auto_approve:
            # Auto-approve for testing (NOT recommended for production)
            logger.warning("[strategic] Auto-approving proposal (testing mode)")
            proposal.status = ProposalStatus.APPROVED
            proposal.approved_by = "auto-approve"
            proposal.approved_at = datetime.now()
            store = ProposalStore(self.data_dir / "proposals")
            store.save(proposal)
            return True

        # Wait for approval event
        logger.info(
            f"[strategic] Waiting for approval (timeout: {config.approval_timeout_hours}h)"
        )
        logger.info(
            f"[strategic] To approve: agent-builder intel approve {proposal.id}"
        )

        try:
            # Wait with timeout
            await asyncio.wait_for(
                self._wait_for_approval(proposal.id),
                timeout=config.approval_timeout_hours * 3600,
            )

            # Check final status
            store = ProposalStore(self.data_dir / "proposals")
            updated_proposal = store.load(proposal.id)

            if updated_proposal and updated_proposal.status == ProposalStatus.APPROVED:
                self._current_cycle.approved_by = updated_proposal.approved_by
                self._current_cycle.approval_timestamp = updated_proposal.approved_at
                self._current_cycle.proposal_status = "approved"
                return True
            else:
                self._current_cycle.proposal_status = "rejected"
                return False

        except asyncio.TimeoutError:
            logger.warning("[strategic] Approval timeout, marking as rejected")
            proposal.status = ProposalStatus.REJECTED
            proposal.rejection_reason = "Approval timeout"
            store = ProposalStore(self.data_dir / "proposals")
            store.save(proposal)
            self._current_cycle.proposal_status = "timeout"
            return False

    async def _wait_for_approval(self, proposal_id: str) -> None:
        """Poll for proposal approval status."""
        store = ProposalStore(self.data_dir / "proposals")

        while True:
            proposal = store.load(proposal_id)
            if proposal:
                if proposal.status == ProposalStatus.APPROVED:
                    return
                if proposal.status == ProposalStatus.REJECTED:
                    return

            await asyncio.sleep(5)  # Poll every 5 seconds

    async def _phase_execute(
        self,
        proposal: SecurityProposal,
        config: CycleConfig,
    ) -> None:
        """Phase 5: Execute approved proposal."""
        self._current_cycle.phase = CyclePhase.EXECUTING
        logger.info("[strategic] Phase 5: Executing approved proposal...")

        # Reload proposal to get updated status
        store = ProposalStore(self.data_dir / "proposals")
        proposal = store.load(proposal.id)

        if not proposal or proposal.status != ProposalStatus.APPROVED:
            logger.error("[strategic] Proposal not in approved state")
            return

        from agent_builder.agents.meta_orchestrator import MetaOrchestrator

        orchestrator = MetaOrchestrator(
            project_root=self.project_root,
            event_bus=self.bus,
        )

        result = await orchestrator.execute_from_proposal(
            proposal=proposal,
            skip_security=config.skip_security_scan,
            skip_deploy=config.skip_deploy,
        )

        self._current_cycle.execution_success = result.success
        self._current_cycle.files_generated = result.files_generated
        self._current_cycle.patterns_added = result.files_generated  # Approximate

        self._current_cycle.events.append({
            "phase": "execute",
            "success": result.success,
            "files": result.files_generated,
            "workflow_id": result.workflow_id,
        })

        if result.errors:
            self._current_cycle.errors.extend(result.errors)

        logger.info(
            f"[strategic] Execution {'succeeded' if result.success else 'failed'}: "
            f"{result.files_generated} files"
        )

    async def _create_strategic_attestation(
        self,
        proposal: SecurityProposal,
    ) -> str:
        """Create an attestation for the strategic proposal."""
        try:
            from agent_builder.governance import AttestationAgent, AttestableEvent

            agent = AttestationAgent(self.project_root)

            attestation = await agent.create_attestation(
                event=AttestableEvent.STRATEGIC_PROPOSAL,
                data={
                    "proposal_id": proposal.id,
                    "title": proposal.title,
                    "priority": proposal.priority.value,
                    "gaps_addressed": len(proposal.target_gaps),
                    "patterns_proposed": len(proposal.pattern_proposals),
                    "affected_languages": proposal.affected_languages,
                    "executive_summary": proposal.executive_summary,
                },
                risk_level="high",  # Strategic proposals are high-risk
            )

            return attestation.id if attestation else f"attest-{uuid.uuid4().hex[:8]}"

        except Exception as e:
            logger.warning(f"[strategic] Could not create attestation: {e}")
            return f"attest-{uuid.uuid4().hex[:8]}"

    async def _publish_approval_required_event(
        self,
        proposal: SecurityProposal,
        attestation_id: str,
    ) -> None:
        """Publish event to notify about pending approval."""
        event = Event(
            event_type=EventType.APPROVAL_REQUIRED,
            payload={
                "proposal_id": proposal.id,
                "proposal_title": proposal.title,
                "proposal_priority": proposal.priority.value,
                "attestation_id": attestation_id,
                "gaps_addressed": len(proposal.target_gaps),
                "patterns_proposed": len(proposal.pattern_proposals),
                "action_required": f"agent-builder intel approve {proposal.id}",
            },
            source="strategic-orchestrator",
            correlation_id=self._current_cycle.cycle_id,
        )
        await self.bus.publish(event)

    async def _publish_cycle_event(self, event_type: EventType) -> None:
        """Publish cycle completion event."""
        event = Event(
            event_type=event_type,
            payload=self._current_cycle.to_dict(),
            source="strategic-orchestrator",
            correlation_id=self._current_cycle.cycle_id,
        )
        await self.bus.publish(event)

    async def _on_approval_received(self, event: Event) -> None:
        """Handle approval event."""
        proposal_id = event.payload.get("proposal_id")
        if (
            self._current_cycle
            and self._current_cycle.proposal_id == proposal_id
        ):
            logger.info(f"[strategic] Approval received for {proposal_id}")
            self._approval_received.set()

    async def _on_workflow_completed(self, event: Event) -> None:
        """Handle workflow completion."""
        if event.source == "meta-orchestrator":
            logger.debug("[strategic] Workflow completed event received")

    async def _on_workflow_failed(self, event: Event) -> None:
        """Handle workflow failure."""
        if event.source == "meta-orchestrator":
            logger.warning("[strategic] Workflow failed event received")


async def run_autonomous_cycle(
    project_root: Optional[Path] = None,
    scan_days: int = 7,
    auto_approve: bool = False,
    nvd_api_key: Optional[str] = None,
    github_token: Optional[str] = None,
) -> CycleResult:
    """
    Convenience function to run a strategic cycle.

    Args:
        project_root: Project root directory
        scan_days: Days to scan for threats
        auto_approve: Auto-approve proposals (testing only)
        nvd_api_key: NVD API key
        github_token: GitHub token

    Returns:
        CycleResult with complete status
    """
    config = CycleConfig(
        scan_days=scan_days,
        auto_approve=auto_approve,
        nvd_api_key=nvd_api_key,
        github_token=github_token,
    )

    orchestrator = StrategicOrchestrator(project_root=project_root)
    return await orchestrator.run_strategic_cycle(config)
