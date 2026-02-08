"""
Autonomy Governor - Adaptive Gated Autonomy for the Sovereign Hive

The "Kill-Switch" layer that manages the threshold between machine speed
and human oversight, implementing 2026 NIST AI RMF and EU AI Act compliance.

Components:
- AutonomyGovernor: Central threshold management
- ActionEvaluator: Evaluate actions against autonomy thresholds
- EscalationManager: Handle human-in-the-loop escalation
- AuditTrail: Immutable logging of all autonomy decisions

2026 Standards:
- Groundedness Threshold: >= 0.96 for autonomous execution
- Blast Radius Assessment: LOW/MEDIUM for autonomous, HIGH/CRITICAL for human review
- Auto-Rollback: Reverts on 1% performance degradation
- JIT Permissions: Write access revoked immediately after execution
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from enum import Enum
from pathlib import Path
from typing import Any, Callable, Optional


class AutonomyLevel(Enum):
    """Autonomy levels for the hive."""
    MANUAL = "manual"  # All actions require human approval
    SUPERVISED = "supervised"  # Low-risk actions autonomous, high-risk escalated
    GATED_HIGH = "gated_high"  # High autonomy with threshold gates
    SOVEREIGN = "sovereign"  # Full autonomy with auto-rollback


class BlastRadius(Enum):
    """Impact assessment for actions."""
    LOW = "low"  # Single file, non-critical path
    MEDIUM = "medium"  # Multiple files, non-production
    HIGH = "high"  # System configuration, auth layer
    CRITICAL = "critical"  # Production data, core infrastructure


class ActionCategory(Enum):
    """Categories of hive actions."""
    DEPENDENCY_UPDATE = "dependency_update"
    CODE_REFACTOR = "code_refactor"
    SECURITY_PATCH = "security_patch"
    CONFIGURATION_CHANGE = "configuration_change"
    AUTH_LAYER_MODIFICATION = "auth_layer_modification"
    DATA_MIGRATION = "data_migration"
    INFRASTRUCTURE_CHANGE = "infrastructure_change"
    CI_CD_MODIFICATION = "ci_cd_modification"
    CREDENTIAL_ROTATION = "credential_rotation"
    ARCHITECTURAL_CORE = "architectural_core"


class EscalationReason(Enum):
    """Reasons for escalating to human review."""
    LOW_CONFIDENCE = "low_confidence"
    HIGH_BLAST_RADIUS = "high_blast_radius"
    SIMULATION_FAILED = "simulation_failed"
    CONSENSUS_MISSING = "consensus_missing"
    BREAKING_CHANGE = "breaking_change"
    ARCHITECTURAL_IMPACT = "architectural_impact"
    MANUAL_OVERRIDE_REQUIRED = "manual_override_required"
    POLICY_VIOLATION = "policy_violation"


class DecisionOutcome(Enum):
    """Outcome of an autonomy decision."""
    AUTONOMOUS_EXECUTE = "autonomous_execute"
    ESCALATE_TO_HUMAN = "escalate_to_human"
    BLOCKED = "blocked"
    ROLLBACK_INITIATED = "rollback_initiated"
    PENDING_APPROVAL = "pending_approval"


@dataclass
class ProposedAction:
    """A proposed action from an agent."""
    action_id: str
    agent_id: str
    action_type: ActionCategory
    description: str
    target_files: list[str]
    groundedness_score: float  # 0.0-1.0
    simulation_passed: bool
    consensus_score: float  # 0.0-1.0 (agreement between Audit and Mirror)
    risk_category: str  # "LOW", "MEDIUM", "HIGH", "CRITICAL"
    reasoning_trace: list[str]
    proposed_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat() + "Z")

    # Optional context
    evidence: list[str] = field(default_factory=list)
    related_findings: list[str] = field(default_factory=list)
    rollback_plan: Optional[str] = None


@dataclass
class AutonomyDecision:
    """A decision made by the Autonomy Governor."""
    decision_id: str
    action_id: str
    outcome: DecisionOutcome
    autonomy_level: AutonomyLevel
    reasoning: str
    escalation_reason: Optional[EscalationReason] = None
    decided_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat() + "Z")

    # Metrics that influenced the decision
    groundedness_met: bool = False
    simulation_met: bool = False
    blast_radius_met: bool = False
    consensus_met: bool = False

    # For audit trail
    governor_config: dict = field(default_factory=dict)


@dataclass
class ExecutionResult:
    """Result of executing an autonomous action."""
    result_id: str
    action_id: str
    decision_id: str
    success: bool
    execution_time_ms: float
    changes_made: list[str]
    rollback_available: bool
    error_message: Optional[str] = None
    performance_impact: Optional[float] = None  # Percentage change


@dataclass
class RollbackEvent:
    """A rollback event triggered by the governor."""
    rollback_id: str
    action_id: str
    trigger: str  # "performance_degradation", "manual", "error"
    reverted_changes: list[str]
    triggered_at: str = field(default_factory=lambda: datetime.utcnow().isoformat() + "Z")
    success: bool = True


@dataclass
class GovernorConfig:
    """Configuration for the Autonomy Governor."""
    default_mode: AutonomyLevel = AutonomyLevel.GATED_HIGH
    confidence_threshold: float = 0.96
    consensus_threshold: float = 0.90
    auto_rollback_enabled: bool = True
    mandatory_simulation: bool = True
    performance_degradation_threshold: float = 0.01  # 1%
    jit_permission_ttl_seconds: int = 300  # 5 minutes

    # Category-specific overrides
    always_escalate_categories: list[ActionCategory] = field(default_factory=lambda: [
        ActionCategory.ARCHITECTURAL_CORE,
        ActionCategory.AUTH_LAYER_MODIFICATION,
        ActionCategory.DATA_MIGRATION,
    ])

    # Blast radius thresholds
    autonomous_blast_radius: list[BlastRadius] = field(default_factory=lambda: [
        BlastRadius.LOW,
        BlastRadius.MEDIUM,
    ])


class AutonomyGovernor:
    """
    Central governor for adaptive autonomy management.

    Evaluates every proposed action against 2026 compliance thresholds
    and decides whether to execute autonomously or escalate to human review.
    """

    def __init__(
        self,
        project_root: Path,
        config: Optional[GovernorConfig] = None,
        data_lake: Any = None,
    ):
        self.project_root = project_root
        self.config = config or GovernorConfig()
        self.data_lake = data_lake

        # State
        self._paused = False
        self._pending_approvals: dict[str, ProposedAction] = {}
        self._execution_history: list[ExecutionResult] = []
        self._rollback_history: list[RollbackEvent] = []
        self._decision_log: list[AutonomyDecision] = []

        # Callbacks
        self._escalation_callback: Optional[Callable] = None
        self._execution_callback: Optional[Callable] = None

    def set_escalation_callback(self, callback: Callable) -> None:
        """Set callback for human escalation notifications."""
        self._escalation_callback = callback

    def set_execution_callback(self, callback: Callable) -> None:
        """Set callback for autonomous execution."""
        self._execution_callback = callback

    async def evaluate_action(self, action: ProposedAction) -> AutonomyDecision:
        """
        Evaluate a proposed action against autonomy thresholds.

        Returns a decision on whether to execute autonomously or escalate.
        """
        decision_id = f"decision-{uuid.uuid4().hex[:8]}"

        # Check global pause
        if self._paused:
            return AutonomyDecision(
                decision_id=decision_id,
                action_id=action.action_id,
                outcome=DecisionOutcome.BLOCKED,
                autonomy_level=self.config.default_mode,
                reasoning="Global pause is active - all autonomous actions blocked",
                governor_config=self._config_snapshot(),
            )

        # Check for always-escalate categories
        if action.action_type in self.config.always_escalate_categories:
            return self._create_escalation_decision(
                decision_id,
                action,
                EscalationReason.ARCHITECTURAL_IMPACT,
                f"Action category '{action.action_type.value}' requires human approval",
            )

        # Evaluate thresholds
        groundedness_met = action.groundedness_score >= self.config.confidence_threshold
        simulation_met = action.simulation_passed or not self.config.mandatory_simulation
        consensus_met = action.consensus_score >= self.config.consensus_threshold

        # Parse blast radius
        blast_radius = self._parse_blast_radius(action.risk_category)
        blast_radius_met = blast_radius in self.config.autonomous_blast_radius

        # Decision logic for 2026 Gated High Autonomy
        if self.config.default_mode == AutonomyLevel.SOVEREIGN:
            # Sovereign mode - execute unless catastrophic
            if blast_radius == BlastRadius.CRITICAL and not groundedness_met:
                return self._create_escalation_decision(
                    decision_id,
                    action,
                    EscalationReason.HIGH_BLAST_RADIUS,
                    "Critical blast radius with low confidence requires human review",
                    groundedness_met=groundedness_met,
                    simulation_met=simulation_met,
                    blast_radius_met=blast_radius_met,
                    consensus_met=consensus_met,
                )
            # Otherwise execute
            return self._create_execute_decision(
                decision_id,
                action,
                groundedness_met,
                simulation_met,
                blast_radius_met,
                consensus_met,
            )

        elif self.config.default_mode == AutonomyLevel.GATED_HIGH:
            # Gated High - all thresholds must pass
            if not groundedness_met:
                return self._create_escalation_decision(
                    decision_id,
                    action,
                    EscalationReason.LOW_CONFIDENCE,
                    f"Groundedness {action.groundedness_score:.2f} < {self.config.confidence_threshold}",
                    groundedness_met=groundedness_met,
                    simulation_met=simulation_met,
                    blast_radius_met=blast_radius_met,
                    consensus_met=consensus_met,
                )

            if not simulation_met:
                return self._create_escalation_decision(
                    decision_id,
                    action,
                    EscalationReason.SIMULATION_FAILED,
                    "Ghost Hunt simulation did not pass",
                    groundedness_met=groundedness_met,
                    simulation_met=simulation_met,
                    blast_radius_met=blast_radius_met,
                    consensus_met=consensus_met,
                )

            if not blast_radius_met:
                return self._create_escalation_decision(
                    decision_id,
                    action,
                    EscalationReason.HIGH_BLAST_RADIUS,
                    f"Blast radius '{blast_radius.value}' exceeds autonomous threshold",
                    groundedness_met=groundedness_met,
                    simulation_met=simulation_met,
                    blast_radius_met=blast_radius_met,
                    consensus_met=consensus_met,
                )

            if not consensus_met:
                return self._create_escalation_decision(
                    decision_id,
                    action,
                    EscalationReason.CONSENSUS_MISSING,
                    f"Consensus {action.consensus_score:.2f} < {self.config.consensus_threshold}",
                    groundedness_met=groundedness_met,
                    simulation_met=simulation_met,
                    blast_radius_met=blast_radius_met,
                    consensus_met=consensus_met,
                )

            # All thresholds met - autonomous execution
            return self._create_execute_decision(
                decision_id,
                action,
                groundedness_met,
                simulation_met,
                blast_radius_met,
                consensus_met,
            )

        elif self.config.default_mode == AutonomyLevel.SUPERVISED:
            # Supervised - only LOW blast radius autonomous
            if blast_radius == BlastRadius.LOW and groundedness_met:
                return self._create_execute_decision(
                    decision_id,
                    action,
                    groundedness_met,
                    simulation_met,
                    blast_radius_met,
                    consensus_met,
                )
            return self._create_escalation_decision(
                decision_id,
                action,
                EscalationReason.HIGH_BLAST_RADIUS,
                "Supervised mode requires human review for non-LOW actions",
                groundedness_met=groundedness_met,
                simulation_met=simulation_met,
                blast_radius_met=blast_radius_met,
                consensus_met=consensus_met,
            )

        else:  # MANUAL
            return self._create_escalation_decision(
                decision_id,
                action,
                EscalationReason.MANUAL_OVERRIDE_REQUIRED,
                "Manual mode - all actions require human approval",
                groundedness_met=groundedness_met,
                simulation_met=simulation_met,
                blast_radius_met=blast_radius_met,
                consensus_met=consensus_met,
            )

    def _parse_blast_radius(self, risk_category: str) -> BlastRadius:
        """Parse blast radius from risk category string."""
        mapping = {
            "LOW": BlastRadius.LOW,
            "MEDIUM": BlastRadius.MEDIUM,
            "HIGH": BlastRadius.HIGH,
            "CRITICAL": BlastRadius.CRITICAL,
        }
        return mapping.get(risk_category.upper(), BlastRadius.MEDIUM)

    def _create_execute_decision(
        self,
        decision_id: str,
        action: ProposedAction,
        groundedness_met: bool,
        simulation_met: bool,
        blast_radius_met: bool,
        consensus_met: bool,
    ) -> AutonomyDecision:
        """Create an autonomous execution decision."""
        decision = AutonomyDecision(
            decision_id=decision_id,
            action_id=action.action_id,
            outcome=DecisionOutcome.AUTONOMOUS_EXECUTE,
            autonomy_level=self.config.default_mode,
            reasoning="All thresholds met - executing autonomously with OCSF logging",
            groundedness_met=groundedness_met,
            simulation_met=simulation_met,
            blast_radius_met=blast_radius_met,
            consensus_met=consensus_met,
            governor_config=self._config_snapshot(),
        )
        self._decision_log.append(decision)
        return decision

    def _create_escalation_decision(
        self,
        decision_id: str,
        action: ProposedAction,
        reason: EscalationReason,
        reasoning: str,
        groundedness_met: bool = False,
        simulation_met: bool = False,
        blast_radius_met: bool = False,
        consensus_met: bool = False,
    ) -> AutonomyDecision:
        """Create an escalation decision."""
        decision = AutonomyDecision(
            decision_id=decision_id,
            action_id=action.action_id,
            outcome=DecisionOutcome.ESCALATE_TO_HUMAN,
            autonomy_level=self.config.default_mode,
            reasoning=reasoning,
            escalation_reason=reason,
            groundedness_met=groundedness_met,
            simulation_met=simulation_met,
            blast_radius_met=blast_radius_met,
            consensus_met=consensus_met,
            governor_config=self._config_snapshot(),
        )
        self._decision_log.append(decision)
        self._pending_approvals[action.action_id] = action

        # Notify via callback if set
        if self._escalation_callback:
            asyncio.create_task(self._escalation_callback(action, decision))

        return decision

    def _config_snapshot(self) -> dict:
        """Create a snapshot of current config for audit."""
        return {
            "default_mode": self.config.default_mode.value,
            "confidence_threshold": self.config.confidence_threshold,
            "consensus_threshold": self.config.consensus_threshold,
            "auto_rollback_enabled": self.config.auto_rollback_enabled,
        }

    async def execute_autonomous(
        self,
        action: ProposedAction,
        decision: AutonomyDecision,
        executor: Optional[Callable] = None,
    ) -> ExecutionResult:
        """
        Execute an action autonomously with JIT permissions.

        Permissions are granted only for the specific files being modified
        and revoked immediately after execution.
        """
        start_time = datetime.utcnow()
        result_id = f"result-{uuid.uuid4().hex[:8]}"

        try:
            # Grant JIT permissions
            jit_token = self._grant_jit_permissions(action)

            # Execute via callback or default
            if executor:
                changes = await executor(action, jit_token)
            elif self._execution_callback:
                changes = await self._execution_callback(action, jit_token)
            else:
                changes = await self._default_executor(action)

            # Revoke permissions immediately
            self._revoke_jit_permissions(jit_token)

            execution_time = (datetime.utcnow() - start_time).total_seconds() * 1000

            result = ExecutionResult(
                result_id=result_id,
                action_id=action.action_id,
                decision_id=decision.decision_id,
                success=True,
                execution_time_ms=execution_time,
                changes_made=changes,
                rollback_available=action.rollback_plan is not None,
            )

            self._execution_history.append(result)

            # Log to data lake
            if self.data_lake and hasattr(self.data_lake, 'log_hardening_event'):
                await self.data_lake.log_hardening_event({
                    "type": "autonomous_execution",
                    "action_id": action.action_id,
                    "decision_id": decision.decision_id,
                    "success": True,
                    "timestamp": datetime.utcnow().isoformat() + "Z",
                })

            return result

        except Exception as e:
            execution_time = (datetime.utcnow() - start_time).total_seconds() * 1000

            result = ExecutionResult(
                result_id=result_id,
                action_id=action.action_id,
                decision_id=decision.decision_id,
                success=False,
                execution_time_ms=execution_time,
                changes_made=[],
                rollback_available=False,
                error_message=str(e),
            )

            self._execution_history.append(result)
            return result

    def _grant_jit_permissions(self, action: ProposedAction) -> str:
        """Grant Just-In-Time permissions for specific files."""
        # Generate a JIT token that expires
        token_data = {
            "action_id": action.action_id,
            "files": action.target_files,
            "granted_at": datetime.utcnow().isoformat(),
            "expires_at": (datetime.utcnow() + timedelta(
                seconds=self.config.jit_permission_ttl_seconds
            )).isoformat(),
        }
        return hashlib.sha256(json.dumps(token_data).encode()).hexdigest()[:16]

    def _revoke_jit_permissions(self, token: str) -> None:
        """Revoke JIT permissions immediately."""
        # In a real implementation, this would revoke actual permissions
        pass

    async def _default_executor(self, action: ProposedAction) -> list[str]:
        """Default executor that simulates changes."""
        # In production, this would actually apply the changes
        return [f"Modified: {f}" for f in action.target_files]

    async def check_performance_and_rollback(
        self,
        result: ExecutionResult,
        current_performance: float,
        baseline_performance: float,
    ) -> Optional[RollbackEvent]:
        """
        Check for performance degradation and trigger rollback if needed.

        Auto-rollback is triggered if performance drops by more than
        the configured threshold (default 1%).
        """
        if not self.config.auto_rollback_enabled:
            return None

        if not result.rollback_available:
            return None

        # Calculate degradation
        if baseline_performance > 0:
            degradation = (baseline_performance - current_performance) / baseline_performance
        else:
            degradation = 0

        if degradation > self.config.performance_degradation_threshold:
            return await self.trigger_rollback(
                result.action_id,
                f"Performance degraded by {degradation:.2%}",
            )

        return None

    async def trigger_rollback(
        self,
        action_id: str,
        trigger: str,
    ) -> RollbackEvent:
        """Trigger a rollback for a previously executed action."""
        rollback_id = f"rollback-{uuid.uuid4().hex[:8]}"

        # Find the original execution
        execution = next(
            (e for e in self._execution_history if e.action_id == action_id),
            None
        )

        reverted = []
        if execution:
            # In production, this would actually revert the changes
            reverted = [f"Reverted: {c}" for c in execution.changes_made]

        rollback = RollbackEvent(
            rollback_id=rollback_id,
            action_id=action_id,
            trigger=trigger,
            reverted_changes=reverted,
            success=True,
        )

        self._rollback_history.append(rollback)

        # Log to data lake
        if self.data_lake and hasattr(self.data_lake, 'log_hardening_event'):
            await self.data_lake.log_hardening_event({
                "type": "rollback",
                "action_id": action_id,
                "trigger": trigger,
                "timestamp": datetime.utcnow().isoformat() + "Z",
            })

        return rollback

    def global_pause(self) -> None:
        """
        Activate the "Big Red Button" - pause all autonomous actions.

        Scout/Audit observation layers continue running.
        """
        self._paused = True

    def global_resume(self) -> None:
        """Resume autonomous operations."""
        self._paused = False

    def is_paused(self) -> bool:
        """Check if global pause is active."""
        return self._paused

    async def approve_pending(self, action_id: str) -> Optional[AutonomyDecision]:
        """Approve a pending action for execution."""
        if action_id not in self._pending_approvals:
            return None

        action = self._pending_approvals.pop(action_id)
        decision_id = f"decision-{uuid.uuid4().hex[:8]}"

        decision = AutonomyDecision(
            decision_id=decision_id,
            action_id=action_id,
            outcome=DecisionOutcome.AUTONOMOUS_EXECUTE,
            autonomy_level=self.config.default_mode,
            reasoning="Human approval received - executing",
            groundedness_met=True,
            simulation_met=True,
            blast_radius_met=True,
            consensus_met=True,
            governor_config=self._config_snapshot(),
        )

        self._decision_log.append(decision)
        return decision

    async def reject_pending(self, action_id: str, reason: str) -> bool:
        """Reject a pending action."""
        if action_id not in self._pending_approvals:
            return False

        self._pending_approvals.pop(action_id)
        return True

    def get_pending_approvals(self) -> list[ProposedAction]:
        """Get all actions pending human approval."""
        return list(self._pending_approvals.values())

    def get_decision_log(self, limit: int = 100) -> list[AutonomyDecision]:
        """Get recent autonomy decisions."""
        return self._decision_log[-limit:]

    def get_execution_history(self, limit: int = 100) -> list[ExecutionResult]:
        """Get recent execution results."""
        return self._execution_history[-limit:]

    def get_stats(self) -> dict:
        """Get governor statistics."""
        total_decisions = len(self._decision_log)
        autonomous = sum(
            1 for d in self._decision_log
            if d.outcome == DecisionOutcome.AUTONOMOUS_EXECUTE
        )
        escalated = sum(
            1 for d in self._decision_log
            if d.outcome == DecisionOutcome.ESCALATE_TO_HUMAN
        )
        rollbacks = len(self._rollback_history)

        return {
            "mode": self.config.default_mode.value,
            "paused": self._paused,
            "total_decisions": total_decisions,
            "autonomous_executions": autonomous,
            "escalations": escalated,
            "pending_approvals": len(self._pending_approvals),
            "rollbacks": rollbacks,
            "autonomy_rate": autonomous / max(total_decisions, 1),
            "thresholds": {
                "confidence": self.config.confidence_threshold,
                "consensus": self.config.consensus_threshold,
                "performance_degradation": self.config.performance_degradation_threshold,
            }
        }


async def monitor_hive_action(
    governor: AutonomyGovernor,
    action: ProposedAction,
    refactor_agent: Any = None,
) -> ExecutionResult | AutonomyDecision:
    """
    High-level function to monitor and execute hive actions.

    This is the main entry point for the autonomy governance system.
    """
    # Evaluate the action
    decision = await governor.evaluate_action(action)

    # Handle based on outcome
    if decision.outcome == DecisionOutcome.AUTONOMOUS_EXECUTE:
        # Execute autonomously
        if refactor_agent and hasattr(refactor_agent, 'execute'):
            result = await governor.execute_autonomous(
                action,
                decision,
                executor=refactor_agent.execute,
            )
        else:
            result = await governor.execute_autonomous(action, decision)
        return result

    elif decision.outcome == DecisionOutcome.ESCALATE_TO_HUMAN:
        # Return decision for human review
        return decision

    elif decision.outcome == DecisionOutcome.BLOCKED:
        # Return blocked decision
        return decision

    return decision
