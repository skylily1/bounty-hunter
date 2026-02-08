"""
Unified Reporter

The single, canonical module for recording outcomes from ANY execution path.
All pipelines (Advisor-guided, expert mode, CI) write through this module
to ensure the learning loop is always fed.

This is the "write" side of the persistent memory system.
"""

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from pathlib import Path
from typing import Any, Optional
import json


class ExecutionSource(Enum):
    """Where did this execution originate?"""

    ADVISOR = "advisor"         # Advisor-guided flow
    EXPERT_HEAL = "expert_heal" # Direct `agent-builder heal`
    EXPERT_AUDIT = "expert_audit"  # Direct `agent-builder audit`
    EXPERT_BUILD = "expert_build"  # Direct `agent-builder build` (deprecated)
    PLAYBOOK = "playbook"       # Direct playbook run
    CI = "ci"                   # CI/CD pipeline
    HOOK = "hook"               # Pre-commit hook
    API = "api"                 # REST API
    UNKNOWN = "unknown"


class OutcomeStatus(Enum):
    """Status of the execution outcome."""

    SUCCESS = "success"
    PARTIAL = "partial"         # Some steps succeeded, some failed
    FAILED = "failed"
    ABORTED = "aborted"         # User cancelled
    TIMEOUT = "timeout"


@dataclass
class ExecutionOutcome:
    """Universal outcome record for any execution."""

    # Identity
    execution_id: str
    source: ExecutionSource
    project_path: str

    # What was done
    intent: Optional[str] = None        # User's original intent
    action_type: str = "unknown"        # scan, fix, build, audit, etc.
    playbook_id: Optional[str] = None   # If playbook was used
    command: Optional[str] = None       # CLI command if applicable

    # Results
    status: OutcomeStatus = OutcomeStatus.SUCCESS
    findings_count: int = 0
    findings_by_severity: dict[str, int] = field(default_factory=dict)
    fixes_applied: int = 0
    fixes_failed: int = 0
    tests_passed: int = 0
    tests_failed: int = 0

    # Timing
    started_at: str = field(default_factory=lambda: datetime.utcnow().isoformat())
    completed_at: Optional[str] = None
    duration_seconds: float = 0.0

    # Errors
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    # Context
    languages: list[str] = field(default_factory=list)
    files_scanned: int = 0
    files_modified: int = 0

    # User feedback (if provided)
    user_rating: Optional[int] = None   # 1-5
    user_comment: Optional[str] = None

    # Metadata
    advisor_recommended: bool = False   # Was this the Advisor's recommendation?
    user_override: bool = False         # Did user override Advisor?
    override_reason: Optional[str] = None

    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary for storage."""
        return {
            "execution_id": self.execution_id,
            "source": self.source.value,
            "project_path": self.project_path,
            "intent": self.intent,
            "action_type": self.action_type,
            "playbook_id": self.playbook_id,
            "command": self.command,
            "status": self.status.value,
            "findings_count": self.findings_count,
            "findings_by_severity": self.findings_by_severity,
            "fixes_applied": self.fixes_applied,
            "fixes_failed": self.fixes_failed,
            "tests_passed": self.tests_passed,
            "tests_failed": self.tests_failed,
            "started_at": self.started_at,
            "completed_at": self.completed_at,
            "duration_seconds": self.duration_seconds,
            "errors": self.errors,
            "warnings": self.warnings,
            "languages": self.languages,
            "files_scanned": self.files_scanned,
            "files_modified": self.files_modified,
            "user_rating": self.user_rating,
            "user_comment": self.user_comment,
            "advisor_recommended": self.advisor_recommended,
            "user_override": self.user_override,
            "override_reason": self.override_reason,
        }


class UnifiedReporter:
    """
    Unified Reporter - writes outcomes to all relevant stores.

    All execution paths MUST call report() at the end to ensure
    the learning loop is fed.

    Writes to:
    1. L2 Episodic Memory - For future Advisor recommendations
    2. Console - For immediate user feedback
    3. Optionally: JSON file, SQLite audit log, EventBus
    """

    def __init__(
        self,
        project_path: Optional[Path] = None,
        enable_l2: bool = True,
        enable_console: bool = True,
        enable_json: bool = False,
        json_path: Optional[Path] = None,
    ):
        self.project_path = project_path or Path.cwd()
        self.enable_l2 = enable_l2
        self.enable_console = enable_console
        self.enable_json = enable_json
        self.json_path = json_path or (self.project_path / ".agent-builder" / "outcomes.jsonl")

        # Lazy-loaded
        self._hive_memory = None
        self._event_bus = None

    def _init_hive_memory(self):
        """Lazy-load L2 Episodic Memory."""
        if self._hive_memory is None and self.enable_l2:
            try:
                from bounty_hunter.memory.memory_tiers import get_hive_memory
                self._hive_memory = get_hive_memory(self.project_path)
            except ImportError:
                self._hive_memory = None

    def _init_event_bus(self):
        """Lazy-load EventBus for SSE streaming."""
        if self._event_bus is None:
            try:
                from bounty_hunter.infra.event_bus import get_event_bus
                self._event_bus = get_event_bus()
            except ImportError:
                self._event_bus = None

    def report(self, outcome: ExecutionOutcome) -> None:
        """
        Report an execution outcome to all configured stores.

        This is the CRITICAL method - all execution paths must call this.
        """
        # Always set completed_at if not set
        if not outcome.completed_at:
            outcome.completed_at = datetime.utcnow().isoformat()

        # 1. Write to L2 Episodic Memory
        self._write_to_l2(outcome)

        # 2. Write to console
        if self.enable_console:
            self._write_to_console(outcome)

        # 3. Write to JSON file (append)
        if self.enable_json:
            self._write_to_json(outcome)

        # 4. Publish to EventBus for UI streaming
        self._publish_event(outcome)

    def _write_to_l2(self, outcome: ExecutionOutcome) -> None:
        """Write outcome to L2 Episodic Memory."""
        self._init_hive_memory()
        if not self._hive_memory:
            return

        try:
            from bounty_hunter.memory.memory_tiers import EpisodeType, Episode
            import json

            # Choose episode type based on outcome
            if outcome.action_type in ["scan", "audit"]:
                episode_type = EpisodeType.PATTERN_TP_RECORDED if outcome.findings_count > 0 else EpisodeType.CONTEXT_DISCOVERED
            elif outcome.action_type in ["fix", "heal"]:
                episode_type = EpisodeType.FINDING_FIXED if outcome.fixes_applied > 0 else EpisodeType.PATTERN_FP_RECORDED
            elif outcome.action_type in ["build", "genesis"]:
                episode_type = EpisodeType.GENESIS_IMPLEMENTED if outcome.status == OutcomeStatus.SUCCESS else EpisodeType.GENESIS_PLAN_CREATED
            else:
                episode_type = EpisodeType.CONTEXT_DISCOVERED

            # Build tags
            tags = [
                f"source:{outcome.source.value}",
                f"status:{outcome.status.value}",
                f"action:{outcome.action_type}",
            ]
            if outcome.playbook_id:
                tags.append(f"playbook:{outcome.playbook_id}")
            if outcome.advisor_recommended:
                tags.append("advisor:recommended")
            if outcome.user_override:
                tags.append("advisor:overridden")

            # Create Episode object
            episode = Episode(
                episode_id=outcome.execution_id,
                event_type=episode_type,
                summary=f"{outcome.action_type}: {outcome.intent or outcome.project_path}",
                content=json.dumps(outcome.to_dict()),
                tags=tags,
            )

            self._hive_memory.store_episode(episode)

        except Exception as e:
            # Don't fail on memory write errors, but log warning
            if self.enable_console:
                print(f"⚠️  Failed to write to L2 memory: {e}")

    def _write_to_console(self, outcome: ExecutionOutcome) -> None:
        """Write outcome summary to console."""
        # Status icon
        status_icon = {
            OutcomeStatus.SUCCESS: "✅",
            OutcomeStatus.PARTIAL: "⚠️",
            OutcomeStatus.FAILED: "❌",
            OutcomeStatus.ABORTED: "🚫",
            OutcomeStatus.TIMEOUT: "⏰",
        }.get(outcome.status, "❓")

        print()
        print("=" * 60)
        print(f"{status_icon} EXECUTION COMPLETE")
        print("=" * 60)
        print(f"Source: {outcome.source.value}")
        print(f"Action: {outcome.action_type}")
        print(f"Status: {outcome.status.value}")
        print(f"Duration: {outcome.duration_seconds:.1f}s")

        if outcome.findings_count > 0:
            print(f"\n📊 Findings: {outcome.findings_count}")
            if outcome.findings_by_severity:
                for sev, count in sorted(outcome.findings_by_severity.items()):
                    print(f"   {sev}: {count}")

        if outcome.fixes_applied > 0 or outcome.fixes_failed > 0:
            print(f"\n🔧 Fixes: {outcome.fixes_applied} applied, {outcome.fixes_failed} failed")

        if outcome.tests_passed > 0 or outcome.tests_failed > 0:
            print(f"\n🧪 Tests: {outcome.tests_passed} passed, {outcome.tests_failed} failed")

        if outcome.errors:
            print("\n❌ Errors:")
            for err in outcome.errors[:5]:
                print(f"   - {err}")

        if outcome.warnings:
            print("\n⚠️  Warnings:")
            for warn in outcome.warnings[:5]:
                print(f"   - {warn}")

        print("=" * 60)
        print("📝 Outcome recorded to memory for future learning.")
        print()

    def _write_to_json(self, outcome: ExecutionOutcome) -> None:
        """Append outcome to JSON Lines file."""
        try:
            self.json_path.parent.mkdir(parents=True, exist_ok=True)
            with open(self.json_path, "a") as f:
                f.write(json.dumps(outcome.to_dict()) + "\n")
        except Exception:
            pass  # Silent fail for JSON writing

    def _publish_event(self, outcome: ExecutionOutcome) -> None:
        """Publish outcome to EventBus for UI streaming."""
        self._init_event_bus()
        if not self._event_bus:
            return

        try:
            from bounty_hunter.infra.event_bus import EventType

            self._event_bus.publish(
                event_type=EventType.CUSTOM,
                data={
                    "type": "execution_outcome",
                    "outcome": outcome.to_dict(),
                },
            )
        except Exception:
            pass  # Silent fail for event publishing


# -----------------------------------------------------------------------------
# Convenience Functions
# -----------------------------------------------------------------------------

_reporter_instance: Optional[UnifiedReporter] = None


def get_reporter(project_path: Optional[Path] = None) -> UnifiedReporter:
    """Get or create the global UnifiedReporter instance."""
    global _reporter_instance
    if _reporter_instance is None or (project_path and _reporter_instance.project_path != project_path):
        _reporter_instance = UnifiedReporter(project_path)
    return _reporter_instance


def report_outcome(
    execution_id: str,
    source: ExecutionSource,
    project_path: str,
    action_type: str,
    status: OutcomeStatus,
    **kwargs,
) -> None:
    """Quick helper to report an outcome."""
    reporter = get_reporter(Path(project_path))
    outcome = ExecutionOutcome(
        execution_id=execution_id,
        source=source,
        project_path=project_path,
        action_type=action_type,
        status=status,
        **kwargs,
    )
    reporter.report(outcome)
