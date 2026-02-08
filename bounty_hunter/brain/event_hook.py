"""
Brain Event Hook — Auto-capture events as episodes.

This is the FOUNDATION of the durable brain architecture.
Subscribes to the event bus and automatically stores events as episodes,
complementing the explicit BrainBridge.record_*() calls.

Usage:
    from bounty_hunter.brain.event_hook import start_brain_capture

    # At app startup
    start_brain_capture()

    # Events published to the bus are now auto-stored as episodes
"""

import json
import logging
from datetime import datetime, timezone
from typing import Optional

from bounty_hunter.infra.event_bus import get_event_bus, Event
from bounty_hunter.memory.memory_tiers import (
    Episode,
    EpisodeType,
    DecayPriority,
    get_hive_memory,
    HiveMemory,
)

logger = logging.getLogger(__name__)


class BrainEventHook:
    """
    Subscribe to event bus, auto-store everything as episodes.

    This complements BrainBridge:
    - BrainBridge: Explicit high-value record_*() calls
    - EventHook: Auto-capture everything flowing through event bus

    Failures are gracefully handled — the hook never crashes the event bus.
    """

    # Event types to capture (lowercase for matching)
    CAPTURE_EVENTS = {
        # Audit/scan lifecycle
        "audit.started",
        "audit.completed",
        "audit.failed",
        "security_scan_requested",
        "security_scan_completed",
        # Finding lifecycle
        "finding.detected",
        "finding.verified",
        "finding.rejected",
        "vulnerability_found",
        "verification_passed",
        "verification_failed",
        # Fix lifecycle
        "fix.generated",
        "fix.applied",
        "fix.failed",
        "fix_requested",
        "fix_applied",
        "fix_failed",
        # Scanner/tool
        "scanner.started",
        "scanner.completed",
        "scanner.failed",
        # Agent lifecycle
        "agent.started",
        "agent.completed",
        "agent.failed",
        # LLM calls (for cost/performance tracking)
        "llm.call.started",
        "llm.call.completed",
        "llm.call.failed",
        # Pipeline
        "pipeline.step.completed",
        "pipeline.step.failed",
        # Tuning
        "tuning.action",
        # Workflow
        "workflow_started",
        "workflow_completed",
        "workflow_failed",
    }

    # Event type → decay priority
    PRIORITY_MAP = {
        # High priority (slow decay) - valuable learnings
        "audit.completed": DecayPriority.HIGH,
        "finding.verified": DecayPriority.HIGH,
        "fix.applied": DecayPriority.HIGH,
        "vulnerability_found": DecayPriority.HIGH,
        "verification_passed": DecayPriority.HIGH,
        # Medium priority - useful context
        "fix.failed": DecayPriority.MEDIUM,
        "scanner.failed": DecayPriority.MEDIUM,
        "agent.failed": DecayPriority.MEDIUM,
        "verification_failed": DecayPriority.MEDIUM,
        # Low priority - operational telemetry
        "llm.call.completed": DecayPriority.LOW,
        "scanner.completed": DecayPriority.LOW,
        # Ephemeral - transient events
        "llm.call.started": DecayPriority.EPHEMERAL,
        "scanner.started": DecayPriority.EPHEMERAL,
        "agent.started": DecayPriority.EPHEMERAL,
    }

    # Event type → EpisodeType mapping
    EPISODE_TYPE_MAP = {
        # Findings
        "finding.detected": EpisodeType.FINDING_DISCOVERED,
        "finding.verified": EpisodeType.FINDING_APPROVED,
        "finding.rejected": EpisodeType.FINDING_REJECTED,
        "vulnerability_found": EpisodeType.FINDING_DISCOVERED,
        # Fixes
        "fix.applied": EpisodeType.FIX_APPLIED,
        "fix.failed": EpisodeType.FIX_FAILED,
        "fix_applied": EpisodeType.FIX_APPLIED,
        "fix_failed": EpisodeType.FIX_FAILED,
        # Scans
        "audit.completed": EpisodeType.SCAN_COMPLETED,
        "security_scan_completed": EpisodeType.SCAN_COMPLETED,
        "scanner.started": EpisodeType.SCANNER_STARTED,
        "scanner.completed": EpisodeType.SCAN_COMPLETED,
        "scanner.failed": EpisodeType.SCANNER_FAILED,
        # Agents
        "agent.started": EpisodeType.AGENT_ACTION,
        "agent.completed": EpisodeType.AGENT_ACTION,
        "agent.failed": EpisodeType.AGENT_ACTION,
        # Tools
        "llm.call.started": EpisodeType.TOOL_USE,
        "llm.call.completed": EpisodeType.TOOL_USE,
        "llm.call.failed": EpisodeType.TOOL_USE,
    }

    def __init__(
        self,
        memory: Optional[HiveMemory] = None,
        capture_all: bool = False,
    ):
        """
        Initialize the brain event hook.

        Args:
            memory: HiveMemory instance (uses global if not provided)
            capture_all: If True, capture ALL events. If False, only CAPTURE_EVENTS.
        """
        self.capture_all = capture_all
        self._memory = memory
        self._subscribed = False
        self._unsubscribers: list = []
        self._capture_count = 0
        self._error_count = 0

    @property
    def memory(self) -> HiveMemory:
        """Lazy-load HiveMemory."""
        if self._memory is None:
            self._memory = get_hive_memory()
        return self._memory

    def start(self):
        """Start capturing events."""
        if self._subscribed:
            return

        event_bus = get_event_bus()

        if self.capture_all:
            # Subscribe to all events
            unsub = event_bus.subscribe("*", self._on_event)
            self._unsubscribers.append(unsub)
            logger.info("BrainEventHook started - capturing ALL events")
        else:
            # Subscribe to specific event types
            for event_type in self.CAPTURE_EVENTS:
                unsub = event_bus.subscribe(event_type, self._on_event)
                self._unsubscribers.append(unsub)
            # Also subscribe to uppercase versions (EventType enum)
            for event_type in self.CAPTURE_EVENTS:
                unsub = event_bus.subscribe(event_type.upper(), self._on_event)
                self._unsubscribers.append(unsub)
            logger.info(
                "BrainEventHook started - capturing %d event types",
                len(self.CAPTURE_EVENTS),
            )

        self._subscribed = True

    def stop(self):
        """Stop capturing events."""
        if not self._subscribed:
            return

        for unsub in self._unsubscribers:
            try:
                unsub()
            except Exception:
                pass

        self._unsubscribers.clear()
        self._subscribed = False
        logger.info(
            "BrainEventHook stopped - captured %d events, %d errors",
            self._capture_count,
            self._error_count,
        )

    async def _on_event(self, event: Event):
        """Convert event to episode and store."""
        try:
            episode = self._event_to_episode(event)
            self.memory.store_episode(episode)
            self._capture_count += 1

            # Debug log for high-priority captures
            event_type_lower = event.event_type.lower()
            if self.PRIORITY_MAP.get(event_type_lower) == DecayPriority.HIGH:
                logger.debug("Brain captured high-value: %s", event.event_type)

        except Exception as e:
            # Never crash on capture failure — graceful degradation
            self._error_count += 1
            logger.warning("Failed to capture event %s: %s", event.event_type, e)

    def _event_to_episode(self, event: Event) -> Episode:
        """Convert an Event to an Episode."""
        event_type_lower = event.event_type.lower()

        # Map to episode type
        episode_type = self.EPISODE_TYPE_MAP.get(
            event_type_lower,
            EpisodeType.OBSERVATION,  # Fallback
        )

        # Extract tags
        tags = self._extract_tags(event)

        # Generate summary
        summary = self._generate_summary(event)

        # Determine priority
        priority = self.PRIORITY_MAP.get(
            event_type_lower,
            DecayPriority.MEDIUM,  # Default
        )

        return Episode(
            event_type=episode_type,
            summary=summary,
            content=json.dumps(event.payload, default=str),
            source=f"event_hook:{event.source}" if event.source else "event_hook",
            tags=tags,
            decay_priority=priority,
            metadata={
                "event_id": event.event_id,
                "event_type": event.event_type,
                "correlation_id": event.correlation_id,
                "causation_id": event.causation_id,
                "original_source": event.source,
                "captured_at": datetime.now(timezone.utc).isoformat(),
            },
        )

    def _extract_tags(self, event: Event) -> list[str]:
        """Extract searchable tags from event payload."""
        tags = [event.event_type.lower()]
        payload = event.payload or {}

        # Extract common fields as tags
        tag_fields = {
            "repo": "repo",
            "file": "file",
            "pattern_id": "pattern",
            "severity": "severity",
            "scanner": "scanner",
            "language": "lang",
            "agent": "agent",
            "step_id": "step",
        }

        for field, prefix in tag_fields.items():
            if field in payload:
                tags.append(f"{prefix}:{payload[field]}")

        # Boolean outcome tags
        if payload.get("success") is True:
            tags.append("success")
        elif payload.get("success") is False:
            tags.append("failure")

        if "error" in payload:
            tags.append("has_error")

        return tags

    def _generate_summary(self, event: Event) -> str:
        """Generate human-readable summary of event."""
        payload = event.payload or {}
        event_type = event.event_type.lower()

        # Custom summaries for important events
        if event_type == "audit.completed":
            findings = payload.get("findings_count", payload.get("findings", 0))
            if isinstance(findings, list):
                findings = len(findings)
            return f"Audit completed with {findings} findings"

        elif event_type in ("finding.verified", "vulnerability_found"):
            title = payload.get("title", payload.get("name", "unknown"))
            severity = payload.get("severity", "")
            return f"Finding verified: {title}" + (f" ({severity})" if severity else "")

        elif event_type == "finding.rejected":
            title = payload.get("title", payload.get("name", "unknown"))
            reason = payload.get("reason", "")
            return f"Finding rejected: {title}" + (f" - {reason}" if reason else "")

        elif event_type in ("fix.applied", "fix_applied"):
            file = payload.get("file", payload.get("path", "unknown"))
            return f"Fix applied to {file}"

        elif event_type in ("fix.failed", "fix_failed"):
            error = payload.get("error", "unknown error")
            return f"Fix failed: {error[:100]}"

        elif event_type in ("scanner.failed", "scanner.error"):
            scanner = payload.get("scanner", "unknown")
            error = payload.get("error", "")
            return f"Scanner {scanner} failed" + (f": {error[:80]}" if error else "")

        elif event_type == "llm.call.completed":
            model = payload.get("model", "unknown")
            tokens = payload.get("tokens", payload.get("usage", {}).get("total_tokens", "?"))
            return f"LLM call completed ({model}, {tokens} tokens)"

        else:
            # Generic summary
            return f"{event.event_type}: {json.dumps(payload, default=str)[:100]}"

    def get_stats(self) -> dict:
        """Get capture statistics."""
        return {
            "subscribed": self._subscribed,
            "capture_count": self._capture_count,
            "error_count": self._error_count,
            "capture_all": self.capture_all,
            "event_types_configured": len(self.CAPTURE_EVENTS),
        }


# =============================================================================
# Singleton and convenience functions
# =============================================================================

_hook: Optional[BrainEventHook] = None


def get_brain_hook() -> BrainEventHook:
    """Get the global brain event hook."""
    global _hook
    if _hook is None:
        _hook = BrainEventHook()
    return _hook


def start_brain_capture(capture_all: bool = False):
    """
    Start brain event capture (call at app startup).

    Args:
        capture_all: If True, capture ALL events. Default captures only
                    high-value events defined in CAPTURE_EVENTS.
    """
    global _hook
    if _hook is None:
        _hook = BrainEventHook(capture_all=capture_all)
    _hook.start()


def stop_brain_capture():
    """Stop brain event capture (call at app shutdown)."""
    hook = get_brain_hook()
    hook.stop()


def get_capture_stats() -> dict:
    """Get brain capture statistics."""
    hook = get_brain_hook()
    return hook.get_stats()
