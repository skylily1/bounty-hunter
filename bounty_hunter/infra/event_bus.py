#!/usr/bin/env python3
"""
Event Bus - Central Nervous System for Agentic Systems Architecture

The EventBus enables a federation of specialized AI systems to communicate
via a standardized, event-driven protocol. Instead of direct function calls,
agents publish and subscribe to events.

This is the foundation for the "Next-Gen" architecture where:
- External best-in-class services (Devin, v0, etc.) can plug in
- Our security/governance systems remain the core differentiator
- Systems are completely decoupled and independently deployable

Usage:
    from bounty_hunter.infra.event_bus import EventBus, Event

    bus = EventBus()

    # Subscribe to events
    async def on_code_generated(event: Event):
        print(f"Code generated: {event.payload}")

    bus.subscribe("CODE_GENERATED", on_code_generated)

    # Publish events
    await bus.publish(Event(
        event_type="CODE_GENERATED",
        payload={"files": ["api/health.py"]},
        source="engineer-agent",
    ))
"""

import asyncio
import json
import logging
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Callable, Coroutine, Optional

logger = logging.getLogger(__name__)


# =============================================================================
# Event Types
# =============================================================================

class EventType(str, Enum):
    """Standard event types for the agentic systems architecture."""

    # Orchestration Events
    TASK_REQUESTED = "TASK_REQUESTED"
    PLAN_REQUESTED = "PLAN_REQUESTED"
    PLAN_APPROVED = "PLAN_APPROVED"
    PLAN_REJECTED = "PLAN_REJECTED"

    # Code Generation Events
    CODE_GENERATION_REQUESTED = "CODE_GENERATION_REQUESTED"
    CODE_GENERATED = "CODE_GENERATED"
    CODE_GENERATION_FAILED = "CODE_GENERATION_FAILED"

    # UI Generation Events
    UI_GENERATION_REQUESTED = "UI_GENERATION_REQUESTED"
    UI_GENERATED = "UI_GENERATED"

    # Security Events
    SECURITY_SCAN_REQUESTED = "SECURITY_SCAN_REQUESTED"
    SECURITY_SCAN_COMPLETED = "SECURITY_SCAN_COMPLETED"
    VULNERABILITY_FOUND = "VULNERABILITY_FOUND"
    FIX_REQUESTED = "FIX_REQUESTED"
    FIX_APPLIED = "FIX_APPLIED"
    FIX_FAILED = "FIX_FAILED"
    VERIFICATION_PASSED = "VERIFICATION_PASSED"
    VERIFICATION_FAILED = "VERIFICATION_FAILED"

    # Governance Events
    ATTESTATION_CREATED = "ATTESTATION_CREATED"
    APPROVAL_REQUIRED = "APPROVAL_REQUIRED"
    APPROVAL_GRANTED = "APPROVAL_GRANTED"
    APPROVAL_DENIED = "APPROVAL_DENIED"

    # Deployment Events
    DEPLOYMENT_REQUESTED = "DEPLOYMENT_REQUESTED"
    DEPLOYMENT_AUTHORIZED = "DEPLOYMENT_AUTHORIZED"
    DEPLOYMENT_COMPLETED = "DEPLOYMENT_COMPLETED"
    DEPLOYMENT_FAILED = "DEPLOYMENT_FAILED"

    # Lifecycle Events
    WORKFLOW_STARTED = "WORKFLOW_STARTED"
    WORKFLOW_COMPLETED = "WORKFLOW_COMPLETED"
    WORKFLOW_FAILED = "WORKFLOW_FAILED"

    # Custom/External Events
    CUSTOM = "CUSTOM"


# =============================================================================
# Event Data Structure
# =============================================================================

@dataclass
class Event:
    """
    An event that flows through the EventBus.

    Events are the lingua franca of the agentic systems architecture.
    They carry information about what happened, who did it, and what
    the next system in the chain should do.
    """

    event_type: str
    payload: dict = field(default_factory=dict)
    source: str = ""  # Which agent/system published this event
    correlation_id: str = ""  # Links related events in a workflow
    causation_id: str = ""  # The event that caused this event
    event_id: str = ""
    timestamp: str = ""
    metadata: dict = field(default_factory=dict)

    def __post_init__(self):
        if not self.event_id:
            self.event_id = f"evt-{uuid.uuid4().hex[:12]}"
        if not self.timestamp:
            self.timestamp = datetime.now(timezone.utc).isoformat()
        if not self.correlation_id:
            self.correlation_id = self.event_id  # Start new correlation chain

    def to_dict(self) -> dict:
        return {
            "event_id": self.event_id,
            "event_type": self.event_type,
            "payload": self.payload,
            "source": self.source,
            "correlation_id": self.correlation_id,
            "causation_id": self.causation_id,
            "timestamp": self.timestamp,
            "metadata": self.metadata,
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2)

    @classmethod
    def from_dict(cls, data: dict) -> "Event":
        return cls(
            event_id=data.get("event_id", ""),
            event_type=data.get("event_type", "CUSTOM"),
            payload=data.get("payload", {}),
            source=data.get("source", ""),
            correlation_id=data.get("correlation_id", ""),
            causation_id=data.get("causation_id", ""),
            timestamp=data.get("timestamp", ""),
            metadata=data.get("metadata", {}),
        )

    def derive(self, event_type: str, payload: dict, source: str = "") -> "Event":
        """Create a new event caused by this one, preserving correlation."""
        return Event(
            event_type=event_type,
            payload=payload,
            source=source or self.source,
            correlation_id=self.correlation_id,
            causation_id=self.event_id,
        )


# Type alias for event handlers
EventHandler = Callable[[Event], Coroutine[Any, Any, None]]


# =============================================================================
# Event Bus Implementation
# =============================================================================

class EventBus:
    """
    Central event bus for the agentic systems architecture.

    The EventBus is the communication backbone that allows independent
    AI systems to collaborate without direct coupling. Systems subscribe
    to events they care about and publish events when they complete work.

    This implementation is in-memory and suitable for single-process use.
    For production/distributed use, swap with Redis Pub/Sub or Kafka.
    """

    def __init__(self, name: str = "default"):
        self.name = name
        self._subscribers: dict[str, list[EventHandler]] = {}
        self._wildcard_subscribers: list[EventHandler] = []
        self._event_history: list[Event] = []
        self._max_history: int = 1000
        self._running = False
        self._event_queue: asyncio.Queue[Event] = asyncio.Queue()
        self._processor_task: Optional[asyncio.Task] = None

        logger.info(f"EventBus '{name}' initialized")

    # -------------------------------------------------------------------------
    # Subscription Management
    # -------------------------------------------------------------------------

    def subscribe(
        self,
        event_type: str,
        handler: EventHandler,
    ) -> Callable[[], None]:
        """
        Subscribe to events of a specific type.

        Args:
            event_type: The event type to subscribe to (or "*" for all events)
            handler: Async function to call when event is received

        Returns:
            Unsubscribe function
        """
        if event_type == "*":
            self._wildcard_subscribers.append(handler)
            logger.debug(f"Subscribed wildcard handler: {handler.__name__}")

            def unsubscribe():
                self._wildcard_subscribers.remove(handler)
            return unsubscribe

        if event_type not in self._subscribers:
            self._subscribers[event_type] = []

        self._subscribers[event_type].append(handler)
        logger.debug(f"Subscribed to {event_type}: {handler.__name__}")

        def unsubscribe():
            self._subscribers[event_type].remove(handler)

        return unsubscribe

    def subscribe_many(
        self,
        event_types: list[str],
        handler: EventHandler,
    ) -> Callable[[], None]:
        """Subscribe to multiple event types with the same handler."""
        unsubscribers = [self.subscribe(et, handler) for et in event_types]

        def unsubscribe_all():
            for unsub in unsubscribers:
                unsub()

        return unsubscribe_all

    # -------------------------------------------------------------------------
    # Publishing
    # -------------------------------------------------------------------------

    async def publish(self, event: Event) -> None:
        """
        Publish an event to all subscribers.

        Args:
            event: The event to publish
        """
        logger.info(
            f"[{self.name}] Publishing: {event.event_type} "
            f"(id={event.event_id[:12]}, source={event.source})"
        )

        # Store in history
        self._event_history.append(event)
        if len(self._event_history) > self._max_history:
            self._event_history = self._event_history[-self._max_history:]

        # Get all handlers for this event type
        handlers = list(self._wildcard_subscribers)
        if event.event_type in self._subscribers:
            handlers.extend(self._subscribers[event.event_type])

        if not handlers:
            logger.debug(f"No subscribers for {event.event_type}")
            return

        # Call all handlers concurrently
        tasks = [self._safe_call(handler, event) for handler in handlers]
        await asyncio.gather(*tasks)

    async def _safe_call(self, handler: EventHandler, event: Event) -> None:
        """Call handler with error handling."""
        try:
            await handler(event)
        except Exception as e:
            logger.error(
                f"Handler {handler.__name__} failed for {event.event_type}: {e}"
            )

    def publish_sync(self, event: Event) -> None:
        """Synchronous publish for non-async contexts."""
        try:
            loop = asyncio.get_running_loop()
            loop.create_task(self.publish(event))
        except RuntimeError:
            # No running loop, create one
            asyncio.run(self.publish(event))

    # -------------------------------------------------------------------------
    # Background Processing (for queue-based operation)
    # -------------------------------------------------------------------------

    async def start(self) -> None:
        """Start the event bus processor (for queue-based operation)."""
        if self._running:
            return

        self._running = True
        self._processor_task = asyncio.create_task(self._process_queue())
        logger.info(f"EventBus '{self.name}' started")

    async def stop(self) -> None:
        """Stop the event bus processor."""
        self._running = False
        if self._processor_task:
            self._processor_task.cancel()
            try:
                await self._processor_task
            except asyncio.CancelledError:
                pass
        logger.info(f"EventBus '{self.name}' stopped")

    async def enqueue(self, event: Event) -> None:
        """Add event to queue for async processing."""
        await self._event_queue.put(event)

    async def _process_queue(self) -> None:
        """Process events from the queue."""
        while self._running:
            try:
                event = await asyncio.wait_for(
                    self._event_queue.get(),
                    timeout=1.0,
                )
                await self.publish(event)
            except asyncio.TimeoutError:
                continue
            except asyncio.CancelledError:
                break

    # -------------------------------------------------------------------------
    # Utilities
    # -------------------------------------------------------------------------

    def get_history(
        self,
        event_type: Optional[str] = None,
        correlation_id: Optional[str] = None,
        limit: int = 100,
    ) -> list[Event]:
        """Get event history, optionally filtered."""
        events = self._event_history

        if event_type:
            events = [e for e in events if e.event_type == event_type]

        if correlation_id:
            events = [e for e in events if e.correlation_id == correlation_id]

        return events[-limit:]

    def get_workflow_trace(self, correlation_id: str) -> list[Event]:
        """Get all events in a workflow by correlation ID."""
        return [e for e in self._event_history if e.correlation_id == correlation_id]

    def clear_history(self) -> None:
        """Clear event history."""
        self._event_history.clear()

    @property
    def subscriber_count(self) -> int:
        """Total number of subscriptions."""
        count = len(self._wildcard_subscribers)
        for handlers in self._subscribers.values():
            count += len(handlers)
        return count


# =============================================================================
# Global Event Bus Instance
# =============================================================================

_global_bus: Optional[EventBus] = None


def get_event_bus() -> EventBus:
    """Get or create the global event bus instance."""
    global _global_bus
    if _global_bus is None:
        _global_bus = EventBus(name="global")
    return _global_bus


def reset_event_bus() -> None:
    """Reset the global event bus (for testing)."""
    global _global_bus
    _global_bus = None
