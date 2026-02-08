#!/usr/bin/env python3
"""
Provenance System - Cryptographically Signed Action Logs

As agents become more autonomous, they become targets (the "Autonomous Insider" threat).
This module implements Zero Trust for Agents through signed action logs.

Every agent decision is:
1. Signed with the agent's key
2. Chained to previous actions (like a blockchain)
3. Verified by the Overseer before execution

If the "Shared Brain" sees an unsigned or mismatched action,
it triggers a Security Lockdown.

Features:
- HMAC-SHA256 signing of all agent actions
- Tamper-evident action chain (previous hash linked)
- Anomaly detection for unexpected behavior
- Automatic lockdown on integrity failure

Usage:
    from bounty_hunter.types.provenance import ProvenanceTracker, ActionRecord

    tracker = ProvenanceTracker(project_root)

    # Record an action
    record = tracker.record_action(
        agent_id="audit-01",
        action_type="FINDING_REPORTED",
        payload={"finding_id": "SF-001", "severity": "P2"},
    )

    # Verify the chain
    if not tracker.verify_chain():
        tracker.trigger_lockdown()
"""

import hashlib
import hmac
import json
import logging
import os
import sqlite3
import threading
import uuid
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from pathlib import Path
from typing import Any, Optional

from agent_builder.hive.key_manager import AgentKeyManager

logger = logging.getLogger(__name__)


class ActionType(Enum):
    """Types of agent actions that get logged."""
    # Discovery
    SCAN_STARTED = "scan_started"
    SCAN_COMPLETED = "scan_completed"
    FINDING_DISCOVERED = "finding_discovered"
    FINDING_REPORTED = "finding_reported"

    # Critique
    CRITIQUE_REQUESTED = "critique_requested"
    CRITIQUE_COMPLETED = "critique_completed"
    FINDING_APPROVED = "finding_approved"
    FINDING_REJECTED = "finding_rejected"

    # Memory
    MEMORY_STORED = "memory_stored"
    MEMORY_RECALLED = "memory_recalled"
    MEMORY_DECAYED = "memory_decayed"

    # Communication
    MESSAGE_SENT = "message_sent"
    MESSAGE_RECEIVED = "message_received"

    # Execution
    CODE_ANALYZED = "code_analyzed"
    PATCH_GENERATED = "patch_generated"
    REPORT_DRAFTED = "report_drafted"

    # Security
    LOCKDOWN_TRIGGERED = "lockdown_triggered"
    LOCKDOWN_CLEARED = "lockdown_cleared"
    ANOMALY_DETECTED = "anomaly_detected"

    # Credentials (JIT)
    CREDENTIAL_ISSUED = "credential_issued"
    CREDENTIAL_VALIDATED = "credential_validated"
    CREDENTIAL_REVOKED = "credential_revoked"
    CREDENTIAL_EXPIRED = "credential_expired"

    # Tool Execution
    TOOL_INVOKED = "tool_invoked"
    TOOL_COMPLETED = "tool_completed"
    TOOL_OUTPUT_SIGNED = "tool_output_signed"


class LockdownReason(Enum):
    """Reasons for triggering security lockdown."""
    SIGNATURE_INVALID = "signature_invalid"
    CHAIN_BROKEN = "chain_broken"
    UNAUTHORIZED_ACTION = "unauthorized_action"
    ANOMALY_DETECTED = "anomaly_detected"
    MANUAL_TRIGGER = "manual_trigger"


@dataclass
class ActionRecord:
    """An immutable record of an agent action."""
    record_id: str
    agent_id: str
    action_type: ActionType
    timestamp: str
    payload: dict
    previous_hash: str  # Hash of previous record (chain link)
    signature: str  # HMAC signature
    metadata: dict = field(default_factory=dict)
    key_id: str = ""  # Key version used for signing (for rotation support)

    def __post_init__(self):
        if not self.record_id:
            self.record_id = str(uuid.uuid4())
        if not self.timestamp:
            self.timestamp = datetime.now().isoformat()

    def to_dict(self) -> dict:
        return {
            "record_id": self.record_id,
            "agent_id": self.agent_id,
            "action_type": self.action_type.value,
            "timestamp": self.timestamp,
            "payload": self.payload,
            "previous_hash": self.previous_hash,
            "signature": self.signature,
            "metadata": self.metadata,
            "key_id": self.key_id,
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict())

    @classmethod
    def from_dict(cls, data: dict) -> "ActionRecord":
        return cls(
            record_id=data["record_id"],
            agent_id=data["agent_id"],
            action_type=ActionType(data["action_type"]),
            timestamp=data["timestamp"],
            payload=data["payload"],
            previous_hash=data["previous_hash"],
            signature=data["signature"],
            metadata=data.get("metadata", {}),
            key_id=data.get("key_id", ""),
        )

    def compute_hash(self) -> str:
        """Compute hash of this record for chain linking."""
        content = f"{self.record_id}:{self.agent_id}:{self.action_type.value}:{self.timestamp}:{json.dumps(self.payload, sort_keys=True)}:{self.previous_hash}"
        return hashlib.sha256(content.encode()).hexdigest()

    def _signing_content(self) -> str:
        """Get the content string used for signing."""
        # SECURITY: previous_hash MUST be included to prevent chain splicing attacks
        return f"{self.record_id}:{self.agent_id}:{self.action_type.value}:{self.timestamp}:{json.dumps(self.payload, sort_keys=True)}:{self.previous_hash}"

    def compute_signature(self, secret: str | bytes) -> str:
        """Compute HMAC signature (legacy method for backwards compatibility)."""
        content = self._signing_content()
        if isinstance(secret, str):
            secret = secret.encode()
        return hmac.new(secret, content.encode(), hashlib.sha256).hexdigest()

    def verify_signature(self, secret: str | bytes) -> bool:
        """Verify the signature is valid (legacy method)."""
        expected = self.compute_signature(secret)
        return hmac.compare_digest(self.signature, expected)


@dataclass
class LockdownEvent:
    """A security lockdown event."""
    event_id: str
    reason: LockdownReason
    triggered_by: str  # Agent or system that triggered
    timestamp: str
    affected_agents: list[str] = field(default_factory=list)
    details: dict = field(default_factory=dict)
    resolved: bool = False
    resolved_at: str = ""
    resolution_notes: str = ""

    def to_dict(self) -> dict:
        return {
            "event_id": self.event_id,
            "reason": self.reason.value,
            "triggered_by": self.triggered_by,
            "timestamp": self.timestamp,
            "affected_agents": self.affected_agents,
            "details": self.details,
            "resolved": self.resolved,
            "resolved_at": self.resolved_at,
            "resolution_notes": self.resolution_notes,
        }


class AnomalyDetector:
    """
    Detects anomalous agent behavior.

    Thread-safe implementation using a lock to protect mutable state.
    """

    # Expected action patterns (state machine)
    EXPECTED_TRANSITIONS = {
        ActionType.SCAN_STARTED: [ActionType.FINDING_DISCOVERED, ActionType.SCAN_COMPLETED],
        ActionType.FINDING_DISCOVERED: [ActionType.CRITIQUE_REQUESTED, ActionType.FINDING_REPORTED],
        ActionType.CRITIQUE_REQUESTED: [ActionType.CRITIQUE_COMPLETED],
        ActionType.CRITIQUE_COMPLETED: [ActionType.FINDING_APPROVED, ActionType.FINDING_REJECTED],
        ActionType.FINDING_APPROVED: [ActionType.REPORT_DRAFTED],
    }

    # Actions that should never happen
    FORBIDDEN_SEQUENCES = [
        (ActionType.FINDING_REJECTED, ActionType.REPORT_DRAFTED),  # Can't report rejected finding
        (ActionType.LOCKDOWN_TRIGGERED, ActionType.FINDING_REPORTED),  # Can't report during lockdown
    ]

    def __init__(self):
        self._agent_states: dict[str, list[ActionType]] = {}
        self._action_counts: dict[str, dict[str, int]] = {}
        # SECURITY FIX (VULN-PROV-003): Thread lock to prevent race conditions
        self._lock = threading.Lock()

    def check_action(self, agent_id: str, action: ActionRecord) -> tuple[bool, str]:
        """
        Check if an action is anomalous.

        Returns (is_valid, reason) tuple.
        Thread-safe: uses lock to protect shared state.
        """
        # SECURITY FIX (VULN-PROV-003): All state access under lock
        with self._lock:
            # Initialize agent state if needed
            if agent_id not in self._agent_states:
                self._agent_states[agent_id] = []
                self._action_counts[agent_id] = {}

            recent_actions = self._agent_states[agent_id]
            action_counts = self._action_counts[agent_id]

            # Check for forbidden sequences
            if recent_actions:
                last_action = recent_actions[-1]
                for forbidden_prev, forbidden_next in self.FORBIDDEN_SEQUENCES:
                    if last_action == forbidden_prev and action.action_type == forbidden_next:
                        return False, f"Forbidden sequence: {forbidden_prev.value} -> {forbidden_next.value}"

            # Check for unexpected transitions
            if recent_actions and action.action_type != ActionType.LOCKDOWN_TRIGGERED:
                last_action = recent_actions[-1]
                expected = self.EXPECTED_TRANSITIONS.get(last_action, [])
                if expected and action.action_type not in expected:
                    # Not necessarily invalid, but unexpected
                    pass  # Could log warning

            # Check for action rate anomalies (e.g., too many findings too fast)
            action_key = action.action_type.value
            action_counts[action_key] = action_counts.get(action_key, 0) + 1

            if action.action_type == ActionType.FINDING_DISCOVERED:
                if action_counts[action_key] > 100:
                    return False, "Abnormal finding rate detected (possible false positive storm)"

            # Update state
            recent_actions.append(action.action_type)
            if len(recent_actions) > 50:
                recent_actions.pop(0)

            return True, "Action validated"

    def reset_agent(self, agent_id: str) -> None:
        """Reset state tracking for an agent. Thread-safe."""
        with self._lock:
            if agent_id in self._agent_states:
                del self._agent_states[agent_id]
            if agent_id in self._action_counts:
                del self._action_counts[agent_id]


class ProvenanceTracker:
    """
    Provenance Tracker - The integrity backbone of the hive.

    Maintains a tamper-evident log of all agent actions.
    Uses AgentKeyManager for persistent agent-specific keys.
    """

    # Genesis hash for the first record in the chain
    GENESIS_HASH = "0" * 64

    def __init__(
        self,
        project_root: Path,
        shared_secret: str = "",
        key_manager: AgentKeyManager = None,
    ):
        self.project_root = project_root
        self.db_dir = project_root / ".agent-builder" / "hive_memory"
        self.db_dir.mkdir(parents=True, exist_ok=True)
        self.db_path = self.db_dir / "provenance.db"

        # Use AgentKeyManager for persistent agent-specific keys
        sovereign_dir = project_root / ".sovereign"
        self.key_manager = key_manager or AgentKeyManager(sovereign_dir)

        # Fallback shared secret for backwards compatibility
        self.shared_secret = shared_secret or self._generate_secret()

        self._conn = sqlite3.connect(str(self.db_path))
        self._init_schema()

        self.anomaly_detector = AnomalyDetector()
        self._in_lockdown = False
        self._lockdown_event: Optional[LockdownEvent] = None
        # SECURITY FIX (VULN-PROV-005): Bypass flag for system-initiated actions
        self._system_action_in_progress = False

        logger.info("ProvenanceTracker initialized with AgentKeyManager")

    def _generate_secret(self) -> str:
        """Generate a random secret (fallback only)."""
        return hashlib.sha256(os.urandom(32)).hexdigest()

    def _init_schema(self) -> None:
        """Initialize database schema."""
        cursor = self._conn.cursor()

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS action_log (
                record_id TEXT PRIMARY KEY,
                agent_id TEXT NOT NULL,
                action_type TEXT NOT NULL,
                timestamp TEXT NOT NULL,
                payload TEXT NOT NULL,
                previous_hash TEXT NOT NULL,
                signature TEXT NOT NULL,
                metadata TEXT,
                record_hash TEXT NOT NULL,
                key_id TEXT DEFAULT ''
            )
        """)

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS lockdown_events (
                event_id TEXT PRIMARY KEY,
                reason TEXT NOT NULL,
                triggered_by TEXT NOT NULL,
                timestamp TEXT NOT NULL,
                affected_agents TEXT,
                details TEXT,
                resolved INTEGER DEFAULT 0,
                resolved_at TEXT,
                resolution_notes TEXT
            )
        """)

        cursor.execute("""
            CREATE INDEX IF NOT EXISTS idx_action_timestamp ON action_log(timestamp)
        """)
        cursor.execute("""
            CREATE INDEX IF NOT EXISTS idx_action_agent ON action_log(agent_id)
        """)

        self._conn.commit()

    def register_agent(self, agent_id: str, secret: str = "") -> str:
        """
        Register an agent with the KeyManager.

        Args:
            agent_id: Unique agent identifier
            secret: Ignored (keys are derived from master secret)

        Returns:
            key_id: The agent's key identifier
        """
        key_id = self.key_manager.register_agent(agent_id)
        logger.info(f"Registered agent {agent_id} with key_id {key_id}")
        return key_id

    def get_agent_secret(self, agent_id: str) -> bytes:
        """
        Get an agent's derived signing key.

        Returns bytes (derived key from KeyManager).
        """
        return self.key_manager.get_agent_key(agent_id)

    def get_agent_key_id(self, agent_id: str) -> str:
        """Get the current key_id for an agent."""
        info = self.key_manager.get_key_info(agent_id)
        return info["key_id"] if info else ""

    def record_action(
        self,
        agent_id: str,
        action_type: ActionType,
        payload: dict,
        metadata: dict = None,
    ) -> ActionRecord:
        """
        Record an agent action with signature and chain link.

        Uses AgentKeyManager for persistent agent-specific signing.
        Raises SecurityError if in lockdown or action is anomalous.
        """
        # Check lockdown - allow system actions and lockdown-related actions
        # SECURITY FIX (VULN-PROV-005): Use bypass flag for atomic system actions
        if self._in_lockdown and not self._system_action_in_progress:
            if action_type not in [ActionType.LOCKDOWN_TRIGGERED, ActionType.LOCKDOWN_CLEARED]:
                raise SecurityError("System is in lockdown - action blocked")

        # Get previous hash
        previous_hash = self._get_last_hash()

        # Get agent's key_id for this signature
        key_id = self.get_agent_key_id(agent_id) or f"key-{agent_id}-v1"

        # Create record with key_id
        record = ActionRecord(
            record_id=str(uuid.uuid4()),
            agent_id=agent_id,
            action_type=action_type,
            timestamp=datetime.now().isoformat(),
            payload=payload,
            previous_hash=previous_hash,
            signature="",  # Will be computed
            metadata=metadata or {},
            key_id=key_id,
        )

        # Sign the record using KeyManager
        content = record._signing_content()
        record.signature = self.key_manager.sign(agent_id, content)

        # Check for anomalies
        is_valid, reason = self.anomaly_detector.check_action(agent_id, record)
        if not is_valid:
            self.trigger_lockdown(
                LockdownReason.ANOMALY_DETECTED,
                agent_id,
                {"reason": reason, "action": action_type.value},
            )
            raise SecurityError(f"Anomaly detected: {reason}")

        # Compute and store hash
        record_hash = record.compute_hash()

        # Store in database
        cursor = self._conn.cursor()
        cursor.execute("""
            INSERT INTO action_log
            (record_id, agent_id, action_type, timestamp, payload, previous_hash, signature, metadata, record_hash, key_id)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            record.record_id,
            record.agent_id,
            record.action_type.value,
            record.timestamp,
            json.dumps(record.payload),
            record.previous_hash,
            record.signature,
            json.dumps(record.metadata),
            record_hash,
            record.key_id,
        ))
        self._conn.commit()

        return record

    def _get_last_hash(self) -> str:
        """Get the hash of the last record in the chain."""
        cursor = self._conn.cursor()
        cursor.execute("""
            SELECT record_hash FROM action_log
            ORDER BY timestamp DESC
            LIMIT 1
        """)
        row = cursor.fetchone()
        return row[0] if row else self.GENESIS_HASH

    def verify_chain(self) -> tuple[bool, list[str]]:
        """
        Verify the integrity of the entire action chain.

        SECURITY FIX (VULN-PROV-002): Uses historical keys for signature verification
        after key rotation by looking up the key_id stored with each record.

        Returns (is_valid, list of errors).
        """
        cursor = self._conn.cursor()
        cursor.execute("""
            SELECT record_id, agent_id, action_type, timestamp, payload,
                   previous_hash, signature, metadata, record_hash, key_id
            FROM action_log
            ORDER BY timestamp ASC
        """)

        errors = []
        expected_prev_hash = self.GENESIS_HASH

        for row in cursor.fetchall():
            record = ActionRecord(
                record_id=row[0],
                agent_id=row[1],
                action_type=ActionType(row[2]),
                timestamp=row[3],
                payload=json.loads(row[4]),
                previous_hash=row[5],
                signature=row[6],
                metadata=json.loads(row[7]) if row[7] else {},
                key_id=row[9] if len(row) > 9 and row[9] else "",
            )
            stored_hash = row[8]

            # Verify chain link
            if record.previous_hash != expected_prev_hash:
                errors.append(f"Chain broken at {record.record_id}: expected prev_hash {expected_prev_hash[:16]}..., got {record.previous_hash[:16]}...")

            # SECURITY FIX (VULN-PROV-002): Verify signature using historical key
            # Pass key_id to KeyManager.verify() for proper key version lookup
            content = record._signing_content()
            if not self.key_manager.verify(
                record.agent_id,
                content,
                record.signature,
                key_id=record.key_id if record.key_id else None
            ):
                errors.append(f"Invalid signature at {record.record_id}")

            # Verify hash
            computed_hash = record.compute_hash()
            if computed_hash != stored_hash:
                errors.append(f"Hash mismatch at {record.record_id}")

            expected_prev_hash = stored_hash

        return len(errors) == 0, errors

    def trigger_lockdown(
        self,
        reason: LockdownReason,
        triggered_by: str,
        details: dict = None,
    ) -> LockdownEvent:
        """Trigger a security lockdown."""
        self._in_lockdown = True

        event = LockdownEvent(
            event_id=str(uuid.uuid4()),
            reason=reason,
            triggered_by=triggered_by,
            timestamp=datetime.now().isoformat(),
            affected_agents=[],  # KeyManager manages agents, not _agent_secrets
            details=details or {},
        )

        self._lockdown_event = event

        # Store lockdown event
        cursor = self._conn.cursor()
        cursor.execute("""
            INSERT INTO lockdown_events
            (event_id, reason, triggered_by, timestamp, affected_agents, details)
            VALUES (?, ?, ?, ?, ?, ?)
        """, (
            event.event_id,
            event.reason.value,
            event.triggered_by,
            event.timestamp,
            json.dumps(event.affected_agents),
            json.dumps(event.details),
        ))
        self._conn.commit()

        # SECURITY FIX (VULN-PROV-005): Use bypass flag instead of temporarily
        # disabling lockdown to prevent race condition attacks
        self._system_action_in_progress = True
        try:
            self.record_action(
                agent_id="system",
                action_type=ActionType.LOCKDOWN_TRIGGERED,
                payload={"reason": reason.value, "event_id": event.event_id},
            )
        finally:
            self._system_action_in_progress = False

        return event

    def clear_lockdown(self, resolver: str, notes: str = "") -> bool:
        """Clear the security lockdown."""
        if not self._in_lockdown or not self._lockdown_event:
            return False

        # Update the lockdown event
        self._lockdown_event.resolved = True
        self._lockdown_event.resolved_at = datetime.now().isoformat()
        self._lockdown_event.resolution_notes = notes

        cursor = self._conn.cursor()
        cursor.execute("""
            UPDATE lockdown_events
            SET resolved = 1, resolved_at = ?, resolution_notes = ?
            WHERE event_id = ?
        """, (
            self._lockdown_event.resolved_at,
            notes,
            self._lockdown_event.event_id,
        ))
        self._conn.commit()

        self._in_lockdown = False

        # Record the clear action
        self.record_action(
            agent_id=resolver,
            action_type=ActionType.LOCKDOWN_CLEARED,
            payload={"event_id": self._lockdown_event.event_id, "notes": notes},
        )

        self._lockdown_event = None
        return True

    def is_in_lockdown(self) -> bool:
        """Check if system is in lockdown."""
        return self._in_lockdown

    def get_lockdown_status(self) -> Optional[dict]:
        """Get current lockdown status."""
        if not self._in_lockdown or not self._lockdown_event:
            return None
        return self._lockdown_event.to_dict()

    def get_agent_actions(
        self,
        agent_id: str,
        limit: int = 100,
        action_types: list[ActionType] = None,
    ) -> list[ActionRecord]:
        """Get recent actions for an agent."""
        # SECURITY FIX (VULN-PROV-001): Validate inputs before SQL query construction
        # Validate agent_id - alphanumeric, dash, underscore only
        if not agent_id or not all(c.isalnum() or c in '-_' for c in agent_id):
            raise ValueError(f"Invalid agent_id format: {agent_id}")

        # Validate limit is a reasonable positive integer
        if not isinstance(limit, int) or limit < 1 or limit > 10000:
            raise ValueError(f"Invalid limit: {limit} (must be 1-10000)")

        # Validate action_types contains only valid ActionType enum values
        if action_types:
            for t in action_types:
                if not isinstance(t, ActionType):
                    raise ValueError(f"Invalid action_type: {t} (must be ActionType enum)")

        cursor = self._conn.cursor()

        query = "SELECT * FROM action_log WHERE agent_id = ?"
        params: list = [agent_id]

        if action_types:
            # Safe: placeholders generated from validated enum list length
            placeholders = ",".join("?" * len(action_types))
            query += f" AND action_type IN ({placeholders})"
            params.extend([t.value for t in action_types])

        query += " ORDER BY timestamp DESC LIMIT ?"
        params.append(limit)

        cursor.execute(query, params)

        return [
            ActionRecord(
                record_id=row[0],
                agent_id=row[1],
                action_type=ActionType(row[2]),
                timestamp=row[3],
                payload=json.loads(row[4]),
                previous_hash=row[5],
                signature=row[6],
                metadata=json.loads(row[7]) if row[7] else {},
            )
            for row in cursor.fetchall()
        ]

    def get_stats(self) -> dict:
        """Get provenance statistics."""
        cursor = self._conn.cursor()

        cursor.execute("SELECT COUNT(*) FROM action_log")
        total_actions = cursor.fetchone()[0]

        cursor.execute("SELECT agent_id, COUNT(*) FROM action_log GROUP BY agent_id")
        by_agent = {row[0]: row[1] for row in cursor.fetchall()}

        cursor.execute("SELECT action_type, COUNT(*) FROM action_log GROUP BY action_type")
        by_type = {row[0]: row[1] for row in cursor.fetchall()}

        cursor.execute("SELECT COUNT(*) FROM lockdown_events WHERE resolved = 0")
        active_lockdowns = cursor.fetchone()[0]

        return {
            "total_actions": total_actions,
            "by_agent": by_agent,
            "by_type": by_type,
            "active_lockdowns": active_lockdowns,
            "chain_valid": self.verify_chain()[0],
            "in_lockdown": self._in_lockdown,
        }

    def close(self) -> None:
        """Close database connection."""
        self._conn.close()


class SecurityError(Exception):
    """Exception raised for security violations."""
    pass


# =============================================================================
# CLI for testing
# =============================================================================

if __name__ == "__main__":
    import tempfile

    print("Provenance Tracker - Signed Action Log Test")
    print("=" * 50)

    with tempfile.TemporaryDirectory() as tmpdir:
        tracker = ProvenanceTracker(Path(tmpdir))

        # Register agents
        audit_secret = tracker.register_agent("audit-01")
        mirror_secret = tracker.register_agent("mirror-01")

        print(f"\nRegistered agents with secrets")

        # Record some actions
        print("\nRecording actions...")

        r1 = tracker.record_action(
            agent_id="audit-01",
            action_type=ActionType.SCAN_STARTED,
            payload={"target": "safetensors", "scope": ["*.rs", "*.py"]},
        )
        print(f"  {r1.action_type.value}: {r1.record_id[:8]}...")

        r2 = tracker.record_action(
            agent_id="audit-01",
            action_type=ActionType.FINDING_DISCOVERED,
            payload={"finding_id": "SF-001", "severity": "P2", "type": "unsafe_usage"},
        )
        print(f"  {r2.action_type.value}: {r2.record_id[:8]}...")

        r3 = tracker.record_action(
            agent_id="audit-01",
            action_type=ActionType.CRITIQUE_REQUESTED,
            payload={"finding_id": "SF-001", "target_agent": "mirror-01"},
        )
        print(f"  {r3.action_type.value}: {r3.record_id[:8]}...")

        r4 = tracker.record_action(
            agent_id="mirror-01",
            action_type=ActionType.CRITIQUE_COMPLETED,
            payload={"finding_id": "SF-001", "groundedness_score": 0.92, "approved": True},
        )
        print(f"  {r4.action_type.value}: {r4.record_id[:8]}...")

        # Verify chain
        print("\nVerifying chain integrity...")
        is_valid, errors = tracker.verify_chain()
        print(f"  Chain valid: {is_valid}")
        if errors:
            for err in errors:
                print(f"  ERROR: {err}")

        # Get stats
        print("\nStatistics:")
        stats = tracker.get_stats()
        print(f"  Total actions: {stats['total_actions']}")
        print(f"  By agent: {stats['by_agent']}")
        print(f"  Chain valid: {stats['chain_valid']}")

        tracker.close()
