"""
Procedural Memory — Learned sequences of actions that work.

Part 5 of Durable Brain Architecture. Unlike semantic memory (facts and patterns),
procedural memory stores HOW-TO knowledge — sequences of actions that successfully
resolved situations.

Example:
    Trigger: "solc not found"
    Procedure:
        1. pip install solc-select
        2. solc-select install 0.8.19
        3. solc-select use 0.8.19
    Result: SUCCESS

Usage:
    from bounty_hunter.brain.procedural_memory import get_procedural_memory

    procedural = get_procedural_memory()

    # Find procedure for a situation
    procedure = procedural.find_procedure("solc not found")
    if procedure:
        for step in procedure.steps:
            print(f"Step {step['order']}: {step['action']}")

    # Learn from a successful action trace
    await procedural.learn_from_success_trace(
        trigger="mythril timeout",
        action_trace=[
            {"action": "increase timeout to 600s", "result": "success"},
        ],
        outcome="success",
    )
"""

import hashlib
import json
import logging
import sqlite3
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from bounty_hunter.memory.memory_tiers import (
    HiveMemory,
    get_hive_memory,
)

logger = logging.getLogger(__name__)


@dataclass
class Step:
    """A single step in a procedure."""

    order: int  # 1-indexed position
    action: str  # Description of the action
    result: str  # Expected result
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class Procedure:
    """A learned sequence of actions."""

    procedure_id: str
    name: str
    description: str
    trigger: str  # What triggers this procedure
    steps: list[Step]  # Ordered steps
    success_rate: float  # 0.0 to 1.0
    times_used: int
    last_used: datetime
    prerequisites: list[str] = field(default_factory=list)  # Required before execution
    tags: list[str] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_prompt_text(self) -> str:
        """Format procedure for inclusion in prompts."""
        parts = [
            f"**Procedure: {self.name}**",
            f"Trigger: {self.trigger}",
            f"Success rate: {self.success_rate:.0%} ({self.times_used} uses)",
            "",
            "Steps:",
        ]

        for step in self.steps:
            parts.append(f"  {step.order}. {step.action}")
            if step.result != "success":
                parts.append(f"     Expected: {step.result}")

        if self.prerequisites:
            parts.append("")
            parts.append("Prerequisites: " + ", ".join(self.prerequisites))

        return "\n".join(parts)


class ProceduralMemory:
    """
    How-to knowledge — sequences of actions that work.

    Learned from successful action traces:
    1. Detected: solc not found
    2. Action: pip install solc-select
    3. Action: solc-select install 0.8.19
    4. Result: SUCCESS

    → Procedure: "fix_missing_solc"
    """

    def __init__(
        self,
        db_path: Optional[Path] = None,
        memory: Optional[HiveMemory] = None,
    ):
        """
        Initialize procedural memory.

        Args:
            db_path: Path to SQLite database
            memory: HiveMemory instance for correlating with episodes
        """
        if db_path is None:
            db_path = Path.home() / ".agent-builder" / "brain" / "procedural.db"
        db_path.parent.mkdir(parents=True, exist_ok=True)

        self.db_path = db_path
        self._memory = memory
        self._init_db()

    @property
    def memory(self) -> HiveMemory:
        """Lazy-load HiveMemory."""
        if self._memory is None:
            self._memory = get_hive_memory()
        return self._memory

    def _init_db(self):
        """Initialize database tables."""
        with sqlite3.connect(self.db_path) as conn:
            conn.executescript("""
                CREATE TABLE IF NOT EXISTS procedures (
                    procedure_id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    description TEXT,
                    trigger TEXT NOT NULL,
                    steps TEXT NOT NULL,  -- JSON array
                    success_rate REAL DEFAULT 1.0,
                    times_used INTEGER DEFAULT 1,
                    last_used TEXT,
                    prerequisites TEXT,  -- JSON array
                    tags TEXT,           -- JSON array
                    metadata TEXT        -- JSON object
                );

                CREATE INDEX IF NOT EXISTS idx_procedures_trigger
                ON procedures(trigger);

                CREATE INDEX IF NOT EXISTS idx_procedures_success_rate
                ON procedures(success_rate DESC);

                CREATE TABLE IF NOT EXISTS action_traces (
                    trace_id TEXT PRIMARY KEY,
                    trigger TEXT NOT NULL,
                    steps TEXT NOT NULL,  -- JSON array
                    outcome TEXT NOT NULL,
                    timestamp TEXT NOT NULL,
                    procedure_id TEXT,    -- Link to created procedure
                    metadata TEXT
                );

                CREATE INDEX IF NOT EXISTS idx_traces_trigger
                ON action_traces(trigger);
            """)

    # =========================================================================
    # Procedure Operations
    # =========================================================================

    def store_procedure(self, procedure: Procedure) -> bool:
        """Store or update a procedure."""
        try:
            with sqlite3.connect(self.db_path) as conn:
                conn.execute(
                    """
                    INSERT OR REPLACE INTO procedures
                    (procedure_id, name, description, trigger, steps,
                     success_rate, times_used, last_used, prerequisites, tags, metadata)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                    (
                        procedure.procedure_id,
                        procedure.name,
                        procedure.description,
                        procedure.trigger,
                        json.dumps([
                            {
                                "order": s.order,
                                "action": s.action,
                                "result": s.result,
                                "metadata": s.metadata,
                            }
                            for s in procedure.steps
                        ]),
                        procedure.success_rate,
                        procedure.times_used,
                        procedure.last_used.isoformat(),
                        json.dumps(procedure.prerequisites),
                        json.dumps(procedure.tags),
                        json.dumps(procedure.metadata),
                    ),
                )
            return True
        except Exception as e:
            logger.error("Failed to store procedure %s: %s", procedure.procedure_id, e)
            return False

    def get_procedure(self, procedure_id: str) -> Optional[Procedure]:
        """Get a procedure by ID."""
        with sqlite3.connect(self.db_path) as conn:
            conn.row_factory = sqlite3.Row
            row = conn.execute(
                "SELECT * FROM procedures WHERE procedure_id = ?",
                (procedure_id,),
            ).fetchone()

            if row:
                return self._row_to_procedure(row)
            return None

    def find_procedure(self, trigger: str) -> Optional[Procedure]:
        """
        Find the best procedure for a trigger.

        Searches by trigger substring, ordered by success rate and usage.
        """
        with sqlite3.connect(self.db_path) as conn:
            conn.row_factory = sqlite3.Row
            row = conn.execute(
                """
                SELECT * FROM procedures
                WHERE trigger LIKE ?
                ORDER BY success_rate DESC, times_used DESC
                LIMIT 1
            """,
                (f"%{trigger}%",),
            ).fetchone()

            if row:
                return self._row_to_procedure(row)
            return None

    def find_procedures_for_context(
        self,
        context: str,
        limit: int = 5,
        min_success_rate: float = 0.0,
    ) -> list[Procedure]:
        """Find procedures relevant to current context."""
        words = [w.lower() for w in context.split() if len(w) > 2]
        if not words:
            return []

        with sqlite3.connect(self.db_path) as conn:
            conn.row_factory = sqlite3.Row

            conditions = " OR ".join(["LOWER(trigger) LIKE ?" for _ in words])
            params = [f"%{w}%" for w in words]
            params.extend([min_success_rate, limit])

            rows = conn.execute(
                f"""
                SELECT * FROM procedures
                WHERE ({conditions})
                AND success_rate >= ?
                ORDER BY success_rate DESC, times_used DESC
                LIMIT ?
            """,
                params,
            ).fetchall()

            return [self._row_to_procedure(r) for r in rows]

    def find_procedures_by_tag(self, tag: str, limit: int = 10) -> list[Procedure]:
        """Find procedures with a specific tag."""
        with sqlite3.connect(self.db_path) as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute(
                """
                SELECT * FROM procedures
                WHERE tags LIKE ?
                ORDER BY success_rate DESC, times_used DESC
                LIMIT ?
            """,
                (f'%"{tag}"%', limit),
            ).fetchall()

            return [self._row_to_procedure(r) for r in rows]

    def update_procedure_stats(
        self,
        procedure_id: str,
        success: bool,
    ) -> bool:
        """Update procedure statistics after use."""
        procedure = self.get_procedure(procedure_id)
        if not procedure:
            return False

        # Update success rate
        new_times_used = procedure.times_used + 1
        if success:
            procedure.success_rate = (
                procedure.success_rate * procedure.times_used + 1.0
            ) / new_times_used
        else:
            procedure.success_rate = (
                procedure.success_rate * procedure.times_used
            ) / new_times_used

        procedure.times_used = new_times_used
        procedure.last_used = datetime.now(timezone.utc)

        return self.store_procedure(procedure)

    def delete_procedure(self, procedure_id: str) -> bool:
        """Delete a procedure."""
        try:
            with sqlite3.connect(self.db_path) as conn:
                conn.execute(
                    "DELETE FROM procedures WHERE procedure_id = ?",
                    (procedure_id,),
                )
            return True
        except Exception as e:
            logger.error("Failed to delete procedure %s: %s", procedure_id, e)
            return False

    def get_all_procedures(self, limit: int = 100) -> list[Procedure]:
        """Get all procedures ordered by success rate."""
        with sqlite3.connect(self.db_path) as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute(
                """
                SELECT * FROM procedures
                ORDER BY success_rate DESC, times_used DESC
                LIMIT ?
            """,
                (limit,),
            ).fetchall()

            return [self._row_to_procedure(r) for r in rows]

    def _row_to_procedure(self, row: sqlite3.Row) -> Procedure:
        """Convert a database row to a Procedure."""
        steps_data = json.loads(row["steps"])
        steps = [
            Step(
                order=s["order"],
                action=s["action"],
                result=s.get("result", "success"),
                metadata=s.get("metadata", {}),
            )
            for s in steps_data
        ]

        return Procedure(
            procedure_id=row["procedure_id"],
            name=row["name"],
            description=row["description"] or "",
            trigger=row["trigger"],
            steps=steps,
            success_rate=row["success_rate"],
            times_used=row["times_used"],
            last_used=datetime.fromisoformat(row["last_used"]),
            prerequisites=json.loads(row["prerequisites"] or "[]"),
            tags=json.loads(row["tags"] or "[]"),
            metadata=json.loads(row["metadata"] or "{}"),
        )

    # =========================================================================
    # Learning from Action Traces
    # =========================================================================

    async def learn_from_success_trace(
        self,
        trigger: str,
        action_trace: list[dict],
        outcome: str,
    ) -> Optional[Procedure]:
        """
        Learn a procedure from a successful action trace.

        Args:
            trigger: What triggered the actions
            action_trace: List of {"action": str, "result": str} dicts
            outcome: Final outcome ("success" or "failure")

        Returns:
            Created procedure if successful, None otherwise
        """
        if outcome != "success" or len(action_trace) < 1:
            return None

        # Record the trace
        trace_id = self._generate_trace_id(trigger, action_trace)
        self._store_trace(trace_id, trigger, action_trace, outcome)

        # Check for existing procedure
        existing = self.find_procedure(trigger)
        if existing:
            # Update existing procedure's stats
            self.update_procedure_stats(existing.procedure_id, success=True)
            return existing

        # Check if we have enough traces to create a procedure
        similar_traces = self._get_similar_traces(trigger, min_count=2)
        if len(similar_traces) < 2:
            # Not enough data yet
            return None

        # Create procedure from traces
        procedure = self._create_procedure_from_traces(trigger, similar_traces)
        if procedure:
            self.store_procedure(procedure)
            logger.info(
                "Learned new procedure '%s' from %d traces",
                procedure.name,
                len(similar_traces),
            )
        return procedure

    async def learn_from_episode_traces(self, days: int = 7) -> int:
        """
        Extract procedures from recent episode action traces.

        Looks for episodes with action_trace metadata and learns
        procedures from successful sequences.

        Args:
            days: Look back this many days

        Returns:
            Number of procedures learned
        """
        episodes = self.memory.l2.get_recent_episodes(days=days)
        procedures_learned = 0

        for ep in episodes:
            metadata = ep.metadata or {}

            # Look for action traces
            action_trace = metadata.get("action_trace")
            if not action_trace or not isinstance(action_trace, list):
                continue

            # Check for success
            if not metadata.get("success"):
                continue

            # Extract trigger
            trigger = metadata.get("trigger") or metadata.get("error")
            if not trigger:
                continue

            procedure = await self.learn_from_success_trace(
                trigger=trigger,
                action_trace=action_trace,
                outcome="success",
            )
            if procedure:
                procedures_learned += 1

        return procedures_learned

    def _generate_trace_id(self, trigger: str, action_trace: list[dict]) -> str:
        """Generate a unique trace ID."""
        # Include timestamp to ensure each trace is unique
        content = json.dumps({
            "trigger": trigger,
            "trace": action_trace,
            "ts": datetime.now(timezone.utc).isoformat(),
        }, sort_keys=True)
        return f"trace-{hashlib.sha256(content.encode()).hexdigest()[:12]}"

    def _generate_procedure_id(self, trigger: str) -> str:
        """Generate a stable procedure ID from trigger."""
        h = hashlib.sha256(trigger.encode()).hexdigest()[:8]
        return f"proc-{h}"

    def _store_trace(
        self,
        trace_id: str,
        trigger: str,
        action_trace: list[dict],
        outcome: str,
    ):
        """Store an action trace."""
        try:
            with sqlite3.connect(self.db_path) as conn:
                conn.execute(
                    """
                    INSERT OR REPLACE INTO action_traces
                    (trace_id, trigger, steps, outcome, timestamp, metadata)
                    VALUES (?, ?, ?, ?, ?, ?)
                """,
                    (
                        trace_id,
                        trigger,
                        json.dumps(action_trace),
                        outcome,
                        datetime.now(timezone.utc).isoformat(),
                        "{}",
                    ),
                )
        except Exception as e:
            logger.warning("Failed to store trace: %s", e)

    def _get_similar_traces(self, trigger: str, min_count: int = 2) -> list[dict]:
        """Get similar action traces for a trigger."""
        with sqlite3.connect(self.db_path) as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute(
                """
                SELECT * FROM action_traces
                WHERE trigger LIKE ? AND outcome = 'success'
                ORDER BY timestamp DESC
                LIMIT 10
            """,
                (f"%{trigger}%",),
            ).fetchall()

            return [
                {
                    "trace_id": r["trace_id"],
                    "trigger": r["trigger"],
                    "steps": json.loads(r["steps"]),
                    "outcome": r["outcome"],
                }
                for r in rows
            ]

    def _create_procedure_from_traces(
        self,
        trigger: str,
        traces: list[dict],
    ) -> Optional[Procedure]:
        """Create a procedure from similar traces."""
        if not traces:
            return None

        # Use the most recent successful trace as the template
        template = traces[0]
        action_trace = template["steps"]

        if not action_trace:
            return None

        # Create steps
        steps = [
            Step(
                order=i + 1,
                action=step.get("action", str(step)),
                result=step.get("result", "success"),
            )
            for i, step in enumerate(action_trace)
        ]

        # Generate name from trigger
        name = f"handle_{trigger[:30].replace(' ', '_').replace(':', '_')}"

        return Procedure(
            procedure_id=self._generate_procedure_id(trigger),
            name=name,
            description=f"Learned procedure for: {trigger}",
            trigger=trigger,
            steps=steps,
            success_rate=1.0,  # Initial success
            times_used=len(traces),
            last_used=datetime.now(timezone.utc),
            tags=["learned", "auto-generated"],
        )

    # =========================================================================
    # Statistics
    # =========================================================================

    def get_stats(self) -> dict:
        """Get procedural memory statistics."""
        with sqlite3.connect(self.db_path) as conn:
            proc_count = conn.execute(
                "SELECT COUNT(*) FROM procedures"
            ).fetchone()[0]

            trace_count = conn.execute(
                "SELECT COUNT(*) FROM action_traces"
            ).fetchone()[0]

            avg_success = conn.execute(
                "SELECT AVG(success_rate) FROM procedures"
            ).fetchone()[0]

            total_uses = conn.execute(
                "SELECT SUM(times_used) FROM procedures"
            ).fetchone()[0]

        return {
            "procedure_count": proc_count,
            "trace_count": trace_count,
            "avg_success_rate": avg_success or 0.0,
            "total_uses": total_uses or 0,
        }


# =============================================================================
# Singleton and convenience functions
# =============================================================================

_procedural: Optional[ProceduralMemory] = None


def get_procedural_memory() -> ProceduralMemory:
    """Get the global procedural memory instance."""
    global _procedural
    if _procedural is None:
        _procedural = ProceduralMemory()
    return _procedural


def find_procedure_for_trigger(trigger: str) -> Optional[Procedure]:
    """Convenience function to find a procedure for a trigger."""
    return get_procedural_memory().find_procedure(trigger)


async def learn_procedure(
    trigger: str,
    action_trace: list[dict],
    outcome: str = "success",
) -> Optional[Procedure]:
    """Convenience function to learn a procedure from an action trace."""
    return await get_procedural_memory().learn_from_success_trace(
        trigger, action_trace, outcome
    )
