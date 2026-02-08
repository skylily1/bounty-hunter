"""
Tuning Action Store — Track lever adjustments for revert and learning.

Tracks every tuning action (pattern skip, threshold change, scanner toggle)
for revert capability and brain learning optimization.

Features:
- Session management: group related actions together
- Action recording: what was changed, from/to values, file paths
- Outcome tracking: correlate actions with metric changes
- Revert: undo single actions or entire sessions
- Brain learning: find effective/harmful actions

Storage: ~/.agent-builder/data/tuning_actions.db
"""

from __future__ import annotations

import json
import logging
import sqlite3
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

logger = logging.getLogger(__name__)


# =============================================================================
# Data Classes
# =============================================================================


@dataclass
class TuningActionRecord:
    """Single lever adjustment."""

    id: str
    session_id: str
    timestamp: str
    action: str  # ADD_TO_ALWAYS_SKIP, DISABLE_SCANNER, SET_THRESHOLD, etc.
    target: str  # Pattern ID, scanner name, threshold name
    old_value: Any
    new_value: Any
    scope: str = "runtime"  # runtime | project | global
    file_path: Optional[str] = None
    reason: Optional[str] = None
    recommendation_id: Optional[str] = None
    outcome_id: Optional[str] = None


@dataclass
class TuningSessionRecord:
    """Group of actions in one tuning loop."""

    id: str
    timestamp: str
    repo_name: str
    audit_id: Optional[str]
    metrics_before: dict
    config_snapshot_before: dict
    metrics_after: Optional[dict] = None
    config_snapshot_after: Optional[dict] = None
    mode: str = "interactive"
    iterations: int = 0
    status: str = "in_progress"
    net_precision_change: Optional[float] = None
    net_recall_change: Optional[float] = None
    net_f1_change: Optional[float] = None
    actions: list[TuningActionRecord] = field(default_factory=list)


@dataclass
class TuningOutcomeRecord:
    """Metric change attributed to an action."""

    id: str
    action_id: str
    timestamp: str
    precision_after: float
    recall_after: float
    f1_after: float
    findings_after: int
    precision_delta: float
    recall_delta: float
    f1_delta: float
    findings_delta: int
    attribution_confidence: float = 0.5
    repo_type: Optional[str] = None
    pattern_category: Optional[str] = None


# =============================================================================
# Database Schema
# =============================================================================

SCHEMA = """
-- Individual lever adjustment
CREATE TABLE IF NOT EXISTS tuning_actions (
    id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL,
    timestamp TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT NOT NULL,
    old_value TEXT,
    new_value TEXT NOT NULL,
    scope TEXT DEFAULT 'runtime',
    file_path TEXT,
    reason TEXT,
    recommendation_id TEXT,
    outcome_id TEXT,
    FOREIGN KEY (session_id) REFERENCES tuning_sessions(id)
);

-- Group of actions applied together
CREATE TABLE IF NOT EXISTS tuning_sessions (
    id TEXT PRIMARY KEY,
    timestamp TEXT NOT NULL,
    repo_name TEXT NOT NULL,
    audit_id TEXT,
    metrics_before TEXT NOT NULL,
    config_snapshot_before TEXT,
    metrics_after TEXT,
    config_snapshot_after TEXT,
    mode TEXT DEFAULT 'interactive',
    iterations INTEGER DEFAULT 0,
    status TEXT DEFAULT 'in_progress',
    net_precision_change REAL,
    net_recall_change REAL,
    net_f1_change REAL
);

-- Correlate actions with metric changes
CREATE TABLE IF NOT EXISTS tuning_outcomes (
    id TEXT PRIMARY KEY,
    action_id TEXT NOT NULL,
    timestamp TEXT NOT NULL,
    precision_after REAL,
    recall_after REAL,
    f1_after REAL,
    findings_after INTEGER,
    precision_delta REAL,
    recall_delta REAL,
    f1_delta REAL,
    findings_delta INTEGER,
    attribution_confidence REAL DEFAULT 0.5,
    repo_type TEXT,
    pattern_category TEXT,
    FOREIGN KEY (action_id) REFERENCES tuning_actions(id)
);

-- Indexes for efficient queries
CREATE INDEX IF NOT EXISTS idx_actions_session ON tuning_actions(session_id);
CREATE INDEX IF NOT EXISTS idx_actions_target ON tuning_actions(target);
CREATE INDEX IF NOT EXISTS idx_sessions_repo ON tuning_sessions(repo_name);
CREATE INDEX IF NOT EXISTS idx_sessions_status ON tuning_sessions(status);
CREATE INDEX IF NOT EXISTS idx_outcomes_action ON tuning_outcomes(action_id);
"""


# =============================================================================
# Tuning Action Store
# =============================================================================


class TuningActionStore:
    """Store for tuning actions with revert and learning capabilities."""

    DEFAULT_PATH = Path.home() / ".agent-builder" / "data" / "tuning_actions.db"

    def __init__(self, db_path: Optional[Path] = None):
        self.db_path = db_path or self.DEFAULT_PATH
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _init_db(self) -> None:
        """Initialize database tables."""
        conn = sqlite3.connect(str(self.db_path))
        try:
            conn.executescript(SCHEMA)
            conn.commit()
        finally:
            conn.close()

    # =========================================================================
    # Session Management
    # =========================================================================

    def start_session(
        self,
        repo_name: str,
        metrics_before: dict,
        config_snapshot: dict,
        audit_id: Optional[str] = None,
        mode: str = "interactive",
    ) -> str:
        """Start a new tuning session. Returns session ID."""
        session_id = f"TUNE-{uuid.uuid4().hex[:8].upper()}"
        timestamp = datetime.now(timezone.utc).isoformat()

        conn = sqlite3.connect(str(self.db_path))
        try:
            conn.execute(
                """
                INSERT INTO tuning_sessions
                (id, timestamp, repo_name, audit_id, metrics_before,
                 config_snapshot_before, mode, status)
                VALUES (?, ?, ?, ?, ?, ?, ?, 'in_progress')
                """,
                (
                    session_id,
                    timestamp,
                    repo_name,
                    audit_id,
                    json.dumps(metrics_before),
                    json.dumps(config_snapshot),
                    mode,
                ),
            )
            conn.commit()
            logger.info("Started tuning session %s for %s", session_id, repo_name)
            return session_id
        finally:
            conn.close()

    def end_session(
        self,
        session_id: str,
        metrics_after: dict,
        config_snapshot: dict,
        status: str = "completed",
    ) -> None:
        """Complete a tuning session with final metrics."""
        conn = sqlite3.connect(str(self.db_path))
        try:
            # Get metrics_before to calculate deltas
            row = conn.execute(
                "SELECT metrics_before FROM tuning_sessions WHERE id = ?",
                (session_id,),
            ).fetchone()

            if not row:
                raise ValueError(f"Session not found: {session_id}")

            metrics_before = json.loads(row[0])

            # Calculate net changes
            net_precision = metrics_after.get("precision", 0) - metrics_before.get(
                "precision", 0
            )
            net_recall = metrics_after.get("recall", 0) - metrics_before.get(
                "recall", 0
            )
            net_f1 = metrics_after.get("f1", 0) - metrics_before.get("f1", 0)

            conn.execute(
                """
                UPDATE tuning_sessions
                SET metrics_after = ?, config_snapshot_after = ?, status = ?,
                    net_precision_change = ?, net_recall_change = ?, net_f1_change = ?
                WHERE id = ?
                """,
                (
                    json.dumps(metrics_after),
                    json.dumps(config_snapshot),
                    status,
                    net_precision,
                    net_recall,
                    net_f1,
                    session_id,
                ),
            )
            conn.commit()
            logger.info("Ended tuning session %s with status %s", session_id, status)
        finally:
            conn.close()

    def increment_iteration(self, session_id: str) -> None:
        """Increment iteration count for a session."""
        conn = sqlite3.connect(str(self.db_path))
        try:
            conn.execute(
                "UPDATE tuning_sessions SET iterations = iterations + 1 WHERE id = ?",
                (session_id,),
            )
            conn.commit()
        finally:
            conn.close()

    # =========================================================================
    # Action Recording
    # =========================================================================

    def record_action(
        self,
        session_id: str,
        action: str,
        target: str,
        old_value: Any,
        new_value: Any,
        scope: str = "runtime",
        file_path: Optional[str] = None,
        reason: Optional[str] = None,
        recommendation_id: Optional[str] = None,
    ) -> str:
        """Record a single tuning action. Returns action ID."""
        action_id = f"ACT-{uuid.uuid4().hex[:8].upper()}"
        timestamp = datetime.now(timezone.utc).isoformat()

        conn = sqlite3.connect(str(self.db_path))
        try:
            conn.execute(
                """
                INSERT INTO tuning_actions
                (id, session_id, timestamp, action, target, old_value, new_value,
                 scope, file_path, reason, recommendation_id)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    action_id,
                    session_id,
                    timestamp,
                    action,
                    target,
                    json.dumps(old_value) if old_value is not None else None,
                    json.dumps(new_value),
                    scope,
                    file_path,
                    reason,
                    recommendation_id,
                ),
            )
            conn.commit()
            logger.debug("Recorded action %s: %s %s", action_id, action, target)
            return action_id
        finally:
            conn.close()

    def record_outcome(
        self,
        action_id: str,
        metrics_after: dict,
        metrics_before: dict,
        attribution_confidence: float = 0.5,
        repo_type: Optional[str] = None,
        pattern_category: Optional[str] = None,
    ) -> str:
        """Record the outcome of a tuning action."""
        outcome_id = f"OUT-{uuid.uuid4().hex[:8].upper()}"
        timestamp = datetime.now(timezone.utc).isoformat()

        # Calculate deltas
        precision_delta = metrics_after.get("precision", 0) - metrics_before.get(
            "precision", 0
        )
        recall_delta = metrics_after.get("recall", 0) - metrics_before.get("recall", 0)
        f1_delta = metrics_after.get("f1", 0) - metrics_before.get("f1", 0)
        findings_delta = metrics_after.get("findings", 0) - metrics_before.get(
            "findings", 0
        )

        conn = sqlite3.connect(str(self.db_path))
        try:
            conn.execute(
                """
                INSERT INTO tuning_outcomes
                (id, action_id, timestamp, precision_after, recall_after, f1_after,
                 findings_after, precision_delta, recall_delta, f1_delta, findings_delta,
                 attribution_confidence, repo_type, pattern_category)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    outcome_id,
                    action_id,
                    timestamp,
                    metrics_after.get("precision", 0),
                    metrics_after.get("recall", 0),
                    metrics_after.get("f1", 0),
                    metrics_after.get("findings", 0),
                    precision_delta,
                    recall_delta,
                    f1_delta,
                    findings_delta,
                    attribution_confidence,
                    repo_type,
                    pattern_category,
                ),
            )

            # Link action to outcome
            conn.execute(
                "UPDATE tuning_actions SET outcome_id = ? WHERE id = ?",
                (outcome_id, action_id),
            )
            conn.commit()
            return outcome_id
        finally:
            conn.close()

    # =========================================================================
    # Revert Operations
    # =========================================================================

    def revert_action(self, action_id: str) -> dict:
        """
        Revert a single action. Returns the revert details.

        For file-persisted changes, modifies the file.
        For runtime changes, returns the old value for caller to apply.
        """
        conn = sqlite3.connect(str(self.db_path))
        try:
            conn.row_factory = sqlite3.Row
            row = conn.execute(
                "SELECT * FROM tuning_actions WHERE id = ?",
                (action_id,),
            ).fetchone()

            if not row:
                raise ValueError(f"Action not found: {action_id}")

            action_data = dict(row)
            old_value = (
                json.loads(action_data["old_value"])
                if action_data["old_value"]
                else None
            )
            new_value = json.loads(action_data["new_value"])

            revert_info = {
                "action_id": action_id,
                "action": action_data["action"],
                "target": action_data["target"],
                "reverted_from": new_value,
                "reverted_to": old_value,
                "scope": action_data["scope"],
            }

            # If persisted to file, revert the file
            if action_data["file_path"]:
                self._revert_file_change(
                    action_data["file_path"],
                    action_data["action"],
                    action_data["target"],
                    old_value,
                    new_value,
                )
                revert_info["file_reverted"] = action_data["file_path"]

            return revert_info
        finally:
            conn.close()

    def revert_session(self, session_id: str) -> list[dict]:
        """
        Revert all actions in a session (in reverse order).
        Returns list of revert details.
        """
        conn = sqlite3.connect(str(self.db_path))
        try:
            rows = conn.execute(
                """
                SELECT id FROM tuning_actions
                WHERE session_id = ?
                ORDER BY timestamp DESC
                """,
                (session_id,),
            ).fetchall()

            reverts = []
            for (action_id,) in rows:
                try:
                    revert_info = self.revert_action(action_id)
                    reverts.append(revert_info)
                except Exception as e:
                    reverts.append({"action_id": action_id, "error": str(e)})

            # Mark session as reverted
            conn.execute(
                "UPDATE tuning_sessions SET status = 'reverted' WHERE id = ?",
                (session_id,),
            )
            conn.commit()
            logger.info("Reverted session %s with %d actions", session_id, len(reverts))
            return reverts
        finally:
            conn.close()

    def _revert_file_change(
        self,
        file_path: str,
        action: str,
        target: str,
        old_value: Any,
        new_value: Any,
    ) -> None:
        """Revert a file-persisted change."""
        path = Path(file_path)

        if not path.exists():
            raise FileNotFoundError(f"Config file not found: {file_path}")

        # Load file (YAML or JSON)
        if path.suffix in (".yaml", ".yml"):
            import yaml

            with open(path) as f:
                config = yaml.safe_load(f) or {}

            self._apply_revert_to_config(config, action, target, old_value, new_value)

            with open(path, "w") as f:
                yaml.dump(config, f, default_flow_style=False)

        elif path.suffix == ".json":
            with open(path) as f:
                config = json.load(f)

            self._apply_revert_to_config(config, action, target, old_value, new_value)

            with open(path, "w") as f:
                json.dump(config, f, indent=2)

    def _apply_revert_to_config(
        self,
        config: dict,
        action: str,
        target: str,
        old_value: Any,
        new_value: Any,
    ) -> None:
        """Apply revert to a config dict based on action type."""
        if action == "ADD_TO_ALWAYS_SKIP":
            # Remove from ALWAYS_SKIP list
            always_skip = config.get("always_skip", [])
            if target in always_skip:
                always_skip.remove(target)
            config["always_skip"] = always_skip

        elif action == "REMOVE_FROM_ALWAYS_SKIP":
            # Add back to ALWAYS_SKIP
            always_skip = config.get("always_skip", [])
            if target not in always_skip:
                always_skip.append(target)
            config["always_skip"] = always_skip

        elif action == "DISABLE_SCANNER":
            # Re-enable scanner
            disabled = config.get("disabled_scanners", [])
            if target in disabled:
                disabled.remove(target)
            config["disabled_scanners"] = disabled

        elif action == "ENABLE_SCANNER":
            # Re-disable scanner
            disabled = config.get("disabled_scanners", [])
            if target not in disabled:
                disabled.append(target)
            config["disabled_scanners"] = disabled

        elif action == "SET_THRESHOLD":
            # Restore old threshold
            if old_value is not None:
                config[target] = old_value
            elif target in config:
                del config[target]

        elif action == "SET_PATTERN_CONFIDENCE":
            # Restore pattern confidence override
            patterns = config.get("patterns", {})
            if old_value is not None:
                patterns[target] = old_value
            elif target in patterns:
                del patterns[target]
            config["patterns"] = patterns

    # =========================================================================
    # Query Operations
    # =========================================================================

    def get_session(self, session_id: str) -> Optional[TuningSessionRecord]:
        """Get full session with all actions."""
        conn = sqlite3.connect(str(self.db_path))
        try:
            conn.row_factory = sqlite3.Row

            session_row = conn.execute(
                "SELECT * FROM tuning_sessions WHERE id = ?",
                (session_id,),
            ).fetchone()

            if not session_row:
                return None

            action_rows = conn.execute(
                "SELECT * FROM tuning_actions WHERE session_id = ? ORDER BY timestamp",
                (session_id,),
            ).fetchall()

            actions = [
                TuningActionRecord(
                    id=row["id"],
                    session_id=row["session_id"],
                    timestamp=row["timestamp"],
                    action=row["action"],
                    target=row["target"],
                    old_value=(
                        json.loads(row["old_value"]) if row["old_value"] else None
                    ),
                    new_value=json.loads(row["new_value"]),
                    scope=row["scope"],
                    file_path=row["file_path"],
                    reason=row["reason"],
                    recommendation_id=row["recommendation_id"],
                    outcome_id=row["outcome_id"],
                )
                for row in action_rows
            ]

            return TuningSessionRecord(
                id=session_row["id"],
                timestamp=session_row["timestamp"],
                repo_name=session_row["repo_name"],
                audit_id=session_row["audit_id"],
                metrics_before=json.loads(session_row["metrics_before"]),
                config_snapshot_before=(
                    json.loads(session_row["config_snapshot_before"])
                    if session_row["config_snapshot_before"]
                    else {}
                ),
                metrics_after=(
                    json.loads(session_row["metrics_after"])
                    if session_row["metrics_after"]
                    else None
                ),
                config_snapshot_after=(
                    json.loads(session_row["config_snapshot_after"])
                    if session_row["config_snapshot_after"]
                    else None
                ),
                mode=session_row["mode"],
                iterations=session_row["iterations"],
                status=session_row["status"],
                net_precision_change=session_row["net_precision_change"],
                net_recall_change=session_row["net_recall_change"],
                net_f1_change=session_row["net_f1_change"],
                actions=actions,
            )
        finally:
            conn.close()

    def list_sessions(
        self,
        repo_name: Optional[str] = None,
        status: Optional[str] = None,
        limit: int = 20,
    ) -> list[TuningSessionRecord]:
        """List tuning sessions with optional filters."""
        query = "SELECT id FROM tuning_sessions WHERE 1=1"
        params: list[Any] = []

        if repo_name:
            query += " AND repo_name = ?"
            params.append(repo_name)

        if status:
            query += " AND status = ?"
            params.append(status)

        query += " ORDER BY timestamp DESC LIMIT ?"
        params.append(limit)

        conn = sqlite3.connect(str(self.db_path))
        try:
            rows = conn.execute(query, params).fetchall()

            sessions = []
            for (session_id,) in rows:
                session = self.get_session(session_id)
                if session:
                    sessions.append(session)

            return sessions
        finally:
            conn.close()

    def get_action(self, action_id: str) -> Optional[TuningActionRecord]:
        """Get a single action by ID."""
        conn = sqlite3.connect(str(self.db_path))
        try:
            conn.row_factory = sqlite3.Row
            row = conn.execute(
                "SELECT * FROM tuning_actions WHERE id = ?",
                (action_id,),
            ).fetchone()

            if not row:
                return None

            return TuningActionRecord(
                id=row["id"],
                session_id=row["session_id"],
                timestamp=row["timestamp"],
                action=row["action"],
                target=row["target"],
                old_value=json.loads(row["old_value"]) if row["old_value"] else None,
                new_value=json.loads(row["new_value"]),
                scope=row["scope"],
                file_path=row["file_path"],
                reason=row["reason"],
                recommendation_id=row["recommendation_id"],
                outcome_id=row["outcome_id"],
            )
        finally:
            conn.close()

    # =========================================================================
    # Brain Learning Integration
    # =========================================================================

    def get_effective_actions(
        self,
        metric: str = "precision",
        min_improvement: float = 0.05,
        repo_type: Optional[str] = None,
    ) -> list[dict]:
        """
        Get actions that improved a specific metric.
        Used by brain to learn what works.
        """
        column = f"{metric}_delta"

        query = f"""
            SELECT
                a.action, a.target,
                AVG(o.{column}) as avg_improvement,
                AVG(o.attribution_confidence) as avg_confidence,
                o.repo_type, o.pattern_category,
                COUNT(*) as occurrences
            FROM tuning_actions a
            JOIN tuning_outcomes o ON a.outcome_id = o.id
            WHERE o.{column} >= ?
        """
        params: list[Any] = [min_improvement]

        if repo_type:
            query += " AND o.repo_type = ?"
            params.append(repo_type)

        query += f"""
            GROUP BY a.action, a.target
            ORDER BY AVG(o.{column}) DESC
            LIMIT 20
        """

        conn = sqlite3.connect(str(self.db_path))
        try:
            conn.row_factory = sqlite3.Row
            rows = conn.execute(query, params).fetchall()
            return [dict(row) for row in rows]
        finally:
            conn.close()

    def get_harmful_actions(
        self,
        metric: str = "recall",
        max_degradation: float = -0.05,
        repo_type: Optional[str] = None,
    ) -> list[dict]:
        """
        Get actions that harmed a specific metric.
        Used by brain to learn what to avoid.
        """
        column = f"{metric}_delta"

        query = f"""
            SELECT
                a.action, a.target,
                AVG(o.{column}) as avg_degradation,
                AVG(o.attribution_confidence) as avg_confidence,
                o.repo_type, o.pattern_category,
                COUNT(*) as occurrences
            FROM tuning_actions a
            JOIN tuning_outcomes o ON a.outcome_id = o.id
            WHERE o.{column} <= ?
        """
        params: list[Any] = [max_degradation]

        if repo_type:
            query += " AND o.repo_type = ?"
            params.append(repo_type)

        query += f"""
            GROUP BY a.action, a.target
            ORDER BY AVG(o.{column}) ASC
            LIMIT 20
        """

        conn = sqlite3.connect(str(self.db_path))
        try:
            conn.row_factory = sqlite3.Row
            rows = conn.execute(query, params).fetchall()
            return [dict(row) for row in rows]
        finally:
            conn.close()

    def get_action_stats(self, action: str, target: str) -> dict:
        """
        Get statistics for a specific action+target combination.
        Returns: avg improvement, success rate, sample size.
        """
        conn = sqlite3.connect(str(self.db_path))
        try:
            row = conn.execute(
                """
                SELECT
                    COUNT(*) as sample_size,
                    AVG(o.precision_delta) as avg_precision_delta,
                    AVG(o.recall_delta) as avg_recall_delta,
                    AVG(o.f1_delta) as avg_f1_delta,
                    SUM(CASE WHEN o.f1_delta > 0 THEN 1 ELSE 0 END) as positive_outcomes,
                    AVG(o.attribution_confidence) as avg_confidence
                FROM tuning_actions a
                JOIN tuning_outcomes o ON a.outcome_id = o.id
                WHERE a.action = ? AND a.target = ?
                """,
                (action, target),
            ).fetchone()

            if not row or row[0] == 0:
                return {"sample_size": 0}

            return {
                "sample_size": row[0],
                "avg_precision_delta": row[1],
                "avg_recall_delta": row[2],
                "avg_f1_delta": row[3],
                "success_rate": row[4] / row[0] if row[0] > 0 else 0,
                "avg_confidence": row[5],
            }
        finally:
            conn.close()


# =============================================================================
# Module-Level Functions
# =============================================================================

_default_store: Optional[TuningActionStore] = None


def get_action_store() -> TuningActionStore:
    """Get or create the default action store (singleton)."""
    global _default_store
    if _default_store is None:
        _default_store = TuningActionStore()
    return _default_store
