"""
Semantic Memory — Patterns and facts extracted from episodes.

Part 3 of Durable Brain Architecture. Unlike episodic memory (raw experiences),
semantic memory contains distilled knowledge:
- "When X happens, Y usually fixes it"
- "Pattern Z has 85% success rate"
- "Scanner A times out on repos > 10k files"

Usage:
    from bounty_hunter.brain.semantic_memory import get_semantic_memory

    semantic = get_semantic_memory()

    # Find pattern for a trigger
    pattern = semantic.find_pattern("solc not found")
    if pattern:
        print(f"Resolution: {pattern.resolution} ({pattern.success_rate:.0%} success)")

    # Extract patterns from recent episodes
    count = await semantic.extract_patterns_from_episodes(days=7)
"""

import hashlib
import json
import logging
import sqlite3
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Optional

from bounty_hunter.memory.memory_tiers import (
    HiveMemory,
    get_hive_memory,
)

logger = logging.getLogger(__name__)


@dataclass
class Pattern:
    """A learned pattern from repeated experiences."""

    pattern_id: str
    trigger: str  # What triggers this pattern (error, situation)
    resolution: str  # What resolves it
    success_rate: float  # 0.0 to 1.0
    occurrences: int  # How many times seen
    last_seen: datetime
    examples: list[str] = field(default_factory=list)  # Episode IDs
    tags: list[str] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class Fact:
    """A learned fact from experiences."""

    fact_id: str
    subject: str  # e.g., "slither"
    predicate: str  # e.g., "times_out_on"
    object: str  # e.g., "large_repos"
    confidence: float  # 0.0 to 1.0
    source_episodes: list[str] = field(default_factory=list)
    last_updated: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


class SemanticMemory:
    """
    Facts and patterns extracted from episodic memory.

    Unlike episodic (raw experiences), semantic memory contains
    distilled knowledge: "When X happens, Y usually fixes it."
    """

    def __init__(
        self,
        db_path: Optional[Path] = None,
        memory: Optional[HiveMemory] = None,
    ):
        """
        Initialize semantic memory.

        Args:
            db_path: Path to SQLite database (default: ~/.agent-builder/brain/semantic.db)
            memory: HiveMemory instance for querying episodes
        """
        if db_path is None:
            db_path = Path.home() / ".agent-builder" / "brain" / "semantic.db"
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
                CREATE TABLE IF NOT EXISTS patterns (
                    pattern_id TEXT PRIMARY KEY,
                    trigger TEXT NOT NULL,
                    resolution TEXT NOT NULL,
                    success_rate REAL DEFAULT 0.0,
                    occurrences INTEGER DEFAULT 1,
                    last_seen TEXT,
                    examples TEXT,  -- JSON array of episode IDs
                    tags TEXT,      -- JSON array
                    metadata TEXT   -- JSON object
                );

                CREATE INDEX IF NOT EXISTS idx_patterns_trigger
                ON patterns(trigger);

                CREATE INDEX IF NOT EXISTS idx_patterns_success_rate
                ON patterns(success_rate DESC);

                CREATE TABLE IF NOT EXISTS facts (
                    fact_id TEXT PRIMARY KEY,
                    subject TEXT NOT NULL,
                    predicate TEXT NOT NULL,
                    object TEXT NOT NULL,
                    confidence REAL DEFAULT 1.0,
                    source_episodes TEXT,  -- JSON array
                    last_updated TEXT
                );

                CREATE INDEX IF NOT EXISTS idx_facts_subject
                ON facts(subject);

                CREATE INDEX IF NOT EXISTS idx_facts_predicate
                ON facts(predicate);
            """)

    # =========================================================================
    # Pattern Operations
    # =========================================================================

    def store_pattern(self, pattern: Pattern) -> bool:
        """
        Store or update a pattern.

        Returns:
            True if stored successfully
        """
        try:
            with sqlite3.connect(self.db_path) as conn:
                conn.execute(
                    """
                    INSERT OR REPLACE INTO patterns
                    (pattern_id, trigger, resolution, success_rate,
                     occurrences, last_seen, examples, tags, metadata)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                    (
                        pattern.pattern_id,
                        pattern.trigger,
                        pattern.resolution,
                        pattern.success_rate,
                        pattern.occurrences,
                        pattern.last_seen.isoformat(),
                        json.dumps(pattern.examples),
                        json.dumps(pattern.tags),
                        json.dumps(pattern.metadata),
                    ),
                )
            return True
        except Exception as e:
            logger.error("Failed to store pattern %s: %s", pattern.pattern_id, e)
            return False

    def get_pattern(self, pattern_id: str) -> Optional[Pattern]:
        """Get a pattern by ID."""
        with sqlite3.connect(self.db_path) as conn:
            conn.row_factory = sqlite3.Row
            row = conn.execute(
                "SELECT * FROM patterns WHERE pattern_id = ?",
                (pattern_id,),
            ).fetchone()

            if row:
                return self._row_to_pattern(row)
            return None

    def find_pattern(self, trigger: str) -> Optional[Pattern]:
        """
        Find the best pattern matching a trigger.

        Searches for patterns where trigger contains the search term,
        ordered by success rate and occurrences.
        """
        with sqlite3.connect(self.db_path) as conn:
            conn.row_factory = sqlite3.Row
            row = conn.execute(
                """
                SELECT * FROM patterns
                WHERE trigger LIKE ?
                ORDER BY success_rate DESC, occurrences DESC
                LIMIT 1
            """,
                (f"%{trigger}%",),
            ).fetchone()

            if row:
                return self._row_to_pattern(row)
            return None

    def find_patterns_for_context(
        self,
        context: str,
        limit: int = 5,
        min_success_rate: float = 0.0,
    ) -> list[Pattern]:
        """
        Find patterns relevant to current context.

        Uses keyword matching on trigger field.
        """
        # Extract keywords from context
        words = [w.lower() for w in context.split() if len(w) > 2]
        if not words:
            return []

        with sqlite3.connect(self.db_path) as conn:
            conn.row_factory = sqlite3.Row

            # Build OR conditions for each word
            conditions = " OR ".join(["LOWER(trigger) LIKE ?" for _ in words])
            params = [f"%{w}%" for w in words]
            params.extend([min_success_rate, limit])

            rows = conn.execute(
                f"""
                SELECT * FROM patterns
                WHERE ({conditions})
                AND success_rate >= ?
                ORDER BY success_rate DESC, occurrences DESC
                LIMIT ?
            """,
                params,
            ).fetchall()

            return [self._row_to_pattern(r) for r in rows]

    def find_patterns_by_tag(self, tag: str, limit: int = 10) -> list[Pattern]:
        """Find patterns with a specific tag."""
        with sqlite3.connect(self.db_path) as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute(
                """
                SELECT * FROM patterns
                WHERE tags LIKE ?
                ORDER BY success_rate DESC, occurrences DESC
                LIMIT ?
            """,
                (f'%"{tag}"%', limit),
            ).fetchall()

            return [self._row_to_pattern(r) for r in rows]

    def update_pattern_stats(
        self,
        pattern_id: str,
        success: bool,
        episode_id: Optional[str] = None,
    ) -> bool:
        """
        Update pattern statistics after a resolution attempt.

        Args:
            pattern_id: Pattern to update
            success: Whether this use was successful
            episode_id: Optional episode to add to examples
        """
        pattern = self.get_pattern(pattern_id)
        if not pattern:
            return False

        # Update success rate using running average
        new_occurrences = pattern.occurrences + 1
        if success:
            # Weighted average: new success
            pattern.success_rate = (
                pattern.success_rate * pattern.occurrences + 1.0
            ) / new_occurrences
        else:
            # Weighted average: new failure
            pattern.success_rate = (
                pattern.success_rate * pattern.occurrences
            ) / new_occurrences

        pattern.occurrences = new_occurrences
        pattern.last_seen = datetime.now(timezone.utc)

        # Add example if provided
        if episode_id and episode_id not in pattern.examples:
            pattern.examples.append(episode_id)
            # Keep only last 10 examples
            pattern.examples = pattern.examples[-10:]

        return self.store_pattern(pattern)

    def delete_pattern(self, pattern_id: str) -> bool:
        """Delete a pattern."""
        try:
            with sqlite3.connect(self.db_path) as conn:
                conn.execute(
                    "DELETE FROM patterns WHERE pattern_id = ?",
                    (pattern_id,),
                )
            return True
        except Exception as e:
            logger.error("Failed to delete pattern %s: %s", pattern_id, e)
            return False

    def get_all_patterns(self, limit: int = 100) -> list[Pattern]:
        """Get all patterns ordered by success rate."""
        with sqlite3.connect(self.db_path) as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute(
                """
                SELECT * FROM patterns
                ORDER BY success_rate DESC, occurrences DESC
                LIMIT ?
            """,
                (limit,),
            ).fetchall()

            return [self._row_to_pattern(r) for r in rows]

    def _row_to_pattern(self, row: sqlite3.Row) -> Pattern:
        """Convert a database row to a Pattern."""
        return Pattern(
            pattern_id=row["pattern_id"],
            trigger=row["trigger"],
            resolution=row["resolution"],
            success_rate=row["success_rate"],
            occurrences=row["occurrences"],
            last_seen=datetime.fromisoformat(row["last_seen"]),
            examples=json.loads(row["examples"] or "[]"),
            tags=json.loads(row["tags"] or "[]"),
            metadata=json.loads(row["metadata"] or "{}"),
        )

    # =========================================================================
    # Fact Operations
    # =========================================================================

    def store_fact(self, fact: Fact) -> bool:
        """Store or update a fact."""
        try:
            with sqlite3.connect(self.db_path) as conn:
                conn.execute(
                    """
                    INSERT OR REPLACE INTO facts
                    (fact_id, subject, predicate, object, confidence,
                     source_episodes, last_updated)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                    (
                        fact.fact_id,
                        fact.subject,
                        fact.predicate,
                        fact.object,
                        fact.confidence,
                        json.dumps(fact.source_episodes),
                        fact.last_updated.isoformat(),
                    ),
                )
            return True
        except Exception as e:
            logger.error("Failed to store fact %s: %s", fact.fact_id, e)
            return False

    def get_fact(self, fact_id: str) -> Optional[Fact]:
        """Get a fact by ID."""
        with sqlite3.connect(self.db_path) as conn:
            conn.row_factory = sqlite3.Row
            row = conn.execute(
                "SELECT * FROM facts WHERE fact_id = ?",
                (fact_id,),
            ).fetchone()

            if row:
                return self._row_to_fact(row)
            return None

    def find_facts_about(self, subject: str, limit: int = 10) -> list[Fact]:
        """Find facts about a subject."""
        with sqlite3.connect(self.db_path) as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute(
                """
                SELECT * FROM facts
                WHERE subject LIKE ?
                ORDER BY confidence DESC
                LIMIT ?
            """,
                (f"%{subject}%", limit),
            ).fetchall()

            return [self._row_to_fact(r) for r in rows]

    def find_facts_by_predicate(self, predicate: str, limit: int = 10) -> list[Fact]:
        """Find facts with a specific predicate."""
        with sqlite3.connect(self.db_path) as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute(
                """
                SELECT * FROM facts
                WHERE predicate = ?
                ORDER BY confidence DESC
                LIMIT ?
            """,
                (predicate, limit),
            ).fetchall()

            return [self._row_to_fact(r) for r in rows]

    def _row_to_fact(self, row: sqlite3.Row) -> Fact:
        """Convert a database row to a Fact."""
        return Fact(
            fact_id=row["fact_id"],
            subject=row["subject"],
            predicate=row["predicate"],
            object=row["object"],
            confidence=row["confidence"],
            source_episodes=json.loads(row["source_episodes"] or "[]"),
            last_updated=datetime.fromisoformat(row["last_updated"]),
        )

    # =========================================================================
    # Pattern Extraction
    # =========================================================================

    async def extract_patterns_from_episodes(
        self,
        days: int = 7,
        min_occurrences: int = 3,
    ) -> int:
        """
        Extract patterns from recent episodes.

        Groups similar experiences and creates patterns from clusters
        with enough occurrences.

        Args:
            days: Look back this many days
            min_occurrences: Minimum occurrences to create a pattern

        Returns:
            Number of patterns created/updated
        """
        # Get recent episodes
        episodes = self.memory.l2.get_recent_episodes(days=days)

        if not episodes:
            logger.debug("No recent episodes to extract patterns from")
            return 0

        # Group by trigger (error type, situation)
        clusters: dict[str, list] = defaultdict(list)

        for ep in episodes:
            # Look for failure/error episodes with resolution
            if "failure" in ep.tags or "error" in (ep.metadata or {}):
                trigger = self._extract_trigger(ep)
                if trigger:
                    clusters[trigger].append(ep)

        # Create patterns from clusters with enough occurrences
        patterns_created = 0
        for trigger, eps in clusters.items():
            if len(eps) < min_occurrences:
                continue

            # Find successful resolutions
            resolved_eps = [
                ep
                for ep in eps
                if ep.metadata.get("resolved") or ep.metadata.get("success")
            ]

            if not resolved_eps:
                continue

            # Extract resolutions
            resolutions = [self._extract_resolution(ep) for ep in resolved_eps]
            resolutions = [r for r in resolutions if r]  # Filter None

            if not resolutions:
                continue

            # Most common resolution
            resolution = max(set(resolutions), key=resolutions.count)
            success_rate = len(resolved_eps) / len(eps)

            # Generate pattern ID
            pattern_id = self._generate_pattern_id(trigger)

            # Check if pattern exists
            existing = self.get_pattern(pattern_id)

            if existing:
                # Update existing pattern
                existing.occurrences += len(eps)
                existing.success_rate = (
                    existing.success_rate + success_rate
                ) / 2  # Average
                existing.last_seen = datetime.now(timezone.utc)
                for ep in eps[:5]:
                    if ep.episode_id not in existing.examples:
                        existing.examples.append(ep.episode_id)
                existing.examples = existing.examples[-10:]  # Keep last 10
                self.store_pattern(existing)
            else:
                # Create new pattern
                pattern = Pattern(
                    pattern_id=pattern_id,
                    trigger=trigger,
                    resolution=resolution,
                    success_rate=success_rate,
                    occurrences=len(eps),
                    last_seen=datetime.now(timezone.utc),
                    examples=[ep.episode_id for ep in eps[:5]],
                    tags=self._common_tags(eps) + ["auto-extracted"],
                )
                self.store_pattern(pattern)

            patterns_created += 1

        logger.info(
            "Extracted %d patterns from %d episodes", patterns_created, len(episodes)
        )
        return patterns_created

    def _extract_trigger(self, episode) -> Optional[str]:
        """Extract the trigger (error/situation) from an episode."""
        # Check metadata
        metadata = episode.metadata or {}
        if "error" in metadata:
            error = metadata["error"]
            # Normalize: take first 100 chars, lowercase
            if isinstance(error, str):
                return error[:100].lower().strip()

        # Check content
        try:
            content = (
                json.loads(episode.content)
                if isinstance(episode.content, str)
                else episode.content
            )
            if content and isinstance(content, dict):
                if "error" in content:
                    return str(content["error"])[:100].lower().strip()
                if "trigger" in content:
                    return str(content["trigger"])[:100].lower().strip()
                if "failure_reason" in content:
                    return str(content["failure_reason"])[:100].lower().strip()
        except (json.JSONDecodeError, TypeError):
            pass

        # Check tags for error patterns
        for tag in episode.tags:
            if tag.startswith("error:"):
                return tag[6:]

        return None

    def _extract_resolution(self, episode) -> Optional[str]:
        """Extract what resolved the issue."""
        metadata = episode.metadata or {}

        # Check metadata
        for key in ["resolution", "fix", "solution"]:
            if key in metadata and metadata[key]:
                return str(metadata[key])[:200]

        # Check content
        try:
            content = (
                json.loads(episode.content)
                if isinstance(episode.content, str)
                else episode.content
            )
            if content and isinstance(content, dict):
                for key in ["resolution", "fix", "solution", "action"]:
                    if key in content:
                        return str(content[key])[:200]
        except (json.JSONDecodeError, TypeError):
            pass

        return None

    def _common_tags(self, episodes: list) -> list[str]:
        """Find tags common to most episodes (>50%)."""
        if not episodes:
            return []

        tag_counts: dict[str, int] = defaultdict(int)
        for ep in episodes:
            for tag in ep.tags:
                tag_counts[tag] += 1

        threshold = len(episodes) / 2
        return [tag for tag, count in tag_counts.items() if count > threshold]

    def _generate_pattern_id(self, trigger: str) -> str:
        """Generate a stable pattern ID from trigger."""
        # Hash the trigger for a stable ID
        h = hashlib.sha256(trigger.encode()).hexdigest()[:8]
        return f"pattern-{h}"

    # =========================================================================
    # Statistics
    # =========================================================================

    def get_stats(self) -> dict:
        """Get semantic memory statistics."""
        with sqlite3.connect(self.db_path) as conn:
            pattern_count = conn.execute(
                "SELECT COUNT(*) FROM patterns"
            ).fetchone()[0]
            fact_count = conn.execute("SELECT COUNT(*) FROM facts").fetchone()[0]

            avg_success_rate = conn.execute(
                "SELECT AVG(success_rate) FROM patterns"
            ).fetchone()[0]

            total_occurrences = conn.execute(
                "SELECT SUM(occurrences) FROM patterns"
            ).fetchone()[0]

        return {
            "pattern_count": pattern_count,
            "fact_count": fact_count,
            "avg_success_rate": avg_success_rate or 0.0,
            "total_occurrences": total_occurrences or 0,
        }


# =============================================================================
# Singleton and convenience functions
# =============================================================================

_semantic: Optional[SemanticMemory] = None


def get_semantic_memory() -> SemanticMemory:
    """Get the global semantic memory instance."""
    global _semantic
    if _semantic is None:
        _semantic = SemanticMemory()
    return _semantic


def find_pattern_for_error(error: str) -> Optional[Pattern]:
    """Convenience function to find a pattern for an error."""
    return get_semantic_memory().find_pattern(error)


async def extract_patterns(days: int = 7) -> int:
    """Convenience function to extract patterns from recent episodes."""
    return await get_semantic_memory().extract_patterns_from_episodes(days)
