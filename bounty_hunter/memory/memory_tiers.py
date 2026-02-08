#!/usr/bin/env python3
"""
Tiered Memory System - The "Shared Brain" of the Hive

Implements a three-tier memory architecture for intelligent long-term learning:

L1 (Short-Term) - In-Memory/Redis
  - Last 10-20 interactions for immediate context
  - Fast access, volatile
  - Used during active scans

L2 (Episodic) - Vector DB
  - Embeddings of past findings, bounties, rejections
  - Decays low-value memories over time
  - Powers "Have we seen this before?" queries

L3 (Archive) - Cold Storage
  - Compressed logs for legal/audit compliance
  - Full scan history
  - Rarely accessed, long retention

Features:
- Stateful Checkpointing: Fingerprint code blocks to avoid re-scanning
- Memory Decay: Fade out informational findings, prioritize P1/P2 wins
- Episodic Recall: "The developer rejected this fix before; trying new approach"

Usage:
    from bounty_hunter.memory.memory_tiers import HiveMemory, Episode

    memory = HiveMemory(project_root)

    # Store an episode
    memory.store_episode(Episode(
        event_type="BOUNTY_WON",
        summary="IDOR on user profiles - $2,500",
        tags=["idor", "api"],
    ))

    # Query similar episodes
    similar = memory.recall("IDOR vulnerability in REST API")
"""

import gzip
import hashlib
import json
import logging
import sqlite3
import os
import time
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from enum import Enum
from pathlib import Path
from typing import TYPE_CHECKING, Any, Callable, Optional

from knowledge.embeddings import get_embedding_model

if TYPE_CHECKING:
    from agent_builder.hive.embedding_worker import BackgroundEmbeddingWorker
from knowledge.store import VectorStore

logger = logging.getLogger(__name__)


class MemoryTier(Enum):
    """Memory tier levels."""
    L1_SHORT_TERM = "l1_short_term"
    L2_EPISODIC = "l2_episodic"
    L3_ARCHIVE = "l3_archive"


class EpisodeType(Enum):
    """Types of episodes that can be stored."""
    FINDING_DISCOVERED = "finding_discovered"
    FINDING_APPROVED = "finding_approved"
    FINDING_REJECTED = "finding_rejected"
    BOUNTY_WON = "bounty_won"
    BOUNTY_DUPLICATE = "bounty_duplicate"
    SCAN_COMPLETED = "scan_completed"
    USER_FEEDBACK = "user_feedback"
    PROGRAM_INTERACTION = "program_interaction"

    # Meta-learning episode types
    PATTERN_TP_RECORDED = "pattern_tp_recorded"
    """True positive recorded for a pattern - confirmed vulnerability."""

    PATTERN_FP_RECORDED = "pattern_fp_recorded"
    """False positive recorded for a pattern - learning signal."""

    PATTERN_TAINT_CONFIRMED = "pattern_taint_confirmed"
    """Taint analysis confirmed vulnerability - highest evidence level."""

    PATTERN_REFINED = "pattern_refined"
    """Pattern was autonomously refined to improve precision."""

    PATTERN_ROLLBACK = "pattern_rollback"
    """Pattern refinement was rolled back."""

    PATTERN_FIX_RESULT = "pattern_fix_result"
    """Fix attempt result recorded for a pattern."""

    # Self-Aware Genesis episode types
    CONTEXT_DISCOVERED = "context_discovered"
    """Context discovery completed - stores ContextBrief for future recall."""

    GENESIS_PLAN_CREATED = "genesis_plan_created"
    """Architect created a plan informed by discovered context."""

    GENESIS_IMPLEMENTED = "genesis_implemented"
    """Engineer implemented a feature using discovered context."""

    # Event-driven brain episode types (auto-captured)
    FIX_APPLIED = "fix_applied"
    """Fix was successfully applied to code."""

    FIX_FAILED = "fix_failed"
    """Fix attempt failed — learning signal."""

    SCANNER_STARTED = "scanner_started"
    """Scanner began execution."""

    SCANNER_FAILED = "scanner_failed"
    """Scanner failed — captures error for diagnosis."""

    AGENT_ACTION = "agent_action"
    """Generic agent action — for tracing agent behavior."""

    TOOL_USE = "tool_use"
    """Tool/scanner invocation — for performance tracking."""

    OBSERVATION = "observation"
    """Generic observation — fallback for unmapped events."""


class DecayPriority(Enum):
    """Priority levels for memory decay."""
    IMMORTAL = 0     # Never decay (P1 bounty wins)
    HIGH = 1         # Slow decay (P2 bounty wins)
    MEDIUM = 2       # Normal decay (P3/P4 findings)
    LOW = 3          # Fast decay (Informational)
    EPHEMERAL = 4    # Very fast decay (Duplicates, rejections)


@dataclass
class Episode:
    """
    An episodic memory entry.

    Per BEST_IN_CLASS_HIVE_BLUEPRINT.md Priority 9:
    - embedding: Pre-computed vector for semantic search (CRITICAL)
    - source: Agent/process that created this episode (provenance)
    """
    episode_id: str = ""
    event_type: EpisodeType = EpisodeType.FINDING_DISCOVERED
    summary: str = ""
    content: str = ""
    embedding: list[float] = field(default_factory=list)  # Vector embedding for semantic search
    source: str = ""  # Agent/process that generated this episode (provenance)
    project_id: str = ""  # Project this episode belongs to (empty = global)
    tags: list[str] = field(default_factory=list)
    metadata: dict = field(default_factory=dict)
    decay_priority: DecayPriority = DecayPriority.MEDIUM
    timestamp: str = ""
    last_accessed: str = ""
    access_count: int = 0
    relevance_score: float = 1.0  # Decays over time

    def __post_init__(self):
        if not self.episode_id:
            self.episode_id = hashlib.md5(
                f"{self.event_type.value}:{self.summary}:{time.time()}".encode()
            ).hexdigest()[:12]
        if not self.timestamp:
            self.timestamp = datetime.now().isoformat()
        if not self.last_accessed:
            self.last_accessed = self.timestamp

    @property
    def has_embedding(self) -> bool:
        """Check if episode has a pre-computed embedding."""
        return len(self.embedding) > 0

    @property
    def embedding_dim(self) -> int:
        """Get embedding dimensions (0 if no embedding)."""
        return len(self.embedding)

    def to_dict(self) -> dict:
        embedding = self.embedding
        try:
            # Ensure lists are JSON serializable
            embedding = list(self.embedding) if self.embedding else []
        except TypeError:
            embedding = []

        return {
            "episode_id": self.episode_id,
            "event_type": self.event_type.value,
            "summary": self.summary,
            "content": self.content,
            "embedding": embedding,
            "source": self.source,
            "project_id": self.project_id,
            "tags": self.tags,
            "metadata": self.metadata,
            "decay_priority": self.decay_priority.value,
            "timestamp": self.timestamp,
            "last_accessed": self.last_accessed,
            "access_count": self.access_count,
            "relevance_score": self.relevance_score,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "Episode":
        return cls(
            episode_id=data.get("episode_id", ""),
            event_type=EpisodeType(data.get("event_type", "finding_discovered")),
            summary=data.get("summary", ""),
            content=data.get("content", ""),
            embedding=data.get("embedding", []),
            source=data.get("source", ""),
            project_id=data.get("project_id", ""),
            tags=data.get("tags", []),
            metadata=data.get("metadata", {}),
            decay_priority=DecayPriority(data.get("decay_priority", 2)),
            timestamp=data.get("timestamp", ""),
            last_accessed=data.get("last_accessed", ""),
            access_count=data.get("access_count", 0),
            relevance_score=data.get("relevance_score", 1.0),
        )

    @classmethod
    def from_row(cls, row: Any) -> "Episode":
        """
        Build an Episode from a SQLite row.

        Accepts both tuple rows and sqlite3.Row with mapping access.
        """
        def _get(key_or_idx: Any, default: Any = None) -> Any:
            if isinstance(row, sqlite3.Row):
                try:
                    return row[key_or_idx]
                except (IndexError, KeyError, TypeError):
                    return default
            try:
                return row[key_or_idx]
            except Exception:
                return default

        raw_embedding = _get("embedding")
        embedding: list[float] = []
        if raw_embedding:
            try:
                if isinstance(raw_embedding, bytes):
                    raw_embedding = raw_embedding.decode("utf-8")
                embedding = json.loads(raw_embedding)
            except (json.JSONDecodeError, UnicodeDecodeError, TypeError):
                embedding = []

        tags = _get("tags") or "[]"
        metadata = _get("metadata") or "{}"

        return cls(
            episode_id=_get("episode_id", "") or _get(0, ""),
            event_type=EpisodeType(_get("event_type", EpisodeType.FINDING_DISCOVERED.value)),
            summary=_get("summary", ""),
            content=_get("content", ""),
            embedding=embedding,
            source=_get("source", ""),
            project_id=_get("project_id", ""),
            tags=json.loads(tags) if isinstance(tags, str) else tags,
            metadata=json.loads(metadata) if isinstance(metadata, str) else metadata,
            decay_priority=DecayPriority(_get("decay_priority", DecayPriority.MEDIUM.value)),
            timestamp=_get("timestamp", ""),
            last_accessed=_get("last_accessed", ""),
            access_count=_get("access_count", 0),
            relevance_score=_get("relevance_score", 1.0),
        )


@dataclass
class CodeFingerprint:
    """Fingerprint of a code block for change detection."""
    file_path: str
    start_line: int
    end_line: int
    content_hash: str
    last_scanned: str
    findings_count: int = 0

    def to_dict(self) -> dict:
        return {
            "file_path": self.file_path,
            "start_line": self.start_line,
            "end_line": self.end_line,
            "content_hash": self.content_hash,
            "last_scanned": self.last_scanned,
            "findings_count": self.findings_count,
        }


class L1ShortTermMemory:
    """
    L1 Short-Term Memory - Fast, volatile, in-memory storage.

    Holds the last N interactions for immediate context during a scan.
    """

    def __init__(self, max_items: int = 20):
        self.max_items = max_items
        self._buffer: deque = deque(maxlen=max_items)
        self._context: dict[str, Any] = {}

    def add(self, item: dict) -> None:
        """Add an item to short-term memory."""
        item["_timestamp"] = datetime.now().isoformat()
        self._buffer.append(item)

    def get_recent(self, count: int = 10) -> list[dict]:
        """Get the most recent items."""
        items = list(self._buffer)
        return items[-count:]

    def set_context(self, key: str, value: Any) -> None:
        """Set a context variable for the current session."""
        self._context[key] = value

    def get_context(self, key: str, default: Any = None) -> Any:
        """Get a context variable."""
        return self._context.get(key, default)

    def clear_context(self) -> None:
        """Clear all context variables."""
        self._context.clear()

    def clear(self) -> None:
        """Clear all short-term memory."""
        self._buffer.clear()
        self._context.clear()

    def to_dict(self) -> dict:
        return {
            "items": list(self._buffer),
            "context": self._context,
            "size": len(self._buffer),
            "max_size": self.max_items,
        }


class L2EpisodicMemory:
    """
    L2 Episodic Memory - Persistent, searchable, with decay.

    Stores embeddings of past events for "Have we seen this?" queries.

    Phase 4 Upgrade: Now supports vector similarity search via optional
    embedding backend integration. Falls back to keyword search if
    embeddings are not available.
    """

    # Decay rates (relevance reduction per day) - Updated per Codex recommendation
    DECAY_RATES = {
        DecayPriority.IMMORTAL: 0.0,    # Never decays
        DecayPriority.HIGH: 0.005,      # Slower decay for important items
        DecayPriority.MEDIUM: 0.02,     # Standard decay
        DecayPriority.LOW: 0.04,        # Faster decay for low priority
        DecayPriority.EPHEMERAL: 0.08,  # Rapid decay for temporary items
    }

    def __init__(
        self,
        db_path: Path,
        vector_store: Optional[VectorStore] = None,
        embedding_backend: Optional[Any] = None,
        embed_model: Optional[Any] = None,
    ):
        """
        Initialize L2 Episodic Memory.

        Args:
            db_path: Path to SQLite database
            embedding_backend: Optional EmbeddingBackend for vector search
                              (from knowledge/embeddings.py)
        """
        self.db_path = db_path
        self._conn = sqlite3.connect(str(db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row

        # Performance optimizations: WAL mode for concurrent reads/writes
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA synchronous=NORMAL")  # Faster, still safe
        self._conn.execute("PRAGMA cache_size=-64000")   # 64MB cache
        self._conn.execute("PRAGMA temp_store=MEMORY")

        self._embedding_backend = embedding_backend  # legacy backend
        self._embed_model = embed_model or self._init_embed_model(embedding_backend)
        self.vector_store = vector_store
        self._init_schema()

    def _init_embed_model(self, legacy_backend: Optional[Any]) -> Optional[Any]:
        """Initialize embedding model (prefers shared get_embedding_model)."""
        if legacy_backend:
            # Wrap legacy backend to provide embed_query API
            class _LegacyWrapper:
                def __init__(self, backend: Any):
                    self._backend = backend

                def embed_query(self, text: str) -> list[float]:
                    return self._backend.encode_single(text)

            return _LegacyWrapper(legacy_backend)

        try:
            return get_embedding_model()
        except Exception as exc:
            logger.warning(f"Embedding model unavailable, falling back to keyword search: {exc}")
            return None

    def _init_schema(self) -> None:
        """Initialize database schema."""
        cursor = self._conn.cursor()
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS episodes (
                episode_id TEXT PRIMARY KEY,
                event_type TEXT,
                summary TEXT,
                content TEXT,
                source TEXT,
                project_id TEXT,
                tags TEXT,
                metadata TEXT,
                decay_priority INTEGER,
                timestamp TEXT,
                last_accessed TEXT,
                access_count INTEGER DEFAULT 0,
                relevance_score REAL DEFAULT 1.0,
                embedding TEXT
            )
        """)

        # Backfill columns for existing databases
        for column_def in [("source", "TEXT"), ("embedding", "TEXT"), ("project_id", "TEXT")]:
            try:
                cursor.execute("ALTER TABLE episodes ADD COLUMN " + column_def[0] + " " + column_def[1])
                self._conn.commit()
            except sqlite3.OperationalError:
                pass

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS fingerprints (
                file_path TEXT,
                start_line INTEGER,
                end_line INTEGER,
                content_hash TEXT,
                last_scanned TEXT,
                findings_count INTEGER DEFAULT 0,
                PRIMARY KEY (file_path, start_line, end_line)
            )
        """)

        cursor.execute("""
            CREATE INDEX IF NOT EXISTS idx_episodes_type ON episodes(event_type)
        """)
        cursor.execute("""
            CREATE INDEX IF NOT EXISTS idx_episodes_timestamp ON episodes(timestamp)
        """)
        cursor.execute("""
            CREATE INDEX IF NOT EXISTS idx_episodes_project ON episodes(project_id)
        """)

        self._conn.commit()

    def _serialize_embedding(self, embedding: list[float]) -> Optional[str]:
        """Serialize embedding to JSON string for storage."""
        if not embedding:
            return None
        try:
            return json.dumps(list(embedding))
        except (TypeError, ValueError):
            return None

    def store(self, episode: Episode, compute_embedding: bool = False) -> str:
        """
        Store an episode in episodic memory and optionally vector store.

        Args:
            episode: The episode to store
            compute_embedding: If True, compute embedding synchronously (slower).
                              If False (default), defer embedding for better throughput.
                              Use compute_embeddings_batch() later for semantic search.

        Returns:
            The episode_id
        """
        cursor = self._conn.cursor()

        # Only compute embedding if explicitly requested (lazy by default for performance)
        if compute_embedding and not episode.embedding and self._embed_model:
            try:
                text_for_embedding = f"{episode.summary} {episode.content}".strip()
                episode.embedding = self._embed_model.embed_query(text_for_embedding)
            except Exception as exc:
                logger.warning(f"Failed to compute embedding for episode: {exc}")

        embedding_json = self._serialize_embedding(episode.embedding)

        cursor.execute("""
            INSERT OR REPLACE INTO episodes
            (episode_id, event_type, summary, content, source, project_id, tags, metadata,
             decay_priority, timestamp, last_accessed, access_count, relevance_score, embedding)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            episode.episode_id,
            episode.event_type.value,
            episode.summary,
            episode.content,
            episode.source,
            episode.project_id,
            json.dumps(episode.tags),
            json.dumps(episode.metadata),
            episode.decay_priority.value,
            episode.timestamp,
            episode.last_accessed,
            episode.access_count,
            episode.relevance_score,
            embedding_json,
        ))
        self._conn.commit()

        # Add to unified vector store for semantic search
        if self.vector_store and episode.embedding:
            try:
                doc_text = f"{episode.summary}\n{episode.content}"
                self.vector_store.add_document(
                    doc_id=episode.episode_id,
                    text=doc_text,
                    metadata={
                        "doc_type": "episode",
                        "episode_id": episode.episode_id,
                        "event_type": episode.event_type.value,
                        "source": episode.source,
                        "project_id": episode.project_id,
                        "tags": episode.tags,
                    },
                    embedding=episode.embedding,
                )
            except Exception as exc:
                logger.warning(f"Failed to add episode to vector store: {exc}")

        return episode.episode_id

    def store_batch(self, episodes: list[Episode], compute_embedding: bool = False) -> list[str]:
        """
        Store multiple episodes in a single transaction for better throughput.

        This is significantly faster than individual store() calls due to:
        - Single transaction/commit for all episodes
        - Reduced SQLite overhead

        Args:
            episodes: List of episodes to store
            compute_embedding: If True, compute embeddings (slower but enables semantic search)

        Returns:
            List of episode IDs that were stored
        """
        if not episodes:
            return []

        cursor = self._conn.cursor()
        episode_ids = []

        try:
            for episode in episodes:
                # Compute embedding if requested
                if compute_embedding and not episode.embedding and self._embed_model:
                    try:
                        text_for_embedding = f"{episode.summary} {episode.content}".strip()
                        episode.embedding = self._embed_model.embed_query(text_for_embedding)
                    except Exception as exc:
                        logger.warning(f"Failed to compute embedding for episode: {exc}")

                embedding_json = self._serialize_embedding(episode.embedding)

                cursor.execute("""
                    INSERT OR REPLACE INTO episodes
                    (episode_id, event_type, summary, content, source, project_id, tags, metadata,
                     decay_priority, timestamp, last_accessed, access_count, relevance_score, embedding)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """, (
                    episode.episode_id,
                    episode.event_type.value,
                    episode.summary,
                    episode.content,
                    episode.source,
                    episode.project_id,
                    json.dumps(episode.tags),
                    json.dumps(episode.metadata),
                    episode.decay_priority.value,
                    episode.timestamp,
                    episode.last_accessed,
                    episode.access_count,
                    episode.relevance_score,
                    embedding_json,
                ))
                episode_ids.append(episode.episode_id)

            # Single commit for all episodes
            self._conn.commit()

            # Add to vector store if embeddings were computed
            if self.vector_store:
                for episode in episodes:
                    if episode.embedding:
                        try:
                            doc_text = f"{episode.summary}\n{episode.content}"
                            self.vector_store.add_document(
                                doc_id=episode.episode_id,
                                text=doc_text,
                                metadata={
                                    "doc_type": "episode",
                                    "episode_id": episode.episode_id,
                                    "event_type": episode.event_type.value,
                                    "source": episode.source,
                                    "project_id": episode.project_id,
                                    "tags": episode.tags,
                                },
                                embedding=episode.embedding,
                            )
                        except Exception as exc:
                            logger.warning(f"Failed to add episode to vector store: {exc}")

            logger.debug(f"Batch stored {len(episode_ids)} episodes")
            return episode_ids

        except Exception as exc:
            self._conn.rollback()
            logger.error(f"Batch store failed, rolled back: {exc}")
            raise

    def compute_embeddings_batch(self, episode_ids: Optional[list[str]] = None, limit: int = 100) -> int:
        """
        Compute embeddings for episodes that don't have them yet.

        This enables semantic search for episodes that were stored with lazy embedding.
        Call this before semantic recall is needed, ideally in a background task.

        Args:
            episode_ids: Specific episodes to process. If None, process all without embeddings.
            limit: Max episodes to process in one batch

        Returns:
            Number of episodes that had embeddings computed
        """
        if not self._embed_model:
            logger.warning("No embedding model available; cannot compute embeddings")
            return 0

        cursor = self._conn.cursor()

        if episode_ids:
            placeholders = ",".join("?" for _ in episode_ids)
            cursor.execute(
                f"SELECT episode_id, summary, content FROM episodes "
                f"WHERE episode_id IN ({placeholders}) AND (embedding IS NULL OR embedding = '')",
                episode_ids
            )
        else:
            cursor.execute(
                "SELECT episode_id, summary, content FROM episodes "
                "WHERE embedding IS NULL OR embedding = '' LIMIT ?",
                (limit,)
            )

        rows = cursor.fetchall()
        if not rows:
            return 0

        # Compute embeddings in batch if the model supports it
        texts = [f"{row[1]} {row[2]}".strip() for row in rows]
        episode_ids_to_update = [row[0] for row in rows]

        try:
            # Try batch encoding first (more efficient)
            if hasattr(self._embed_model, 'encode'):
                embeddings = self._embed_model.encode(texts)
            else:
                # Fall back to individual encoding
                embeddings = [self._embed_model.embed_query(text) for text in texts]

            # Update database and vector store
            updated = 0
            for eid, embedding in zip(episode_ids_to_update, embeddings):
                embedding_list = embedding.tolist() if hasattr(embedding, 'tolist') else embedding
                embedding_json = self._serialize_embedding(embedding_list)

                cursor.execute(
                    "UPDATE episodes SET embedding = ? WHERE episode_id = ?",
                    (embedding_json, eid)
                )

                # Add to vector store for semantic search
                if self.vector_store:
                    try:
                        episode = self.get(eid)
                        if episode:
                            doc_text = f"{episode.summary}\n{episode.content}"
                            self.vector_store.add_document(
                                doc_id=eid,
                                text=doc_text,
                                metadata={
                                    "doc_type": "episode",
                                    "episode_id": eid,
                                    "event_type": episode.event_type.value,
                                    "source": episode.source,
                                    "project_id": episode.project_id,
                                    "tags": episode.tags,
                                },
                                embedding=embedding_list,
                            )
                    except Exception as exc:
                        logger.warning(f"Failed to add episode {eid} to vector store: {exc}")

                updated += 1

            self._conn.commit()
            logger.info(f"Computed embeddings for {updated} episodes")
            return updated

        except Exception as exc:
            logger.error(f"Batch embedding computation failed: {exc}")
            return 0

    def get_episodes_without_embeddings(self, limit: int = 100) -> list[str]:
        """Get episode IDs that don't have embeddings yet."""
        cursor = self._conn.cursor()
        cursor.execute(
            "SELECT episode_id FROM episodes WHERE embedding IS NULL OR embedding = '' LIMIT ?",
            (limit,)
        )
        return [row[0] for row in cursor.fetchall()]

    def recall(self, query: str, limit: int = 5, min_relevance: float = 0.1) -> list[Episode]:
        """
        Recall episodes similar to the query.

        Uses unified VectorStore when available, otherwise keyword fallback.
        """
        if self.vector_store and self._embed_model:
            try:
                query_embedding = self._embed_model.embed_query(query)
                if query_embedding:
                    results = self.vector_store.query(
                        query_embedding=query_embedding,
                        top_k=limit,
                        filter={"doc_type": "episode"},
                        min_score=min_relevance,
                    )
                    episode_ids = [
                        r.document.metadata.get("episode_id")
                        for r in results
                        if r.document.metadata.get("doc_type") == "episode"
                    ]
                    episodes = [self.get(eid) for eid in episode_ids if eid]
                    for ep in episodes:
                        if ep:
                            self._update_access(ep.episode_id)
                    return [ep for ep in episodes if ep]
            except Exception as exc:
                logger.warning(f"Vector search failed; falling back to keyword: {exc}")

        return self._recall_keyword(query, limit, min_relevance)

    def _recall_keyword(self, query: str, limit: int, min_relevance: float) -> list[Episode]:
        """Keyword-based recall (legacy fallback)."""
        cursor = self._conn.cursor()

        keywords = query.lower().split()
        if not keywords:
            return []

        conditions = " OR ".join(["summary LIKE ? OR content LIKE ?"] * len(keywords))
        params = []
        for kw in keywords:
            params.extend([f"%{kw}%", f"%{kw}%"])

        query = """
            SELECT episode_id, event_type, summary, content, tags, metadata,
                   source, decay_priority, timestamp, last_accessed, access_count,
                   relevance_score, embedding
            FROM episodes
            WHERE ({})
            AND relevance_score >= ?
            ORDER BY relevance_score DESC, timestamp DESC
            LIMIT ?
        """.format(conditions)
        cursor.execute(query, (*params, min_relevance, limit))

        episodes = []
        for row in cursor.fetchall():
            episode = Episode.from_row(row)
            self._update_access(episode.episode_id)
            episodes.append(episode)

        return episodes

    def _update_access(self, episode_id: str) -> None:
        """Update access timestamp and count."""
        cursor = self._conn.cursor()
        cursor.execute("""
            UPDATE episodes
            SET last_accessed = ?, access_count = access_count + 1
            WHERE episode_id = ?
        """, (datetime.now().isoformat(), episode_id))
        self._conn.commit()

    def get_by_type(
        self,
        event_type: EpisodeType,
        limit: int = 10,
        days: int = 30,
    ) -> list[Episode]:
        """Get recent episodes of a specific type."""
        cursor = self._conn.cursor()
        cutoff = (datetime.now() - timedelta(days=days)).isoformat()

        cursor.execute("""
            SELECT * FROM episodes
            WHERE event_type = ?
            AND timestamp >= ?
            ORDER BY timestamp DESC
            LIMIT ?
        """, (event_type.value, cutoff, limit))

        return [Episode.from_row(row) for row in cursor.fetchall()]

    def get(self, episode_id: str) -> Optional[Episode]:
        """Retrieve a single episode by ID."""
        cursor = self._conn.cursor()
        cursor.execute("SELECT * FROM episodes WHERE episode_id = ?", (episode_id,))
        row = cursor.fetchone()
        if not row:
            return None
        return Episode.from_row(row)

    def apply_decay(self) -> int:
        """
        Apply memory decay to all episodes.

        Returns number of episodes that dropped below threshold.
        """
        cursor = self._conn.cursor()
        cursor.execute("SELECT episode_id, decay_priority, relevance_score, timestamp FROM episodes")

        updates = []
        removed = 0
        now = datetime.now()

        for row in cursor.fetchall():
            episode_id, priority, score, timestamp = row
            decay_rate = self.DECAY_RATES.get(DecayPriority(priority), 0.03)

            # Calculate days since creation
            created = datetime.fromisoformat(timestamp)
            days_old = (now - created).days

            # Apply decay
            new_score = max(0.0, score - (decay_rate * days_old * 0.1))
            updates.append((new_score, episode_id))

            if new_score < 0.05:
                removed += 1

        # Batch update
        cursor.executemany(
            "UPDATE episodes SET relevance_score = ? WHERE episode_id = ?",
            updates
        )

        # Remove very low relevance episodes
        cursor.execute("DELETE FROM episodes WHERE relevance_score < 0.05 AND decay_priority > 0")
        self._conn.commit()

        return removed

    def store_fingerprint(self, fingerprint: CodeFingerprint) -> None:
        """Store a code fingerprint for change detection."""
        cursor = self._conn.cursor()
        cursor.execute("""
            INSERT OR REPLACE INTO fingerprints
            (file_path, start_line, end_line, content_hash, last_scanned, findings_count)
            VALUES (?, ?, ?, ?, ?, ?)
        """, (
            fingerprint.file_path,
            fingerprint.start_line,
            fingerprint.end_line,
            fingerprint.content_hash,
            fingerprint.last_scanned,
            fingerprint.findings_count,
        ))
        self._conn.commit()

    def check_fingerprint(self, file_path: str, content_hash: str) -> Optional[CodeFingerprint]:
        """Check if a code block has been scanned and unchanged."""
        cursor = self._conn.cursor()
        cursor.execute("""
            SELECT * FROM fingerprints
            WHERE file_path = ? AND content_hash = ?
        """, (file_path, content_hash))

        row = cursor.fetchone()
        if row:
            return CodeFingerprint(
                file_path=row[0],
                start_line=row[1],
                end_line=row[2],
                content_hash=row[3],
                last_scanned=row[4],
                findings_count=row[5],
            )
        return None

    def query_by_tag(self, tag: str, limit: int = 100) -> list[Episode]:
        """Find episodes containing a specific tag."""
        cursor = self._conn.cursor()
        cursor.execute("""
            SELECT * FROM episodes
            WHERE tags LIKE ?
            ORDER BY timestamp DESC
            LIMIT ?
        """, (f'%"{tag}"%', limit))
        return [Episode.from_row(row) for row in cursor.fetchall()]

    def query_by_metadata_key(
        self,
        key: str,
        value: Any,
        exclude_key: Optional[str] = None,
        limit: int = 100,
    ) -> list[Episode]:
        """
        Find episodes with specific metadata key-value.

        Args:
            key: Metadata key to match
            value: Value to match (uses JSON contains)
            exclude_key: Optional key that must NOT be present
            limit: Max results

        Returns:
            List of matching episodes
        """
        cursor = self._conn.cursor()

        # Build query - metadata is stored as JSON
        if isinstance(value, bool):
            # Boolean values need special handling in JSON
            value_pattern = f'"{key}": {str(value).lower()}'
        else:
            value_pattern = f'"{key}": {json.dumps(value)}'

        if exclude_key:
            cursor.execute("""
                SELECT * FROM episodes
                WHERE metadata LIKE ?
                AND metadata NOT LIKE ?
                ORDER BY timestamp DESC
                LIMIT ?
            """, (f'%{value_pattern}%', f'%"{exclude_key}"%', limit))
        else:
            cursor.execute("""
                SELECT * FROM episodes
                WHERE metadata LIKE ?
                ORDER BY timestamp DESC
                LIMIT ?
            """, (f'%{value_pattern}%', limit))

        return [Episode.from_row(row) for row in cursor.fetchall()]

    def update_relevance(self, episode_id: str, new_relevance: float) -> bool:
        """Update an episode's relevance score."""
        cursor = self._conn.cursor()
        cursor.execute("""
            UPDATE episodes
            SET relevance_score = ?
            WHERE episode_id = ?
        """, (new_relevance, episode_id))
        self._conn.commit()
        return cursor.rowcount > 0

    def update_metadata(self, episode_id: str, updates: dict) -> bool:
        """
        Merge updates into an episode's metadata.

        Args:
            episode_id: Episode to update
            updates: Dict of key-value pairs to merge into metadata

        Returns:
            True if episode was found and updated
        """
        cursor = self._conn.cursor()

        # Get current metadata
        cursor.execute("SELECT metadata FROM episodes WHERE episode_id = ?", (episode_id,))
        row = cursor.fetchone()
        if not row:
            return False

        # Parse and merge
        try:
            current = json.loads(row[0]) if row[0] else {}
        except json.JSONDecodeError:
            current = {}

        current.update(updates)

        # Save back
        cursor.execute("""
            UPDATE episodes
            SET metadata = ?
            WHERE episode_id = ?
        """, (json.dumps(current), episode_id))
        self._conn.commit()
        return True

    def get_recent_episodes(self, days: int = 7, limit: int = 1000) -> list[Episode]:
        """Get episodes from the last N days."""
        cursor = self._conn.cursor()
        cutoff = (datetime.now() - timedelta(days=days)).isoformat()
        cursor.execute("""
            SELECT * FROM episodes
            WHERE timestamp >= ?
            ORDER BY timestamp DESC
            LIMIT ?
        """, (cutoff, limit))
        return [Episode.from_row(row) for row in cursor.fetchall()]

    def get_stats(self) -> dict:
        """Get episodic memory statistics."""
        cursor = self._conn.cursor()

        cursor.execute("SELECT COUNT(*) FROM episodes")
        total_episodes = cursor.fetchone()[0]

        cursor.execute("SELECT event_type, COUNT(*) FROM episodes GROUP BY event_type")
        by_type = {row[0]: row[1] for row in cursor.fetchall()}

        cursor.execute("SELECT AVG(relevance_score) FROM episodes")
        avg_relevance = cursor.fetchone()[0] or 0.0

        cursor.execute("SELECT COUNT(*) FROM fingerprints")
        total_fingerprints = cursor.fetchone()[0]

        return {
            "total_episodes": total_episodes,
            "by_type": by_type,
            "avg_relevance": round(avg_relevance, 3),
            "total_fingerprints": total_fingerprints,
        }

    def close(self) -> None:
        """Close database connection."""
        self._conn.close()


class L3ArchiveMemory:
    """
    L3 Archive Memory - Cold storage for compliance and audit.

    Compressed logs of all scans, rarely accessed but retained long-term.
    Supports gzip compression for space efficiency.
    """

    def __init__(self, archive_dir: Path, compress: bool = True):
        self.archive_dir = archive_dir
        self.archive_dir.mkdir(parents=True, exist_ok=True)
        self.compress = compress

    def archive(self, data: dict, category: str = "scan") -> Path:
        """Archive data to cold storage with optional compression."""
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")

        payload = {
            "archived_at": datetime.now().isoformat(),
            "category": category,
            "data": data,
        }

        if self.compress:
            filename = f"{category}_{timestamp}.json.gz"
            file_path = self.archive_dir / filename
            with gzip.open(file_path, "wt", encoding="utf-8") as f:
                json.dump(payload, f)
        else:
            filename = f"{category}_{timestamp}.json"
            file_path = self.archive_dir / filename
            with open(file_path, "w") as f:
                json.dump(payload, f, indent=2)

        return file_path

    def list_archives(self, category: str = None, days: int = 30) -> list[Path]:
        """List archive files (both compressed and uncompressed)."""
        cutoff = datetime.now() - timedelta(days=days)
        archives = []

        # Match both .json and .json.gz files
        for pattern in ["*.json", "*.json.gz"]:
            for f in self.archive_dir.glob(pattern):
                if category and not f.name.startswith(f"{category}_"):
                    continue

                # Check age
                mtime = datetime.fromtimestamp(f.stat().st_mtime)
                if mtime >= cutoff:
                    archives.append(f)

        return sorted(archives, reverse=True)

    def retrieve(self, archive_path: Path) -> dict:
        """Retrieve archived data (handles both compressed and uncompressed)."""
        if archive_path.suffix == ".gz" or str(archive_path).endswith(".json.gz"):
            with gzip.open(archive_path, "rt", encoding="utf-8") as f:
                return json.load(f)
        else:
            with open(archive_path, "r") as f:
                return json.load(f)

    def compress_old_archives(self, days_old: int = 7) -> int:
        """Compress uncompressed archives older than N days. Returns count compressed."""
        cutoff = datetime.now() - timedelta(days=days_old)
        compressed_count = 0

        for f in self.archive_dir.glob("*.json"):
            # Skip already compressed
            if f.suffix == ".gz":
                continue

            mtime = datetime.fromtimestamp(f.stat().st_mtime)
            if mtime < cutoff:
                # Read, compress, delete original
                try:
                    with open(f, "r") as infile:
                        data = json.load(infile)

                    gz_path = f.with_suffix(".json.gz")
                    with gzip.open(gz_path, "wt", encoding="utf-8") as outfile:
                        json.dump(data, outfile)

                    f.unlink()  # Delete original
                    compressed_count += 1
                    logger.debug(f"Compressed archive: {f.name}")
                except Exception as e:
                    logger.warning(f"Failed to compress {f}: {e}")

        return compressed_count

    def get_stats(self) -> dict:
        """Get archive statistics."""
        json_archives = list(self.archive_dir.glob("*.json"))
        gz_archives = [f for f in self.archive_dir.glob("*.json.gz")]

        # Filter out .json.gz from json_archives (glob *.json matches .json.gz too sometimes)
        json_archives = [f for f in json_archives if not str(f).endswith(".json.gz")]

        all_archives = json_archives + gz_archives
        total_size = sum(f.stat().st_size for f in all_archives)

        return {
            "total_archives": len(all_archives),
            "uncompressed_count": len(json_archives),
            "compressed_count": len(gz_archives),
            "total_size_bytes": total_size,
            "total_size_mb": round(total_size / 1024 / 1024, 2),
        }


class HiveMemory:
    """
    Unified Hive Memory - Manages all three memory tiers.

    Provides a single interface for agents to store and recall memories.
    """

    def __init__(self, project_root: Path, embed_model: Optional[Any] = None, vector_store: Optional[VectorStore] = None):
        self.project_root = project_root
        self.memory_dir = project_root / ".agent-builder" / "hive_memory"
        self.memory_dir.mkdir(parents=True, exist_ok=True)

        # Default to offline embeddings in test/CI to avoid network downloads.
        os.environ.setdefault("EMBEDDINGS_OFFLINE", "1")

        # Unified vector store for both episodes and documents
        self.vector_store = vector_store or VectorStore(
            db_path=self.memory_dir / "unified_vectors.db",
        )

        # Initialize tiers
        self.l1 = L1ShortTermMemory(max_items=20)
        self.l2 = L2EpisodicMemory(
            self.memory_dir / "episodic.db",
            vector_store=self.vector_store,
            embed_model=embed_model,
        )
        self.l3 = L3ArchiveMemory(self.memory_dir / "archive")

        # Background embedding worker (lazy initialized)
        self._embedding_worker: Optional["BackgroundEmbeddingWorker"] = None

    def store_episode(self, episode: Episode, compute_embedding: bool = False) -> str:
        """
        Store an episode to appropriate tier based on priority.

        Args:
            episode: The episode to store
            compute_embedding: If True, compute embedding synchronously.
                              If False (default), defer for better throughput.
        """
        # Store in L2 (primary storage)
        episode_id = self.l2.store(episode, compute_embedding=compute_embedding)

        # Also add to L1 for immediate context
        self.l1.add(episode.to_dict())

        return episode_id

    def recall(self, query: str, limit: int = 5) -> list[Episode]:
        """Recall relevant episodes from L2."""
        return self.l2.recall(query, limit)

    def store_batch(self, episodes: list[Episode], compute_embedding: bool = False) -> list[str]:
        """
        Store multiple episodes in a single transaction.

        Significantly faster than individual store_episode() calls.
        """
        episode_ids = self.l2.store_batch(episodes, compute_embedding=compute_embedding)

        # Also add to L1 for immediate context
        for episode in episodes:
            self.l1.add(episode.to_dict())

        return episode_ids

    def start_background_embeddings(
        self,
        batch_size: int = 50,
        check_interval_s: float = 5.0,
        threshold: int = 10,
    ) -> None:
        """
        Start background embedding worker.

        Embeddings will be computed asynchronously for episodes stored
        with compute_embedding=False.

        Args:
            batch_size: Episodes to process per batch
            check_interval_s: Seconds between processing checks
            threshold: Only process when this many pending
        """
        from agent_builder.hive.embedding_worker import BackgroundEmbeddingWorker

        if self._embedding_worker is None:
            self._embedding_worker = BackgroundEmbeddingWorker(
                self,
                batch_size=batch_size,
                check_interval_s=check_interval_s,
                threshold=threshold,
            )
        self._embedding_worker.start()

    def stop_background_embeddings(self) -> None:
        """Stop background embedding worker."""
        if self._embedding_worker is not None:
            self._embedding_worker.stop()

    def get_embedding_worker_stats(self) -> Optional[dict]:
        """Get background embedding worker statistics."""
        if self._embedding_worker is not None:
            return self._embedding_worker.get_stats()
        return None

    async def unified_search(
        self,
        query: str,
        include_episodes: bool = True,
        include_documents: bool = True,
        limit: int = 10,
    ) -> list[dict]:
        """
        Search across both agent experiences AND RAG documents.

        Returns mixed results from Episodes and external knowledge.
        """
        results: list[dict] = []

        if not self.vector_store:
            return results

        filters = []
        if include_episodes:
            filters.append({"doc_type": "episode"})
        if include_documents:
            filters.append({"doc_type": "document"})

        # Compute query embedding using the same model as L2 (if available)
        query_embedding = None
        if self.l2._embed_model:
            try:
                query_embedding = self.l2._embed_model.embed_query(query)
            except Exception as exc:
                logger.warning(f"Failed to embed query for unified search: {exc}")

        if query_embedding:
            filter_clause = None
            if len(filters) == 1:
                filter_clause = filters[0]
            elif len(filters) > 1:
                # Simple OR semantics: results matching any filter
                # VectorStore metadata_filter expects flat dict; emulate OR by post-filter
                filter_clause = None

            search_results = self.vector_store.query(
                query_embedding=query_embedding,
                top_k=limit,
                filter=filter_clause,
            )

            for r in search_results:
                if filters and not any(
                    f.get("doc_type") == r.document.metadata.get("doc_type")
                    for f in filters
                ):
                    continue
                results.append({
                    "type": r.document.metadata.get("doc_type", "unknown"),
                    "content": r.document.content,
                    "metadata": r.document.metadata,
                    "score": r.score,
                })

        return results

    def get_recent_context(self, count: int = 10) -> list[dict]:
        """Get recent items from L1 for immediate context."""
        return self.l1.get_recent(count)

    def archive_scan(self, scan_data: dict) -> Path:
        """Archive a completed scan to L3."""
        return self.l3.archive(scan_data, category="scan")

    def check_code_changed(self, file_path: str, content: str) -> bool:
        """
        Check if code has changed since last scan (stateful checkpointing).

        Returns True if code changed or never scanned.
        """
        content_hash = hashlib.sha256(content.encode()).hexdigest()
        existing = self.l2.check_fingerprint(file_path, content_hash)
        return existing is None

    def update_fingerprint(self, file_path: str, content: str, findings_count: int = 0) -> None:
        """Update code fingerprint after scanning."""
        content_hash = hashlib.sha256(content.encode()).hexdigest()
        fingerprint = CodeFingerprint(
            file_path=file_path,
            start_line=0,
            end_line=0,
            content_hash=content_hash,
            last_scanned=datetime.now().isoformat(),
            findings_count=findings_count,
        )
        self.l2.store_fingerprint(fingerprint)

    def run_decay(self) -> dict:
        """Run memory decay across all tiers."""
        removed = self.l2.apply_decay()
        return {
            "episodes_removed": removed,
            "timestamp": datetime.now().isoformat(),
        }

    def get_status(self) -> dict:
        """Get overall memory status."""
        return {
            "l1_short_term": self.l1.to_dict(),
            "l2_episodic": self.l2.get_stats(),
            "l3_archive": self.l3.get_stats(),
        }

    def close(self) -> None:
        """Close all connections."""
        self.l2.close()


# =============================================================================
# Maintenance Scheduler
# =============================================================================


@dataclass
class MaintenanceConfig:
    """Configuration for memory maintenance tasks."""

    decay_interval_hours: int = 24
    """How often to run decay (default: daily)."""

    compress_after_days: int = 7
    """Compress archives older than this many days."""

    archive_l2_after_days: int = 90
    """Move L2 episodes to L3 after this many days."""

    delete_after_days: int = 365
    """Delete archived data older than this many days."""

    min_relevance_threshold: float = 0.05
    """Episodes below this relevance score get archived."""


class MaintenanceScheduler:
    """
    Scheduler for periodic memory maintenance tasks.

    Handles:
    - Decay: Reduce relevance scores over time
    - Compression: Gzip old L3 archives
    - Archival: Move old L2 episodes to L3
    - Cleanup: Delete very old archives

    Usage:
        scheduler = MaintenanceScheduler(memory)
        scheduler.run_maintenance()  # Run all tasks once

        # Or schedule periodic runs (call from cron or daemon)
        scheduler.run_if_due()
    """

    def __init__(
        self,
        memory: HiveMemory,
        config: Optional[MaintenanceConfig] = None,
        state_file: Optional[Path] = None,
    ):
        self.memory = memory
        self.config = config or MaintenanceConfig()
        self.state_file = state_file or (memory.memory_dir / "maintenance_state.json")
        self._state = self._load_state()

    def _load_state(self) -> dict:
        """Load last run timestamps."""
        if self.state_file.exists():
            try:
                with open(self.state_file, "r") as f:
                    return json.load(f)
            except (json.JSONDecodeError, IOError):
                pass
        return {"last_decay": None, "last_compress": None, "last_archive": None}

    def _save_state(self) -> None:
        """Save run timestamps."""
        try:
            with open(self.state_file, "w") as f:
                json.dump(self._state, f, indent=2)
        except IOError as e:
            logger.warning(f"Failed to save maintenance state: {e}")

    def _is_due(self, task: str, interval_hours: int) -> bool:
        """Check if a task is due to run."""
        last_run = self._state.get(f"last_{task}")
        if not last_run:
            return True

        try:
            last_dt = datetime.fromisoformat(last_run)
            return datetime.now() - last_dt > timedelta(hours=interval_hours)
        except ValueError:
            return True

    def run_decay(self) -> dict:
        """Run memory decay on L2 episodes."""
        result = self.memory.run_decay()
        self._state["last_decay"] = datetime.now().isoformat()
        self._save_state()
        logger.info(f"Decay complete: {result['episodes_removed']} episodes removed")
        return result

    def run_compression(self) -> int:
        """Compress old L3 archives."""
        compressed = self.memory.l3.compress_old_archives(self.config.compress_after_days)
        self._state["last_compress"] = datetime.now().isoformat()
        self._save_state()
        logger.info(f"Compression complete: {compressed} archives compressed")
        return compressed

    def run_archival(self) -> int:
        """Archive old L2 episodes to L3."""
        cursor = self.memory.l2._conn.cursor()
        cutoff = (datetime.now() - timedelta(days=self.config.archive_l2_after_days)).isoformat()

        # Find episodes to archive
        cursor.execute("""
            SELECT * FROM episodes
            WHERE timestamp < ? OR relevance_score < ?
        """, (cutoff, self.config.min_relevance_threshold))

        rows = cursor.fetchall()
        if not rows:
            return 0

        # Archive in batches
        archived_count = 0
        batch = []
        for row in rows:
            episode = Episode.from_row(row)
            batch.append(episode.to_dict())
            archived_count += 1

            if len(batch) >= 100:
                self.memory.l3.archive({"episodes": batch}, category="archived_episodes")
                batch = []

        if batch:
            self.memory.l3.archive({"episodes": batch}, category="archived_episodes")

        # Delete archived episodes from L2
        episode_ids = [Episode.from_row(row).episode_id for row in rows]
        placeholders = ",".join("?" for _ in episode_ids)
        cursor.execute(f"DELETE FROM episodes WHERE episode_id IN ({placeholders})", episode_ids)
        self.memory.l2._conn.commit()

        self._state["last_archive"] = datetime.now().isoformat()
        self._save_state()
        logger.info(f"Archival complete: {archived_count} episodes moved to L3")
        return archived_count

    def run_cleanup(self) -> int:
        """Delete very old archives."""
        cutoff = datetime.now() - timedelta(days=self.config.delete_after_days)
        deleted_count = 0

        for pattern in ["*.json", "*.json.gz"]:
            for f in self.memory.l3.archive_dir.glob(pattern):
                mtime = datetime.fromtimestamp(f.stat().st_mtime)
                if mtime < cutoff:
                    try:
                        f.unlink()
                        deleted_count += 1
                        logger.debug(f"Deleted old archive: {f.name}")
                    except OSError as e:
                        logger.warning(f"Failed to delete {f}: {e}")

        return deleted_count

    def run_maintenance(self) -> dict:
        """Run all maintenance tasks."""
        results = {
            "decay": self.run_decay(),
            "compressed": self.run_compression(),
            "archived": self.run_archival(),
            "deleted": self.run_cleanup(),
            "timestamp": datetime.now().isoformat(),
        }
        logger.info(f"Full maintenance complete: {results}")
        return results

    def run_if_due(self) -> dict:
        """Run only tasks that are due based on their intervals."""
        results = {"timestamp": datetime.now().isoformat()}

        if self._is_due("decay", self.config.decay_interval_hours):
            results["decay"] = self.run_decay()

        if self._is_due("compress", self.config.decay_interval_hours):
            results["compressed"] = self.run_compression()

        if self._is_due("archive", self.config.decay_interval_hours * 7):  # Weekly
            results["archived"] = self.run_archival()

        return results

    def get_status(self) -> dict:
        """Get maintenance status."""
        return {
            "last_decay": self._state.get("last_decay"),
            "last_compress": self._state.get("last_compress"),
            "last_archive": self._state.get("last_archive"),
            "config": {
                "decay_interval_hours": self.config.decay_interval_hours,
                "compress_after_days": self.config.compress_after_days,
                "archive_l2_after_days": self.config.archive_l2_after_days,
                "delete_after_days": self.config.delete_after_days,
            },
        }


# =============================================================================
# Singleton accessor for HiveMemory
# =============================================================================

_hive_memory_instance: Optional[HiveMemory] = None


def get_hive_memory(project_root: Optional[Path] = None) -> HiveMemory:
    """
    Get or create the global HiveMemory instance.

    Args:
        project_root: Optional project root path. Defaults to current directory.

    Returns:
        HiveMemory instance (singleton per project_root)
    """
    global _hive_memory_instance

    if project_root is None:
        project_root = Path.cwd()

    # Create new instance if needed or if project changed
    if _hive_memory_instance is None:
        _hive_memory_instance = HiveMemory(project_root)
    elif _hive_memory_instance.project_root != project_root:
        # Different project, create new instance
        _hive_memory_instance.close()
        _hive_memory_instance = HiveMemory(project_root)

    return _hive_memory_instance


if __name__ == "__main__":
    import tempfile

    print("Tiered Memory System - Test")
    print("=" * 50)

    with tempfile.TemporaryDirectory() as tmpdir:
        memory = HiveMemory(Path(tmpdir))

        # Store some episodes
        ep1 = Episode(
            event_type=EpisodeType.BOUNTY_WON,
            summary="IDOR in user profiles - $2,500",
            content="Found broken access control in /api/users endpoint",
            tags=["idor", "api", "hackerone"],
            decay_priority=DecayPriority.HIGH,
        )
        memory.store_episode(ep1)

        ep2 = Episode(
            event_type=EpisodeType.FINDING_REJECTED,
            summary="XSS in search - Duplicate",
            content="Already reported by another researcher",
            tags=["xss", "duplicate"],
            decay_priority=DecayPriority.EPHEMERAL,
        )
        memory.store_episode(ep2)

        ep3 = Episode(
            event_type=EpisodeType.USER_FEEDBACK,
            summary="Developer prefers ast.literal_eval over JSON parsing",
            content="When fixing eval() issues, use ast.literal_eval instead of json.loads",
            tags=["preference", "python", "security"],
            decay_priority=DecayPriority.MEDIUM,
        )
        memory.store_episode(ep3)

        # Recall
        print("\nRecalling 'IDOR API':")
        results = memory.recall("IDOR API")
        for r in results:
            print(f"  - {r.summary} (score: {r.relevance_score:.2f})")

        # Check code fingerprinting
        print("\nCode Fingerprinting:")
        test_code = "def vulnerable(): return eval(input())"
        changed = memory.check_code_changed("test.py", test_code)
        print(f"  Code changed (first check): {changed}")

        memory.update_fingerprint("test.py", test_code, findings_count=1)

        changed = memory.check_code_changed("test.py", test_code)
        print(f"  Code changed (second check): {changed}")

        changed = memory.check_code_changed("test.py", test_code + "\n# modified")
        print(f"  Code changed (after modification): {changed}")

        # Status
        print("\nMemory Status:")
        status = memory.get_status()
        print(f"  L1 Items: {status['l1_short_term']['size']}")
        print(f"  L2 Episodes: {status['l2_episodic']['total_episodes']}")
        print(f"  L3 Archives: {status['l3_archive']['total_archives']}")

        memory.close()
