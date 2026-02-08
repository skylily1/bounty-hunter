"""
Unified Memory System - VectorStore-backed Episodic Memory.

Per BEST_IN_CLASS_HIVE_BLUEPRINT.md Priority 9:
- Unifies VectorStore (knowledge/store.py) with HiveMemory
- L2 uses vector embeddings for semantic search
- Replaces keyword-based recall with cosine similarity

This module provides:
- L2VectorMemory: VectorStore-backed episodic memory with semantic search
- MemoryMetrics: L1 hit rate and performance tracking
- Unified interface compatible with existing HiveMemory API
"""

import json
import logging
import struct
import time
import threading
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Callable, Optional

from knowledge.store import VectorStore, Document, SearchResult
from knowledge.embeddings import EmbeddingGenerator, EmbeddingConfig

from bounty_hunter.memory.memory_tiers import (
    Episode,
    EpisodeType,
    DecayPriority,
    CodeFingerprint,
    L1ShortTermMemory,
    L3ArchiveMemory,
)
from agent_builder.hive.memory_sanitizer import (
    MemorySanitizer,
    get_memory_sanitizer,
    sanitize_for_memory,
)

logger = logging.getLogger(__name__)


@dataclass
class MemoryMetrics:
    """
    Performance metrics for memory system.

    Per Gemini/Codex review: Track L1 hit rates to validate
    whether L1 cache is worth keeping.
    """

    # L1 metrics
    l1_hits: int = 0
    l1_misses: int = 0
    l1_total_queries: int = 0

    # L2 metrics
    l2_stores: int = 0
    l2_recalls: int = 0
    l2_recall_time_ms: float = 0.0

    # Embedding metrics
    embeddings_generated: int = 0
    embeddings_cached: int = 0
    embedding_time_ms: float = 0.0

    # Safety metrics
    sanitization_blocks: int = 0
    injection_attempts: int = 0

    # Timestamps
    started_at: str = ""
    last_updated: str = ""

    def __post_init__(self):
        if not self.started_at:
            self.started_at = datetime.now().isoformat()
        self.last_updated = self.started_at

    @property
    def l1_hit_rate(self) -> float:
        """Calculate L1 cache hit rate (0.0 - 1.0)."""
        if self.l1_total_queries == 0:
            return 0.0
        return self.l1_hits / self.l1_total_queries

    @property
    def avg_recall_time_ms(self) -> float:
        """Average recall time in milliseconds."""
        if self.l2_recalls == 0:
            return 0.0
        return self.l2_recall_time_ms / self.l2_recalls

    @property
    def embedding_cache_hit_rate(self) -> float:
        """Embedding cache hit rate."""
        total = self.embeddings_generated + self.embeddings_cached
        if total == 0:
            return 0.0
        return self.embeddings_cached / total

    def record_l1_hit(self) -> None:
        """Record an L1 cache hit."""
        self.l1_hits += 1
        self.l1_total_queries += 1
        self.last_updated = datetime.now().isoformat()

    def record_l1_miss(self) -> None:
        """Record an L1 cache miss."""
        self.l1_misses += 1
        self.l1_total_queries += 1
        self.last_updated = datetime.now().isoformat()

    def record_l2_store(self) -> None:
        """Record an L2 store operation."""
        self.l2_stores += 1
        self.last_updated = datetime.now().isoformat()

    def record_l2_recall(self, time_ms: float) -> None:
        """Record an L2 recall operation with timing."""
        self.l2_recalls += 1
        self.l2_recall_time_ms += time_ms
        self.last_updated = datetime.now().isoformat()

    def record_embedding(self, cached: bool, time_ms: float) -> None:
        """Record an embedding generation."""
        if cached:
            self.embeddings_cached += 1
        else:
            self.embeddings_generated += 1
        self.embedding_time_ms += time_ms
        self.last_updated = datetime.now().isoformat()

    def record_sanitization_block(self, injection_count: int) -> None:
        """Record a sanitization block."""
        self.sanitization_blocks += 1
        self.injection_attempts += injection_count
        self.last_updated = datetime.now().isoformat()

    def to_dict(self) -> dict:
        return {
            "l1_hits": self.l1_hits,
            "l1_misses": self.l1_misses,
            "l1_hit_rate": round(self.l1_hit_rate, 4),
            "l2_stores": self.l2_stores,
            "l2_recalls": self.l2_recalls,
            "avg_recall_time_ms": round(self.avg_recall_time_ms, 2),
            "embeddings_generated": self.embeddings_generated,
            "embeddings_cached": self.embeddings_cached,
            "embedding_cache_hit_rate": round(self.embedding_cache_hit_rate, 4),
            "sanitization_blocks": self.sanitization_blocks,
            "injection_attempts": self.injection_attempts,
            "started_at": self.started_at,
            "last_updated": self.last_updated,
        }


class L2VectorMemory:
    """
    Vector-backed Episodic Memory (L2).

    Replaces keyword-based L2EpisodicMemory with VectorStore backend
    for semantic search using embeddings.

    Features:
    - Cosine similarity search instead of SQL LIKE
    - Pre-computed embeddings stored with episodes
    - Dependency injection for VectorStore (per Gemini recommendation)
    - Thread-safe embedding generation
    - Data sanitization before storage
    """

    # Decay rates (relevance reduction per day)
    DECAY_RATES = {
        DecayPriority.IMMORTAL: 0.0,
        DecayPriority.HIGH: 0.01,
        DecayPriority.MEDIUM: 0.03,
        DecayPriority.LOW: 0.05,
        DecayPriority.EPHEMERAL: 0.10,
    }

    def __init__(
        self,
        db_path: Path,
        embedding_generator: Optional[EmbeddingGenerator] = None,
        vector_store: Optional[VectorStore] = None,
        sanitizer: Optional[MemorySanitizer] = None,
        embedding_dim: int = 384,
    ):
        """
        Initialize L2 Vector Memory.

        Args:
            db_path: Path to SQLite database
            embedding_generator: Optional custom embedding generator (dependency injection)
            vector_store: Optional custom vector store (dependency injection)
            sanitizer: Optional custom sanitizer (dependency injection)
            embedding_dim: Embedding dimensions (default 384 for MiniLM)
        """
        self.db_path = db_path
        self.embedding_dim = embedding_dim

        # Dependency injection for testability
        self._embedding_generator = embedding_generator
        self._vector_store = vector_store or VectorStore(db_path, embedding_dim)
        self._sanitizer = sanitizer or get_memory_sanitizer()

        # Thread safety for embedding generation
        self._embedding_lock = threading.Lock()

        # Metrics
        self.metrics = MemoryMetrics()

        # Lazy initialization of embedding generator
        self._embedding_initialized = False

    def _get_embedding_generator(self) -> EmbeddingGenerator:
        """Lazy initialization of embedding generator."""
        if self._embedding_generator is None:
            with self._embedding_lock:
                if self._embedding_generator is None:
                    config = EmbeddingConfig(
                        model_name="all-MiniLM-L6-v2",
                        backend="auto",
                        dimensions=self.embedding_dim,
                    )
                    self._embedding_generator = EmbeddingGenerator(config)
                    self._embedding_initialized = True
        return self._embedding_generator

    def _generate_embedding(self, text: str) -> tuple[list[float], bool, float]:
        """
        Generate embedding for text.

        Returns:
            Tuple of (embedding, was_cached, time_ms)
        """
        start = time.time()
        try:
            generator = self._get_embedding_generator()
            result = generator.encode(text)
            time_ms = (time.time() - start) * 1000
            return result.embedding, result.cached, time_ms
        except Exception as e:
            logger.error(f"Embedding generation failed: {e}")
            # Return zero vector on failure
            return [0.0] * self.embedding_dim, False, 0.0

    def store(self, episode: Episode, skip_sanitization: bool = False) -> str:
        """
        Store an episode in vector memory.

        Args:
            episode: Episode to store
            skip_sanitization: Skip sanitization (use with caution)

        Returns:
            Episode ID
        """
        # 1. Sanitize content (unless skipped)
        if not skip_sanitization:
            sanitize_result = sanitize_for_memory(
                summary=episode.summary,
                content=episode.content,
                tags=episode.tags,
                metadata=episode.metadata,
                source=episode.source,
            )

            if not sanitize_result.is_safe:
                self.metrics.record_sanitization_block(sanitize_result.injection_attempts_blocked)
                logger.warning(f"Unsafe episode blocked: {sanitize_result.warnings}")
                raise ValueError(f"Episode content is unsafe: {sanitize_result.warnings}")

            # Update episode with sanitized content
            episode.summary = sanitize_result.sanitized_summary
            episode.content = sanitize_result.sanitized_content

        # 2. Generate embedding if not already present
        if not episode.has_embedding:
            text_for_embedding = f"{episode.summary} {episode.content}"
            embedding, cached, time_ms = self._generate_embedding(text_for_embedding)
            episode.embedding = embedding
            self.metrics.record_embedding(cached, time_ms)

        # 3. Create document for VectorStore
        doc = Document(
            id=episode.episode_id,
            content=episode.content,
            embedding=episode.embedding,
            source=episode.source or "unknown",
            metadata={
                "event_type": episode.event_type.value,
                "summary": episode.summary,
                "tags": json.dumps(episode.tags),
                "decay_priority": episode.decay_priority.value,
                "timestamp": episode.timestamp,
                "last_accessed": episode.last_accessed,
                "access_count": episode.access_count,
                "relevance_score": episode.relevance_score,
                "episode_metadata": json.dumps(episode.metadata),
            },
        )

        # 4. Store in VectorStore
        self._vector_store.add(doc)
        self.metrics.record_l2_store()

        logger.debug(f"Stored episode {episode.episode_id} with {len(episode.embedding)}d embedding")
        return episode.episode_id

    def recall(
        self,
        query: str,
        limit: int = 5,
        min_score: float = 0.3,
        event_type: Optional[EpisodeType] = None,
    ) -> list[Episode]:
        """
        Recall episodes similar to the query using vector search.

        Args:
            query: Query text
            limit: Maximum results
            min_score: Minimum similarity score (0-1)
            event_type: Optional filter by event type

        Returns:
            List of similar episodes sorted by similarity
        """
        start = time.time()

        # 1. Generate query embedding
        query_embedding, cached, embed_time = self._generate_embedding(query)
        self.metrics.record_embedding(cached, embed_time)

        # Check if embedding failed (zero vector)
        embedding_failed = all(v == 0.0 for v in query_embedding[:10])

        episodes = []

        # 2. Try vector search if embedding succeeded
        if not embedding_failed:
            metadata_filter = None
            if event_type:
                metadata_filter = {"event_type": event_type.value}

            results = self._vector_store.search(
                query_embedding=query_embedding,
                top_k=limit,
                min_score=min_score,
                metadata_filter=metadata_filter,
            )

            # 3. Convert to Episodes
            for result in results:
                episode = self._document_to_episode(result.document, result.score)
                if episode:
                    # Update access stats
                    self._update_access(episode.episode_id)
                    episodes.append(episode)

        # 4. Keyword fallback if vector search failed or returned empty
        if not episodes and len(query.split()) >= 2:
            keyword_episodes = self._keyword_fallback_search(query, limit, event_type)
            episodes.extend(keyword_episodes)
            if keyword_episodes:
                logger.debug(f"Keyword fallback found {len(keyword_episodes)} episodes")

        time_ms = (time.time() - start) * 1000
        self.metrics.record_l2_recall(time_ms)

        logger.debug(f"Recalled {len(episodes)} episodes for query in {time_ms:.2f}ms")
        return episodes

    def _document_to_episode(self, doc: Document, similarity_score: float) -> Optional[Episode]:
        """Convert VectorStore Document back to Episode."""
        try:
            metadata = doc.metadata or {}
            return Episode(
                episode_id=doc.id,
                event_type=EpisodeType(metadata.get("event_type", "finding_discovered")),
                summary=metadata.get("summary", ""),
                content=doc.content,
                embedding=doc.embedding,
                source=doc.source,
                tags=json.loads(metadata.get("tags", "[]")),
                metadata=json.loads(metadata.get("episode_metadata", "{}")),
                decay_priority=DecayPriority(metadata.get("decay_priority", 2)),
                timestamp=metadata.get("timestamp", ""),
                last_accessed=metadata.get("last_accessed", ""),
                access_count=metadata.get("access_count", 0),
                relevance_score=similarity_score,  # Use similarity as relevance
            )
        except Exception as e:
            logger.error(f"Failed to convert document to episode: {e}")
            return None

    def _keyword_fallback_search(
        self,
        query: str,
        limit: int,
        event_type: Optional[EpisodeType] = None,
    ) -> list[Episode]:
        """
        Fallback keyword search when vector search returns empty.

        Searches episode summaries and content for keyword overlap.
        This handles cases where embeddings fail or no similar content exists.
        """
        keywords = set(query.lower().split())
        if len(keywords) < 2:
            return []

        # Remove common stop words
        stop_words = {"the", "a", "an", "is", "are", "was", "were", "in", "on", "at", "to", "for", "of", "and", "or"}
        keywords = keywords - stop_words

        if not keywords:
            return []

        matches: list[tuple[Episode, int]] = []

        # Query SQLite directly for keyword matches
        try:
            # Build SQL LIKE conditions for each keyword
            conditions = []
            params = []
            for kw in keywords:
                conditions.append("(LOWER(content) LIKE ? OR LOWER(metadata) LIKE ?)")
                params.extend([f"%{kw}%", f"%{kw}%"])

            sql = f"""
                SELECT id, content, metadata, source, embedding
                FROM documents
                WHERE {" OR ".join(conditions)}
                LIMIT ?
            """
            params.append(limit * 3)  # Get extra for filtering

            cursor = self._vector_store._conn.cursor()
            cursor.execute(sql, params)

            for row in cursor.fetchall():
                doc_id, content, metadata_str, source, _ = row

                # Parse metadata
                try:
                    metadata = json.loads(metadata_str) if metadata_str else {}
                except (json.JSONDecodeError, TypeError):
                    metadata = {}

                # Filter by event type if specified
                if event_type and metadata.get("event_type") != event_type.value:
                    continue

                # Calculate keyword overlap score
                content_lower = (content or "").lower()
                summary_lower = metadata.get("summary", "").lower()
                combined = content_lower + " " + summary_lower

                overlap = sum(1 for kw in keywords if kw in combined)
                if overlap >= 1:  # At least one keyword match
                    # Create Document for conversion
                    from knowledge.store import Document
                    doc = Document(
                        id=doc_id,
                        content=content or "",
                        embedding=[],
                        source=source or "",
                        metadata=metadata,
                    )
                    episode = self._document_to_episode(doc, overlap / len(keywords))
                    if episode:
                        matches.append((episode, overlap))

        except Exception as e:
            logger.debug(f"Keyword fallback failed: {e}")
            return []

        # Sort by overlap count and return top matches
        matches.sort(key=lambda x: x[1], reverse=True)
        return [ep for ep, _ in matches[:limit]]

    def _update_access(self, episode_id: str) -> None:
        """Update access timestamp and count for an episode."""
        doc = self._vector_store.get(episode_id)
        if doc and doc.metadata:
            doc.metadata["last_accessed"] = datetime.now().isoformat()
            doc.metadata["access_count"] = doc.metadata.get("access_count", 0) + 1
            self._vector_store.add(doc)  # Update in place

    def get_by_type(
        self,
        event_type: EpisodeType,
        limit: int = 10,
        days: int = 30,
    ) -> list[Episode]:
        """Get recent episodes of a specific type."""
        # Use a generic query and filter by type
        results = self._vector_store.search(
            query_embedding=[0.0] * self.embedding_dim,  # Neutral embedding
            top_k=limit * 2,  # Get more to filter
            min_score=0.0,
            metadata_filter={"event_type": event_type.value},
        )

        cutoff = (datetime.now() - timedelta(days=days)).isoformat()
        episodes = []

        for result in results:
            episode = self._document_to_episode(result.document, result.score)
            if episode and episode.timestamp >= cutoff:
                episodes.append(episode)
                if len(episodes) >= limit:
                    break

        return episodes

    def apply_decay(self) -> int:
        """
        Apply memory decay to all episodes.

        Returns number of episodes removed.
        """
        # This is more complex with VectorStore - we need to iterate and update
        # For now, we'll skip the decay mechanism in the vector store
        # and rely on relevance scoring during recall
        logger.warning("Decay not yet implemented for VectorStore backend")
        return 0

    def delete(self, episode_id: str) -> bool:
        """Delete an episode by ID."""
        return self._vector_store.delete(episode_id)

    def get_stats(self) -> dict:
        """Get memory statistics."""
        store_stats = self._vector_store.stats()
        return {
            "total_episodes": store_stats.document_count,
            "embedding_dim": self.embedding_dim,
            "db_size_bytes": store_stats.total_size_bytes,
            "sources": store_stats.sources,
            "metrics": self.metrics.to_dict(),
        }

    def close(self) -> None:
        """Close database connection."""
        self._vector_store.close()


class UnifiedHiveMemory:
    """
    Unified Hive Memory - All three tiers with vector-backed L2.

    Provides a single interface for agents to store and recall memories.
    This is the main entry point per BEST_IN_CLASS_HIVE_BLUEPRINT.md.
    """

    def __init__(
        self,
        project_root: Path,
        embedding_generator: Optional[EmbeddingGenerator] = None,
    ):
        """
        Initialize unified memory system.

        Args:
            project_root: Project root directory
            embedding_generator: Optional custom embedding generator
        """
        self.project_root = project_root
        self.memory_dir = project_root / ".agent-builder" / "hive_memory"
        self.memory_dir.mkdir(parents=True, exist_ok=True)

        # Initialize tiers
        self.l1 = L1ShortTermMemory(max_items=20)
        self.l2 = L2VectorMemory(
            db_path=self.memory_dir / "episodic_vector.db",
            embedding_generator=embedding_generator,
        )
        self.l3 = L3ArchiveMemory(self.memory_dir / "archive")

        # Unified metrics
        self.metrics = self.l2.metrics

    def store_episode(self, episode: Episode) -> str:
        """
        Store an episode to appropriate tier.

        Args:
            episode: Episode to store

        Returns:
            Episode ID
        """
        # Always store in L2 (vector)
        episode_id = self.l2.store(episode)

        # Also add to L1 for immediate context
        self.l1.add(episode.to_dict())

        return episode_id

    def recall(
        self,
        query: str,
        limit: int = 5,
        check_l1_first: bool = True,
    ) -> list[Episode]:
        """
        Recall relevant episodes.

        Args:
            query: Query text
            limit: Maximum results
            check_l1_first: Check L1 cache before L2

        Returns:
            List of relevant episodes
        """
        # Check L1 first for recent matches
        if check_l1_first:
            l1_items = self.l1.get_recent(limit)
            if l1_items:
                # Simple keyword check in L1
                query_lower = query.lower()
                matches = [
                    item for item in l1_items
                    if query_lower in item.get("summary", "").lower()
                    or query_lower in item.get("content", "").lower()
                ]
                if matches:
                    self.metrics.record_l1_hit()
                    # Convert to Episodes
                    return [Episode.from_dict(m) for m in matches[:limit]]
                else:
                    self.metrics.record_l1_miss()

        # Fall through to L2 vector search
        return self.l2.recall(query, limit)

    def get_recent_context(self, count: int = 10) -> list[dict]:
        """Get recent items from L1 for immediate context."""
        return self.l1.get_recent(count)

    def archive_scan(self, scan_data: dict) -> Path:
        """Archive a completed scan to L3."""
        return self.l3.archive(scan_data, category="scan")

    def check_code_changed(self, file_path: str, content: str) -> bool:
        """Check if code has changed since last scan."""
        import hashlib
        content_hash = hashlib.sha256(content.encode()).hexdigest()
        # Use L2's internal fingerprint checking if available
        # For now, always return True (code changed)
        return True

    def update_fingerprint(
        self,
        file_path: str,
        content: str,
        findings_count: int = 0,
    ) -> None:
        """Update code fingerprint after scanning."""
        # Fingerprint tracking would go here
        pass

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
            "l2_vector": self.l2.get_stats(),
            "l3_archive": self.l3.get_stats(),
            "metrics": self.metrics.to_dict(),
        }

    def close(self) -> None:
        """Close all connections."""
        self.l2.close()


# Factory function for creating memory instances
def create_unified_memory(
    project_root: Path,
    embedding_generator: Optional[EmbeddingGenerator] = None,
) -> UnifiedHiveMemory:
    """
    Create a unified memory instance.

    Args:
        project_root: Project root directory
        embedding_generator: Optional custom embedding generator

    Returns:
        UnifiedHiveMemory instance
    """
    return UnifiedHiveMemory(project_root, embedding_generator)
