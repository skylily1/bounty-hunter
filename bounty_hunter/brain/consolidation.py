"""
Consolidation Daemon — Background brain health maintenance.

Part 2 of Durable Brain Architecture. Runs periodically to:
1. Strengthen memories that led to success (boost relevance)
2. Accelerate decay of failed approaches
3. Extract patterns (prep for Part 3: Semantic Memory)
4. Compress old memories to L3 archive

Usage:
    from bounty_hunter.brain.consolidation import get_consolidation_daemon

    daemon = get_consolidation_daemon()
    await daemon.start()  # Runs in background

    # Or run a single cycle manually
    await daemon.run_consolidation_cycle()
"""

import asyncio
import logging
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Optional

from bounty_hunter.memory.memory_tiers import (
    HiveMemory,
    get_hive_memory,
)

logger = logging.getLogger(__name__)


@dataclass
class ConsolidationResult:
    """Result of a consolidation cycle."""
    strengthened: int
    decayed: int
    patterns_extracted: int
    compressed: int
    duration_seconds: float
    timestamp: str


class ConsolidationDaemon:
    """
    Background process that maintains brain health.

    Runs periodically to strengthen good memories and prune bad ones.
    This is the "sleep" phase of the brain — consolidating experiences.
    """

    def __init__(
        self,
        memory: Optional[HiveMemory] = None,
        interval_hours: float = 1.0,
        success_boost: float = 0.1,
        failure_decay: float = 0.15,
        compress_after_days: int = 30,
    ):
        """
        Initialize the consolidation daemon.

        Args:
            memory: HiveMemory instance (uses global if not provided)
            interval_hours: Hours between consolidation cycles
            success_boost: Amount to boost successful episode relevance
            failure_decay: Extra decay to apply to failed episodes
            compress_after_days: Compress episodes older than this
        """
        self._memory = memory
        self.interval_hours = interval_hours
        self.success_boost = success_boost
        self.failure_decay = failure_decay
        self.compress_after_days = compress_after_days

        self._running = False
        self._task: Optional[asyncio.Task] = None
        self._last_result: Optional[ConsolidationResult] = None
        self._cycle_count = 0

    @property
    def memory(self) -> HiveMemory:
        """Lazy-load HiveMemory."""
        if self._memory is None:
            self._memory = get_hive_memory()
        return self._memory

    async def start(self):
        """Start the consolidation daemon in the background."""
        if self._running:
            logger.debug("Consolidation daemon already running")
            return

        self._running = True
        self._task = asyncio.create_task(self._run_loop())
        logger.info(
            "Consolidation daemon started (interval: %.1fh, boost: %.2f, decay: %.2f)",
            self.interval_hours,
            self.success_boost,
            self.failure_decay,
        )

    async def stop(self):
        """Stop the consolidation daemon."""
        if not self._running:
            return

        self._running = False
        if self._task:
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass

        logger.info(
            "Consolidation daemon stopped after %d cycles",
            self._cycle_count,
        )

    async def _run_loop(self):
        """Main loop — run consolidation periodically."""
        # Run immediately on start, then periodically
        await self._safe_run_cycle()

        while self._running:
            try:
                # Wait for next cycle
                await asyncio.sleep(self.interval_hours * 3600)
                if self._running:
                    await self._safe_run_cycle()
            except asyncio.CancelledError:
                break

    async def _safe_run_cycle(self):
        """Run consolidation cycle with error handling."""
        try:
            await self.run_consolidation_cycle()
        except Exception as e:
            logger.error("Consolidation cycle failed: %s", e, exc_info=True)

    async def run_consolidation_cycle(self) -> ConsolidationResult:
        """
        Run one consolidation cycle.

        Can be called manually for testing or one-off consolidation.
        """
        logger.info("Starting consolidation cycle")
        start = datetime.now(timezone.utc)

        # 1. Strengthen successful memories
        strengthened = await self._boost_successes()

        # 2. Accelerate decay of failed approaches
        decayed = await self._decay_failures()

        # 3. Extract patterns (placeholder for Part 3)
        patterns = await self._extract_patterns()

        # 4. Apply standard decay and compress old
        compressed = await self._compress_and_cleanup()

        duration = (datetime.now(timezone.utc) - start).total_seconds()

        result = ConsolidationResult(
            strengthened=strengthened,
            decayed=decayed,
            patterns_extracted=patterns,
            compressed=compressed,
            duration_seconds=duration,
            timestamp=datetime.now(timezone.utc).isoformat(),
        )

        # Update status
        self._last_result = result
        self._cycle_count += 1

        logger.info(
            "Consolidation complete in %.1fs: %d strengthened, %d decayed, "
            "%d patterns, %d compressed",
            duration,
            strengthened,
            decayed,
            patterns,
            compressed,
        )

        return result

    async def _boost_successes(self) -> int:
        """
        Increase relevance of memories that led to success.

        Looks for episodes with:
        - "success" tag
        - metadata.success = true
        - Not already boosted
        """
        count = 0
        l2 = self.memory.l2

        # Find episodes with success tag that haven't been boosted
        success_episodes = l2.query_by_tag("success", limit=500)

        for episode in success_episodes:
            # Skip if already boosted
            if episode.metadata.get("consolidation_boosted"):
                continue

            # Boost relevance
            new_relevance = min(1.0, episode.relevance_score + self.success_boost)
            l2.update_relevance(episode.episode_id, new_relevance)
            l2.update_metadata(episode.episode_id, {"consolidation_boosted": True})
            count += 1

        # Also check metadata.success = true
        success_by_metadata = l2.query_by_metadata_key(
            "success", True,
            exclude_key="consolidation_boosted",
            limit=500,
        )

        for episode in success_by_metadata:
            if episode.metadata.get("consolidation_boosted"):
                continue

            new_relevance = min(1.0, episode.relevance_score + self.success_boost)
            l2.update_relevance(episode.episode_id, new_relevance)
            l2.update_metadata(episode.episode_id, {"consolidation_boosted": True})
            count += 1

        return count

    async def _decay_failures(self) -> int:
        """
        Accelerate decay of failed approaches.

        Failed episodes decay faster so successful patterns emerge.
        """
        count = 0
        l2 = self.memory.l2

        # Find episodes with failure tag
        failure_episodes = l2.query_by_tag("failure", limit=500)

        for episode in failure_episodes:
            # Skip if already extra-decayed
            if episode.metadata.get("consolidation_decayed"):
                continue

            # Extra decay for failures
            new_relevance = max(0.0, episode.relevance_score - self.failure_decay)
            l2.update_relevance(episode.episode_id, new_relevance)
            l2.update_metadata(episode.episode_id, {"consolidation_decayed": True})
            count += 1

        # Also check metadata.success = false
        failure_by_metadata = l2.query_by_metadata_key(
            "success", False,
            exclude_key="consolidation_decayed",
            limit=500,
        )

        for episode in failure_by_metadata:
            if episode.metadata.get("consolidation_decayed"):
                continue

            new_relevance = max(0.0, episode.relevance_score - self.failure_decay)
            l2.update_relevance(episode.episode_id, new_relevance)
            l2.update_metadata(episode.episode_id, {"consolidation_decayed": True})
            count += 1

        return count

    async def _extract_patterns(self) -> int:
        """
        Extract patterns from repeated experiences.

        Uses SemanticMemory to cluster similar episodes and extract
        trigger-resolution patterns.
        """
        # Import here to avoid circular imports
        from bounty_hunter.brain.semantic_memory import get_semantic_memory

        try:
            semantic = get_semantic_memory()
            # Extract patterns from episodes in the consolidation window
            # Use 7 days by default, but respect compress_after_days if shorter
            days = min(7, self.compress_after_days)
            count = await semantic.extract_patterns_from_episodes(days=days)
            return count
        except Exception as e:
            logger.warning("Pattern extraction failed: %s", e)
            return 0

    async def _compress_and_cleanup(self) -> int:
        """
        Apply standard decay and compress old memories.

        Uses existing HiveMemory infrastructure.
        """
        # Apply standard decay (removes very low relevance episodes)
        removed = self.memory.l2.apply_decay()

        # Compress old L3 archives
        compressed = self.memory.l3.compress_old_archives(self.compress_after_days)

        return removed + compressed

    def get_status(self) -> dict:
        """Get daemon status."""
        return {
            "running": self._running,
            "cycle_count": self._cycle_count,
            "interval_hours": self.interval_hours,
            "success_boost": self.success_boost,
            "failure_decay": self.failure_decay,
            "last_result": (
                {
                    "strengthened": self._last_result.strengthened,
                    "decayed": self._last_result.decayed,
                    "patterns": self._last_result.patterns_extracted,
                    "compressed": self._last_result.compressed,
                    "duration_seconds": self._last_result.duration_seconds,
                    "timestamp": self._last_result.timestamp,
                }
                if self._last_result
                else None
            ),
        }


# =============================================================================
# Singleton and convenience functions
# =============================================================================

_daemon: Optional[ConsolidationDaemon] = None


def get_consolidation_daemon() -> ConsolidationDaemon:
    """Get the global consolidation daemon."""
    global _daemon
    if _daemon is None:
        _daemon = ConsolidationDaemon()
    return _daemon


async def start_consolidation():
    """Start the global consolidation daemon."""
    daemon = get_consolidation_daemon()
    await daemon.start()


async def stop_consolidation():
    """Stop the global consolidation daemon."""
    daemon = get_consolidation_daemon()
    await daemon.stop()


async def run_consolidation_once() -> ConsolidationResult:
    """Run a single consolidation cycle (doesn't require daemon to be running)."""
    daemon = get_consolidation_daemon()
    return await daemon.run_consolidation_cycle()


def get_consolidation_status() -> dict:
    """Get consolidation daemon status."""
    daemon = get_consolidation_daemon()
    return daemon.get_status()
