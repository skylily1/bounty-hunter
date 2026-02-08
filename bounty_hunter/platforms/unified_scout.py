#!/usr/bin/env python3
"""
Unified Bounty Scout - Aggregates all exploit data sources.

Provides a single interface to query multiple sources:
- Code4rena (audit findings)
- Rekt.news (real exploits)
- Future: Immunefi, Sherlock, Solodit

Usage:
    from bounty_hunter.platforms import UnifiedBountyScout

    scout = UnifiedBountyScout()

    # Fetch from all sources
    all_exploits = await scout.fetch_exploits(limit=100)

    # Fetch from specific sources
    c4_only = await scout.fetch_exploits(sources=["code4rena"], limit=50)

    # Fetch by vulnerability type
    reentrancy = await scout.fetch_by_type(VulnerabilityType.REENTRANCY)
"""

from __future__ import annotations

import asyncio
import logging
from typing import Optional
from dataclasses import dataclass, field

from bounty_hunter.platforms.bounty_scout_base import (
    BountyScout,
    Exploit,
    ExploitSeverity,
    ExploitSource,
    VulnerabilityType,
)
from bounty_hunter.platforms.code4rena_scout import Code4renaScout
from bounty_hunter.platforms.rekt_scout import RektScout

logger = logging.getLogger(__name__)


@dataclass
class FetchResult:
    """Result of a unified fetch operation."""

    exploits: list[Exploit] = field(default_factory=list)
    total_fetched: int = 0
    sources_queried: list[str] = field(default_factory=list)
    sources_failed: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    @property
    def success(self) -> bool:
        return len(self.exploits) > 0

    def summary(self) -> str:
        """Generate human-readable summary."""
        lines = [
            f"Fetched {self.total_fetched} exploits from {len(self.sources_queried)} sources",
            f"Sources: {', '.join(self.sources_queried)}",
        ]
        if self.sources_failed:
            lines.append(f"Failed: {', '.join(self.sources_failed)}")
        if self.errors:
            lines.append(f"Errors: {len(self.errors)}")
        return "\n".join(lines)


class UnifiedBountyScout(BountyScout):
    """
    Aggregator scout that combines multiple exploit data sources.

    Provides a unified interface for querying Code4rena, Rekt, and other
    sources. Results are deduplicated and normalized.
    """

    name = "unified-bounty-scout"
    source = ExploitSource.MANUAL  # Aggregator

    # Available source scouts
    AVAILABLE_SOURCES = {
        "code4rena": Code4renaScout,
        "rekt": RektScout,
        # Future: "immunefi", "sherlock", "solodit"
    }

    def __init__(
        self,
        sources: Optional[list[str]] = None,
        github_token: Optional[str] = None,
        cache_dir: Optional[str] = None,
        rate_limit_delay: float = 1.0,
    ):
        """
        Initialize unified scout.

        Args:
            sources: List of sources to enable (default: all)
            github_token: GitHub token for Code4rena API
            cache_dir: Cache directory for fetched data
            rate_limit_delay: Delay between requests
        """
        super().__init__(cache_dir=cache_dir, rate_limit_delay=rate_limit_delay)

        self.enabled_sources = sources or list(self.AVAILABLE_SOURCES.keys())
        self.github_token = github_token

        # Initialize scouts
        self._scouts: dict[str, BountyScout] = {}
        self._init_scouts()

    def _init_scouts(self) -> None:
        """Initialize individual scouts."""
        for source_name in self.enabled_sources:
            if source_name not in self.AVAILABLE_SOURCES:
                logger.warning(f"Unknown source: {source_name}")
                continue

            scout_class = self.AVAILABLE_SOURCES[source_name]

            try:
                if source_name == "code4rena":
                    self._scouts[source_name] = scout_class(
                        github_token=self.github_token,
                        cache_dir=self.cache_dir,
                        rate_limit_delay=self.rate_limit_delay,
                    )
                else:
                    self._scouts[source_name] = scout_class(
                        cache_dir=self.cache_dir,
                        rate_limit_delay=self.rate_limit_delay,
                    )
            except Exception as e:
                logger.warning(f"Failed to init {source_name} scout: {e}")

    async def fetch_exploits(
        self,
        ecosystem: str = "all",
        severity_min: ExploitSeverity = ExploitSeverity.LOW,
        limit: int = 100,
        sources: Optional[list[str]] = None,
    ) -> list[Exploit]:
        """
        Fetch exploits from multiple sources.

        Args:
            ecosystem: Filter by ecosystem ("ethereum", "solana", "all")
            severity_min: Minimum severity to include
            limit: Maximum total exploits to return
            sources: Override which sources to query (default: all enabled)

        Returns:
            List of Exploit objects from all sources
        """
        result = await self.fetch_with_metadata(
            ecosystem=ecosystem,
            severity_min=severity_min,
            limit=limit,
            sources=sources,
        )
        return result.exploits

    async def fetch_with_metadata(
        self,
        ecosystem: str = "all",
        severity_min: ExploitSeverity = ExploitSeverity.LOW,
        limit: int = 100,
        sources: Optional[list[str]] = None,
    ) -> FetchResult:
        """
        Fetch exploits with detailed metadata about the fetch operation.

        Args:
            ecosystem: Filter by ecosystem
            severity_min: Minimum severity
            limit: Maximum total exploits
            sources: Which sources to query

        Returns:
            FetchResult with exploits and metadata
        """
        result = FetchResult()
        sources_to_query = sources or list(self._scouts.keys())

        # Calculate per-source limit (distribute evenly with some buffer)
        per_source_limit = max(limit // len(sources_to_query) + 10, 20)

        # Fetch from all sources concurrently
        tasks = []
        source_names = []

        for source_name in sources_to_query:
            if source_name not in self._scouts:
                result.sources_failed.append(source_name)
                result.errors.append(f"Source not available: {source_name}")
                continue

            scout = self._scouts[source_name]
            tasks.append(
                scout.fetch_exploits(
                    ecosystem=ecosystem,
                    severity_min=severity_min,
                    limit=per_source_limit,
                )
            )
            source_names.append(source_name)

        # Execute all fetches concurrently
        if tasks:
            results = await asyncio.gather(*tasks, return_exceptions=True)

            for source_name, fetch_result in zip(source_names, results):
                if isinstance(fetch_result, Exception):
                    result.sources_failed.append(source_name)
                    result.errors.append(f"{source_name}: {str(fetch_result)}")
                    logger.warning(f"Fetch failed for {source_name}: {fetch_result}")
                else:
                    result.sources_queried.append(source_name)
                    result.exploits.extend(fetch_result)
                    logger.info(f"Fetched {len(fetch_result)} from {source_name}")

        # Deduplicate by title (simple dedup)
        seen_titles = set()
        unique_exploits = []
        for exploit in result.exploits:
            title_key = exploit.title.lower().strip()
            if title_key not in seen_titles:
                seen_titles.add(title_key)
                unique_exploits.append(exploit)

        # Sort by severity (CRITICAL first), then by funds at risk
        unique_exploits.sort(
            key=lambda e: (
                -self._severity_to_int(e.severity),
                -(e.funds_at_risk or 0),
            )
        )

        result.exploits = unique_exploits[:limit]
        result.total_fetched = len(result.exploits)

        return result

    async def fetch_by_type(
        self,
        vuln_type: VulnerabilityType,
        limit: int = 50,
    ) -> list[Exploit]:
        """
        Fetch exploits of a specific vulnerability type from all sources.

        Args:
            vuln_type: Type of vulnerability
            limit: Maximum exploits to return

        Returns:
            List of matching exploits
        """
        # Fetch more than needed since we'll filter
        all_exploits = await self.fetch_exploits(limit=limit * 3)
        matching = [e for e in all_exploits if e.vuln_type == vuln_type]
        return matching[:limit]

    async def fetch_by_severity(
        self,
        severity: ExploitSeverity,
        limit: int = 50,
    ) -> list[Exploit]:
        """
        Fetch exploits of exactly a specific severity.

        Args:
            severity: Exact severity to match
            limit: Maximum exploits to return

        Returns:
            List of matching exploits
        """
        all_exploits = await self.fetch_exploits(
            severity_min=severity,
            limit=limit * 2,
        )
        return [e for e in all_exploits if e.severity == severity][:limit]

    async def fetch_reentrancy_examples(self, limit: int = 20) -> list[Exploit]:
        """
        Fetch reentrancy vulnerability examples.

        Useful for training reentrancy detection patterns.
        """
        return await self.fetch_by_type(VulnerabilityType.REENTRANCY, limit)

    async def fetch_access_control_examples(self, limit: int = 20) -> list[Exploit]:
        """
        Fetch access control vulnerability examples.
        """
        return await self.fetch_by_type(VulnerabilityType.ACCESS_CONTROL, limit)

    async def fetch_oracle_examples(self, limit: int = 20) -> list[Exploit]:
        """
        Fetch oracle manipulation vulnerability examples.
        """
        return await self.fetch_by_type(VulnerabilityType.ORACLE_MANIPULATION, limit)

    def get_available_sources(self) -> list[str]:
        """Get list of available source names."""
        return list(self._scouts.keys())

    def get_source_stats(self) -> dict[str, dict]:
        """Get statistics about each source."""
        stats = {}
        for name, scout in self._scouts.items():
            stats[name] = {
                "name": scout.name,
                "source": scout.source.value,
                "enabled": True,
            }
        return stats


async def quick_fetch(
    vuln_type: Optional[VulnerabilityType] = None,
    ecosystem: str = "ethereum",
    limit: int = 50,
) -> list[Exploit]:
    """
    Convenience function for quick exploit fetching.

    Args:
        vuln_type: Optional vulnerability type to filter
        ecosystem: Ecosystem to filter
        limit: Maximum exploits

    Returns:
        List of exploits
    """
    scout = UnifiedBountyScout()

    if vuln_type:
        exploits = await scout.fetch_by_type(vuln_type, limit)
    else:
        exploits = await scout.fetch_exploits(ecosystem=ecosystem, limit=limit)

    return exploits
