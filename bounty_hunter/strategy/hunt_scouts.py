"""
Hunt Scouts - Specialized agents for gathering bug bounty program data.

Scouts gather structured data from bug bounty platforms and our own systems:
- BountyProgramScout: Fetches program data from HackerOne, Bugcrowd
- Web3BountyScout: Fetches DeFi/Web3 programs from Immunefi
- CoverageMatchScout: Matches our patterns against program scopes

Each scout subscribes to events on the EventBus and produces structured signals.
"""

from __future__ import annotations

import asyncio
import logging
import re
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Optional

from bounty_hunter.strategy.hunt_types import (
    BountyPlatform,
    CoverageMatch,
    CompetitionIntel,
    OurIntelligence,
    ProgramCategory,
    ProgramSignal,
    ReputationIntel,
)

logger = logging.getLogger(__name__)


# =============================================================================
# Base Scout
# =============================================================================

class BaseHuntScout:
    """Base class for hunt scouts."""

    name: str = "base-scout"

    def __init__(self, data_dir: Optional[Path] = None):
        self.data_dir = data_dir or Path(".agent-builder/hunt")
        self.data_dir.mkdir(parents=True, exist_ok=True)

    async def fetch(self, **kwargs) -> list:
        """Fetch data. Override in subclasses."""
        raise NotImplementedError


# =============================================================================
# Bounty Program Scout (HackerOne, Bugcrowd)
# =============================================================================

class BountyProgramScout(BaseHuntScout):
    """
    Fetches bug bounty program data from traditional platforms.

    Supports:
    - HackerOne (via public directory API)
    - Bugcrowd (via public programs list)

    Returns structured ProgramSignal objects with Tier 1 & 2 data.
    """

    name = "bounty-program-scout"

    def __init__(
        self,
        data_dir: Optional[Path] = None,
        hackerone_token: Optional[str] = None,
    ):
        super().__init__(data_dir)
        self.hackerone_token = hackerone_token
        self._cache: dict[str, ProgramSignal] = {}

    async def fetch(
        self,
        platforms: Optional[list[BountyPlatform]] = None,
        languages: Optional[list[str]] = None,
        min_bounty: float = 0,
        limit: int = 100,
    ) -> list[ProgramSignal]:
        """
        Fetch programs from bounty platforms.

        Args:
            platforms: Platforms to query (default: HackerOne, Bugcrowd)
            languages: Filter by scope languages
            min_bounty: Minimum max bounty
            limit: Max programs to return

        Returns:
            List of ProgramSignal objects
        """
        platforms = platforms or [BountyPlatform.HACKERONE, BountyPlatform.BUGCROWD]
        programs = []

        for platform in platforms:
            if platform == BountyPlatform.HACKERONE:
                programs.extend(await self._fetch_hackerone(limit=limit))
            elif platform == BountyPlatform.BUGCROWD:
                programs.extend(await self._fetch_bugcrowd(limit=limit))

        # Filter by criteria
        if languages:
            lang_set = set(lang.lower() for lang in languages)
            programs = [
                p for p in programs
                if any(lang.lower() in lang_set for lang in p.scope_languages)
            ]

        if min_bounty > 0:
            programs = [p for p in programs if p.max_bounty >= min_bounty]

        # Sort by max bounty (highest first)
        programs.sort(key=lambda p: p.max_bounty, reverse=True)

        return programs[:limit]

    async def _fetch_hackerone(self, limit: int = 100) -> list[ProgramSignal]:
        """
        Fetch programs from HackerOne.

        Uses the public directory API (no auth required for basic data).
        """
        # For Phase 1, use curated list of known high-value programs
        # In production, would use HackerOne GraphQL API
        programs = self._get_curated_hackerone_programs()

        logger.info(f"[{self.name}] Fetched {len(programs)} HackerOne programs")
        return programs[:limit]

    async def _fetch_bugcrowd(self, limit: int = 100) -> list[ProgramSignal]:
        """
        Fetch programs from Bugcrowd.

        Uses public programs list.
        """
        # For Phase 1, use curated list
        programs = self._get_curated_bugcrowd_programs()

        logger.info(f"[{self.name}] Fetched {len(programs)} Bugcrowd programs")
        return programs[:limit]

    def _get_curated_hackerone_programs(self) -> list[ProgramSignal]:
        """
        Curated list of high-value HackerOne programs.

        In production, this would be fetched from the API.
        For Phase 1, we use a curated list to avoid API complexity.
        """
        return [
            ProgramSignal(
                program_id="hackerone-paypal",
                platform=BountyPlatform.HACKERONE,
                name="PayPal",
                url="https://hackerone.com/paypal",
                scope_languages=["javascript", "python", "java"],
                scope_categories=[ProgramCategory.WEB, ProgramCategory.API],
                min_bounty=50,
                max_bounty=20000,
                avg_bounty=1500,
                total_paid=5000000,
                is_active=True,
                github_repos=[],
            ),
            ProgramSignal(
                program_id="hackerone-shopify",
                platform=BountyPlatform.HACKERONE,
                name="Shopify",
                url="https://hackerone.com/shopify",
                scope_languages=["ruby", "javascript", "go"],
                scope_categories=[ProgramCategory.WEB, ProgramCategory.API],
                min_bounty=500,
                max_bounty=50000,
                avg_bounty=3000,
                total_paid=4000000,
                is_active=True,
                github_repos=["Shopify/shopify"],
            ),
            ProgramSignal(
                program_id="hackerone-github",
                platform=BountyPlatform.HACKERONE,
                name="GitHub",
                url="https://hackerone.com/github",
                scope_languages=["ruby", "go", "javascript"],
                scope_categories=[ProgramCategory.WEB, ProgramCategory.API],
                min_bounty=617,
                max_bounty=30000,
                avg_bounty=3500,
                total_paid=3000000,
                is_active=True,
                github_repos=[],
            ),
            ProgramSignal(
                program_id="hackerone-stripe",
                platform=BountyPlatform.HACKERONE,
                name="Stripe",
                url="https://hackerone.com/stripe",
                scope_languages=["ruby", "python", "javascript", "go"],
                scope_categories=[ProgramCategory.WEB, ProgramCategory.API],
                min_bounty=500,
                max_bounty=15000,
                avg_bounty=2000,
                total_paid=2500000,
                is_active=True,
                github_repos=["stripe/stripe-ruby", "stripe/stripe-python"],
            ),
            ProgramSignal(
                program_id="hackerone-coinbase",
                platform=BountyPlatform.HACKERONE,
                name="Coinbase",
                url="https://hackerone.com/coinbase",
                scope_languages=["go", "ruby", "javascript"],
                scope_categories=[ProgramCategory.WEB, ProgramCategory.API],
                min_bounty=200,
                max_bounty=250000,
                avg_bounty=5000,
                total_paid=1500000,
                is_active=True,
                github_repos=[],
            ),
        ]

    def _get_curated_bugcrowd_programs(self) -> list[ProgramSignal]:
        """Curated list of high-value Bugcrowd programs."""
        return [
            ProgramSignal(
                program_id="bugcrowd-tesla",
                platform=BountyPlatform.BUGCROWD,
                name="Tesla",
                url="https://bugcrowd.com/tesla",
                scope_languages=["python", "c", "javascript"],
                scope_categories=[ProgramCategory.WEB, ProgramCategory.API, ProgramCategory.IOT],
                min_bounty=100,
                max_bounty=15000,
                avg_bounty=1500,
                total_paid=1000000,
                is_active=True,
                github_repos=[],
            ),
            ProgramSignal(
                program_id="bugcrowd-mastercard",
                platform=BountyPlatform.BUGCROWD,
                name="Mastercard",
                url="https://bugcrowd.com/mastercard",
                scope_languages=["java", "javascript"],
                scope_categories=[ProgramCategory.WEB, ProgramCategory.API],
                min_bounty=150,
                max_bounty=10000,
                avg_bounty=1200,
                total_paid=800000,
                is_active=True,
                github_repos=[],
            ),
        ]


# =============================================================================
# Web3 Bounty Scout (Immunefi)
# =============================================================================

class Web3BountyScout(BaseHuntScout):
    """
    Fetches DeFi/Web3 bug bounty programs from Immunefi.

    Immunefi specializes in blockchain/smart contract bounties
    with very high payouts (often $100K+).
    """

    name = "web3-bounty-scout"

    async def fetch(
        self,
        languages: Optional[list[str]] = None,
        min_bounty: float = 0,
        limit: int = 50,
    ) -> list[ProgramSignal]:
        """
        Fetch Web3/DeFi programs from Immunefi.

        Args:
            languages: Filter by languages (e.g., "solidity", "rust")
            min_bounty: Minimum max bounty
            limit: Max programs to return

        Returns:
            List of ProgramSignal objects
        """
        programs = self._get_curated_immunefi_programs()

        # Filter by language
        if languages:
            lang_set = set(lang.lower() for lang in languages)
            programs = [
                p for p in programs
                if any(lang.lower() in lang_set for lang in p.scope_languages)
            ]

        # Filter by bounty
        if min_bounty > 0:
            programs = [p for p in programs if p.max_bounty >= min_bounty]

        # Sort by max bounty
        programs.sort(key=lambda p: p.max_bounty, reverse=True)

        logger.info(f"[{self.name}] Fetched {len(programs)} Immunefi programs")
        return programs[:limit]

    def _get_curated_immunefi_programs(self) -> list[ProgramSignal]:
        """
        Curated list of high-value Immunefi programs.

        Immunefi has some of the highest bounties in the industry.
        """
        return [
            ProgramSignal(
                program_id="immunefi-wormhole",
                platform=BountyPlatform.IMMUNEFI,
                name="Wormhole",
                url="https://immunefi.com/bounty/wormhole/",
                scope_languages=["solidity", "rust"],
                scope_categories=[ProgramCategory.SMART_CONTRACT, ProgramCategory.DEFI],
                min_bounty=2500,
                max_bounty=2500000,
                avg_bounty=50000,
                total_paid=10000000,
                is_active=True,
                github_repos=["wormhole-foundation/wormhole"],
            ),
            ProgramSignal(
                program_id="immunefi-makerdao",
                platform=BountyPlatform.IMMUNEFI,
                name="MakerDAO",
                url="https://immunefi.com/bounty/makerdao/",
                scope_languages=["solidity"],
                scope_categories=[ProgramCategory.SMART_CONTRACT, ProgramCategory.DEFI],
                min_bounty=1000,
                max_bounty=10000000,
                avg_bounty=100000,
                total_paid=5000000,
                is_active=True,
                github_repos=["makerdao/dss"],
            ),
            ProgramSignal(
                program_id="immunefi-olympusdao",
                platform=BountyPlatform.IMMUNEFI,
                name="Olympus DAO",
                url="https://immunefi.com/bounty/olympusdao/",
                scope_languages=["solidity"],
                scope_categories=[ProgramCategory.SMART_CONTRACT, ProgramCategory.DEFI],
                min_bounty=1000,
                max_bounty=3300000,
                avg_bounty=25000,
                total_paid=2000000,
                is_active=True,
                github_repos=["OlympusDAO/olympus-contracts"],
            ),
            ProgramSignal(
                program_id="immunefi-polygon",
                platform=BountyPlatform.IMMUNEFI,
                name="Polygon",
                url="https://immunefi.com/bounty/polygon/",
                scope_languages=["solidity", "go"],
                scope_categories=[ProgramCategory.SMART_CONTRACT, ProgramCategory.INFRASTRUCTURE],
                min_bounty=1000,
                max_bounty=2000000,
                avg_bounty=30000,
                total_paid=3000000,
                is_active=True,
                github_repos=["maticnetwork/contracts"],
            ),
            ProgramSignal(
                program_id="immunefi-aave",
                platform=BountyPlatform.IMMUNEFI,
                name="Aave",
                url="https://immunefi.com/bounty/aave/",
                scope_languages=["solidity"],
                scope_categories=[ProgramCategory.SMART_CONTRACT, ProgramCategory.DEFI],
                min_bounty=1000,
                max_bounty=250000,
                avg_bounty=20000,
                total_paid=1500000,
                is_active=True,
                github_repos=["aave/aave-v3-core"],
            ),
            ProgramSignal(
                program_id="immunefi-uniswap",
                platform=BountyPlatform.IMMUNEFI,
                name="Uniswap",
                url="https://immunefi.com/bounty/uniswap/",
                scope_languages=["solidity"],
                scope_categories=[ProgramCategory.SMART_CONTRACT, ProgramCategory.DEFI],
                min_bounty=500,
                max_bounty=3000000,
                avg_bounty=40000,
                total_paid=2000000,
                is_active=True,
                github_repos=["Uniswap/v4-core", "Uniswap/v3-core"],
            ),
            ProgramSignal(
                program_id="immunefi-compound",
                platform=BountyPlatform.IMMUNEFI,
                name="Compound",
                url="https://immunefi.com/bounty/compound/",
                scope_languages=["solidity"],
                scope_categories=[ProgramCategory.SMART_CONTRACT, ProgramCategory.DEFI],
                min_bounty=500,
                max_bounty=150000,
                avg_bounty=15000,
                total_paid=1000000,
                is_active=True,
                github_repos=["compound-finance/compound-protocol"],
            ),
        ]


# =============================================================================
# Coverage Match Scout
# =============================================================================

class CoverageMatchScout(BaseHuntScout):
    """
    Matches our pattern coverage against program scopes.

    This is our proprietary intelligence - we know which patterns
    we have and how well they apply to a given program.
    """

    name = "coverage-match-scout"

    def __init__(
        self,
        data_dir: Optional[Path] = None,
        pattern_tracker: Optional[Any] = None,
    ):
        super().__init__(data_dir)
        self.pattern_tracker = pattern_tracker

    async def match(self, programs: list[ProgramSignal]) -> dict[str, CoverageMatch]:
        """
        Calculate coverage match for each program.

        Args:
            programs: List of programs to match

        Returns:
            Dict mapping program_id to CoverageMatch
        """
        matches = {}

        for program in programs:
            match = await self._calculate_coverage(program)
            matches[program.program_id] = match

        logger.info(f"[{self.name}] Calculated coverage for {len(matches)} programs")
        return matches

    async def _calculate_coverage(self, program: ProgramSignal) -> CoverageMatch:
        """Calculate how well our patterns match a program's scope."""

        # Get our patterns by language
        patterns_by_lang = self._get_patterns_by_language()

        matched_patterns = []
        matched_by_language = {}
        matched_by_category = {}
        gap_languages = []
        gap_categories = []

        # Check language coverage
        for lang in program.scope_languages:
            lang_lower = lang.lower()
            if lang_lower in patterns_by_lang:
                pattern_count = patterns_by_lang[lang_lower]
                matched_by_language[lang] = pattern_count
                matched_patterns.extend([f"{lang}:{i}" for i in range(pattern_count)])
            else:
                gap_languages.append(lang)

        # Check category coverage
        category_pattern_map = self._get_category_pattern_map()
        for category in program.scope_categories:
            if category.value in category_pattern_map:
                cat_patterns = category_pattern_map[category.value]
                matched_by_category[category.value] = cat_patterns
            else:
                gap_categories.append(category.value)

        # Calculate overall coverage score
        total_scope_items = len(program.scope_languages) + len(program.scope_categories)
        covered_items = len(matched_by_language) + len(matched_by_category)

        if total_scope_items == 0:
            coverage = 0.5  # Unknown scope, assume neutral
        else:
            coverage = covered_items / total_scope_items

        # Weight by pattern count (more patterns = higher confidence)
        total_patterns = sum(matched_by_language.values()) + sum(matched_by_category.values())
        pattern_weight = min(1.0, total_patterns / 50)  # Cap at 50 patterns
        coverage = coverage * 0.7 + pattern_weight * 0.3

        return CoverageMatch(
            program_id=program.program_id,
            pattern_coverage=coverage,
            matched_patterns=matched_patterns[:20],  # Limit for display
            matched_by_language=matched_by_language,
            matched_by_category=matched_by_category,
            gap_languages=gap_languages,
            gap_categories=gap_categories,
            reliable_pattern_count=total_patterns,
        )

    def _get_patterns_by_language(self) -> dict[str, int]:
        """
        Get pattern counts by language.

        If PatternTracker is available, use it. Otherwise, use
        known counts from working memory.
        """
        if self.pattern_tracker:
            # Use actual PatternTracker data
            try:
                patterns = self.pattern_tracker.get_all_patterns()
                by_lang = {}
                for p in patterns:
                    lang = getattr(p, 'language', 'unknown')
                    by_lang[lang] = by_lang.get(lang, 0) + 1
                return by_lang
            except Exception:
                pass

        # Fallback: Known pattern counts from working memory
        return {
            "solidity": 51,
            "motoko": 24,
            "anchor": 20,
            "python": 18,
            "rust": 9,
            "javascript": 4,
        }

    def _get_category_pattern_map(self) -> dict[str, int]:
        """Map vulnerability categories to pattern counts."""
        return {
            "smart_contract": 95,  # Solidity + Motoko + Anchor
            "defi": 51,  # Solidity patterns (reentrancy, flash loan, etc.)
            "web": 22,  # Python + JavaScript
            "api": 18,  # Python patterns
            "infrastructure": 9,  # Rust patterns
        }


# =============================================================================
# Competition Intel Scout
# =============================================================================

class CompetitionIntelScout(BaseHuntScout):
    """
    Estimates competition levels for programs.

    Uses available signals to estimate how crowded a program is.
    """

    name = "competition-intel-scout"

    async def analyze(self, programs: list[ProgramSignal]) -> dict[str, CompetitionIntel]:
        """
        Analyze competition for each program.

        Args:
            programs: List of programs to analyze

        Returns:
            Dict mapping program_id to CompetitionIntel
        """
        intel = {}

        for program in programs:
            intel[program.program_id] = self._estimate_competition(program)

        return intel

    def _estimate_competition(self, program: ProgramSignal) -> CompetitionIntel:
        """
        Estimate competition using available signals.

        Uses heuristics based on:
        - Total paid (higher = more hunters)
        - Max bounty (higher = more attractive)
        - Platform (Immunefi tends to have less competition)
        - Private status (private = less competition)
        """
        # Activity estimate based on total paid
        # More money paid = more active hunter base
        if program.total_paid > 5000000:
            activity = 0.9
        elif program.total_paid > 1000000:
            activity = 0.7
        elif program.total_paid > 500000:
            activity = 0.5
        elif program.total_paid > 100000:
            activity = 0.3
        else:
            activity = 0.2

        # Platform adjustment
        if program.platform == BountyPlatform.IMMUNEFI:
            # Web3 has fewer skilled hunters
            activity *= 0.8

        # Private program adjustment
        if program.is_private:
            activity *= 0.6

        # Freshness - newer programs have less competition
        freshness = 0.5  # Default to neutral
        if program.launch_date:
            days_since = (datetime.now() - program.launch_date).days
            if days_since < 30:
                freshness = 0.9
            elif days_since < 90:
                freshness = 0.7
            elif days_since < 365:
                freshness = 0.5
            else:
                freshness = 0.3

        return CompetitionIntel(
            program_id=program.program_id,
            activity_estimate=activity,
            activity_score=activity,
            freshness_score=freshness,
        )


# =============================================================================
# Our Intelligence Scout
# =============================================================================

class OurIntelligenceScout(BaseHuntScout):
    """
    Gathers our own historical intelligence about programs.

    This is our proprietary data - what we've found before,
    our success rate, when we last scanned.
    """

    name = "our-intelligence-scout"

    def __init__(self, data_dir: Optional[Path] = None):
        super().__init__(data_dir)
        self.history_file = self.data_dir / "hunt_history.json"
        self._history: dict[str, dict] = {}
        self._load_history()

    def _load_history(self) -> None:
        """Load historical data from file."""
        if self.history_file.exists():
            import json
            try:
                self._history = json.loads(self.history_file.read_text())
            except Exception:
                self._history = {}

    def _save_history(self) -> None:
        """Save historical data to file."""
        import json
        self.history_file.write_text(json.dumps(self._history, indent=2, default=str))

    async def get_intel(self, programs: list[ProgramSignal]) -> dict[str, OurIntelligence]:
        """
        Get our historical intelligence for programs.

        Args:
            programs: List of programs

        Returns:
            Dict mapping program_id to OurIntelligence
        """
        intel = {}

        for program in programs:
            program_id = program.program_id
            if program_id in self._history:
                data = self._history[program_id]
                intel[program_id] = OurIntelligence(
                    program_id=program_id,
                    last_scanned=datetime.fromisoformat(data["last_scanned"]) if data.get("last_scanned") else None,
                    total_scans=data.get("total_scans", 0),
                    findings_submitted=data.get("findings_submitted", 0),
                    findings_accepted=data.get("findings_accepted", 0),
                    findings_paid=data.get("findings_paid", 0),
                    total_earned=data.get("total_earned", 0.0),
                )
            else:
                # No history for this program
                intel[program_id] = OurIntelligence(program_id=program_id)

        return intel

    def record_scan(self, program_id: str) -> None:
        """Record that we scanned a program."""
        if program_id not in self._history:
            self._history[program_id] = {}

        self._history[program_id]["last_scanned"] = datetime.now().isoformat()
        self._history[program_id]["total_scans"] = self._history[program_id].get("total_scans", 0) + 1
        self._save_history()

    def record_finding(
        self,
        program_id: str,
        accepted: bool = False,
        paid: bool = False,
        amount: float = 0.0,
    ) -> None:
        """Record a finding submission."""
        if program_id not in self._history:
            self._history[program_id] = {}

        self._history[program_id]["findings_submitted"] = self._history[program_id].get("findings_submitted", 0) + 1

        if accepted:
            self._history[program_id]["findings_accepted"] = self._history[program_id].get("findings_accepted", 0) + 1

        if paid:
            self._history[program_id]["findings_paid"] = self._history[program_id].get("findings_paid", 0) + 1
            self._history[program_id]["total_earned"] = self._history[program_id].get("total_earned", 0.0) + amount

        self._save_history()
