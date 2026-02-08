"""
Hunt Strategist - The "Lead Partner" for security hunting.

Orchestrates scouts, fuses signals, and generates strategic recommendations
for where to focus bug bounty hunting efforts.

The Expected Value formula:
    E[V] = P(find) × P(valid) × P(paid) × E(payout) × freshness × activity_discount

Where:
- P(find) = pattern coverage score
- P(valid) = triage quality score (reputation)
- P(paid) = payment reliability (reputation)
- E(payout) = average bounty
- freshness = boost from recent activity
- activity_discount = inverse of competition
"""

from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass
from datetime import datetime
from math import log
from pathlib import Path
from typing import Any, Optional

from bounty_hunter.strategy.hunt_types import (
    BountyPlatform,
    CompetitionIntel,
    CoverageMatch,
    FreshnessSignal,
    HuntMemo,
    HuntOpportunity,
    OurIntelligence,
    ProgramSignal,
    ReputationIntel,
)
from bounty_hunter.strategy.hunt_scouts import (
    BountyProgramScout,
    CompetitionIntelScout,
    CoverageMatchScout,
    OurIntelligenceScout,
    Web3BountyScout,
)
from bounty_hunter.strategy.freshness import FreshnessAnalyzer

logger = logging.getLogger(__name__)


class HuntStrategist:
    """
    The "Lead Partner" for security hunting.

    Orchestrates scouts, fuses signals, and generates HuntMemos
    with strategic recommendations for where to hunt.
    """

    def __init__(
        self,
        data_dir: Optional[Path] = None,
        github_token: Optional[str] = None,
        pattern_tracker: Optional[Any] = None,
    ):
        self.data_dir = data_dir or Path(".agent-builder/hunt")
        self.data_dir.mkdir(parents=True, exist_ok=True)

        self.github_token = github_token
        self.pattern_tracker = pattern_tracker

        # Initialize scouts
        self.program_scout = BountyProgramScout(data_dir=self.data_dir)
        self.web3_scout = Web3BountyScout(data_dir=self.data_dir)
        self.coverage_scout = CoverageMatchScout(
            data_dir=self.data_dir,
            pattern_tracker=pattern_tracker,
        )
        self.competition_scout = CompetitionIntelScout(data_dir=self.data_dir)
        self.our_intel_scout = OurIntelligenceScout(data_dir=self.data_dir)

        # Freshness analyzer
        self.freshness_analyzer = FreshnessAnalyzer(
            github_token=github_token,
            pattern_tracker=pattern_tracker,
        )

        logger.info(f"HuntStrategist initialized, data_dir={self.data_dir}")

    async def analyze_opportunities(
        self,
        market: str = "all",
        languages: Optional[list[str]] = None,
        min_bounty: float = 0,
        limit: int = 20,
        check_freshness: bool = True,
    ) -> HuntMemo:
        """
        Analyze market opportunities and generate a HuntMemo.

        Args:
            market: Market to analyze ("all", "web3", "traditional")
            languages: Filter by scope languages
            min_bounty: Minimum max bounty
            limit: Max programs to analyze
            check_freshness: Whether to check repository freshness

        Returns:
            HuntMemo with ranked opportunities
        """
        logger.info(f"[strategist] Analyzing opportunities: market={market}, limit={limit}")

        # 1. Fetch programs from scouts
        programs = await self._fetch_programs(market, languages, min_bounty, limit)
        logger.info(f"[strategist] Fetched {len(programs)} programs")

        if not programs:
            return HuntMemo(
                generated_at=datetime.now(),
                total_programs_analyzed=0,
                primary_recommendation="No programs found matching criteria.",
                next_steps=["Adjust search criteria and try again."],
            )

        # 2. Calculate coverage match for each program
        coverage_map = await self.coverage_scout.match(programs)

        # 3. Estimate competition
        competition_map = await self.competition_scout.analyze(programs)

        # 4. Get our historical intel
        our_intel_map = await self.our_intel_scout.get_intel(programs)

        # 5. Score each program (base Expected Value)
        opportunities = []
        for program in programs:
            coverage = coverage_map.get(program.program_id, CoverageMatch(
                program_id=program.program_id,
                pattern_coverage=0.3,  # Default if missing
            ))
            competition = competition_map.get(program.program_id, CompetitionIntel(
                program_id=program.program_id,
            ))
            our_intel = our_intel_map.get(program.program_id)

            opp = self._score_opportunity(program, coverage, competition, our_intel)
            opportunities.append(opp)

        # Sort by base Expected Value
        opportunities.sort(key=lambda o: o.base_expected_value, reverse=True)

        # 6. Check freshness for top candidates (rate-limit aware)
        if check_freshness:
            top_candidates = opportunities[:10]
            logger.info(f"[strategist] Checking freshness for top {len(top_candidates)} candidates")

            for opp in top_candidates:
                if opp.program.github_repos:
                    freshness = await self.freshness_analyzer.analyze(opp.program)
                    opp.freshness = freshness
                    opp.live_expected_value = opp.base_expected_value * freshness.boost_multiplier

            # Re-sort by live Expected Value
            opportunities.sort(key=lambda o: o.expected_value, reverse=True)

        # 7. Generate strategic analysis
        memo = self._generate_memo(programs, opportunities, coverage_map)

        return memo

    async def _fetch_programs(
        self,
        market: str,
        languages: Optional[list[str]],
        min_bounty: float,
        limit: int,
    ) -> list[ProgramSignal]:
        """Fetch programs from appropriate scouts."""
        programs = []

        if market in ("all", "traditional"):
            traditional = await self.program_scout.fetch(
                languages=languages,
                min_bounty=min_bounty,
                limit=limit,
            )
            programs.extend(traditional)

        if market in ("all", "web3"):
            web3 = await self.web3_scout.fetch(
                languages=languages,
                min_bounty=min_bounty,
                limit=limit,
            )
            programs.extend(web3)

        return programs

    def _score_opportunity(
        self,
        program: ProgramSignal,
        coverage: CoverageMatch,
        competition: CompetitionIntel,
        our_intel: Optional[OurIntelligence],
        reputation: Optional[ReputationIntel] = None,
    ) -> HuntOpportunity:
        """
        Score a program using the Expected Value formula.

        E[V] = P(find) × P(valid) × P(paid) × E(payout) × activity_discount
        """
        # P(find): Can we find something?
        p_find = coverage.pattern_coverage

        # Adjust for our historical success
        if our_intel and our_intel.our_success_rate != 0.5:
            # Blend coverage with our actual success rate
            p_find = p_find * 0.7 + our_intel.our_success_rate * 0.3

        # P(valid): Will they accept it?
        p_valid = reputation.triage_quality_score if reputation else 0.8

        # P(paid): Will they pay?
        p_paid = reputation.payment_reliability if reputation else 0.9

        # E(payout): Expected payout
        e_payout = program.avg_bounty if program.avg_bounty > 0 else program.max_bounty * 0.3

        # Activity discount: less crowded = higher chance
        # Use log scale: $5M paid = ~0.5 modifier, $100K = ~0.85 modifier
        if program.total_paid > 0:
            activity_discount = 1.0 / (1.0 + log(program.total_paid / 100000 + 1) * 0.3)
        else:
            activity_discount = 0.9  # New program, assume low competition

        # Platform adjustment (Web3 has fewer hunters)
        if program.platform == BountyPlatform.IMMUNEFI:
            activity_discount *= 1.2  # 20% boost for Web3

        # Private program adjustment
        if program.is_private:
            activity_discount *= 1.3  # 30% boost for private

        # Calculate base Expected Value
        base_ev = p_find * p_valid * p_paid * e_payout * activity_discount

        # Generate rationale
        rationale = self._generate_rationale(program, coverage, competition, base_ev)
        strengths, risks = self._identify_strengths_risks(program, coverage, competition)

        return HuntOpportunity(
            program=program,
            coverage=coverage,
            competition=competition,
            our_intel=our_intel,
            reputation=reputation,
            base_expected_value=base_ev,
            live_expected_value=base_ev,  # Updated if freshness checked
            p_find=p_find,
            p_valid=p_valid,
            p_paid=p_paid,
            rationale=rationale,
            strengths=strengths,
            risks=risks,
        )

    def _generate_rationale(
        self,
        program: ProgramSignal,
        coverage: CoverageMatch,
        competition: CompetitionIntel,
        ev: float,
    ) -> str:
        """Generate a brief rationale for the opportunity."""
        parts = []

        # Coverage assessment
        if coverage.pattern_coverage >= 0.7:
            parts.append("Strong pattern coverage")
        elif coverage.pattern_coverage >= 0.4:
            parts.append("Moderate pattern coverage")
        else:
            parts.append("Limited pattern coverage")

        # Competition assessment
        if competition.competition_score < 0.3:
            parts.append("low competition")
        elif competition.competition_score < 0.7:
            parts.append("moderate competition")
        else:
            parts.append("high competition")

        # Payout assessment
        if program.max_bounty >= 100000:
            parts.append("high payouts")
        elif program.max_bounty >= 10000:
            parts.append("good payouts")

        return ", ".join(parts) + "."

    def _identify_strengths_risks(
        self,
        program: ProgramSignal,
        coverage: CoverageMatch,
        competition: CompetitionIntel,
    ) -> tuple[list[str], list[str]]:
        """Identify strengths and risks for an opportunity."""
        strengths = []
        risks = []

        # Coverage strengths
        if coverage.matched_by_language:
            for lang, count in coverage.matched_by_language.items():
                if count >= 10:
                    strengths.append(f"Strong {lang} coverage ({count} patterns)")

        # Competition strengths
        if competition.competition_score < 0.3:
            strengths.append("Low competition")
        if competition.freshness_score > 0.7:
            strengths.append("Fresh attack surface")

        # Platform strengths
        if program.platform == BountyPlatform.IMMUNEFI:
            strengths.append("Web3/DeFi specialization aligns with our patterns")

        # Coverage gaps
        if coverage.gap_languages:
            risks.append(f"Missing patterns for: {', '.join(coverage.gap_languages)}")

        # Competition risks
        if competition.competition_score > 0.7:
            risks.append("High hunter activity")

        # High payout risk (attracts elite hunters)
        if program.max_bounty > 100000:
            risks.append("High payouts attract elite hunters")

        return strengths, risks

    def _generate_memo(
        self,
        programs: list[ProgramSignal],
        opportunities: list[HuntOpportunity],
        coverage_map: dict[str, CoverageMatch],
    ) -> HuntMemo:
        """Generate the final HuntMemo."""
        # Calculate totals
        total_value = sum(o.expected_value for o in opportunities)

        # Identify our strengths and gaps
        our_strengths = self._identify_our_strengths(coverage_map)
        our_gaps = self._identify_our_gaps(coverage_map)

        # Generate primary recommendation
        top_opp = opportunities[0] if opportunities else None
        if top_opp:
            primary_rec = (
                f"Focus hunting efforts on {top_opp.program.name} "
                f"(Expected Value: ${top_opp.expected_value:,.0f}). "
                f"{top_opp.rationale}"
            )
            next_steps = [
                f"Clone/access {top_opp.program.name} codebase",
                f"Run full audit with {'DeFi' if top_opp.program.platform == BountyPlatform.IMMUNEFI else 'Web'} preset",
                "Focus manual review on authentication and access control",
                "Submit findings through platform",
            ]
        else:
            primary_rec = "No high-value opportunities found."
            next_steps = ["Expand search criteria"]

        # Add freshness-based recommendations
        fresh_opps = [o for o in opportunities if o.freshness and o.freshness.has_recent_activity]
        if fresh_opps:
            reasoning = (
                f"Found {len(fresh_opps)} programs with recent activity. "
                f"Fresh commits create windows of opportunity - act quickly."
            )
        else:
            reasoning = "No programs with recent repository activity detected."

        return HuntMemo(
            generated_at=datetime.now(),
            opportunities=opportunities[:10],  # Top 10
            our_strengths=our_strengths,
            our_gaps=our_gaps,
            total_programs_analyzed=len(programs),
            total_potential_value=total_value,
            primary_recommendation=primary_rec,
            reasoning=reasoning,
            next_steps=next_steps,
        )

    def _identify_our_strengths(
        self,
        coverage_map: dict[str, CoverageMatch],
    ) -> list[str]:
        """Identify our pattern strengths from coverage analysis."""
        # Aggregate pattern counts
        lang_counts: dict[str, int] = {}
        for coverage in coverage_map.values():
            for lang, count in coverage.matched_by_language.items():
                lang_counts[lang] = max(lang_counts.get(lang, 0), count)

        strengths = []
        for lang, count in sorted(lang_counts.items(), key=lambda x: -x[1]):
            if count >= 10:
                strengths.append(f"{lang.capitalize()}: {count} patterns")

        if not strengths:
            # Fallback to known counts
            strengths = [
                "Solidity: 51 patterns (reentrancy, flash loans, MEV)",
                "Python: 18 patterns (injection, deserialization)",
            ]

        return strengths[:5]

    def _identify_our_gaps(
        self,
        coverage_map: dict[str, CoverageMatch],
    ) -> list[str]:
        """Identify our pattern gaps from coverage analysis."""
        all_gaps = set()
        for coverage in coverage_map.values():
            all_gaps.update(coverage.gap_languages)

        gaps = [f"No patterns for: {lang}" for lang in sorted(all_gaps)]

        # Add known gaps if none detected
        if not gaps:
            gaps = [
                "Mobile (iOS/Android): 0 patterns",
                "Ruby/Rails: 2 patterns",
            ]

        return gaps[:5]


async def run_hunt_analysis(
    market: str = "all",
    languages: Optional[list[str]] = None,
    min_bounty: float = 0,
    github_token: Optional[str] = None,
) -> HuntMemo:
    """
    Convenience function to run hunt analysis.

    Args:
        market: Market to analyze ("all", "web3", "traditional")
        languages: Filter by languages
        min_bounty: Minimum max bounty
        github_token: GitHub token for freshness checks

    Returns:
        HuntMemo with opportunities
    """
    strategist = HuntStrategist(github_token=github_token)
    return await strategist.analyze_opportunities(
        market=market,
        languages=languages,
        min_bounty=min_bounty,
    )
