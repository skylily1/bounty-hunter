from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Optional


@dataclass
class TargetEconomics:
    target_id: str
    name: str
    max_payout: float
    success_probability: float
    estimated_cost: float
    expected_value: float
    factors: dict
    rank: int


class EconomicAnalyzer:
    """Rank targets by Expected Value for optimal bounty hunting."""

    WEIGHTS = {
        "complexity": 0.25,
        "familiarity": 0.20,
        "competition": 0.15,
        "staleness": 0.15,
        "history": 0.25,
    }

    def __init__(self, db_path: Path):
        self.db_path = db_path

    def analyze_target(self, target: dict) -> TargetEconomics:
        """Calculate Expected Value for a single target."""
        factors = {
            "complexity": self._score_complexity(target),
            "familiarity": self._score_familiarity(target),
            "competition": self._score_competition(target),
            "staleness": self._score_staleness(target),
            "history": self._score_history(target),
        }

        probability = sum(factors[key] * self.WEIGHTS[key] for key in factors)

        max_payout = target.get("max_payout", 0) or target.get("reward", 0) or 1000
        estimated_cost = self._estimate_audit_cost(target)
        expected_value = (probability * max_payout) - estimated_cost

        return TargetEconomics(
            target_id=target["id"],
            name=target["name"],
            max_payout=max_payout,
            success_probability=round(probability, 3),
            estimated_cost=round(estimated_cost, 2),
            expected_value=round(expected_value, 2),
            factors=factors,
            rank=0,
        )

    def rank_targets(self, targets: list[dict]) -> list[TargetEconomics]:
        """Rank all targets by Expected Value (highest first)."""
        analyzed = [self.analyze_target(target) for target in targets]
        analyzed.sort(key=lambda item: item.expected_value, reverse=True)
        for index, entry in enumerate(analyzed):
            entry.rank = index + 1
        return analyzed

    def _score_complexity(self, target: dict) -> float:
        """Score 0-1: Lower complexity = higher score."""
        loc = target.get("lines_of_code", 10000)
        if loc < 1000:
            return 0.9
        if loc < 5000:
            return 0.7
        if loc < 20000:
            return 0.5
        if loc < 100000:
            return 0.3
        return 0.1

    def _score_familiarity(self, target: dict) -> float:
        """Score 0-1: Known language/framework = higher."""
        lang = (target.get("language") or "").lower()
        framework = (target.get("framework") or "").lower()

        strong = {"python", "javascript", "typescript", "solidity", "rust"}
        medium = {"go", "java", "ruby"}

        score = 0.3
        if lang in strong:
            score += 0.5
        elif lang in medium:
            score += 0.3

        if "fastapi" in framework or "flask" in framework:
            score += 0.2
        if "react" in framework or "vue" in framework:
            score += 0.1

        return min(score, 1.0)

    def _score_competition(self, target: dict) -> float:
        """Score 0-1: Lower competition = higher."""
        platform = (target.get("platform") or "").lower()
        if "immunefi" in platform:
            return 0.4
        if "code4rena" in platform:
            return 0.5
        if "hackerone" in platform:
            return 0.6
        return 0.7

    def _score_staleness(self, target: dict) -> float:
        """Score 0-1: Longer since audit = higher chance of bugs."""
        from datetime import datetime

        last_audit = target.get("last_audit_date")
        if not last_audit:
            return 0.8

        try:
            last = datetime.fromisoformat(last_audit)
            days_ago = (datetime.now() - last).days

            if days_ago > 180:
                return 0.9
            if days_ago > 90:
                return 0.7
            if days_ago > 30:
                return 0.5
            if days_ago > 7:
                return 0.3
            return 0.1
        except Exception:
            return 0.5

    def _score_history(self, target: dict) -> float:
        """Score 0-1: Our success rate on similar projects."""
        return 0.5

    def _estimate_audit_cost(self, target: dict) -> float:
        """Estimate cost to audit this target."""
        loc = target.get("lines_of_code", 10000)
        triage_cost = loc * 0.0001
        audit_cost = (loc * 0.1) * 0.01
        return triage_cost + audit_cost
