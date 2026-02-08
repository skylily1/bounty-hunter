"""
Dynamic Pricing for Economic Simulation.

Implements the tiered pricing model ratified in the master plan:
- Base cost + complexity multipliers
- Tier multipliers (Quick 1x, Standard 10x, Comprehensive 100x)
"""

from dataclasses import dataclass
from typing import Optional
from pathlib import Path

from .types import SimulationTier, SimulationConfig


@dataclass
class PricingTier:
    """Pricing configuration for a simulation tier."""

    tier: SimulationTier
    base_multiplier: float
    max_scenarios: int
    timeout_seconds: int

    @classmethod
    def quick(cls) -> "PricingTier":
        return cls(
            tier=SimulationTier.QUICK,
            base_multiplier=1.0,
            max_scenarios=1_000,
            timeout_seconds=1800,
        )

    @classmethod
    def standard(cls) -> "PricingTier":
        return cls(
            tier=SimulationTier.STANDARD,
            base_multiplier=10.0,
            max_scenarios=100_000,
            timeout_seconds=14400,
        )

    @classmethod
    def comprehensive(cls) -> "PricingTier":
        return cls(
            tier=SimulationTier.COMPREHENSIVE,
            base_multiplier=100.0,
            max_scenarios=1_000_000,
            timeout_seconds=86400,
        )


@dataclass
class ComplexityFactors:
    """Factors that affect simulation complexity and cost."""

    # Contract metrics
    num_contracts: int = 1
    num_external_calls: int = 0
    lines_of_code: int = 0

    # Interaction complexity
    num_token_types: int = 1
    has_oracle_dependency: bool = False
    has_governance: bool = False
    has_flash_loan_integration: bool = False

    # Special features
    is_upgradeable: bool = False
    has_cross_chain: bool = False
    custom_scenarios: int = 0

    @classmethod
    def from_contracts(
        cls,
        contract_paths: list[Path],
        external_calls: Optional[list[str]] = None,
    ) -> "ComplexityFactors":
        """Analyze contracts to determine complexity factors."""
        num_contracts = len(contract_paths)
        total_loc = 0

        for path in contract_paths:
            try:
                content = path.read_text()
                total_loc += len(content.splitlines())
            except Exception:
                pass

        return cls(
            num_contracts=num_contracts,
            num_external_calls=len(external_calls or []),
            lines_of_code=total_loc,
        )


@dataclass
class SimulationCost:
    """Calculated cost for a simulation run."""

    # Base costs (in GOV tokens)
    base_cost: float
    contract_cost: float
    external_call_cost: float
    loc_cost: float

    # Feature costs
    oracle_cost: float
    governance_cost: float
    flash_loan_cost: float
    upgrade_cost: float
    cross_chain_cost: float
    custom_scenario_cost: float

    # Tier multiplier
    tier_multiplier: float

    @property
    def subtotal(self) -> float:
        """Sum of all component costs before tier multiplier."""
        return (
            self.base_cost +
            self.contract_cost +
            self.external_call_cost +
            self.loc_cost +
            self.oracle_cost +
            self.governance_cost +
            self.flash_loan_cost +
            self.upgrade_cost +
            self.cross_chain_cost +
            self.custom_scenario_cost
        )

    @property
    def total(self) -> float:
        """Total cost after tier multiplier."""
        return self.subtotal * self.tier_multiplier

    @property
    def total_usd(self) -> float:
        """Estimated USD cost (assuming $1.50 per GOV)."""
        return self.total * 1.50

    def to_breakdown(self) -> dict:
        """Return itemized cost breakdown."""
        return {
            "base_cost": self.base_cost,
            "contract_cost": self.contract_cost,
            "external_call_cost": self.external_call_cost,
            "loc_cost": self.loc_cost,
            "oracle_cost": self.oracle_cost,
            "governance_cost": self.governance_cost,
            "flash_loan_cost": self.flash_loan_cost,
            "upgrade_cost": self.upgrade_cost,
            "cross_chain_cost": self.cross_chain_cost,
            "custom_scenario_cost": self.custom_scenario_cost,
            "subtotal": self.subtotal,
            "tier_multiplier": f"{self.tier_multiplier}x",
            "total_gov": self.total,
            "estimated_usd": f"${self.total_usd:.2f}",
        }


# Pricing constants (in GOV tokens)
PRICING_CONFIG = {
    "base_cost": 100,              # Base cost for any simulation
    "per_contract": 50,            # Per contract analyzed
    "per_external_call": 25,       # Per external call
    "per_1000_loc": 10,            # Per 1000 lines of code

    # Feature costs
    "oracle_dependency": 50,       # Has oracle integration
    "governance": 75,              # Has governance system
    "flash_loan": 100,             # Has flash loan integration
    "upgradeable": 50,             # Is upgradeable proxy
    "cross_chain": 150,            # Has cross-chain components

    # Custom scenario cost
    "per_custom_scenario": 25,     # Each custom scenario
}


def calculate_simulation_cost(
    config: SimulationConfig,
    complexity: ComplexityFactors,
) -> SimulationCost:
    """
    Calculate the cost for a simulation run.

    Uses dynamic pricing based on:
    1. Contract complexity
    2. Feature flags
    3. Simulation tier

    Returns a detailed cost breakdown.
    """
    # Get tier multiplier
    tier_multiplier = {
        SimulationTier.QUICK: 1.0,
        SimulationTier.STANDARD: 10.0,
        SimulationTier.COMPREHENSIVE: 100.0,
    }.get(config.tier, 10.0)

    # Calculate component costs
    base_cost = PRICING_CONFIG["base_cost"]

    contract_cost = (
        complexity.num_contracts * PRICING_CONFIG["per_contract"]
    )

    external_call_cost = (
        complexity.num_external_calls * PRICING_CONFIG["per_external_call"]
    )

    loc_cost = (
        (complexity.lines_of_code / 1000) * PRICING_CONFIG["per_1000_loc"]
    )

    # Feature costs
    oracle_cost = (
        PRICING_CONFIG["oracle_dependency"]
        if complexity.has_oracle_dependency else 0
    )

    governance_cost = (
        PRICING_CONFIG["governance"]
        if complexity.has_governance else 0
    )

    flash_loan_cost = (
        PRICING_CONFIG["flash_loan"]
        if complexity.has_flash_loan_integration else 0
    )

    upgrade_cost = (
        PRICING_CONFIG["upgradeable"]
        if complexity.is_upgradeable else 0
    )

    cross_chain_cost = (
        PRICING_CONFIG["cross_chain"]
        if complexity.has_cross_chain else 0
    )

    custom_scenario_cost = (
        complexity.custom_scenarios * PRICING_CONFIG["per_custom_scenario"]
    )

    return SimulationCost(
        base_cost=base_cost,
        contract_cost=contract_cost,
        external_call_cost=external_call_cost,
        loc_cost=loc_cost,
        oracle_cost=oracle_cost,
        governance_cost=governance_cost,
        flash_loan_cost=flash_loan_cost,
        upgrade_cost=upgrade_cost,
        cross_chain_cost=cross_chain_cost,
        custom_scenario_cost=custom_scenario_cost,
        tier_multiplier=tier_multiplier,
    )


def estimate_cost_quick(
    num_contracts: int,
    lines_of_code: int,
    has_oracle: bool = False,
    has_governance: bool = False,
) -> float:
    """Quick cost estimate for common cases."""
    complexity = ComplexityFactors(
        num_contracts=num_contracts,
        lines_of_code=lines_of_code,
        has_oracle_dependency=has_oracle,
        has_governance=has_governance,
    )

    config = SimulationConfig.standard()
    cost = calculate_simulation_cost(config, complexity)

    return cost.total


def format_cost_summary(cost: SimulationCost) -> str:
    """Format cost as a human-readable summary."""
    return f"""
Economic Simulation Cost Estimate
═════════════════════════════════

Base Costs:
  Base fee:           {cost.base_cost:.0f} GOV
  Contract analysis:  {cost.contract_cost:.0f} GOV
  External calls:     {cost.external_call_cost:.0f} GOV
  Code complexity:    {cost.loc_cost:.0f} GOV

Feature Costs:
  Oracle integration: {cost.oracle_cost:.0f} GOV
  Governance:         {cost.governance_cost:.0f} GOV
  Flash loan:         {cost.flash_loan_cost:.0f} GOV
  Upgradeable:        {cost.upgrade_cost:.0f} GOV
  Cross-chain:        {cost.cross_chain_cost:.0f} GOV
  Custom scenarios:   {cost.custom_scenario_cost:.0f} GOV

Subtotal:             {cost.subtotal:.0f} GOV
Tier multiplier:      {cost.tier_multiplier}x
─────────────────────────────────
TOTAL:                {cost.total:.0f} GOV (~${cost.total_usd:.2f})
""".strip()
