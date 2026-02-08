"""
Economic Simulation Module for Hyper-Validation Layer 4.

This module provides the "Million-Universe" economic simulation capability
that stress-tests DeFi protocols under extreme market conditions.

Part of the Antifragile Flywheel Master Plan.
"""

from .types import (
    SimulationTier,
    SimulationConfig,
    EconomicScenario,
    ScenarioCategory,
    SimulationResult,
    StressTestFailure,
    SystemicRisk,
    AgentBehavior,
    MarketCondition,
)

from .scenarios import (
    SCENARIO_LIBRARY,
    get_scenarios_by_category,
    get_scenario_by_id,
    create_custom_scenario,
)

from .pricing import (
    calculate_simulation_cost,
    PricingTier,
    ComplexityFactors,
)

from .simulator import (
    EconomicSimulatorAgent,
    SimulationOrchestrator,
)

__all__ = [
    # Types
    "SimulationTier",
    "SimulationConfig",
    "EconomicScenario",
    "ScenarioCategory",
    "SimulationResult",
    "StressTestFailure",
    "SystemicRisk",
    "AgentBehavior",
    "MarketCondition",
    # Scenarios
    "SCENARIO_LIBRARY",
    "get_scenarios_by_category",
    "get_scenario_by_id",
    "create_custom_scenario",
    # Pricing
    "calculate_simulation_cost",
    "PricingTier",
    "ComplexityFactors",
    # Core
    "EconomicSimulatorAgent",
    "SimulationOrchestrator",
]
