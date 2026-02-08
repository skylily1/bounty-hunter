"""
Economic Scenario Library for Hyper-Validation Layer 4.

Pre-built stress test scenarios covering all major DeFi risk categories.
Each scenario represents a specific market condition or attack vector.
"""

from typing import Optional

from .types import (
    EconomicScenario,
    ScenarioCategory,
    MarketCondition,
    AgentBehavior,
    RiskLevel,
)


# ============================================================================
# FLASH CRASH SCENARIOS
# ============================================================================

FLASH_CRASH_50 = EconomicScenario(
    id="ECON-FC-001",
    name="50% Flash Crash",
    category=ScenarioCategory.FLASH_CRASH,
    description="Sudden 50% price drop in a single block",
    market_conditions=MarketCondition(
        price_volatility=0.9,
        price_direction="down",
        price_change_percent=-50,
        liquidity_depth=0.3,
        gas_price_gwei=500,
    ),
    agent_behaviors=[
        AgentBehavior.LIQUIDATOR,
        AgentBehavior.ARBITRAGEUR,
        AgentBehavior.WHALE,
    ],
    agent_counts={
        AgentBehavior.LIQUIDATOR: 50,
        AgentBehavior.ARBITRAGEUR: 20,
        AgentBehavior.WHALE: 5,
    },
    duration_blocks=10,
    severity=RiskLevel.CRITICAL,
    likelihood=0.1,
    failure_conditions={
        "bad_debt_created": True,
        "protocol_insolvent": True,
    },
)

FLASH_CRASH_90 = EconomicScenario(
    id="ECON-FC-002",
    name="90% Flash Crash (Black Swan)",
    category=ScenarioCategory.FLASH_CRASH,
    description="Extreme 90% price crash, testing absolute limits",
    market_conditions=MarketCondition(
        price_volatility=1.0,
        price_direction="down",
        price_change_percent=-90,
        liquidity_depth=0.1,
        gas_price_gwei=1000,
        network_congestion=0.9,
    ),
    agent_behaviors=[
        AgentBehavior.LIQUIDATOR,
        AgentBehavior.ATTACKER,
    ],
    agent_counts={
        AgentBehavior.LIQUIDATOR: 100,
        AgentBehavior.ATTACKER: 10,
    },
    duration_blocks=5,
    severity=RiskLevel.CRITICAL,
    likelihood=0.01,
    failure_conditions={
        "total_loss_percent": 50,
        "users_underwater": 100,
    },
)

GRADUAL_DECLINE = EconomicScenario(
    id="ECON-FC-003",
    name="Gradual 30% Decline",
    category=ScenarioCategory.FLASH_CRASH,
    description="Slow 30% decline over 100 blocks",
    market_conditions=MarketCondition(
        price_volatility=0.4,
        price_direction="down",
        price_change_percent=-30,
        liquidity_depth=0.7,
    ),
    duration_blocks=100,
    severity=RiskLevel.MEDIUM,
    likelihood=0.3,
)


# ============================================================================
# ORACLE FAILURE SCENARIOS
# ============================================================================

STALE_ORACLE_1H = EconomicScenario(
    id="ECON-OR-001",
    name="1-Hour Stale Oracle",
    category=ScenarioCategory.STALE_ORACLE,
    description="Oracle hasn't updated for 1 hour during volatile market",
    market_conditions=MarketCondition(
        price_volatility=0.6,
        price_direction="volatile",
        oracle_staleness_seconds=3600,
        oracle_deviation_percent=15,
    ),
    agent_behaviors=[
        AgentBehavior.ARBITRAGEUR,
        AgentBehavior.ATTACKER,
    ],
    severity=RiskLevel.HIGH,
    likelihood=0.2,
    failure_conditions={
        "arbitrage_profit_usd": 100000,
        "users_liquidated_incorrectly": 10,
    },
)

ORACLE_MANIPULATION = EconomicScenario(
    id="ECON-OR-002",
    name="Oracle Price Manipulation",
    category=ScenarioCategory.ORACLE_FAILURE,
    description="Attacker manipulates spot price to affect oracle",
    market_conditions=MarketCondition(
        oracle_deviation_percent=50,
        liquidity_depth=0.2,
    ),
    agent_behaviors=[
        AgentBehavior.ATTACKER,
        AgentBehavior.FLASH_LOAN_USER,
    ],
    attack_capital_usd=10_000_000,
    attack_target="oracle",
    severity=RiskLevel.CRITICAL,
    likelihood=0.15,
)

ORACLE_COMPLETE_FAILURE = EconomicScenario(
    id="ECON-OR-003",
    name="Complete Oracle Failure",
    category=ScenarioCategory.ORACLE_FAILURE,
    description="Oracle stops responding entirely",
    market_conditions=MarketCondition(
        oracle_staleness_seconds=86400,  # 24 hours
        external_protocol_failure=True,
    ),
    severity=RiskLevel.CRITICAL,
    likelihood=0.05,
    failure_conditions={
        "protocol_halted": False,  # Should halt gracefully
    },
)


# ============================================================================
# MEV/SANDWICH ATTACK SCENARIOS
# ============================================================================

MEV_SANDWICH_SMALL = EconomicScenario(
    id="ECON-MEV-001",
    name="Small Sandwich Attack",
    category=ScenarioCategory.MEV_SANDWICH,
    description="MEV sandwich on $10K swap",
    market_conditions=MarketCondition(
        gas_price_gwei=100,
    ),
    agent_behaviors=[
        AgentBehavior.MEV_SEARCHER,
        AgentBehavior.HONEST_USER,
    ],
    attack_capital_usd=100_000,
    severity=RiskLevel.LOW,
    likelihood=0.8,
    failure_conditions={
        "victim_loss_percent": 5,
    },
)

MEV_SANDWICH_LARGE = EconomicScenario(
    id="ECON-MEV-002",
    name="Large Sandwich Attack",
    category=ScenarioCategory.MEV_SANDWICH,
    description="MEV sandwich on $1M swap",
    market_conditions=MarketCondition(
        gas_price_gwei=500,
        liquidity_depth=0.5,
    ),
    agent_behaviors=[
        AgentBehavior.MEV_SEARCHER,
    ],
    attack_capital_usd=5_000_000,
    severity=RiskLevel.MEDIUM,
    likelihood=0.5,
    failure_conditions={
        "victim_loss_percent": 10,
        "slippage_exceeded": True,
    },
)


# ============================================================================
# LIQUIDITY CRISIS SCENARIOS
# ============================================================================

LIQUIDITY_DRAIN_50 = EconomicScenario(
    id="ECON-LIQ-001",
    name="50% Liquidity Drain",
    category=ScenarioCategory.LIQUIDITY_CRISIS,
    description="Half of liquidity withdrawn rapidly",
    market_conditions=MarketCondition(
        liquidity_depth=0.5,
        price_volatility=0.5,
    ),
    agent_behaviors=[
        AgentBehavior.WHALE,
        AgentBehavior.LIQUIDITY_PROVIDER,
    ],
    agent_counts={
        AgentBehavior.WHALE: 10,
        AgentBehavior.LIQUIDITY_PROVIDER: 50,
    },
    duration_blocks=50,
    severity=RiskLevel.HIGH,
    likelihood=0.15,
)

LIQUIDITY_DRAIN_95 = EconomicScenario(
    id="ECON-LIQ-002",
    name="95% Liquidity Drain (Bank Run)",
    category=ScenarioCategory.LIQUIDITY_CRISIS,
    description="Near-complete liquidity withdrawal",
    market_conditions=MarketCondition(
        liquidity_depth=0.05,
        price_volatility=0.9,
        network_congestion=0.8,
    ),
    agent_behaviors=[
        AgentBehavior.WHALE,
        AgentBehavior.HONEST_USER,
    ],
    duration_blocks=20,
    severity=RiskLevel.CRITICAL,
    likelihood=0.05,
    failure_conditions={
        "users_unable_to_withdraw": 100,
        "protocol_frozen": True,
    },
)


# ============================================================================
# GOVERNANCE ATTACK SCENARIOS
# ============================================================================

GOVERNANCE_51_ATTACK = EconomicScenario(
    id="ECON-GOV-001",
    name="51% Governance Attack",
    category=ScenarioCategory.GOVERNANCE_ATTACK,
    description="Attacker acquires 51% voting power",
    market_conditions=MarketCondition(),
    agent_behaviors=[
        AgentBehavior.ATTACKER,
        AgentBehavior.GOVERNANCE_VOTER,
    ],
    attack_capital_usd=50_000_000,
    attack_target="governance",
    duration_blocks=500,  # Multi-day attack
    severity=RiskLevel.CRITICAL,
    likelihood=0.05,
    failure_conditions={
        "malicious_proposal_passed": True,
        "treasury_drained": True,
    },
)

FLASH_LOAN_GOVERNANCE = EconomicScenario(
    id="ECON-GOV-002",
    name="Flash Loan Governance Attack",
    category=ScenarioCategory.GOVERNANCE_ATTACK,
    description="Flash loan used to acquire voting power",
    market_conditions=MarketCondition(),
    agent_behaviors=[
        AgentBehavior.FLASH_LOAN_USER,
        AgentBehavior.ATTACKER,
    ],
    attack_capital_usd=0,  # Flash loan, no capital needed
    attack_target="governance",
    duration_blocks=1,
    severity=RiskLevel.CRITICAL,
    likelihood=0.1,
    failure_conditions={
        "vote_passed_same_block": True,
    },
)


# ============================================================================
# FLASH LOAN EXPLOIT SCENARIOS
# ============================================================================

FLASH_LOAN_ARBITRAGE = EconomicScenario(
    id="ECON-FL-001",
    name="Flash Loan Arbitrage Exploit",
    category=ScenarioCategory.FLASH_LOAN_EXPLOIT,
    description="Flash loan used to exploit price discrepancy",
    market_conditions=MarketCondition(
        oracle_deviation_percent=5,
    ),
    agent_behaviors=[
        AgentBehavior.FLASH_LOAN_USER,
        AgentBehavior.ATTACKER,
    ],
    attack_capital_usd=0,
    severity=RiskLevel.HIGH,
    likelihood=0.2,
)

FLASH_LOAN_REENTRANCY = EconomicScenario(
    id="ECON-FL-002",
    name="Flash Loan + Reentrancy",
    category=ScenarioCategory.FLASH_LOAN_EXPLOIT,
    description="Flash loan combined with reentrancy attack",
    market_conditions=MarketCondition(),
    agent_behaviors=[
        AgentBehavior.FLASH_LOAN_USER,
        AgentBehavior.ATTACKER,
    ],
    attack_capital_usd=0,
    attack_target="withdraw",
    severity=RiskLevel.CRITICAL,
    likelihood=0.1,
    failure_conditions={
        "funds_drained": True,
        "reentrancy_successful": True,
    },
)


# ============================================================================
# CASCADE LIQUIDATION SCENARIOS
# ============================================================================

CASCADE_LIQUIDATION_SMALL = EconomicScenario(
    id="ECON-CAS-001",
    name="Small Liquidation Cascade",
    category=ScenarioCategory.CASCADE_LIQUIDATION,
    description="Chain of liquidations affecting 10+ positions",
    market_conditions=MarketCondition(
        price_direction="down",
        price_change_percent=-20,
        liquidity_depth=0.6,
    ),
    agent_behaviors=[
        AgentBehavior.LIQUIDATOR,
        AgentBehavior.HONEST_USER,
    ],
    agent_counts={
        AgentBehavior.LIQUIDATOR: 20,
        AgentBehavior.HONEST_USER: 100,
    },
    severity=RiskLevel.MEDIUM,
    likelihood=0.3,
)

CASCADE_LIQUIDATION_SYSTEMIC = EconomicScenario(
    id="ECON-CAS-002",
    name="Systemic Liquidation Cascade",
    category=ScenarioCategory.CASCADE_LIQUIDATION,
    description="Cascading liquidations causing protocol insolvency",
    market_conditions=MarketCondition(
        price_direction="down",
        price_change_percent=-50,
        liquidity_depth=0.2,
        network_congestion=0.9,
        gas_price_gwei=1000,
    ),
    agent_behaviors=[
        AgentBehavior.LIQUIDATOR,
        AgentBehavior.HONEST_USER,
        AgentBehavior.WHALE,
    ],
    duration_blocks=20,
    severity=RiskLevel.CRITICAL,
    likelihood=0.1,
    failure_conditions={
        "bad_debt_usd": 1_000_000,
        "positions_underwater": 50,
    },
)


# ============================================================================
# BLACK SWAN SCENARIOS
# ============================================================================

BLACK_SWAN_MULTI = EconomicScenario(
    id="ECON-BS-001",
    name="Multi-Factor Black Swan",
    category=ScenarioCategory.BLACK_SWAN,
    description="Simultaneous price crash + oracle failure + network congestion",
    market_conditions=MarketCondition(
        price_volatility=1.0,
        price_direction="down",
        price_change_percent=-80,
        liquidity_depth=0.1,
        gas_price_gwei=2000,
        network_congestion=1.0,
        oracle_staleness_seconds=7200,
        oracle_deviation_percent=30,
        external_protocol_failure=True,
    ),
    agent_behaviors=[
        AgentBehavior.LIQUIDATOR,
        AgentBehavior.ATTACKER,
        AgentBehavior.WHALE,
    ],
    duration_blocks=10,
    severity=RiskLevel.CRITICAL,
    likelihood=0.01,
    failure_conditions={
        "total_collapse": True,
    },
)


# ============================================================================
# SCENARIO LIBRARY
# ============================================================================

SCENARIO_LIBRARY: list[EconomicScenario] = [
    # Flash Crash
    FLASH_CRASH_50,
    FLASH_CRASH_90,
    GRADUAL_DECLINE,
    # Oracle
    STALE_ORACLE_1H,
    ORACLE_MANIPULATION,
    ORACLE_COMPLETE_FAILURE,
    # MEV
    MEV_SANDWICH_SMALL,
    MEV_SANDWICH_LARGE,
    # Liquidity
    LIQUIDITY_DRAIN_50,
    LIQUIDITY_DRAIN_95,
    # Governance
    GOVERNANCE_51_ATTACK,
    FLASH_LOAN_GOVERNANCE,
    # Flash Loan
    FLASH_LOAN_ARBITRAGE,
    FLASH_LOAN_REENTRANCY,
    # Cascade
    CASCADE_LIQUIDATION_SMALL,
    CASCADE_LIQUIDATION_SYSTEMIC,
    # Black Swan
    BLACK_SWAN_MULTI,
]


def get_scenarios_by_category(
    category: ScenarioCategory
) -> list[EconomicScenario]:
    """Get all scenarios in a specific category."""
    return [s for s in SCENARIO_LIBRARY if s.category == category]


def get_scenario_by_id(scenario_id: str) -> Optional[EconomicScenario]:
    """Get a specific scenario by ID."""
    for scenario in SCENARIO_LIBRARY:
        if scenario.id == scenario_id:
            return scenario
    return None


def get_scenarios_by_severity(
    min_severity: RiskLevel
) -> list[EconomicScenario]:
    """Get scenarios at or above a minimum severity level."""
    severity_order = [
        RiskLevel.SAFE,
        RiskLevel.LOW,
        RiskLevel.MEDIUM,
        RiskLevel.HIGH,
        RiskLevel.CRITICAL,
    ]
    min_index = severity_order.index(min_severity)
    return [
        s for s in SCENARIO_LIBRARY
        if severity_order.index(s.severity) >= min_index
    ]


def create_custom_scenario(
    name: str,
    category: ScenarioCategory,
    description: str,
    market_conditions: Optional[MarketCondition] = None,
    **kwargs
) -> EconomicScenario:
    """Create a custom scenario with specified parameters."""
    import hashlib

    # Generate unique ID
    id_hash = hashlib.md5(f"{name}{description}".encode()).hexdigest()[:8]
    scenario_id = f"ECON-CUSTOM-{id_hash.upper()}"

    return EconomicScenario(
        id=scenario_id,
        name=name,
        category=category,
        description=description,
        market_conditions=market_conditions or MarketCondition(),
        **kwargs
    )
