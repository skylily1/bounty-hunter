"""
Type definitions for the Economic Simulation module.

Hyper-Validation Layer 4: "Million-Universe" Economic Simulation.
"""

from dataclasses import dataclass, field
from enum import Enum
from typing import Optional, Any
from datetime import datetime


class SimulationTier(Enum):
    """
    Tiered simulation based on complexity and thoroughness.

    As ratified in the master plan:
    - QUICK: 1,000 scenarios, 30min timeout, base cost
    - STANDARD: 100,000 scenarios, 4h timeout, 10x cost
    - COMPREHENSIVE: 1,000,000 scenarios, 24h timeout, 100x cost
    """
    QUICK = "quick"
    STANDARD = "standard"
    COMPREHENSIVE = "comprehensive"


class ScenarioCategory(Enum):
    """Categories of economic stress scenarios."""
    FLASH_CRASH = "flash_crash"
    STALE_ORACLE = "stale_oracle"
    MEV_SANDWICH = "mev_sandwich"
    LIQUIDITY_CRISIS = "liquidity_crisis"
    GOVERNANCE_ATTACK = "governance_attack"
    FLASH_LOAN_EXPLOIT = "flash_loan_exploit"
    CASCADE_LIQUIDATION = "cascade_liquidation"
    PRICE_MANIPULATION = "price_manipulation"
    NETWORK_CONGESTION = "network_congestion"
    ORACLE_FAILURE = "oracle_failure"
    WHALE_MOVEMENT = "whale_movement"
    MARKET_VOLATILITY = "market_volatility"
    PROTOCOL_EXPLOIT = "protocol_exploit"
    REGULATORY_EVENT = "regulatory_event"
    BLACK_SWAN = "black_swan"


class AgentBehavior(Enum):
    """Types of simulated economic agents."""
    HONEST_USER = "honest_user"           # Normal user behavior
    ARBITRAGEUR = "arbitrageur"           # Exploits price differences
    LIQUIDATOR = "liquidator"             # Monitors and liquidates
    MEV_SEARCHER = "mev_searcher"         # Extracts MEV
    WHALE = "whale"                       # Large position holder
    ATTACKER = "attacker"                 # Malicious actor
    GOVERNANCE_VOTER = "governance_voter" # DAO participant
    LIQUIDITY_PROVIDER = "liquidity_provider"
    FLASH_LOAN_USER = "flash_loan_user"


class RiskLevel(Enum):
    """Risk level classification for simulation results."""
    SAFE = "safe"           # No issues detected
    LOW = "low"             # Minor issues, acceptable
    MEDIUM = "medium"       # Notable risks, review needed
    HIGH = "high"           # Significant risks
    CRITICAL = "critical"   # System failure possible


@dataclass
class MarketCondition:
    """Represents a specific market state for simulation."""

    # Price conditions
    price_volatility: float = 0.0       # 0-1, percentage volatility
    price_direction: str = "stable"     # up, down, stable, volatile
    price_change_percent: float = 0.0   # -100 to +1000

    # Liquidity conditions
    liquidity_depth: float = 1.0        # 0-1, relative to normal
    liquidity_concentration: float = 0.5 # 0-1, how concentrated

    # Network conditions
    gas_price_gwei: int = 50            # Gas price
    block_time_seconds: int = 12        # Block time
    network_congestion: float = 0.0     # 0-1

    # Oracle conditions
    oracle_staleness_seconds: int = 0   # How stale the oracle is
    oracle_deviation_percent: float = 0.0 # Deviation from true price

    # External conditions
    external_protocol_failure: bool = False
    regulatory_pressure: float = 0.0    # 0-1


@dataclass
class EconomicScenario:
    """A complete economic scenario for simulation."""

    id: str
    name: str
    category: ScenarioCategory
    description: str

    # Market conditions to simulate
    market_conditions: MarketCondition

    # Agents to spawn
    agent_behaviors: list[AgentBehavior] = field(default_factory=list)
    agent_counts: dict[AgentBehavior, int] = field(default_factory=dict)

    # Scenario parameters
    duration_blocks: int = 100          # How many blocks to simulate
    initial_capital_usd: float = 1_000_000  # Starting capital for agents

    # Attack-specific parameters
    attack_capital_usd: Optional[float] = None  # Capital for attacker
    attack_target: Optional[str] = None         # Function/contract to target

    # Success criteria
    success_conditions: dict[str, Any] = field(default_factory=dict)
    failure_conditions: dict[str, Any] = field(default_factory=dict)

    # Metadata
    severity: RiskLevel = RiskLevel.MEDIUM
    likelihood: float = 0.5             # 0-1, probability of occurring

    def __post_init__(self):
        if not self.agent_counts:
            # Default agent distribution
            self.agent_counts = {
                AgentBehavior.HONEST_USER: 100,
                AgentBehavior.ARBITRAGEUR: 10,
                AgentBehavior.LIQUIDATOR: 5,
            }


@dataclass
class SimulationConfig:
    """Configuration for a simulation run."""

    tier: SimulationTier = SimulationTier.STANDARD

    # Scenario selection
    categories: list[ScenarioCategory] = field(default_factory=list)
    custom_scenarios: list[EconomicScenario] = field(default_factory=list)

    # Execution parameters
    max_scenarios: int = 100_000
    timeout_seconds: int = 14400        # 4 hours
    parallel_workers: int = 10

    # Forking configuration
    fork_network: str = "mainnet"       # mainnet, testnet, local
    fork_block: Optional[int] = None    # None = latest

    # Resource limits
    max_gas_per_scenario: int = 30_000_000
    max_memory_mb: int = 8192

    # Output configuration
    save_traces: bool = False           # Save full execution traces
    save_state_diffs: bool = True       # Save state changes
    verbose: bool = False

    @classmethod
    def quick(cls) -> "SimulationConfig":
        """Quick tier: 1,000 scenarios, 30min timeout."""
        return cls(
            tier=SimulationTier.QUICK,
            max_scenarios=1_000,
            timeout_seconds=1800,
            parallel_workers=5,
        )

    @classmethod
    def standard(cls) -> "SimulationConfig":
        """Standard tier: 100,000 scenarios, 4h timeout."""
        return cls(
            tier=SimulationTier.STANDARD,
            max_scenarios=100_000,
            timeout_seconds=14400,
            parallel_workers=10,
        )

    @classmethod
    def comprehensive(cls) -> "SimulationConfig":
        """Comprehensive tier: 1,000,000 scenarios, 24h timeout."""
        return cls(
            tier=SimulationTier.COMPREHENSIVE,
            max_scenarios=1_000_000,
            timeout_seconds=86400,
            parallel_workers=50,
            save_traces=True,
        )


@dataclass
class StressTestFailure:
    """Records a failure discovered during simulation."""

    scenario_id: str
    scenario_name: str
    category: ScenarioCategory

    # What failed
    failure_type: str                   # "invariant_violation", "revert", "economic_loss"
    failure_description: str

    # When it failed
    block_number: int
    transaction_index: int

    # Impact assessment
    risk_level: RiskLevel
    estimated_loss_usd: Optional[float] = None
    affected_users: Optional[int] = None

    # Technical details
    call_trace: Optional[str] = None
    state_diff: Optional[dict] = None

    # Reproduction
    reproduction_steps: list[str] = field(default_factory=list)
    minimal_example: Optional[str] = None


@dataclass
class SystemicRisk:
    """Identifies a systemic risk that emerges from simulation."""

    id: str
    name: str
    description: str

    # Risk classification
    risk_level: RiskLevel
    likelihood: float                   # 0-1
    impact_severity: float              # 0-1

    # Trigger conditions
    trigger_scenarios: list[str]        # Scenario IDs that trigger this
    trigger_conditions: dict[str, Any]

    # Cascade effects
    cascade_potential: float            # 0-1, how likely to cascade
    affected_components: list[str]

    # Mitigation suggestions
    mitigation_suggestions: list[str] = field(default_factory=list)

    @property
    def risk_score(self) -> float:
        """Calculate overall risk score (0-100)."""
        return self.likelihood * self.impact_severity * 100


@dataclass
class SimulationResult:
    """Complete results from an economic simulation run."""

    # Identification
    run_id: str
    config: SimulationConfig
    timestamp: datetime = field(default_factory=datetime.utcnow)

    # Execution stats
    scenarios_executed: int = 0
    scenarios_passed: int = 0
    scenarios_failed: int = 0
    execution_time_seconds: float = 0.0

    # Failures and risks
    failures: list[StressTestFailure] = field(default_factory=list)
    systemic_risks: list[SystemicRisk] = field(default_factory=list)

    # Aggregate metrics
    stability_score: float = 100.0      # 0-100, overall stability
    economic_risk_score: float = 0.0    # 0-100, economic risk
    cascade_risk_score: float = 0.0     # 0-100, cascade risk

    # Category breakdown
    category_results: dict[ScenarioCategory, dict] = field(default_factory=dict)

    # Raw data
    detailed_logs: Optional[str] = None
    state_snapshots: list[dict] = field(default_factory=list)

    @property
    def pass_rate(self) -> float:
        """Calculate scenario pass rate."""
        if self.scenarios_executed == 0:
            return 0.0
        return (self.scenarios_passed / self.scenarios_executed) * 100

    @property
    def overall_score(self) -> float:
        """Calculate overall simulation score (0-100)."""
        # Weighted combination of metrics
        return (
            self.stability_score * 0.4 +
            (100 - self.economic_risk_score) * 0.3 +
            (100 - self.cascade_risk_score) * 0.2 +
            self.pass_rate * 0.1
        )

    @property
    def critical_failures(self) -> list[StressTestFailure]:
        """Get only critical failures."""
        return [f for f in self.failures if f.risk_level == RiskLevel.CRITICAL]

    @property
    def high_risk_items(self) -> list[SystemicRisk]:
        """Get high and critical risk items."""
        return [r for r in self.systemic_risks
                if r.risk_level in (RiskLevel.HIGH, RiskLevel.CRITICAL)]

    def to_summary(self) -> dict:
        """Generate a summary for reporting."""
        return {
            "run_id": self.run_id,
            "tier": self.config.tier.value,
            "scenarios_executed": self.scenarios_executed,
            "pass_rate": f"{self.pass_rate:.1f}%",
            "stability_score": self.stability_score,
            "critical_failures": len(self.critical_failures),
            "high_risks": len(self.high_risk_items),
            "overall_score": self.overall_score,
            "execution_time": f"{self.execution_time_seconds:.1f}s",
        }
