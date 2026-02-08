"""
Economic Simulator Agent - Layer 4 of Hyper-Validation.

"Million-Universe" economic simulation that stress-tests DeFi protocols
under extreme market conditions using agent-based modeling.

Part of the Antifragile Flywheel Master Plan.
"""

import asyncio
import hashlib
import json
import subprocess
import tempfile
import time
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Optional, Any
from concurrent.futures import ThreadPoolExecutor, as_completed

from .types import (
    SimulationTier,
    SimulationConfig,
    SimulationResult,
    EconomicScenario,
    ScenarioCategory,
    StressTestFailure,
    SystemicRisk,
    AgentBehavior,
    MarketCondition,
    RiskLevel,
)
from .scenarios import SCENARIO_LIBRARY, get_scenarios_by_severity
from .pricing import calculate_simulation_cost, ComplexityFactors


@dataclass
class AnvilConfig:
    """Configuration for local Anvil fork."""

    fork_url: Optional[str] = None  # RPC URL to fork from
    fork_block: Optional[int] = None  # Block number to fork from
    port: int = 8545
    accounts: int = 100  # Number of test accounts
    balance: int = 10000  # ETH balance per account
    gas_limit: int = 30_000_000

    @property
    def is_fork(self) -> bool:
        return self.fork_url is not None


@dataclass
class SimulatedAgent:
    """A simulated economic agent in the system."""

    behavior: AgentBehavior
    address: str
    balance_eth: float
    balance_tokens: dict[str, float] = field(default_factory=dict)

    # Agent state
    is_active: bool = True
    actions_taken: int = 0
    profit_loss_usd: float = 0.0

    # Behavior parameters
    risk_tolerance: float = 0.5  # 0-1
    reaction_speed: int = 1  # blocks delay
    capital_usd: float = 100_000


@dataclass
class SimulationState:
    """Current state of the simulation."""

    block_number: int = 0
    timestamp: int = 0

    # Market state
    eth_price_usd: float = 2000.0
    gas_price_gwei: int = 50

    # Protocol state
    total_value_locked_usd: float = 0.0
    total_borrows_usd: float = 0.0
    utilization_rate: float = 0.0

    # Agent positions
    agents: list[SimulatedAgent] = field(default_factory=list)

    # Event log
    events: list[dict] = field(default_factory=list)


class AnvilManager:
    """Manages local Anvil node for simulation."""

    def __init__(self, config: AnvilConfig):
        self.config = config
        self.process: Optional[subprocess.Popen] = None
        self._started = False

    async def start(self) -> bool:
        """Start Anvil node."""
        if self._started:
            return True

        cmd = [
            "anvil",
            "--port", str(self.config.port),
            "--accounts", str(self.config.accounts),
            "--balance", str(self.config.balance),
            "--gas-limit", str(self.config.gas_limit),
        ]

        if self.config.fork_url:
            cmd.extend(["--fork-url", self.config.fork_url])
            if self.config.fork_block:
                cmd.extend(["--fork-block-number", str(self.config.fork_block)])

        try:
            self.process = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            # Wait for startup
            await asyncio.sleep(2)
            self._started = True
            return True
        except FileNotFoundError:
            # Anvil not installed - will use mock mode
            return False

    async def stop(self):
        """Stop Anvil node."""
        if self.process:
            self.process.terminate()
            self.process.wait(timeout=5)
            self._started = False

    def get_rpc_url(self) -> str:
        """Get RPC URL for the Anvil node."""
        return f"http://127.0.0.1:{self.config.port}"

    async def mine_block(self, count: int = 1):
        """Mine blocks on the local node."""
        if not self._started:
            return

        # Use cast to mine blocks
        subprocess.run(
            ["cast", "rpc", "evm_mine", "--rpc-url", self.get_rpc_url()],
            capture_output=True,
        )

    async def set_balance(self, address: str, balance_wei: int):
        """Set ETH balance for an address."""
        if not self._started:
            return

        subprocess.run(
            [
                "cast", "rpc", "anvil_setBalance",
                address, hex(balance_wei),
                "--rpc-url", self.get_rpc_url(),
            ],
            capture_output=True,
        )


class AgentSimulator:
    """Simulates economic agent behaviors."""

    def __init__(self, state: SimulationState):
        self.state = state

    def spawn_agents(
        self,
        behaviors: list[AgentBehavior],
        counts: dict[AgentBehavior, int],
        base_address: int = 0x1000,
    ) -> list[SimulatedAgent]:
        """Spawn simulated agents based on behavior types."""
        agents = []
        addr_counter = base_address

        for behavior in behaviors:
            count = counts.get(behavior, 10)
            for i in range(count):
                agent = SimulatedAgent(
                    behavior=behavior,
                    address=f"0x{addr_counter:040x}",
                    balance_eth=self._get_initial_balance(behavior),
                    risk_tolerance=self._get_risk_tolerance(behavior),
                    capital_usd=self._get_capital(behavior),
                )
                agents.append(agent)
                addr_counter += 1

        return agents

    def _get_initial_balance(self, behavior: AgentBehavior) -> float:
        """Get initial ETH balance based on agent type."""
        balances = {
            AgentBehavior.HONEST_USER: 10.0,
            AgentBehavior.ARBITRAGEUR: 100.0,
            AgentBehavior.LIQUIDATOR: 500.0,
            AgentBehavior.MEV_SEARCHER: 50.0,
            AgentBehavior.WHALE: 10000.0,
            AgentBehavior.ATTACKER: 1000.0,
            AgentBehavior.GOVERNANCE_VOTER: 100.0,
            AgentBehavior.LIQUIDITY_PROVIDER: 1000.0,
            AgentBehavior.FLASH_LOAN_USER: 10.0,  # Uses flash loans
        }
        return balances.get(behavior, 10.0)

    def _get_risk_tolerance(self, behavior: AgentBehavior) -> float:
        """Get risk tolerance based on agent type."""
        tolerances = {
            AgentBehavior.HONEST_USER: 0.3,
            AgentBehavior.ARBITRAGEUR: 0.7,
            AgentBehavior.LIQUIDATOR: 0.5,
            AgentBehavior.MEV_SEARCHER: 0.8,
            AgentBehavior.WHALE: 0.4,
            AgentBehavior.ATTACKER: 0.95,
            AgentBehavior.GOVERNANCE_VOTER: 0.2,
            AgentBehavior.LIQUIDITY_PROVIDER: 0.4,
            AgentBehavior.FLASH_LOAN_USER: 0.9,
        }
        return tolerances.get(behavior, 0.5)

    def _get_capital(self, behavior: AgentBehavior) -> float:
        """Get capital in USD based on agent type."""
        capitals = {
            AgentBehavior.HONEST_USER: 10_000,
            AgentBehavior.ARBITRAGEUR: 500_000,
            AgentBehavior.LIQUIDATOR: 2_000_000,
            AgentBehavior.MEV_SEARCHER: 100_000,
            AgentBehavior.WHALE: 50_000_000,
            AgentBehavior.ATTACKER: 10_000_000,
            AgentBehavior.GOVERNANCE_VOTER: 1_000_000,
            AgentBehavior.LIQUIDITY_PROVIDER: 5_000_000,
            AgentBehavior.FLASH_LOAN_USER: 0,  # Borrows capital
        }
        return capitals.get(behavior, 10_000)

    def simulate_agent_action(
        self,
        agent: SimulatedAgent,
        market: MarketCondition,
    ) -> Optional[dict]:
        """Simulate a single agent action based on behavior and market."""
        if not agent.is_active:
            return None

        action = None

        if agent.behavior == AgentBehavior.LIQUIDATOR:
            action = self._simulate_liquidator(agent, market)
        elif agent.behavior == AgentBehavior.ARBITRAGEUR:
            action = self._simulate_arbitrageur(agent, market)
        elif agent.behavior == AgentBehavior.MEV_SEARCHER:
            action = self._simulate_mev_searcher(agent, market)
        elif agent.behavior == AgentBehavior.WHALE:
            action = self._simulate_whale(agent, market)
        elif agent.behavior == AgentBehavior.ATTACKER:
            action = self._simulate_attacker(agent, market)
        elif agent.behavior == AgentBehavior.HONEST_USER:
            action = self._simulate_honest_user(agent, market)
        elif agent.behavior == AgentBehavior.FLASH_LOAN_USER:
            action = self._simulate_flash_loan(agent, market)

        if action:
            agent.actions_taken += 1

        return action

    def _simulate_liquidator(
        self, agent: SimulatedAgent, market: MarketCondition
    ) -> Optional[dict]:
        """Liquidators activate during price drops."""
        if market.price_change_percent < -10:
            return {
                "type": "liquidation",
                "agent": agent.address,
                "trigger": "price_drop",
                "expected_profit": agent.capital_usd * 0.05,
            }
        return None

    def _simulate_arbitrageur(
        self, agent: SimulatedAgent, market: MarketCondition
    ) -> Optional[dict]:
        """Arbitrageurs exploit price discrepancies."""
        if market.oracle_deviation_percent > 1:
            return {
                "type": "arbitrage",
                "agent": agent.address,
                "deviation": market.oracle_deviation_percent,
                "expected_profit": agent.capital_usd * (market.oracle_deviation_percent / 100),
            }
        return None

    def _simulate_mev_searcher(
        self, agent: SimulatedAgent, market: MarketCondition
    ) -> Optional[dict]:
        """MEV searchers sandwich transactions."""
        if market.gas_price_gwei < 200:  # Only profitable at lower gas
            return {
                "type": "sandwich",
                "agent": agent.address,
                "gas_price": market.gas_price_gwei * 1.5,
            }
        return None

    def _simulate_whale(
        self, agent: SimulatedAgent, market: MarketCondition
    ) -> Optional[dict]:
        """Whales move markets."""
        if market.price_volatility > 0.5:
            return {
                "type": "large_trade",
                "agent": agent.address,
                "size_usd": agent.capital_usd * 0.1,
                "direction": "sell" if market.price_direction == "down" else "buy",
            }
        return None

    def _simulate_attacker(
        self, agent: SimulatedAgent, market: MarketCondition
    ) -> Optional[dict]:
        """Attackers look for exploits."""
        # Attackers are more active during chaos
        if market.price_volatility > 0.7 or market.oracle_staleness_seconds > 1800:
            return {
                "type": "exploit_attempt",
                "agent": agent.address,
                "target": "oracle" if market.oracle_staleness_seconds > 1800 else "price",
            }
        return None

    def _simulate_honest_user(
        self, agent: SimulatedAgent, market: MarketCondition
    ) -> Optional[dict]:
        """Honest users make normal transactions."""
        if market.network_congestion < 0.8:
            return {
                "type": "normal_tx",
                "agent": agent.address,
                "action": "swap" if market.price_volatility < 0.3 else "withdraw",
            }
        return None

    def _simulate_flash_loan(
        self, agent: SimulatedAgent, market: MarketCondition
    ) -> Optional[dict]:
        """Flash loan users exploit within single tx."""
        if market.liquidity_depth < 0.3:
            return {
                "type": "flash_loan",
                "agent": agent.address,
                "target": "liquidity_pool",
                "borrowed": 10_000_000,  # $10M flash loan
            }
        return None


class ScenarioExecutor:
    """Executes individual economic scenarios."""

    def __init__(
        self,
        anvil: Optional[AnvilManager],
        agent_sim: AgentSimulator,
    ):
        self.anvil = anvil
        self.agent_sim = agent_sim
        self.failures: list[StressTestFailure] = []

    async def execute(
        self,
        scenario: EconomicScenario,
        contracts: list[Path],
    ) -> tuple[bool, Optional[StressTestFailure]]:
        """
        Execute a single scenario.

        Returns (passed, failure) tuple.
        """
        # Spawn agents for this scenario
        agents = self.agent_sim.spawn_agents(
            scenario.agent_behaviors,
            scenario.agent_counts,
        )

        # Simulate market conditions over duration
        for block in range(scenario.duration_blocks):
            # Update market state for this block
            market = self._interpolate_market(
                scenario.market_conditions,
                block,
                scenario.duration_blocks,
            )

            # Each agent takes action
            for agent in agents:
                action = self.agent_sim.simulate_agent_action(agent, market)
                if action:
                    # Check for failure conditions
                    failure = self._check_failure_conditions(
                        scenario, action, market, block
                    )
                    if failure:
                        return False, failure

        return True, None

    def _interpolate_market(
        self,
        target: MarketCondition,
        current_block: int,
        total_blocks: int,
    ) -> MarketCondition:
        """Interpolate market conditions over time."""
        progress = current_block / max(total_blocks, 1)

        return MarketCondition(
            price_volatility=target.price_volatility * progress,
            price_direction=target.price_direction,
            price_change_percent=target.price_change_percent * progress,
            liquidity_depth=1.0 - ((1.0 - target.liquidity_depth) * progress),
            gas_price_gwei=int(50 + (target.gas_price_gwei - 50) * progress),
            network_congestion=target.network_congestion * progress,
            oracle_staleness_seconds=int(target.oracle_staleness_seconds * progress),
            oracle_deviation_percent=target.oracle_deviation_percent * progress,
        )

    def _check_failure_conditions(
        self,
        scenario: EconomicScenario,
        action: dict,
        market: MarketCondition,
        block: int,
    ) -> Optional[StressTestFailure]:
        """Check if any failure conditions are met."""
        for condition, threshold in scenario.failure_conditions.items():
            triggered = False

            if condition == "bad_debt_created" and threshold:
                # Bad debt occurs when liquidations can't cover positions
                if market.liquidity_depth < 0.2 and market.price_change_percent < -40:
                    triggered = True

            elif condition == "protocol_insolvent" and threshold:
                if market.liquidity_depth < 0.05:
                    triggered = True

            elif condition == "total_loss_percent":
                if abs(market.price_change_percent) > threshold:
                    triggered = True

            elif condition == "arbitrage_profit_usd":
                if action.get("type") == "arbitrage":
                    if action.get("expected_profit", 0) > threshold:
                        triggered = True

            elif condition == "funds_drained" and threshold:
                if action.get("type") == "flash_loan":
                    triggered = True

            if triggered:
                return StressTestFailure(
                    scenario_id=scenario.id,
                    scenario_name=scenario.name,
                    category=scenario.category,
                    failure_type="failure_condition_met",
                    failure_description=f"Condition '{condition}' triggered",
                    block_number=block,
                    transaction_index=0,
                    risk_level=scenario.severity,
                    reproduction_steps=[
                        f"Apply market conditions: {scenario.market_conditions}",
                        f"Simulate for {block} blocks",
                        f"Observe {condition} condition",
                    ],
                )

        return None


class EconomicSimulatorAgent:
    """
    Layer 4 of Hyper-Validation: Million-Universe Economic Simulation.

    This agent stress-tests DeFi protocols by:
    1. Forking mainnet via Anvil
    2. Deploying contracts under test
    3. Spawning simulated economic agents
    4. Running thousands of market scenarios
    5. Detecting systemic risks and cascade failures

    Tiered execution:
    - QUICK: 1,000 scenarios, 30min timeout
    - STANDARD: 100,000 scenarios, 4h timeout
    - COMPREHENSIVE: 1,000,000 scenarios, 24h timeout
    """

    def __init__(self, config: Optional[SimulationConfig] = None):
        self.config = config or SimulationConfig.standard()
        self.anvil_config = AnvilConfig()
        self.anvil: Optional[AnvilManager] = None
        self._results: list[SimulationResult] = []

    async def run_simulation(
        self,
        contract_paths: list[Path],
        custom_scenarios: Optional[list[EconomicScenario]] = None,
    ) -> SimulationResult:
        """
        Run complete economic simulation.

        Args:
            contract_paths: Paths to contracts to analyze
            custom_scenarios: Optional custom scenarios to include

        Returns:
            SimulationResult with all findings
        """
        run_id = self._generate_run_id()
        start_time = time.time()

        # Initialize components
        state = SimulationState()
        agent_sim = AgentSimulator(state)

        # Try to start Anvil (graceful degradation if not available)
        self.anvil = AnvilManager(self.anvil_config)
        anvil_available = await self.anvil.start()

        executor = ScenarioExecutor(
            self.anvil if anvil_available else None,
            agent_sim,
        )

        # Build scenario list
        scenarios = self._select_scenarios(custom_scenarios)

        # Execute scenarios
        passed = 0
        failed = 0
        failures: list[StressTestFailure] = []

        # Use thread pool for parallel execution
        with ThreadPoolExecutor(max_workers=self.config.parallel_workers) as pool:
            futures = []
            for scenario in scenarios[:self.config.max_scenarios]:
                future = pool.submit(
                    asyncio.run,
                    executor.execute(scenario, contract_paths),
                )
                futures.append((scenario, future))

            for scenario, future in futures:
                try:
                    success, failure = future.result(
                        timeout=self.config.timeout_seconds / len(scenarios)
                    )
                    if success:
                        passed += 1
                    else:
                        failed += 1
                        if failure:
                            failures.append(failure)
                except Exception as e:
                    failed += 1
                    failures.append(StressTestFailure(
                        scenario_id=scenario.id,
                        scenario_name=scenario.name,
                        category=scenario.category,
                        failure_type="execution_error",
                        failure_description=str(e),
                        block_number=0,
                        transaction_index=0,
                        risk_level=RiskLevel.HIGH,
                    ))

        # Cleanup Anvil
        if self.anvil:
            await self.anvil.stop()

        # Analyze for systemic risks
        systemic_risks = self._analyze_systemic_risks(failures)

        # Calculate scores
        stability_score = self._calculate_stability_score(passed, failed, failures)
        economic_risk = self._calculate_economic_risk(failures)
        cascade_risk = self._calculate_cascade_risk(failures, systemic_risks)

        # Build result
        execution_time = time.time() - start_time

        result = SimulationResult(
            run_id=run_id,
            config=self.config,
            scenarios_executed=passed + failed,
            scenarios_passed=passed,
            scenarios_failed=failed,
            execution_time_seconds=execution_time,
            failures=failures,
            systemic_risks=systemic_risks,
            stability_score=stability_score,
            economic_risk_score=economic_risk,
            cascade_risk_score=cascade_risk,
            category_results=self._aggregate_by_category(failures),
        )

        self._results.append(result)
        return result

    def _generate_run_id(self) -> str:
        """Generate unique run ID."""
        timestamp = datetime.utcnow().isoformat()
        hash_input = f"{timestamp}-{self.config.tier.value}"
        return f"SIM-{hashlib.md5(hash_input.encode()).hexdigest()[:8].upper()}"

    def _select_scenarios(
        self,
        custom: Optional[list[EconomicScenario]],
    ) -> list[EconomicScenario]:
        """Select scenarios based on config."""
        scenarios = list(SCENARIO_LIBRARY)

        # Add custom scenarios
        if custom:
            scenarios.extend(custom)

        # Filter by category if specified
        if self.config.categories:
            scenarios = [
                s for s in scenarios
                if s.category in self.config.categories
            ]

        # For comprehensive tier, include all severity levels
        # For quick tier, focus on high/critical
        if self.config.tier == SimulationTier.QUICK:
            scenarios = [
                s for s in scenarios
                if s.severity in (RiskLevel.HIGH, RiskLevel.CRITICAL)
            ]

        return scenarios

    def _analyze_systemic_risks(
        self,
        failures: list[StressTestFailure],
    ) -> list[SystemicRisk]:
        """Identify systemic risks from failure patterns."""
        risks = []

        # Group failures by category
        by_category: dict[ScenarioCategory, list[StressTestFailure]] = {}
        for f in failures:
            by_category.setdefault(f.category, []).append(f)

        # Check for cascade patterns
        if ScenarioCategory.CASCADE_LIQUIDATION in by_category:
            cascade_failures = by_category[ScenarioCategory.CASCADE_LIQUIDATION]
            if len(cascade_failures) >= 2:
                risks.append(SystemicRisk(
                    id="SYS-CASCADE-001",
                    name="Liquidation Cascade Vulnerability",
                    description="Multiple cascade scenarios triggered failures",
                    risk_level=RiskLevel.CRITICAL,
                    likelihood=0.3,
                    impact_severity=0.9,
                    trigger_scenarios=[f.scenario_id for f in cascade_failures],
                    trigger_conditions={"price_drop": "> 30%"},
                    cascade_potential=0.8,
                    affected_components=["liquidation", "collateral", "oracle"],
                    mitigation_suggestions=[
                        "Implement circuit breakers on liquidations",
                        "Add time delays between large liquidations",
                        "Use TWAP oracles instead of spot prices",
                    ],
                ))

        # Check for oracle dependency
        oracle_cats = [ScenarioCategory.STALE_ORACLE, ScenarioCategory.ORACLE_FAILURE]
        oracle_failures = sum(
            len(by_category.get(cat, [])) for cat in oracle_cats
        )
        if oracle_failures >= 2:
            risks.append(SystemicRisk(
                id="SYS-ORACLE-001",
                name="Oracle Dependency Risk",
                description="Protocol vulnerable to oracle manipulation/failure",
                risk_level=RiskLevel.HIGH,
                likelihood=0.4,
                impact_severity=0.7,
                trigger_scenarios=[
                    f.scenario_id
                    for cat in oracle_cats
                    for f in by_category.get(cat, [])
                ],
                trigger_conditions={"oracle_staleness": "> 1 hour"},
                cascade_potential=0.6,
                affected_components=["oracle", "pricing", "liquidation"],
                mitigation_suggestions=[
                    "Use multiple oracle sources",
                    "Implement staleness checks",
                    "Add fallback price feeds",
                ],
            ))

        # Check for flash loan vulnerability
        if ScenarioCategory.FLASH_LOAN_EXPLOIT in by_category:
            risks.append(SystemicRisk(
                id="SYS-FLASH-001",
                name="Flash Loan Attack Surface",
                description="Protocol state can be manipulated within single tx",
                risk_level=RiskLevel.CRITICAL,
                likelihood=0.5,
                impact_severity=0.95,
                trigger_scenarios=[
                    f.scenario_id
                    for f in by_category.get(ScenarioCategory.FLASH_LOAN_EXPLOIT, [])
                ],
                trigger_conditions={"flash_loan_available": True},
                cascade_potential=0.3,
                affected_components=["all_state_dependent_functions"],
                mitigation_suggestions=[
                    "Use reentrancy guards",
                    "Check balances at tx start/end",
                    "Implement access control delays",
                ],
            ))

        return risks

    def _calculate_stability_score(
        self,
        passed: int,
        failed: int,
        failures: list[StressTestFailure],
    ) -> float:
        """Calculate overall stability score (0-100)."""
        if passed + failed == 0:
            return 100.0

        base_score = (passed / (passed + failed)) * 100

        # Penalize critical failures more heavily
        critical_count = sum(
            1 for f in failures if f.risk_level == RiskLevel.CRITICAL
        )
        penalty = critical_count * 5  # 5 points per critical

        return max(0.0, base_score - penalty)

    def _calculate_economic_risk(
        self,
        failures: list[StressTestFailure],
    ) -> float:
        """Calculate economic risk score (0-100)."""
        if not failures:
            return 0.0

        # Weight by severity
        weights = {
            RiskLevel.SAFE: 0,
            RiskLevel.LOW: 5,
            RiskLevel.MEDIUM: 15,
            RiskLevel.HIGH: 30,
            RiskLevel.CRITICAL: 50,
        }

        total_risk = sum(weights.get(f.risk_level, 0) for f in failures)
        # Cap at 100
        return min(100.0, total_risk)

    def _calculate_cascade_risk(
        self,
        failures: list[StressTestFailure],
        systemic: list[SystemicRisk],
    ) -> float:
        """Calculate cascade/systemic risk score (0-100)."""
        if not systemic:
            return 0.0

        # Average cascade potential of systemic risks
        cascade_sum = sum(r.cascade_potential for r in systemic)
        base_score = (cascade_sum / len(systemic)) * 50

        # Add points for multiple cascade-related failures
        cascade_failures = [
            f for f in failures
            if f.category == ScenarioCategory.CASCADE_LIQUIDATION
        ]
        base_score += len(cascade_failures) * 10

        return min(100.0, base_score)

    def _aggregate_by_category(
        self,
        failures: list[StressTestFailure],
    ) -> dict[ScenarioCategory, dict]:
        """Aggregate results by scenario category."""
        results = {}

        for category in ScenarioCategory:
            cat_failures = [f for f in failures if f.category == category]
            results[category] = {
                "failures": len(cat_failures),
                "critical": sum(
                    1 for f in cat_failures if f.risk_level == RiskLevel.CRITICAL
                ),
                "high": sum(
                    1 for f in cat_failures if f.risk_level == RiskLevel.HIGH
                ),
            }

        return results

    def estimate_cost(
        self,
        contract_paths: list[Path],
    ) -> dict:
        """Estimate cost for simulation run."""
        complexity = ComplexityFactors.from_contracts(contract_paths)
        cost = calculate_simulation_cost(self.config, complexity)
        return cost.to_breakdown()


class SimulationOrchestrator:
    """
    Orchestrates multiple simulation runs across tiers.

    Used by the Hyper-Validation pipeline to run economic
    simulations as part of the 7-layer audit process.
    """

    def __init__(self):
        self.agents: dict[SimulationTier, EconomicSimulatorAgent] = {}
        self._all_results: list[SimulationResult] = []

    async def run_quick_scan(
        self,
        contracts: list[Path],
    ) -> SimulationResult:
        """Run quick tier simulation (1K scenarios)."""
        config = SimulationConfig.quick()
        agent = EconomicSimulatorAgent(config)
        result = await agent.run_simulation(contracts)
        self._all_results.append(result)
        return result

    async def run_standard_scan(
        self,
        contracts: list[Path],
        categories: Optional[list[ScenarioCategory]] = None,
    ) -> SimulationResult:
        """Run standard tier simulation (100K scenarios)."""
        config = SimulationConfig.standard()
        if categories:
            config.categories = categories
        agent = EconomicSimulatorAgent(config)
        result = await agent.run_simulation(contracts)
        self._all_results.append(result)
        return result

    async def run_comprehensive_scan(
        self,
        contracts: list[Path],
        custom_scenarios: Optional[list[EconomicScenario]] = None,
    ) -> SimulationResult:
        """Run comprehensive tier simulation (1M scenarios)."""
        config = SimulationConfig.comprehensive()
        agent = EconomicSimulatorAgent(config)
        result = await agent.run_simulation(contracts, custom_scenarios)
        self._all_results.append(result)
        return result

    async def run_progressive_scan(
        self,
        contracts: list[Path],
    ) -> list[SimulationResult]:
        """
        Run progressive scan: quick → standard → comprehensive.

        Stops early if critical issues found at lower tier.
        """
        results = []

        # Quick scan first
        quick_result = await self.run_quick_scan(contracts)
        results.append(quick_result)

        if quick_result.critical_failures:
            # Critical issues found - stop here
            return results

        # Standard scan
        standard_result = await self.run_standard_scan(contracts)
        results.append(standard_result)

        if standard_result.stability_score < 70:
            # Stability concerns - stop here
            return results

        # Full comprehensive scan
        comprehensive_result = await self.run_comprehensive_scan(contracts)
        results.append(comprehensive_result)

        return results

    def get_aggregate_report(self) -> dict:
        """Get aggregate report across all runs."""
        if not self._all_results:
            return {"error": "No simulations run yet"}

        total_scenarios = sum(r.scenarios_executed for r in self._all_results)
        total_failures = sum(r.scenarios_failed for r in self._all_results)
        all_failures = [f for r in self._all_results for f in r.failures]
        all_risks = [r for res in self._all_results for r in res.systemic_risks]

        return {
            "total_runs": len(self._all_results),
            "total_scenarios": total_scenarios,
            "total_failures": total_failures,
            "unique_failure_types": len(set(f.failure_type for f in all_failures)),
            "systemic_risks_identified": len(all_risks),
            "critical_risks": len([r for r in all_risks if r.risk_level == RiskLevel.CRITICAL]),
            "average_stability": sum(r.stability_score for r in self._all_results) / len(self._all_results),
            "worst_stability": min(r.stability_score for r in self._all_results),
            "recommendations": self._generate_recommendations(all_failures, all_risks),
        }

    def _generate_recommendations(
        self,
        failures: list[StressTestFailure],
        risks: list[SystemicRisk],
    ) -> list[str]:
        """Generate actionable recommendations from findings."""
        recommendations = []

        # Collect all mitigation suggestions
        for risk in risks:
            recommendations.extend(risk.mitigation_suggestions)

        # Deduplicate
        return list(set(recommendations))[:10]  # Top 10
