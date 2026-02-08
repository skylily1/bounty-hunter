# Bounty Hunter

> AI-powered bug bounty hunting with continuous learning.

**Every hunt makes the system smarter.** Learn from wins, forget failures, adapt to new targets.

## Features

- **Brain System**: Semantic and procedural memory that learns from every hunt
- **Bayesian Precision**: Auto-tier patterns based on TP/FP rates
- **Attack Simulation**: Cyber twin for deep vulnerability analysis
- **Cross-Target Learning**: Patterns from Target A help with Target B
- **Payout Optimization**: Track earnings and prioritize high-value vulns

## Installation

```bash
pip install bounty-hunter
```

## Quick Start

```bash
# Discover bounty programs
bounty-hunter discover --min-reward 10000

# Hunt for vulnerabilities
bounty-hunter hunt <target>

# Deep analysis with attack simulation
bounty-hunter hunt <target> --deep

# Submit a finding
bounty-hunter submit <finding-id>

# View statistics
bounty-hunter stats
```

## Commands

| Command | Description |
|---------|-------------|
| `discover` | Find new bounty programs |
| `hunt` | Scan target for vulnerabilities |
| `watch` | Monitor for new programs |
| `submit` | Submit finding to platform |
| `stats` | View earnings and precision |
| `precision` | Show pattern precision stats |
| `brain` | Manage learning brain |
| `simulate` | Run attack simulation |
| `harden` | Generate hardening recommendations |
| `learn` | Record learning signals |

## Learning Architecture

```
HUNT TARGET
    ↓
ATTENTION: "Similar target paid $5K for reentrancy"
    ↓
SCAN WITH CONTEXT
    ↓
FEEDBACK: Pattern at 89% precision → auto-accept
    ↓
ADVISOR: "Submit this (historical payout: $3,200 avg)"
    ↓
SUBMIT → PAYOUT
    ↓
BRAIN RECORDS: BOUNTY_WON episode (IMMORTAL priority)
    ↓
CONSOLIDATION: Extract pattern "Reentrancy in DeFi → $4,500 avg"
    ↓
NEXT HUNT IS SMARTER
```

## Components

| System | Purpose |
|--------|---------|
| Brain | Semantic/procedural memory, attention, consolidation |
| Feedback | Bayesian TP/FP tracking, precision tiers |
| Memory | L1/L2/L3 cache, vector search, decay |
| Benchmark | History, tuning, comparison |
| Advisor | Diagnosis, recommendations |
| Simulation | Cyber twin, attack scenarios |

## License

MIT
