"""
Bounty Scouts - Specialized scouts for fetching security exploit data.

These scouts fetch vulnerability data from public sources:
- Code4rena: Audit competition findings
- Rekt.news: Real on-chain exploits
- Immunefi: Bug bounty payouts (future)

The data is used to train and validate security patterns.

Usage:
    from bounty_hunter.platforms import UnifiedBountyScout, Exploit

    scout = UnifiedBountyScout()
    exploits = await scout.fetch_exploits(ecosystem="ethereum")
"""

from bounty_hunter.platforms.bounty_scout_base import (
    BountyScout,
    Exploit,
    ExploitSeverity,
    ExploitSource,
    VulnerabilityType,
    CodeSnippet,
)

try:
    from bounty_hunter.platforms.code4rena_scout import Code4renaScout
except ImportError:
    Code4renaScout = None

try:
    from bounty_hunter.platforms.rekt_scout import RektScout
except ImportError:
    RektScout = None

try:
    from bounty_hunter.platforms.unified_scout import UnifiedBountyScout
except ImportError:
    UnifiedBountyScout = None

try:
    from bounty_hunter.platforms.etherscan_scout import EtherscanScout, VerifiedContract
except ImportError:
    EtherscanScout = None
    VerifiedContract = None

try:
    from bounty_hunter.platforms.icp_scout import ICPScout
except ImportError:
    ICPScout = None

try:
    from bounty_hunter.platforms.solana_scout import SolanaScout
except ImportError:
    SolanaScout = None

__all__ = [
    # Base types
    "BountyScout",
    "Exploit",
    "ExploitSeverity",
    "ExploitSource",
    "VulnerabilityType",
    "CodeSnippet",
    # Scouts
    "Code4renaScout",
    "RektScout",
    "UnifiedBountyScout",
    "EtherscanScout",
    "VerifiedContract",
    "ICPScout",
    "SolanaScout",
]
