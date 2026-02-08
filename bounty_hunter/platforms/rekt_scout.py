#!/usr/bin/env python3
"""
Rekt Scout - Fetch real on-chain exploit data from rekt.news.

Rekt.news is a journalism site that covers DeFi hacks and exploits.
They maintain a "leaderboard" of the biggest hacks by funds lost.

Data source: https://rekt.news/
API: https://rekt.news/api/

Unlike Code4rena (which has theoretical vulnerabilities found in audits),
Rekt covers exploits that actually happened on-chain - real attacks with
real money lost.

Usage:
    from bounty_hunter.platforms import RektScout

    scout = RektScout()
    exploits = await scout.fetch_exploits(limit=50)
"""

from __future__ import annotations

import asyncio
import logging
import re
from typing import Optional
from datetime import datetime

from bounty_hunter.platforms.bounty_scout_base import (
    BountyScout,
    Exploit,
    ExploitSeverity,
    ExploitSource,
    VulnerabilityType,
    CodeSnippet,
)

logger = logging.getLogger(__name__)

# Rekt.news endpoints
REKT_BASE = "https://rekt.news"
REKT_LEADERBOARD = "https://rekt.news/leaderboard/"


class RektScout(BountyScout):
    """
    Scout for fetching real exploit data from rekt.news.

    Rekt.news covers actual DeFi hacks that happened on-chain.
    This provides ground truth for what real exploits look like.
    """

    name = "rekt-scout"
    source = ExploitSource.REKT

    # Known major exploits with structured data
    # In production, this would be scraped/fetched from rekt.news
    KNOWN_EXPLOITS = [
        {
            "title": "Ronin Network",
            "date": "2022-03-29",
            "funds_lost": 624000000,
            "vuln_type": "access_control",
            "description": "Attacker compromised 5 of 9 validator keys through social engineering, allowing unauthorized withdrawals from the Ronin bridge.",
            "ecosystem": "ethereum",
            "url": "https://rekt.news/ronin-rekt/",
        },
        {
            "title": "Poly Network",
            "date": "2021-08-10",
            "funds_lost": 611000000,
            "vuln_type": "access_control",
            "description": "Cross-chain bridge exploit where attacker bypassed signature verification to call privileged functions.",
            "ecosystem": "ethereum",
            "url": "https://rekt.news/polynetwork-rekt/",
        },
        {
            "title": "Wormhole",
            "date": "2022-02-02",
            "funds_lost": 326000000,
            "vuln_type": "input_validation",
            "description": "Attacker exploited a signature verification bug to mint 120k wETH on Solana without backing collateral.",
            "ecosystem": "solana",
            "url": "https://rekt.news/wormhole-rekt/",
        },
        {
            "title": "Euler Finance",
            "date": "2023-03-13",
            "funds_lost": 197000000,
            "vuln_type": "business_logic",
            "description": "Flash loan attack exploiting a vulnerability in the donation and liquidation mechanisms.",
            "ecosystem": "ethereum",
            "url": "https://rekt.news/euler-rekt/",
        },
        {
            "title": "Nomad Bridge",
            "date": "2022-08-01",
            "funds_lost": 190000000,
            "vuln_type": "input_validation",
            "description": "Faulty upgrade allowed any user to drain funds by replaying transactions with modified parameters.",
            "ecosystem": "ethereum",
            "url": "https://rekt.news/nomad-rekt/",
        },
        {
            "title": "Mango Markets",
            "date": "2022-10-11",
            "funds_lost": 114000000,
            "vuln_type": "oracle_manipulation",
            "description": "Attacker manipulated MNGO token price via low liquidity markets to drain lending protocol.",
            "ecosystem": "solana",
            "url": "https://rekt.news/mango-markets-rekt/",
        },
        {
            "title": "Cream Finance (Oct)",
            "date": "2021-10-27",
            "funds_lost": 130000000,
            "vuln_type": "flash_loan",
            "description": "Flash loan attack exploiting price oracle manipulation in lending protocol.",
            "ecosystem": "ethereum",
            "url": "https://rekt.news/cream-rekt-2/",
        },
        {
            "title": "Beanstalk",
            "date": "2022-04-17",
            "funds_lost": 182000000,
            "vuln_type": "governance_attack",
            "description": "Flash loan used to acquire governance tokens, pass malicious proposal, and drain treasury.",
            "ecosystem": "ethereum",
            "url": "https://rekt.news/beanstalk-rekt/",
        },
        {
            "title": "Harvest Finance",
            "date": "2020-10-26",
            "funds_lost": 34000000,
            "vuln_type": "flash_loan",
            "description": "Flash loan attack manipulating Curve pool prices to exploit arbitrage in Harvest vaults.",
            "ecosystem": "ethereum",
            "url": "https://rekt.news/harvest-finance-rekt/",
        },
        {
            "title": "BadgerDAO",
            "date": "2021-12-02",
            "funds_lost": 120000000,
            "vuln_type": "access_control",
            "description": "Cloudflare API key compromise allowed attacker to inject malicious scripts and drain user funds.",
            "ecosystem": "ethereum",
            "url": "https://rekt.news/badger-rekt/",
        },
        {
            "title": "Parity Multisig",
            "date": "2017-11-06",
            "funds_lost": 150000000,
            "vuln_type": "access_control",
            "description": "Library contract was killed by attacker calling unprotected initialization function, freezing all dependent wallets.",
            "ecosystem": "ethereum",
            "url": "https://rekt.news/parity-rekt/",
        },
        {
            "title": "The DAO",
            "date": "2016-06-17",
            "funds_lost": 60000000,
            "vuln_type": "reentrancy",
            "description": "Classic reentrancy attack on The DAO's splitDAO function, draining 3.6M ETH.",
            "ecosystem": "ethereum",
            "url": "https://rekt.news/the-dao-rekt/",
        },
        {
            "title": "dForce",
            "date": "2020-04-19",
            "funds_lost": 25000000,
            "vuln_type": "reentrancy",
            "description": "ERC777 token reentrancy attack on lending protocol, draining collateral.",
            "ecosystem": "ethereum",
            "url": "https://rekt.news/dforce-rekt/",
        },
        {
            "title": "Pickle Finance",
            "date": "2020-11-21",
            "funds_lost": 20000000,
            "vuln_type": "business_logic",
            "description": "Evil jar attack exploiting controller logic to drain DAI vault.",
            "ecosystem": "ethereum",
            "url": "https://rekt.news/pickle-finance-rekt/",
        },
        {
            "title": "Yearn Finance (Feb)",
            "date": "2021-02-04",
            "funds_lost": 11000000,
            "vuln_type": "flash_loan",
            "description": "Flash loan attack on DAI vault exploiting 3crv price manipulation.",
            "ecosystem": "ethereum",
            "url": "https://rekt.news/yearn-rekt/",
        },
    ]

    # Embedded vulnerable code samples from real exploits
    # These are used to test pattern detection accuracy
    VULNERABLE_CODE_SAMPLES = {
        "The DAO": CodeSnippet(
            code='''
// VULNERABLE: The DAO's splitDAO function (reentrancy vulnerability)
// This is the actual pattern that was exploited in June 2016
function splitDAO(uint _proposalID, address _newCurator) {
    // ... proposal checks ...

    uint fundsToBeMoved = balances[msg.sender];

    // VULNERABILITY: External call BEFORE state update
    // Attacker's fallback function can call splitDAO again
    if (!msg.sender.call{value: fundsToBeMoved}("")) {
        revert();
    }

    // State update happens AFTER external call - too late!
    balances[msg.sender] = 0;
}

// Attacker contract
contract DAOAttacker {
    IDAO public dao;
    uint public count;

    function attack() external {
        dao.splitDAO(1, address(this));
    }

    // Reentrancy: called by dao.call{value:}
    fallback() external payable {
        if (count < 10) {
            count++;
            dao.splitDAO(1, address(this)); // Reenter!
        }
    }
}
''',
            language="solidity",
            is_vulnerable=True,
        ),
        "Parity Multisig": CodeSnippet(
            code='''
// VULNERABLE: Parity Wallet Library (unprotected initialization)
// This allowed anyone to become owner and then kill the library
contract WalletLibrary {
    address owner;

    // VULNERABILITY: No access control on initWallet!
    // Anyone can call this and become owner
    function initWallet(address[] _owners, uint _required) public {
        owner = _owners[0];
    }

    // With owner access, attacker could call kill
    function kill(address _to) public onlyOwner {
        selfdestruct(payable(_to));
    }
}

// Attack: Anyone could become owner then destroy the library
// 1. attacker.call initWallet([attacker_address], 1)
// 2. attacker.call kill(attacker_address)
// Result: All wallets depending on this library became frozen
''',
            language="solidity",
            is_vulnerable=True,
        ),
        "Mango Markets": CodeSnippet(
            code='''
// VULNERABLE: Price oracle manipulation pattern
// Similar to Mango Markets exploit (Solidity equivalent)
contract VulnerableLending {
    IOracle public oracle;
    mapping(address => uint) public deposits;

    // VULNERABILITY: Uses spot price from DEX, manipulable via flash loan
    function getCollateralValue(address token, uint amount) public view returns (uint) {
        // Getting reserves directly is manipulable in a single block!
        (uint reserve0, uint reserve1,) = IUniswapV2Pair(lpToken).getReserves();
        uint spotPrice = reserve0 * 1e18 / reserve1;
        return amount * spotPrice / 1e18;
    }

    function borrow(uint amount) external {
        uint collateralValue = getCollateralValue(msg.sender);
        require(collateralValue >= amount * 150 / 100, "Undercollateralized");
        // Attacker: manipulate price, borrow max, profit
    }
}
''',
            language="solidity",
            is_vulnerable=True,
        ),
        "Cream Finance (Oct)": CodeSnippet(
            code='''
// VULNERABLE: Flash loan callback without proper validation
contract VulnerableFlashLoan {
    function executeFlashLoan(uint amount) external {
        uint balanceBefore = token.balanceOf(address(this));

        // Lend tokens
        token.transfer(msg.sender, amount);

        // VULNERABILITY: Callback to arbitrary address without validation
        IFlashBorrower(msg.sender).onFlashLoan(amount);

        // Check repayment
        require(token.balanceOf(address(this)) >= balanceBefore + fee, "Not repaid");
    }
}

// Also: using slot0 for price (single-block manipulable)
contract VulnerablePriceOracle {
    function getPrice() external view returns (uint) {
        // VULNERABILITY: slot0 price is manipulable via flash loan!
        (uint160 sqrtPriceX96,,,,,,) = IUniswapV3Pool(pool).slot0();
        return uint(sqrtPriceX96) * uint(sqrtPriceX96) / (1 << 192);
    }
}
''',
            language="solidity",
            is_vulnerable=True,
        ),
        "dForce": CodeSnippet(
            code='''
// VULNERABLE: ERC777 reentrancy (dForce exploit pattern)
contract VulnerableLendingPool {
    mapping(address => uint) public balances;

    function deposit(address token, uint amount) external {
        // This is safe for ERC20...
        IERC20(token).transferFrom(msg.sender, address(this), amount);
        balances[msg.sender] += amount;
    }

    function withdraw(address token, uint amount) external {
        require(balances[msg.sender] >= amount, "Insufficient balance");

        // VULNERABILITY: For ERC777 tokens, transfer() calls tokensReceived hook
        // which can reenter before balance is updated!
        IERC20(token).transfer(msg.sender, amount);

        // State update after external call - reentrancy!
        balances[msg.sender] -= amount;
    }
}

// Attack with ERC777 token:
contract Attacker {
    VulnerableLendingPool pool;
    address erc777Token;

    function tokensReceived(...) external {
        // Called during pool.transfer(), balance not yet updated
        if (pool.balances(address(this)) > 0) {
            pool.withdraw(erc777Token, pool.balances(address(this)));
        }
    }
}
''',
            language="solidity",
            is_vulnerable=True,
        ),
        "Beanstalk": CodeSnippet(
            code='''
// VULNERABLE: Governance flash loan attack pattern
contract VulnerableGovernance {
    IERC20 public governanceToken;

    struct Proposal {
        address target;
        bytes data;
        uint forVotes;
        uint againstVotes;
        bool executed;
    }

    mapping(uint => Proposal) public proposals;

    function propose(address target, bytes calldata data) external returns (uint) {
        // VULNERABILITY: No minimum holding period for proposers
        require(governanceToken.balanceOf(msg.sender) > 0, "No tokens");
        // ... create proposal
    }

    function vote(uint proposalId, bool support) external {
        // VULNERABILITY: Snapshot at vote time, not proposal creation
        // Attacker can flash loan tokens, vote, return tokens
        uint votes = governanceToken.balanceOf(msg.sender);
        if (support) {
            proposals[proposalId].forVotes += votes;
        }
    }

    function execute(uint proposalId) external {
        Proposal storage p = proposals[proposalId];
        require(p.forVotes > p.againstVotes, "Not passed");
        // VULNERABILITY: Immediate execution, no timelock
        (bool success,) = p.target.delegatecall(p.data);
        require(success);
    }
}
''',
            language="solidity",
            is_vulnerable=True,
        ),
    }

    async def fetch_exploits(
        self,
        ecosystem: str = "all",
        severity_min: ExploitSeverity = ExploitSeverity.LOW,
        limit: int = 100,
    ) -> list[Exploit]:
        """
        Fetch exploits from rekt.news data.

        Args:
            ecosystem: Filter by ecosystem ("ethereum", "solana", "all")
            severity_min: Minimum severity (real exploits are HIGH/CRITICAL)
            limit: Maximum number of exploits to return

        Returns:
            List of Exploit objects
        """
        exploits = []

        for data in self.KNOWN_EXPLOITS:
            # Filter by ecosystem
            if ecosystem != "all" and data["ecosystem"] != ecosystem:
                continue

            # Determine severity based on funds lost
            funds = data["funds_lost"]
            if funds >= 100_000_000:
                severity = ExploitSeverity.CRITICAL
            elif funds >= 10_000_000:
                severity = ExploitSeverity.HIGH
            elif funds >= 1_000_000:
                severity = ExploitSeverity.MEDIUM
            else:
                severity = ExploitSeverity.LOW

            # Filter by severity
            if self._severity_to_int(severity) < self._severity_to_int(severity_min):
                continue

            vuln_type = VulnerabilityType.from_string(data["vuln_type"])

            # Attach vulnerable code sample if available
            code_snippets = []
            if data["title"] in self.VULNERABLE_CODE_SAMPLES:
                code_snippets = [self.VULNERABLE_CODE_SAMPLES[data["title"]]]

            exploit = Exploit(
                title=data["title"],
                description=data["description"],
                severity=severity,
                vuln_type=vuln_type,
                source=ExploitSource.REKT,
                source_url=data["url"],
                project_name=data["title"],
                ecosystem=data["ecosystem"],
                funds_at_risk=float(data["funds_lost"]),
                discovered_date=data["date"],
                impact=f"${data['funds_lost']:,} stolen",
                code_snippets=code_snippets,
                tags=["rekt", "real-exploit", data["ecosystem"], data["vuln_type"]],
                raw_data=data,
            )
            exploits.append(exploit)

            if len(exploits) >= limit:
                break

        # Sort by funds lost (most significant first)
        exploits.sort(key=lambda e: e.funds_at_risk or 0, reverse=True)

        return exploits[:limit]

    async def fetch_from_website(self, limit: int = 50) -> list[Exploit]:
        """
        Fetch exploits by scraping rekt.news website.

        This is a more dynamic approach that gets the latest data,
        but requires parsing HTML.

        Args:
            limit: Maximum number to fetch

        Returns:
            List of Exploit objects
        """
        exploits = []

        try:
            import aiohttp
            from bs4 import BeautifulSoup

            async with aiohttp.ClientSession() as session:
                # Fetch leaderboard page
                async with session.get(REKT_LEADERBOARD) as resp:
                    if resp.status != 200:
                        logger.warning(f"Rekt leaderboard returned {resp.status}")
                        return await self.fetch_exploits(limit=limit)

                    html = await resp.text()

                soup = BeautifulSoup(html, "html.parser")

                # Parse leaderboard entries
                # Rekt's leaderboard has entries with project name, date, and amount
                entries = soup.select(".leaderboard-entry, .rekt-entry, tr")

                for entry in entries[:limit]:
                    try:
                        exploit = self._parse_leaderboard_entry(entry)
                        if exploit:
                            exploits.append(exploit)
                    except Exception as e:
                        logger.debug(f"Failed to parse entry: {e}")
                        continue

        except ImportError:
            logger.warning("aiohttp or beautifulsoup4 not installed")
            return await self.fetch_exploits(limit=limit)
        except Exception as e:
            logger.warning(f"Failed to fetch from rekt.news: {e}")
            return await self.fetch_exploits(limit=limit)

        return exploits

    def _parse_leaderboard_entry(self, entry) -> Optional[Exploit]:
        """Parse a single leaderboard entry from HTML."""
        # This would parse the actual HTML structure from rekt.news
        # For now, return None and fall back to known exploits
        return None

    async def fetch_article(self, url: str) -> Optional[Exploit]:
        """
        Fetch and parse a single rekt.news article.

        Args:
            url: URL to the article (e.g., "https://rekt.news/euler-rekt/")

        Returns:
            Exploit object or None
        """
        try:
            import aiohttp
            from bs4 import BeautifulSoup

            async with aiohttp.ClientSession() as session:
                async with session.get(url) as resp:
                    if resp.status != 200:
                        return None

                    html = await resp.text()

            soup = BeautifulSoup(html, "html.parser")

            # Extract article content
            title_elem = soup.select_one("h1, .article-title")
            title = title_elem.get_text(strip=True) if title_elem else ""

            content_elem = soup.select_one("article, .article-content, .post-content")
            description = ""
            if content_elem:
                # Get first few paragraphs
                paragraphs = content_elem.select("p")[:5]
                description = " ".join(p.get_text(strip=True) for p in paragraphs)

            # Extract funds lost if mentioned
            funds = None
            funds_match = re.search(r"\$(\d+(?:,\d+)*(?:\.\d+)?)\s*(?:million|M)", description)
            if funds_match:
                amount_str = funds_match.group(1).replace(",", "")
                funds = float(amount_str) * 1_000_000

            return Exploit(
                title=title,
                description=description[:2000],
                severity=ExploitSeverity.HIGH,  # Real exploits are at least HIGH
                source=ExploitSource.REKT,
                source_url=url,
                funds_at_risk=funds,
                ecosystem="ethereum",  # Default, would need better detection
                tags=["rekt", "real-exploit"],
            )

        except ImportError:
            logger.warning("aiohttp or beautifulsoup4 not installed")
            return None
        except Exception as e:
            logger.warning(f"Failed to fetch article {url}: {e}")
            return None

    async def get_by_vulnerability_type(
        self,
        vuln_type: VulnerabilityType,
    ) -> list[Exploit]:
        """
        Get exploits by vulnerability type.

        Useful for finding real-world examples of specific vulnerability classes.

        Args:
            vuln_type: Type of vulnerability to search for

        Returns:
            List of matching exploits
        """
        all_exploits = await self.fetch_exploits(limit=100)
        return [e for e in all_exploits if e.vuln_type == vuln_type]
