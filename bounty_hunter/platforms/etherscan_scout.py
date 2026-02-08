#!/usr/bin/env python3
"""
Etherscan Scout - Fetch verified smart contracts as "good code" corpus.

Etherscan provides verified source code for deployed contracts. We fetch
contracts from top projects (by transaction count, TVL) as examples of
secure, production-tested code.

This "good code" corpus is used to calculate pattern precision:
- High precision = pattern rarely matches good code (few false positives)
- Low precision = pattern matches lots of good code (many false positives)

Data sources:
- Etherscan API for verified contracts
- DeFiLlama for TVL rankings
- Known trusted protocols (Uniswap, Aave, Compound, etc.)

Usage:
    from bounty_hunter.platforms import EtherscanScout

    scout = EtherscanScout(api_key="YOUR_KEY")
    contracts = await scout.fetch_verified_contracts(limit=50)
"""

from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass, field
from typing import Any, Optional

logger = logging.getLogger(__name__)

# Etherscan API endpoints (v2 required as of 2024)
ETHERSCAN_API_V2 = "https://api.etherscan.io/v2/api"
CHAIN_ID = "1"  # Ethereum mainnet

# Known trusted protocol contracts (manually curated)
# These are battle-tested, audited contracts from top DeFi protocols
TRUSTED_CONTRACTS = [
    # Uniswap V3
    {
        "name": "Uniswap V3 Router",
        "address": "0xE592427A0AEce92De3Edee1F18E0157C05861564",
        "protocol": "Uniswap",
        "tvl_millions": 5000,
    },
    {
        "name": "Uniswap V3 Factory",
        "address": "0x1F98431c8aD98523631AE4a59f267346ea31F984",
        "protocol": "Uniswap",
        "tvl_millions": 5000,
    },
    # Aave V3
    {
        "name": "Aave V3 Pool",
        "address": "0x87870Bca3F3fD6335C3F4ce8392D69350B4fA4E2",
        "protocol": "Aave",
        "tvl_millions": 10000,
    },
    {
        "name": "Aave V3 Oracle",
        "address": "0x54586bE62E3c3580375aE3723C145253060Ca0C2",
        "protocol": "Aave",
        "tvl_millions": 10000,
    },
    # Compound V3
    {
        "name": "Compound V3 cUSDC",
        "address": "0xc3d688B66703497DAA19211EEdff47f25384cdc3",
        "protocol": "Compound",
        "tvl_millions": 2000,
    },
    # MakerDAO
    {
        "name": "MakerDAO DAI",
        "address": "0x6B175474E89094C44Da98b954EescdeCB5BE3830F",
        "protocol": "MakerDAO",
        "tvl_millions": 5000,
    },
    # Lido
    {
        "name": "Lido stETH",
        "address": "0xae7ab96520DE3A18E5e111B5EaAb095312D7fE84",
        "protocol": "Lido",
        "tvl_millions": 15000,
    },
    # Curve
    {
        "name": "Curve 3Pool",
        "address": "0xbEbc44782C7dB0a1A60Cb6fe97d0b483032FF1C7",
        "protocol": "Curve",
        "tvl_millions": 1000,
    },
    # OpenZeppelin (reference implementations)
    {
        "name": "OpenZeppelin ERC20",
        "address": "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",  # USDC uses OZ
        "protocol": "Circle/OpenZeppelin",
        "tvl_millions": 25000,
    },
    # Chainlink
    {
        "name": "Chainlink ETH/USD Feed",
        "address": "0x5f4eC3Df9cbd43714FE2740f5E3616155c5b8419",
        "protocol": "Chainlink",
        "tvl_millions": 0,  # Oracle, not TVL
    },
]


@dataclass
class VerifiedContract:
    """A verified smart contract from Etherscan."""

    address: str
    name: str
    source_code: str
    compiler_version: str = ""
    optimization_used: bool = False
    license_type: str = ""
    protocol: str = ""
    tvl_millions: float = 0.0
    proxy_implementation: str = ""  # For proxy contracts
    is_proxy: bool = False
    metadata: dict[str, Any] = field(default_factory=dict)

    @property
    def code_length(self) -> int:
        return len(self.source_code)

    def to_dict(self) -> dict[str, Any]:
        return {
            "address": self.address,
            "name": self.name,
            "code_length": self.code_length,
            "compiler_version": self.compiler_version,
            "protocol": self.protocol,
            "tvl_millions": self.tvl_millions,
            "is_proxy": self.is_proxy,
        }


class EtherscanScout:
    """
    Scout for fetching verified contracts from Etherscan.

    These contracts serve as the "good code" corpus for pattern validation.
    High-TVL, audited contracts from top protocols are assumed to be secure.
    """

    name = "etherscan-scout"

    def __init__(
        self,
        api_key: Optional[str] = None,
        rate_limit_delay: float = 0.25,  # Etherscan free tier: 5 calls/sec
    ):
        """
        Initialize Etherscan scout.

        Args:
            api_key: Etherscan API key (optional, but recommended for higher limits)
            rate_limit_delay: Seconds between API calls
        """
        self.api_key = api_key or ""
        self.rate_limit_delay = rate_limit_delay

    async def fetch_verified_contracts(
        self,
        limit: int = 50,
        min_tvl_millions: float = 0,
    ) -> list[VerifiedContract]:
        """
        Fetch verified contracts from known trusted protocols.

        Args:
            limit: Maximum number of contracts to fetch
            min_tvl_millions: Minimum TVL to include (filters small protocols)

        Returns:
            List of VerifiedContract objects with source code
        """
        # If no API key, use embedded sample code
        if not self.api_key:
            logger.info("No Etherscan API key - using embedded sample contracts")
            return self._get_sample_contracts(limit)

        contracts = []

        # Filter by TVL
        candidates = [
            c for c in TRUSTED_CONTRACTS
            if c["tvl_millions"] >= min_tvl_millions
        ][:limit]

        for contract_info in candidates:
            try:
                contract = await self.fetch_contract_source(
                    address=contract_info["address"],
                    name=contract_info["name"],
                    protocol=contract_info.get("protocol", ""),
                    tvl_millions=contract_info.get("tvl_millions", 0),
                )
                if contract and contract.source_code:
                    contracts.append(contract)
                    logger.info(f"Fetched {contract.name}: {contract.code_length} chars")

                await asyncio.sleep(self.rate_limit_delay)

            except Exception as e:
                logger.warning(f"Failed to fetch {contract_info['name']}: {e}")

        return contracts

    def _get_sample_contracts(self, limit: int = 10) -> list[VerifiedContract]:
        """
        Return embedded sample contracts for testing without API key.

        These are representative snippets from well-known secure contracts.
        """
        samples = [
            VerifiedContract(
                address="0x0000000000000000000000000000000000000001",
                name="OpenZeppelin ERC20 (Sample)",
                protocol="OpenZeppelin",
                tvl_millions=1000,
                source_code=SAMPLE_OZ_ERC20,
            ),
            VerifiedContract(
                address="0x0000000000000000000000000000000000000002",
                name="OpenZeppelin ReentrancyGuard (Sample)",
                protocol="OpenZeppelin",
                tvl_millions=1000,
                source_code=SAMPLE_OZ_REENTRANCY_GUARD,
            ),
            VerifiedContract(
                address="0x0000000000000000000000000000000000000003",
                name="OpenZeppelin Ownable (Sample)",
                protocol="OpenZeppelin",
                tvl_millions=1000,
                source_code=SAMPLE_OZ_OWNABLE,
            ),
            VerifiedContract(
                address="0x0000000000000000000000000000000000000004",
                name="Uniswap V2 Pair (Sample)",
                protocol="Uniswap",
                tvl_millions=5000,
                source_code=SAMPLE_UNISWAP_PAIR,
            ),
        ]
        return samples[:limit]

    async def fetch_contract_source(
        self,
        address: str,
        name: str = "",
        protocol: str = "",
        tvl_millions: float = 0,
    ) -> Optional[VerifiedContract]:
        """
        Fetch source code for a single contract.

        Args:
            address: Contract address (0x...)
            name: Human-readable name
            protocol: Protocol name (Uniswap, Aave, etc.)
            tvl_millions: Total value locked

        Returns:
            VerifiedContract or None if not verified
        """
        # Check if API key is available
        if not self.api_key:
            logger.debug(f"No API key - skipping {address}")
            return None

        try:
            import aiohttp

            # Etherscan v2 API format
            params = {
                "chainid": CHAIN_ID,
                "module": "contract",
                "action": "getsourcecode",
                "address": address,
                "apikey": self.api_key,
            }

            async with aiohttp.ClientSession() as session:
                async with session.get(ETHERSCAN_API_V2, params=params) as resp:
                    if resp.status != 200:
                        logger.warning(f"Etherscan API returned {resp.status}")
                        return None

                    data = await resp.json()

            if data.get("status") != "1" or not data.get("result"):
                logger.debug(f"Contract {address} not verified or not found")
                return None

            result = data["result"][0]
            source_code = result.get("SourceCode", "")

            # Handle contracts with multiple files (JSON format)
            if source_code.startswith("{{"):
                source_code = self._parse_multi_file_source(source_code)
            elif source_code.startswith("{"):
                # Single file in JSON wrapper
                try:
                    import json
                    parsed = json.loads(source_code)
                    if "sources" in parsed:
                        source_code = self._extract_sources(parsed["sources"])
                except json.JSONDecodeError:
                    pass

            # Check if it's a proxy
            implementation = result.get("Implementation", "")
            is_proxy = bool(implementation)

            return VerifiedContract(
                address=address,
                name=name or result.get("ContractName", "Unknown"),
                source_code=source_code,
                compiler_version=result.get("CompilerVersion", ""),
                optimization_used=result.get("OptimizationUsed", "0") == "1",
                license_type=result.get("LicenseType", ""),
                protocol=protocol,
                tvl_millions=tvl_millions,
                proxy_implementation=implementation,
                is_proxy=is_proxy,
                metadata={
                    "runs": result.get("Runs", 0),
                    "evm_version": result.get("EVMVersion", ""),
                },
            )

        except ImportError:
            logger.error("aiohttp not installed")
            return None
        except Exception as e:
            logger.warning(f"Error fetching {address}: {e}")
            return None

    def _parse_multi_file_source(self, source: str) -> str:
        """Parse multi-file source code format."""
        import json

        # Remove double braces wrapper
        if source.startswith("{{"):
            source = source[1:-1]

        try:
            data = json.loads(source)
            sources = data.get("sources", {})
            return self._extract_sources(sources)
        except json.JSONDecodeError:
            return source

    def _extract_sources(self, sources: dict) -> str:
        """Extract and concatenate all source files."""
        all_code = []
        for filename, content in sources.items():
            if isinstance(content, dict):
                code = content.get("content", "")
            else:
                code = str(content)

            if code:
                all_code.append(f"// File: {filename}\n{code}")

        return "\n\n".join(all_code)

    async def fetch_top_contracts_by_txcount(
        self,
        limit: int = 20,
    ) -> list[VerifiedContract]:
        """
        Fetch top contracts by transaction count.

        Note: Requires Etherscan Pro API for this endpoint.
        Falls back to trusted contracts list if not available.

        Args:
            limit: Maximum contracts to fetch

        Returns:
            List of VerifiedContract objects
        """
        # This would require Etherscan Pro API
        # For now, fall back to trusted contracts
        logger.info("Using trusted contracts list (Etherscan Pro required for tx ranking)")
        return await self.fetch_verified_contracts(limit=limit)

    async def add_to_corpus(
        self,
        validator,  # CorpusValidator instance
        limit: int = 20,
    ) -> int:
        """
        Fetch contracts and add to a CorpusValidator as good code.

        Args:
            validator: CorpusValidator instance
            limit: Maximum contracts to fetch

        Returns:
            Number of samples added
        """
        contracts = await self.fetch_verified_contracts(limit=limit)
        added = 0

        for contract in contracts:
            if contract.source_code and len(contract.source_code) > 100:
                validator.add_good_code(
                    code=contract.source_code,
                    source=f"etherscan:{contract.address}",
                    language="solidity",
                    project=contract.protocol or contract.name,
                )
                added += 1

        logger.info(f"Added {added} verified contracts to corpus as good code")
        return added


# =============================================================================
# Sample Contract Code (for testing without API key)
# =============================================================================

SAMPLE_OZ_ERC20 = '''
// SPDX-License-Identifier: MIT
// OpenZeppelin Contracts (last updated v4.9.0) (token/ERC20/ERC20.sol)
pragma solidity ^0.8.0;

import "./IERC20.sol";
import "./extensions/IERC20Metadata.sol";
import "../../utils/Context.sol";

contract ERC20 is Context, IERC20, IERC20Metadata {
    mapping(address => uint256) private _balances;
    mapping(address => mapping(address => uint256)) private _allowances;
    uint256 private _totalSupply;
    string private _name;
    string private _symbol;

    constructor(string memory name_, string memory symbol_) {
        _name = name_;
        _symbol = symbol_;
    }

    function name() public view virtual override returns (string memory) {
        return _name;
    }

    function symbol() public view virtual override returns (string memory) {
        return _symbol;
    }

    function decimals() public view virtual override returns (uint8) {
        return 18;
    }

    function totalSupply() public view virtual override returns (uint256) {
        return _totalSupply;
    }

    function balanceOf(address account) public view virtual override returns (uint256) {
        return _balances[account];
    }

    function transfer(address to, uint256 amount) public virtual override returns (bool) {
        address owner = _msgSender();
        _transfer(owner, to, amount);
        return true;
    }

    function allowance(address owner, address spender) public view virtual override returns (uint256) {
        return _allowances[owner][spender];
    }

    function approve(address spender, uint256 amount) public virtual override returns (bool) {
        address owner = _msgSender();
        _approve(owner, spender, amount);
        return true;
    }

    function transferFrom(address from, address to, uint256 amount) public virtual override returns (bool) {
        address spender = _msgSender();
        _spendAllowance(from, spender, amount);
        _transfer(from, to, amount);
        return true;
    }

    function _transfer(address from, address to, uint256 amount) internal virtual {
        require(from != address(0), "ERC20: transfer from the zero address");
        require(to != address(0), "ERC20: transfer to the zero address");

        uint256 fromBalance = _balances[from];
        require(fromBalance >= amount, "ERC20: transfer amount exceeds balance");
        unchecked {
            _balances[from] = fromBalance - amount;
            _balances[to] += amount;
        }

        emit Transfer(from, to, amount);
    }

    function _approve(address owner, address spender, uint256 amount) internal virtual {
        require(owner != address(0), "ERC20: approve from the zero address");
        require(spender != address(0), "ERC20: approve to the zero address");
        _allowances[owner][spender] = amount;
        emit Approval(owner, spender, amount);
    }

    function _spendAllowance(address owner, address spender, uint256 amount) internal virtual {
        uint256 currentAllowance = allowance(owner, spender);
        if (currentAllowance != type(uint256).max) {
            require(currentAllowance >= amount, "ERC20: insufficient allowance");
            unchecked {
                _approve(owner, spender, currentAllowance - amount);
            }
        }
    }
}
'''

SAMPLE_OZ_REENTRANCY_GUARD = '''
// SPDX-License-Identifier: MIT
// OpenZeppelin Contracts (last updated v4.9.0) (security/ReentrancyGuard.sol)
pragma solidity ^0.8.0;

abstract contract ReentrancyGuard {
    uint256 private constant _NOT_ENTERED = 1;
    uint256 private constant _ENTERED = 2;
    uint256 private _status;

    constructor() {
        _status = _NOT_ENTERED;
    }

    modifier nonReentrant() {
        _nonReentrantBefore();
        _;
        _nonReentrantAfter();
    }

    function _nonReentrantBefore() private {
        require(_status != _ENTERED, "ReentrancyGuard: reentrant call");
        _status = _ENTERED;
    }

    function _nonReentrantAfter() private {
        _status = _NOT_ENTERED;
    }

    function _reentrancyGuardEntered() internal view returns (bool) {
        return _status == _ENTERED;
    }
}

// Example of correct usage
contract SecureVault is ReentrancyGuard {
    mapping(address => uint256) public balances;

    function deposit() external payable {
        balances[msg.sender] += msg.value;
    }

    // Correct: nonReentrant modifier prevents reentrancy
    function withdraw(uint256 amount) external nonReentrant {
        require(balances[msg.sender] >= amount, "Insufficient balance");

        // Effects before interactions
        balances[msg.sender] -= amount;

        // Interaction
        (bool success, ) = msg.sender.call{value: amount}("");
        require(success, "Transfer failed");
    }
}
'''

SAMPLE_OZ_OWNABLE = '''
// SPDX-License-Identifier: MIT
// OpenZeppelin Contracts (last updated v4.9.0) (access/Ownable.sol)
pragma solidity ^0.8.0;

import "../utils/Context.sol";

abstract contract Ownable is Context {
    address private _owner;

    event OwnershipTransferred(address indexed previousOwner, address indexed newOwner);

    constructor() {
        _transferOwnership(_msgSender());
    }

    modifier onlyOwner() {
        _checkOwner();
        _;
    }

    function owner() public view virtual returns (address) {
        return _owner;
    }

    function _checkOwner() internal view virtual {
        require(owner() == _msgSender(), "Ownable: caller is not the owner");
    }

    function renounceOwnership() public virtual onlyOwner {
        _transferOwnership(address(0));
    }

    function transferOwnership(address newOwner) public virtual onlyOwner {
        require(newOwner != address(0), "Ownable: new owner is the zero address");
        _transferOwnership(newOwner);
    }

    function _transferOwnership(address newOwner) internal virtual {
        address oldOwner = _owner;
        _owner = newOwner;
        emit OwnershipTransferred(oldOwner, newOwner);
    }
}
'''

SAMPLE_UNISWAP_PAIR = '''
// SPDX-License-Identifier: GPL-3.0
pragma solidity =0.6.12;

import './interfaces/IUniswapV2Pair.sol';
import './UniswapV2ERC20.sol';
import './libraries/Math.sol';
import './libraries/UQ112x112.sol';

contract UniswapV2Pair is IUniswapV2Pair, UniswapV2ERC20 {
    using SafeMath for uint;
    using UQ112x112 for uint224;

    uint public constant MINIMUM_LIQUIDITY = 10**3;
    bytes4 private constant SELECTOR = bytes4(keccak256(bytes('transfer(address,uint256)')));

    address public factory;
    address public token0;
    address public token1;

    uint112 private reserve0;
    uint112 private reserve1;
    uint32 private blockTimestampLast;

    uint private unlocked = 1;
    modifier lock() {
        require(unlocked == 1, 'UniswapV2: LOCKED');
        unlocked = 0;
        _;
        unlocked = 1;
    }

    function getReserves() public view returns (uint112 _reserve0, uint112 _reserve1, uint32 _blockTimestampLast) {
        _reserve0 = reserve0;
        _reserve1 = reserve1;
        _blockTimestampLast = blockTimestampLast;
    }

    function _safeTransfer(address token, address to, uint value) private {
        (bool success, bytes memory data) = token.call(abi.encodeWithSelector(SELECTOR, to, value));
        require(success && (data.length == 0 || abi.decode(data, (bool))), 'UniswapV2: TRANSFER_FAILED');
    }

    // Swap with reentrancy protection via lock modifier
    function swap(uint amount0Out, uint amount1Out, address to, bytes calldata data) external lock {
        require(amount0Out > 0 || amount1Out > 0, 'UniswapV2: INSUFFICIENT_OUTPUT_AMOUNT');
        (uint112 _reserve0, uint112 _reserve1,) = getReserves();
        require(amount0Out < _reserve0 && amount1Out < _reserve1, 'UniswapV2: INSUFFICIENT_LIQUIDITY');

        uint balance0;
        uint balance1;
        {
            address _token0 = token0;
            address _token1 = token1;
            require(to != _token0 && to != _token1, 'UniswapV2: INVALID_TO');
            if (amount0Out > 0) _safeTransfer(_token0, to, amount0Out);
            if (amount1Out > 0) _safeTransfer(_token1, to, amount1Out);
            balance0 = IERC20(_token0).balanceOf(address(this));
            balance1 = IERC20(_token1).balanceOf(address(this));
        }

        uint amount0In = balance0 > _reserve0 - amount0Out ? balance0 - (_reserve0 - amount0Out) : 0;
        uint amount1In = balance1 > _reserve1 - amount1Out ? balance1 - (_reserve1 - amount1Out) : 0;
        require(amount0In > 0 || amount1In > 0, 'UniswapV2: INSUFFICIENT_INPUT_AMOUNT');

        { // scope for balance adjusted, avoids stack too deep errors
            uint balance0Adjusted = balance0.mul(1000).sub(amount0In.mul(3));
            uint balance1Adjusted = balance1.mul(1000).sub(amount1In.mul(3));
            require(balance0Adjusted.mul(balance1Adjusted) >= uint(_reserve0).mul(_reserve1).mul(1000**2), 'UniswapV2: K');
        }

        _update(balance0, balance1, _reserve0, _reserve1);
        emit Swap(msg.sender, amount0In, amount1In, amount0Out, amount1Out, to);
    }
}
'''


# Convenience function
async def fetch_good_code_corpus(limit: int = 20) -> list[VerifiedContract]:
    """
    Quick fetch of verified contracts for good code corpus.

    Args:
        limit: Maximum contracts

    Returns:
        List of VerifiedContract objects
    """
    scout = EtherscanScout()
    return await scout.fetch_verified_contracts(limit=limit)
