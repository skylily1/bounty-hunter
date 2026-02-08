#!/usr/bin/env python3
"""
Solana Scout - Fetch vulnerability data from the Solana ecosystem.

Solana programs are written in Rust, often using the Anchor framework.
This scout provides vulnerability data from:
- Major Solana exploits (Wormhole, Mango, Cashio, etc.)
- Anchor framework vulnerabilities
- Solana security advisories

Data sources:
- https://rekt.news (Solana exploits)
- https://www.anchor-lang.com/docs/security
- Academic papers on Solana security

Usage:
    from bounty_hunter.platforms import SolanaScout

    scout = SolanaScout()
    exploits = await scout.fetch_exploits(limit=20)
"""

from __future__ import annotations

import asyncio
import logging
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


class SolanaScout(BountyScout):
    """
    Scout for fetching Solana/Anchor vulnerability data.

    Solana has unique security challenges:
    - Account validation (missing signer/owner checks)
    - PDA (Program Derived Address) collisions
    - CPI (Cross-Program Invocation) trust
    - Rent exemption handling
    - Arithmetic overflow (Rust doesn't check in release mode)
    """

    name = "solana-scout"
    source = ExploitSource.REKT  # Many from rekt.news

    # Known Solana security incidents
    KNOWN_EXPLOITS = [
        {
            "title": "Wormhole Bridge Exploit",
            "date": "2022-02-02",
            "funds_lost": 326000000,
            "vuln_type": "input_validation",
            "description": "Attacker exploited signature verification bug to mint 120k wETH without collateral. Missing validation of guardian set in VAA verification.",
            "ecosystem": "solana",
            "url": "https://rekt.news/wormhole-rekt/",
        },
        {
            "title": "Mango Markets Exploit",
            "date": "2022-10-11",
            "funds_lost": 114000000,
            "vuln_type": "oracle_manipulation",
            "description": "Attacker manipulated MNGO token price via low liquidity perpetual markets, then used inflated collateral to borrow and drain protocol.",
            "ecosystem": "solana",
            "url": "https://rekt.news/mango-markets-rekt/",
        },
        {
            "title": "Cashio Dollar Exploit",
            "date": "2022-03-23",
            "funds_lost": 52000000,
            "vuln_type": "access_control",
            "description": "Missing collateral validation allowed attacker to mint unlimited CASH tokens by providing fake collateral accounts.",
            "ecosystem": "solana",
            "url": "https://rekt.news/cashio-rekt/",
        },
        {
            "title": "Crema Finance Exploit",
            "date": "2022-07-03",
            "funds_lost": 8800000,
            "vuln_type": "flash_loan",
            "description": "Flash loan attack exploiting price calculation in concentrated liquidity pools.",
            "ecosystem": "solana",
            "url": "https://rekt.news/crema-finance-rekt/",
        },
        {
            "title": "Nirvana Finance Exploit",
            "date": "2022-07-28",
            "funds_lost": 3500000,
            "vuln_type": "flash_loan",
            "description": "Flash loan attack manipulating ANA token price to drain treasury.",
            "ecosystem": "solana",
            "url": "https://rekt.news/nirvana-rekt/",
        },
        {
            "title": "Slope Wallet Compromise",
            "date": "2022-08-03",
            "funds_lost": 4100000,
            "vuln_type": "information_disclosure",
            "description": "Wallet app sent seed phrases to centralized server in plaintext, enabling mass theft.",
            "ecosystem": "solana",
            "url": "https://rekt.news/slope-rekt/",
        },
        {
            "title": "Jet Protocol Missing Signer Check",
            "date": "2022-04-15",
            "funds_lost": 0,
            "vuln_type": "access_control",
            "description": "Missing signer validation on margin account operations, discovered in audit.",
            "ecosystem": "solana",
            "url": "https://medium.com/jet-protocol/jet-protocol-security-audit-results",
        },
        {
            "title": "Solend Oracle Manipulation",
            "date": "2022-11-02",
            "funds_lost": 1260000,
            "vuln_type": "oracle_manipulation",
            "description": "Oracle manipulation on low-liquidity tokens enabled profitable borrows.",
            "ecosystem": "solana",
            "url": "https://rekt.news/solend-rekt/",
        },
        {
            "title": "Saber Arbitrary CPI",
            "date": "2022-05-20",
            "funds_lost": 0,
            "vuln_type": "access_control",
            "description": "Arbitrary Cross-Program Invocation allowed attacker to call privileged functions.",
            "ecosystem": "solana",
            "url": "https://blog.neodyme.io/posts/solana-security-workshop/",
        },
        {
            "title": "PDA Seed Collision",
            "date": "2023-02-10",
            "funds_lost": 0,
            "vuln_type": "logic_error",
            "description": "Generic PDA seeds allowed attacker to derive same address as legitimate user.",
            "ecosystem": "solana",
            "url": "https://blog.neodyme.io/posts/solana-security-workshop/",
        },
    ]

    # Embedded vulnerable Rust/Anchor code samples
    VULNERABLE_CODE_SAMPLES = {
        "Wormhole Bridge Exploit": CodeSnippet(
            code='''
// VULNERABLE: Missing signature/guardian validation (Wormhole pattern)

use anchor_lang::prelude::*;

#[program]
pub mod vulnerable_bridge {
    use super::*;

    // VULNERABILITY: No validation that guardian_set is legitimate
    pub fn verify_signatures(
        ctx: Context<VerifySignatures>,
        guardian_set_index: u32,
        signatures: Vec<Signature>,
    ) -> Result<()> {
        // MISSING: Verify guardian_set account is the correct one
        // MISSING: Verify signatures are from valid guardians
        // MISSING: Check quorum is met

        let guardian_set = &ctx.accounts.guardian_set;

        // Attacker passed a fake guardian_set account they control
        // with their own keys, allowing them to sign anything

        Ok(())
    }
}

#[derive(Accounts)]
pub struct VerifySignatures<'info> {
    // VULNERABILITY: No owner/PDA check on guardian_set
    /// CHECK: Unchecked account - DANGEROUS
    pub guardian_set: AccountInfo<'info>,
    pub payer: Signer<'info>,
}
''',
            language="rust",
            is_vulnerable=True,
        ),
        "Cashio Dollar Exploit": CodeSnippet(
            code='''
// VULNERABLE: Missing collateral validation (Cashio pattern)

use anchor_lang::prelude::*;

#[program]
pub mod vulnerable_stablecoin {
    use super::*;

    // VULNERABILITY: Doesn't validate collateral is real/sufficient
    pub fn mint_stable(
        ctx: Context<MintStable>,
        amount: u64,
    ) -> Result<()> {
        let collateral = &ctx.accounts.collateral;

        // MISSING: Verify collateral.owner is this program
        // MISSING: Verify collateral.mint is whitelisted
        // MISSING: Verify collateral has sufficient balance
        // MISSING: Verify collateral account is not attacker-controlled

        // Attacker provides fake collateral account with fabricated balance
        let collateral_value = collateral.amount; // Reads attacker's fake data!

        // Mint based on fake collateral
        let stable_to_mint = collateral_value * 100; // 100x leverage!

        // ... mint tokens

        Ok(())
    }
}

#[derive(Accounts)]
pub struct MintStable<'info> {
    #[account(mut)]
    pub stable_mint: Account<'info, Mint>,

    // VULNERABILITY: No validation on collateral account
    /// CHECK: This should validate owner, mint, and amount
    pub collateral: AccountInfo<'info>,

    pub minter: Signer<'info>,
    pub token_program: Program<'info, Token>,
}
''',
            language="rust",
            is_vulnerable=True,
        ),
        "Jet Protocol Missing Signer Check": CodeSnippet(
            code='''
// VULNERABLE: Missing signer validation (common Anchor mistake)

use anchor_lang::prelude::*;

#[program]
pub mod vulnerable_lending {
    use super::*;

    // VULNERABILITY: Anyone can close any margin account!
    pub fn close_margin_account(ctx: Context<CloseMargin>) -> Result<()> {
        // MISSING: Verify caller is the margin account owner
        // let margin = &ctx.accounts.margin_account;
        // require!(margin.owner == ctx.accounts.authority.key(), Unauthorized);

        // Attacker can close anyone's margin account
        // and receive their collateral

        Ok(())
    }
}

#[derive(Accounts)]
pub struct CloseMargin<'info> {
    #[account(mut, close = receiver)]
    pub margin_account: Account<'info, MarginAccount>,

    // VULNERABILITY: authority is not validated as owner of margin_account
    pub authority: Signer<'info>,

    /// CHECK: Receiver of lamports
    #[account(mut)]
    pub receiver: AccountInfo<'info>,
}

// FIX: Add constraint
#[derive(Accounts)]
pub struct CloseMarginSecure<'info> {
    #[account(
        mut,
        close = receiver,
        has_one = owner @ ErrorCode::Unauthorized,  // REQUIRED!
    )]
    pub margin_account: Account<'info, MarginAccount>,

    pub owner: Signer<'info>,

    #[account(mut)]
    pub receiver: AccountInfo<'info>,
}
''',
            language="rust",
            is_vulnerable=True,
        ),
        "Saber Arbitrary CPI": CodeSnippet(
            code='''
// VULNERABLE: Arbitrary Cross-Program Invocation

use anchor_lang::prelude::*;
use anchor_lang::solana_program::program::invoke;

#[program]
pub mod vulnerable_cpi {
    use super::*;

    // VULNERABILITY: Allows CPI to any program with any instruction
    pub fn execute_arbitrary(
        ctx: Context<ExecuteArbitrary>,
        program_id: Pubkey,
        instruction_data: Vec<u8>,
    ) -> Result<()> {
        // MISSING: Validate program_id is whitelisted
        // MISSING: Validate instruction is safe

        let accounts = vec![
            AccountMeta::new(ctx.accounts.target.key(), false),
        ];

        // Attacker can call ANY program with ANY instruction
        let ix = Instruction {
            program_id,
            accounts,
            data: instruction_data,
        };

        invoke(&ix, &[ctx.accounts.target.to_account_info()])?;

        Ok(())
    }
}

// VULNERABLE: Token account without owner check
#[derive(Accounts)]
pub struct ExecuteArbitrary<'info> {
    /// CHECK: No validation!
    pub target: AccountInfo<'info>,
    pub authority: Signer<'info>,
}
''',
            language="rust",
            is_vulnerable=True,
        ),
        "PDA Seed Collision": CodeSnippet(
            code='''
// VULNERABLE: PDA seed collision

use anchor_lang::prelude::*;

#[program]
pub mod vulnerable_pda {
    use super::*;

    // VULNERABILITY: Predictable/colliding PDA seeds
    pub fn create_user_account(
        ctx: Context<CreateUser>,
        user_id: u64,  // VULNERABLE: Numeric ID can collide
    ) -> Result<()> {
        // Attacker can predict/brute-force user_id values
        // to take over other users' accounts

        let user = &mut ctx.accounts.user_account;
        user.owner = ctx.accounts.payer.key();
        user.balance = 0;

        Ok(())
    }
}

#[derive(Accounts)]
pub struct CreateUser<'info> {
    #[account(
        init,
        payer = payer,
        space = 8 + 32 + 8,
        // VULNERABILITY: Only uses user_id, not user's pubkey
        seeds = [b"user", &user_id.to_le_bytes()],
        bump,
    )]
    pub user_account: Account<'info, UserAccount>,

    #[account(mut)]
    pub payer: Signer<'info>,
    pub system_program: Program<'info, System>,
}

// FIX: Include user's pubkey in seeds
#[derive(Accounts)]
pub struct CreateUserSecure<'info> {
    #[account(
        init,
        payer = payer,
        space = 8 + 32 + 8,
        // SECURE: Includes user's pubkey - unique per user
        seeds = [b"user", payer.key().as_ref()],
        bump,
    )]
    pub user_account: Account<'info, UserAccount>,

    #[account(mut)]
    pub payer: Signer<'info>,
    pub system_program: Program<'info, System>,
}
''',
            language="rust",
            is_vulnerable=True,
        ),
        "Mango Markets Exploit": CodeSnippet(
            code='''
// VULNERABLE: Oracle manipulation via low liquidity (Mango pattern)

use anchor_lang::prelude::*;

#[program]
pub mod vulnerable_perp {
    use super::*;

    // VULNERABILITY: Uses spot price without time-weighted protection
    pub fn calculate_position_value(
        ctx: Context<CalcValue>,
    ) -> Result<u64> {
        let oracle = &ctx.accounts.price_oracle;

        // VULNERABILITY: Single-block spot price is manipulable!
        // Attacker can:
        // 1. Flash loan large amount
        // 2. Manipulate spot price
        // 3. Calculate inflated position value
        // 4. Borrow against inflated collateral
        // 5. Repay flash loan, profit

        let price = oracle.price;  // Current spot price
        let position = ctx.accounts.position.size;

        // No TWAP, no sanity check, no freshness check
        Ok(position * price)
    }

    // VULNERABILITY: No borrow limits relative to liquidity
    pub fn borrow(
        ctx: Context<Borrow>,
        amount: u64,
    ) -> Result<()> {
        let collateral_value = calculate_position_value(ctx)?;

        // MISSING: Check if amount is reasonable vs market liquidity
        // MISSING: Check if collateral price is manipulated
        // MISSING: Use TWAP instead of spot

        require!(amount <= collateral_value * 80 / 100, OverBorrow);

        Ok(())
    }
}
''',
            language="rust",
            is_vulnerable=True,
        ),
    }

    # Good Anchor code samples
    GOOD_CODE_SAMPLES = [
        CodeSnippet(
            code='''
// SECURE: Proper account validation in Anchor

use anchor_lang::prelude::*;

#[program]
pub mod secure_lending {
    use super::*;

    pub fn deposit(ctx: Context<Deposit>, amount: u64) -> Result<()> {
        // All validation is in the Accounts struct via constraints
        let user = &mut ctx.accounts.user_account;
        let vault = &mut ctx.accounts.vault;

        // Transfer tokens
        anchor_spl::token::transfer(
            CpiContext::new(
                ctx.accounts.token_program.to_account_info(),
                Transfer {
                    from: ctx.accounts.user_token.to_account_info(),
                    to: ctx.accounts.vault_token.to_account_info(),
                    authority: ctx.accounts.user.to_account_info(),
                },
            ),
            amount,
        )?;

        user.deposited += amount;
        vault.total_deposits += amount;

        Ok(())
    }
}

#[derive(Accounts)]
pub struct Deposit<'info> {
    #[account(
        mut,
        seeds = [b"user", user.key().as_ref()],
        bump = user_account.bump,
        has_one = user,  // Verify owner
    )]
    pub user_account: Account<'info, UserAccount>,

    #[account(
        mut,
        seeds = [b"vault"],
        bump = vault.bump,
    )]
    pub vault: Account<'info, Vault>,

    #[account(
        mut,
        constraint = user_token.owner == user.key(),
        constraint = user_token.mint == vault.mint,
    )]
    pub user_token: Account<'info, TokenAccount>,

    #[account(
        mut,
        constraint = vault_token.owner == vault.key(),
        constraint = vault_token.mint == vault.mint,
    )]
    pub vault_token: Account<'info, TokenAccount>,

    pub user: Signer<'info>,
    pub token_program: Program<'info, Token>,
}
''',
            language="rust",
            is_vulnerable=False,
        ),
        CodeSnippet(
            code='''
// SECURE: Proper oracle usage with TWAP and sanity checks

use anchor_lang::prelude::*;

pub const MAX_PRICE_DEVIATION: u64 = 10; // 10% max deviation
pub const MAX_PRICE_AGE: i64 = 60; // 60 seconds max

#[program]
pub mod secure_oracle {
    use super::*;

    pub fn get_validated_price(ctx: Context<GetPrice>) -> Result<u64> {
        let oracle = &ctx.accounts.oracle;
        let clock = Clock::get()?;

        // Check price freshness
        let age = clock.unix_timestamp - oracle.last_update;
        require!(age <= MAX_PRICE_AGE, ErrorCode::StalePrice);

        // Use TWAP, not spot price
        let twap_price = oracle.twap_price;

        // Sanity check: price shouldn't deviate too much from TWAP
        let spot_price = oracle.spot_price;
        let deviation = if spot_price > twap_price {
            (spot_price - twap_price) * 100 / twap_price
        } else {
            (twap_price - spot_price) * 100 / twap_price
        };

        require!(deviation <= MAX_PRICE_DEVIATION, ErrorCode::PriceDeviation);

        // Return TWAP as more manipulation-resistant
        Ok(twap_price)
    }
}

#[derive(Accounts)]
pub struct GetPrice<'info> {
    #[account(
        constraint = oracle.is_valid @ ErrorCode::InvalidOracle,
        constraint = oracle.source == OracleSource::Pyth @ ErrorCode::WrongSource,
    )]
    pub oracle: Account<'info, OracleAccount>,
}
''',
            language="rust",
            is_vulnerable=False,
        ),
    ]

    async def fetch_exploits(
        self,
        ecosystem: str = "all",
        severity_min: ExploitSeverity = ExploitSeverity.LOW,
        limit: int = 100,
    ) -> list[Exploit]:
        """
        Fetch Solana/Anchor exploits.

        Args:
            ecosystem: Filter by ecosystem ("solana", "all")
            severity_min: Minimum severity
            limit: Maximum number of exploits

        Returns:
            List of Exploit objects
        """
        exploits = []

        for data in self.KNOWN_EXPLOITS:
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
                funds_at_risk=float(data["funds_lost"]) if data["funds_lost"] else None,
                discovered_date=data["date"],
                code_snippets=code_snippets,
                impact=f"${data['funds_lost']:,} stolen" if data["funds_lost"] else "Audit finding",
                tags=["solana", "anchor", data["vuln_type"]],
                raw_data=data,
            )
            exploits.append(exploit)

            if len(exploits) >= limit:
                break

        # Sort by funds lost
        exploits.sort(key=lambda e: e.funds_at_risk or 0, reverse=True)

        return exploits

    async def add_to_corpus(
        self,
        validator,  # CorpusValidator instance
        limit: int = 20,
    ) -> tuple[int, int]:
        """
        Add Solana code samples to a CorpusValidator.

        Args:
            validator: CorpusValidator instance
            limit: Maximum samples per category

        Returns:
            Tuple of (bad_added, good_added)
        """
        bad_added = 0
        good_added = 0

        # Add vulnerable samples
        for name, snippet in self.VULNERABLE_CODE_SAMPLES.items():
            if bad_added >= limit:
                break
            validator.add_bad_code(
                code=snippet.code,
                source=f"solana-scout:{name}",
                vuln_type=name.lower().replace(" ", "_"),
                language="rust",
                project="Solana Security Examples",
            )
            bad_added += 1

        # Add good samples
        for i, snippet in enumerate(self.GOOD_CODE_SAMPLES):
            if good_added >= limit:
                break
            validator.add_good_code(
                code=snippet.code,
                source=f"solana-scout:good-{i}",
                language="rust",
                project="Anchor Best Practices",
            )
            good_added += 1

        logger.info(f"Added {bad_added} bad + {good_added} good Solana samples")
        return bad_added, good_added

    async def get_by_vulnerability_type(
        self,
        vuln_type: VulnerabilityType,
    ) -> list[Exploit]:
        """Get Solana exploits by vulnerability type."""
        all_exploits = await self.fetch_exploits(limit=100)
        return [e for e in all_exploits if e.vuln_type == vuln_type]


# Convenience function
async def fetch_solana_exploits(limit: int = 20) -> list[Exploit]:
    """Quick fetch of Solana exploits."""
    scout = SolanaScout()
    return await scout.fetch_exploits(limit=limit)
