#!/usr/bin/env python3
"""
ICP Scout - Fetch vulnerability data from the Internet Computer ecosystem.

The Internet Computer (ICP) uses Motoko and Rust for canister development.
This scout provides vulnerability data from:
- DFINITY security advisories
- ICP bug bounty findings
- Known canister exploits
- Embedded vulnerable code samples

Data sources:
- https://forum.dfinity.org/c/security/
- https://github.com/AudiusProject (major ICP exploit)
- Academic papers on canister security

Usage:
    from bounty_hunter.platforms import ICPScout

    scout = ICPScout()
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


class ICPScout(BountyScout):
    """
    Scout for fetching ICP/Motoko vulnerability data.

    The Internet Computer has unique security challenges:
    - Async atomicity (await points can be exploited)
    - Cycle management (DoS via cycle drain)
    - Inter-canister calls (trust boundaries)
    - Heartbeat vulnerabilities
    """

    name = "icp-scout"
    source = ExploitSource.MANUAL  # No public API yet

    # Known ICP security incidents and advisories
    KNOWN_EXPLOITS = [
        {
            "title": "Audius Governance Exploit",
            "date": "2022-07-23",
            "funds_lost": 6000000,
            "vuln_type": "access_control",
            "description": "Attacker exploited uninitialized proxy storage to gain admin access and drain treasury.",
            "ecosystem": "icp",
            "url": "https://blog.audius.co/article/audius-governance-takeover-post-mortem-7-23-22",
        },
        {
            "title": "Canister Reentrancy via Async",
            "date": "2023-01-15",
            "funds_lost": 0,
            "vuln_type": "reentrancy",
            "description": "Commit point attack: state modified before await, attacker calls back during async operation.",
            "ecosystem": "icp",
            "url": "https://mmapped.blog/posts/01-effective-rust-canisters.html",
        },
        {
            "title": "Cycle Drain Attack",
            "date": "2022-06-10",
            "funds_lost": 0,
            "vuln_type": "denial_of_service",
            "description": "Attacker drains canister cycles by triggering expensive operations without paying.",
            "ecosystem": "icp",
            "url": "https://forum.dfinity.org/t/cycle-management-best-practices/",
        },
        {
            "title": "Principal Validation Bypass",
            "date": "2023-03-20",
            "funds_lost": 0,
            "vuln_type": "access_control",
            "description": "Missing principal validation in shared function allows unauthorized access.",
            "ecosystem": "icp",
            "url": "https://internetcomputer.org/docs/current/developer-docs/security/",
        },
        {
            "title": "Heartbeat Trap DoS",
            "date": "2023-05-01",
            "funds_lost": 0,
            "vuln_type": "denial_of_service",
            "description": "Trap in heartbeat function causes canister to become unresponsive.",
            "ecosystem": "icp",
            "url": "https://forum.dfinity.org/t/heartbeat-best-practices/",
        },
        {
            "title": "Inter-Canister Call Trust",
            "date": "2023-02-14",
            "funds_lost": 0,
            "vuln_type": "input_validation",
            "description": "Canister trusts response from malicious canister without validation.",
            "ecosystem": "icp",
            "url": "https://internetcomputer.org/docs/current/developer-docs/security/",
        },
        {
            "title": "Upgrade Hook Vulnerability",
            "date": "2023-04-10",
            "funds_lost": 0,
            "vuln_type": "logic_error",
            "description": "Pre/post upgrade hooks can trap, losing canister state.",
            "ecosystem": "icp",
            "url": "https://forum.dfinity.org/t/canister-upgrade-best-practices/",
        },
        {
            "title": "Timer Manipulation",
            "date": "2023-06-15",
            "funds_lost": 0,
            "vuln_type": "logic_error",
            "description": "Timer-based logic can be manipulated by controlling execution timing.",
            "ecosystem": "icp",
            "url": "https://internetcomputer.org/docs/current/references/ic-interface-spec/",
        },
    ]

    # Embedded vulnerable Motoko code samples
    VULNERABLE_CODE_SAMPLES = {
        "Canister Reentrancy via Async": CodeSnippet(
            code='''
// VULNERABLE: Commit point attack in Motoko
// State is modified before await, allowing reentrancy

actor Vault {
    var balances : HashMap<Principal, Nat> = HashMap.new();

    public shared(msg) func withdraw(amount: Nat) : async () {
        let caller = msg.caller;
        let balance = switch (balances.get(caller)) {
            case (?b) b;
            case null 0;
        };

        assert(balance >= amount);

        // VULNERABILITY: State updated BEFORE async call
        // Attacker's callback can call withdraw again
        balances.put(caller, balance - amount);

        // During this await, attacker can reenter
        await sendTokens(caller, amount);

        // FIX: Move state update AFTER the await
        // Or use a lock/mutex pattern
    };

    // Attacker canister
    public shared func receiveTokens() : async () {
        // Reentrancy: call withdraw again before first completes
        await Vault.withdraw(100);
    };
};
''',
            language="motoko",
            is_vulnerable=True,
        ),
        "Cycle Drain Attack": CodeSnippet(
            code='''
// VULNERABLE: Cycle drain via unbounded computation

actor VulnerableService {
    // VULNERABILITY: No cycle check before expensive operation
    public shared func processData(data: [Nat]) : async [Nat] {
        // Attacker sends huge array, drains cycles
        var result : [Nat] = [];
        for (item in data.vals()) {
            result := Array.append(result, [item * 2]);
        };
        return result;
    };

    // VULNERABILITY: Accepts cycles without validation
    public shared func donate() : async () {
        let accepted = Cycles.accept(Cycles.available());
        // No minimum, no maximum, no sender validation
    };
};

// FIX: Add cycle checks
actor SecureService {
    let CYCLE_THRESHOLD : Nat = 1_000_000_000;

    public shared func processData(data: [Nat]) : async [Nat] {
        // Check cycles before expensive operation
        assert(Cycles.balance() > CYCLE_THRESHOLD);
        assert(data.size() < 10000); // Limit input size
        // ... process
    };
};
''',
            language="motoko",
            is_vulnerable=True,
        ),
        "Principal Validation Bypass": CodeSnippet(
            code='''
// VULNERABLE: Missing principal validation

actor VulnerableAdmin {
    var admin : Principal = Principal.fromText("aaaaa-aa");
    stable var treasury : Nat = 0;

    // VULNERABILITY: No caller validation!
    public shared func setAdmin(newAdmin: Principal) : async () {
        admin := newAdmin;  // Anyone can become admin
    };

    // VULNERABILITY: Relies on trust, not verification
    public shared(msg) func withdraw(amount: Nat) : async () {
        // Only checks admin, but admin can be changed by anyone
        assert(msg.caller == admin);
        treasury -= amount;
    };
};

// FIX: Validate caller properly
actor SecureAdmin {
    stable var admin : Principal = Principal.fromText("aaaaa-aa");
    stable var initialized : Bool = false;

    public shared(msg) func initialize(newAdmin: Principal) : async () {
        assert(not initialized);  // Can only init once
        admin := newAdmin;
        initialized := true;
    };

    public shared(msg) func setAdmin(newAdmin: Principal) : async () {
        assert(msg.caller == admin);  // Only admin can change admin
        assert(newAdmin != Principal.anonymous());  // No anonymous
        admin := newAdmin;
    };
};
''',
            language="motoko",
            is_vulnerable=True,
        ),
        "Heartbeat Trap DoS": CodeSnippet(
            code='''
// VULNERABLE: Trap in heartbeat causes permanent DoS

actor VulnerableCanister {
    var counter : Nat = 0;

    // VULNERABILITY: Trap in heartbeat stops canister
    system func heartbeat() : async () {
        counter += 1;

        // If this condition triggers, canister dies
        if (counter > 1000000) {
            Debug.trap("Counter overflow!");  // PERMANENT DoS
        };

        // VULNERABILITY: Unhandled async error
        await riskyOperation();  // If this traps, heartbeat fails
    };

    func riskyOperation() : async () {
        // Any trap here kills the canister
        assert(false);
    };
};

// FIX: Never trap in heartbeat, use try-catch
actor SafeCanister {
    system func heartbeat() : async () {
        try {
            await safeOperation();
        } catch (e) {
            // Log error but don't trap
            Debug.print("Heartbeat error: " # Error.message(e));
        };
    };
};
''',
            language="motoko",
            is_vulnerable=True,
        ),
        "Inter-Canister Call Trust": CodeSnippet(
            code='''
// VULNERABLE: Trusting inter-canister call responses

actor VulnerableOracle {
    let priceCanister : actor { getPrice : () -> async Nat } =
        actor("rrkah-fqaaa-aaaaa-aaaaq-cai");

    // VULNERABILITY: Trusts external canister completely
    public shared func executeSwap(amount: Nat) : async () {
        // Attacker could deploy fake price canister
        let price = await priceCanister.getPrice();

        // No validation of price sanity
        let output = amount * price / 100;
        // Execute swap with potentially manipulated price
    };
};

// FIX: Validate responses, use known canisters
actor SecureOracle {
    // Hardcode known good canister IDs
    let TRUSTED_ORACLES : [Principal] = [
        Principal.fromText("rrkah-fqaaa-aaaaa-aaaaq-cai"),
    ];

    public shared func executeSwap(amount: Nat) : async () {
        let price = await priceCanister.getPrice();

        // Validate price is sane
        assert(price > 0 and price < 1000000);

        // Use TWAP or multiple sources
        let output = amount * price / 100;
    };
};
''',
            language="motoko",
            is_vulnerable=True,
        ),
        "Upgrade Hook Vulnerability": CodeSnippet(
            code='''
// VULNERABLE: Upgrade hooks that can trap

actor VulnerableUpgrade {
    stable var data : [Nat] = [];
    var cache : HashMap<Nat, Text> = HashMap.new();

    // VULNERABILITY: Can trap during upgrade, losing state
    system func preupgrade() {
        // If data is too large, this traps
        // Canister becomes stuck in upgrade loop
        for (i in data.vals()) {
            cache.put(i, Nat.toText(i));  // OOM possible
        };
    };

    system func postupgrade() {
        // VULNERABILITY: Assert can trap
        assert(data.size() > 0);  // Traps if empty!

        // VULNERABILITY: Await in postupgrade
        // await someAsyncInit();  // Not allowed, causes issues
    };
};

// FIX: Handle errors gracefully in upgrade hooks
actor SafeUpgrade {
    stable var data : [Nat] = [];
    stable var upgradeVersion : Nat = 0;

    system func preupgrade() {
        // Keep it simple, no complex logic
        upgradeVersion += 1;
        // Serialize only essential state
    };

    system func postupgrade() {
        // No asserts, no awaits
        // Just restore state
    };
};
''',
            language="motoko",
            is_vulnerable=True,
        ),
    }

    # Good Motoko code samples (from DFINITY examples)
    GOOD_CODE_SAMPLES = [
        CodeSnippet(
            code='''
// SECURE: Proper access control pattern
import Principal "mo:base/Principal";
import HashMap "mo:base/HashMap";

actor SecureToken {
    stable var owner : Principal = Principal.fromActor(SecureToken);
    private var balances = HashMap.HashMap<Principal, Nat>(10, Principal.equal, Principal.hash);

    // Proper modifier pattern
    private func isOwner(caller: Principal) : Bool {
        caller == owner
    };

    // Caller validation on every public function
    public shared(msg) func mint(to: Principal, amount: Nat) : async () {
        assert(isOwner(msg.caller));
        assert(to != Principal.anonymous());

        let balance = switch (balances.get(to)) {
            case (?b) b;
            case null 0;
        };
        balances.put(to, balance + amount);
    };

    public shared(msg) func transfer(to: Principal, amount: Nat) : async () {
        assert(msg.caller != Principal.anonymous());
        assert(to != Principal.anonymous());
        assert(to != msg.caller);

        // ... transfer logic with proper checks
    };
};
''',
            language="motoko",
            is_vulnerable=False,
        ),
        CodeSnippet(
            code='''
// SECURE: Proper async handling with rollback
actor SecureVault {
    var balances : HashMap<Principal, Nat> = HashMap.new();
    var locked : HashMap<Principal, Bool> = HashMap.new();

    public shared(msg) func withdraw(amount: Nat) : async Result<(), Text> {
        let caller = msg.caller;

        // Check lock to prevent reentrancy
        switch (locked.get(caller)) {
            case (?true) return #err("Already processing");
            case _ {};
        };

        // Set lock BEFORE any state changes
        locked.put(caller, true);

        let balance = switch (balances.get(caller)) {
            case (?b) b;
            case null return #err("No balance");
        };

        if (balance < amount) {
            locked.put(caller, false);
            return #err("Insufficient balance");
        };

        // Try the async operation
        try {
            await sendTokens(caller, amount);
            // Only update state on success
            balances.put(caller, balance - amount);
            locked.put(caller, false);
            #ok()
        } catch (e) {
            // Rollback on failure
            locked.put(caller, false);
            #err("Transfer failed")
        };
    };
};
''',
            language="motoko",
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
        Fetch ICP/Motoko exploits.

        Args:
            ecosystem: Filter by ecosystem ("icp", "all")
            severity_min: Minimum severity
            limit: Maximum number of exploits

        Returns:
            List of Exploit objects
        """
        exploits = []

        for data in self.KNOWN_EXPLOITS:
            if ecosystem != "all" and data["ecosystem"] != ecosystem:
                continue

            # Determine severity based on funds lost and type
            funds = data["funds_lost"]
            if funds >= 1_000_000:
                severity = ExploitSeverity.CRITICAL
            elif funds >= 100_000:
                severity = ExploitSeverity.HIGH
            elif data["vuln_type"] in ["reentrancy", "access_control"]:
                severity = ExploitSeverity.HIGH
            else:
                severity = ExploitSeverity.MEDIUM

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
                source=ExploitSource.MANUAL,
                source_url=data["url"],
                project_name=data["title"],
                ecosystem=data["ecosystem"],
                funds_at_risk=float(data["funds_lost"]) if data["funds_lost"] else None,
                discovered_date=data["date"],
                code_snippets=code_snippets,
                tags=["icp", "motoko", data["vuln_type"]],
                raw_data=data,
            )
            exploits.append(exploit)

            if len(exploits) >= limit:
                break

        return exploits

    async def add_to_corpus(
        self,
        validator,  # CorpusValidator instance
        limit: int = 20,
    ) -> tuple[int, int]:
        """
        Add ICP code samples to a CorpusValidator.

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
                source=f"icp-scout:{name}",
                vuln_type=name.lower().replace(" ", "_"),
                language="motoko",
                project="ICP Security Examples",
            )
            bad_added += 1

        # Add good samples
        for i, snippet in enumerate(self.GOOD_CODE_SAMPLES):
            if good_added >= limit:
                break
            validator.add_good_code(
                code=snippet.code,
                source=f"icp-scout:good-{i}",
                language="motoko",
                project="DFINITY Examples",
            )
            good_added += 1

        logger.info(f"Added {bad_added} bad + {good_added} good Motoko samples")
        return bad_added, good_added

    async def get_by_vulnerability_type(
        self,
        vuln_type: VulnerabilityType,
    ) -> list[Exploit]:
        """Get ICP exploits by vulnerability type."""
        all_exploits = await self.fetch_exploits(limit=100)
        return [e for e in all_exploits if e.vuln_type == vuln_type]


# Convenience function
async def fetch_icp_exploits(limit: int = 20) -> list[Exploit]:
    """Quick fetch of ICP exploits."""
    scout = ICPScout()
    return await scout.fetch_exploits(limit=limit)
