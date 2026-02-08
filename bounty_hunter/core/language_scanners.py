#!/usr/bin/env python3
"""
Multi-Language Security Scanners

Extends the Sentinel Factory's auditing capabilities to include:
- Rust: unsafe blocks, FFI boundaries, async deadlocks
- Solidity/EVM: reentrancy, access control, oracle manipulation
- Motoko: async atomicity, state mutations, overflow

These scanners enable "Best-in-Class" bug bounty hunting across
the highest-paying targets in 2026.
"""

import json
import re
import subprocess
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from pathlib import Path
from typing import Optional, Any


class Language(Enum):
    """Supported languages for security scanning."""
    PYTHON = "python"
    RUST = "rust"
    SOLIDITY = "solidity"
    MOTOKO = "motoko"
    JAVASCRIPT = "javascript"
    TYPESCRIPT = "typescript"


class VulnCategory(Enum):
    """Vulnerability categories across languages."""
    # Universal
    INJECTION = "injection"
    ACCESS_CONTROL = "access_control"
    LOGIC_ERROR = "logic_error"
    DOS = "denial_of_service"
    INFO_DISCLOSURE = "information_disclosure"

    # Rust-specific
    MEMORY_SAFETY = "memory_safety"
    UNSAFE_USAGE = "unsafe_usage"
    FFI_BOUNDARY = "ffi_boundary"
    ASYNC_DEADLOCK = "async_deadlock"

    # EVM/Solidity-specific
    REENTRANCY = "reentrancy"
    ORACLE_MANIPULATION = "oracle_manipulation"
    FLASH_LOAN = "flash_loan"
    MEV_VULNERABILITY = "mev_vulnerability"
    UNCHECKED_RETURN = "unchecked_return"
    INTEGER_OVERFLOW = "integer_overflow"

    # Motoko/ICP-specific
    ASYNC_ATOMICITY = "async_atomicity"
    CANISTER_TRAP = "canister_trap"
    CYCLE_DRAIN = "cycle_drain"


@dataclass
class LanguagePattern:
    """A vulnerability pattern for a specific language."""
    language: Language
    pattern: str
    regex: bool  # If True, pattern is regex; if False, literal string
    category: VulnCategory
    severity: str  # CRITICAL, HIGH, MEDIUM, LOW
    description: str
    cwe_id: Optional[str] = None
    bounty_potential: str = "medium"  # low, medium, high, extreme
    false_positive_risk: str = "low"  # low, medium, high


@dataclass
class MultiLangFinding:
    """A finding from multi-language scanning."""
    language: Language
    file_path: str
    line_number: int
    pattern: LanguagePattern
    code_snippet: str
    context: str  # Surrounding context
    severity: str
    bounty_estimate: str
    requires_manual_review: bool = True

    def to_dict(self) -> dict:
        return {
            "language": self.language.value,
            "file_path": self.file_path,
            "line_number": self.line_number,
            "category": self.pattern.category.value,
            "severity": self.severity,
            "description": self.pattern.description,
            "bounty_estimate": self.bounty_estimate,
            "cwe_id": self.pattern.cwe_id,
            "code_snippet": self.code_snippet[:200],
        }


class RustScanner:
    """
    Rust Security Scanner

    Focuses on the "Big Three" Rust vulnerabilities for 2026:
    1. Unsafe Escapes - Bypassing memory safety
    2. Async Deadlocks - DoS via tokio/async-std
    3. FFI Leaks - Boundaries with C/Python (PyO3)
    """

    PATTERNS = [
        # Unsafe blocks
        LanguagePattern(
            language=Language.RUST,
            pattern=r"unsafe\s*\{",
            regex=True,
            category=VulnCategory.UNSAFE_USAGE,
            severity="HIGH",
            description="Unsafe block bypasses Rust's memory safety guarantees",
            cwe_id="CWE-119",
            bounty_potential="high",
            false_positive_risk="medium",
        ),
        LanguagePattern(
            language=Language.RUST,
            pattern=r"unsafe\s+impl",
            regex=True,
            category=VulnCategory.UNSAFE_USAGE,
            severity="HIGH",
            description="Unsafe impl may violate type safety invariants",
            cwe_id="CWE-119",
            bounty_potential="high",
            false_positive_risk="medium",
        ),
        # Raw pointers
        LanguagePattern(
            language=Language.RUST,
            pattern=r"\*mut\s+\w+",
            regex=True,
            category=VulnCategory.MEMORY_SAFETY,
            severity="MEDIUM",
            description="Mutable raw pointer - potential use-after-free or double-free",
            cwe_id="CWE-416",
            bounty_potential="high",
            false_positive_risk="medium",
        ),
        LanguagePattern(
            language=Language.RUST,
            pattern=r"\.as_ptr\(\)",
            regex=True,
            category=VulnCategory.MEMORY_SAFETY,
            severity="MEDIUM",
            description="Raw pointer conversion - verify lifetime safety",
            cwe_id="CWE-119",
            bounty_potential="medium",
            false_positive_risk="high",
        ),
        # FFI boundaries
        LanguagePattern(
            language=Language.RUST,
            pattern=r'extern\s+"C"',
            regex=True,
            category=VulnCategory.FFI_BOUNDARY,
            severity="HIGH",
            description="C FFI boundary - verify memory ownership and null handling",
            cwe_id="CWE-252",
            bounty_potential="high",
            false_positive_risk="medium",
        ),
        LanguagePattern(
            language=Language.RUST,
            pattern=r"#\[pyfunction\]",
            regex=True,
            category=VulnCategory.FFI_BOUNDARY,
            severity="MEDIUM",
            description="PyO3 Python binding - check GIL safety and exception handling",
            cwe_id="CWE-252",
            bounty_potential="high",
            false_positive_risk="medium",
        ),
        LanguagePattern(
            language=Language.RUST,
            pattern=r"#\[pyclass\]",
            regex=True,
            category=VulnCategory.FFI_BOUNDARY,
            severity="MEDIUM",
            description="PyO3 class export - verify thread safety and drop handling",
            cwe_id="CWE-362",
            bounty_potential="medium",
            false_positive_risk="medium",
        ),
        # Async issues
        LanguagePattern(
            language=Language.RUST,
            pattern=r"\.lock\(\)\.unwrap\(\)",
            regex=True,
            category=VulnCategory.ASYNC_DEADLOCK,
            severity="HIGH",
            description="Mutex lock with unwrap - potential deadlock or panic",
            cwe_id="CWE-833",
            bounty_potential="high",
            false_positive_risk="low",
        ),
        LanguagePattern(
            language=Language.RUST,
            pattern=r"tokio::spawn.*\.await",
            regex=True,
            category=VulnCategory.ASYNC_DEADLOCK,
            severity="MEDIUM",
            description="Spawned task awaited inline - verify no deadlock",
            cwe_id="CWE-833",
            bounty_potential="medium",
            false_positive_risk="high",
        ),
        # Panic paths
        LanguagePattern(
            language=Language.RUST,
            pattern=r"\.unwrap\(\)",
            regex=True,
            category=VulnCategory.DOS,
            severity="MEDIUM",
            description="Unwrap can panic on None/Err - DoS if user-controlled",
            cwe_id="CWE-754",
            bounty_potential="medium",
            false_positive_risk="high",
        ),
        LanguagePattern(
            language=Language.RUST,
            pattern=r"\.expect\(",
            regex=True,
            category=VulnCategory.DOS,
            severity="LOW",
            description="Expect can panic - check if input is user-controlled",
            cwe_id="CWE-754",
            bounty_potential="low",
            false_positive_risk="high",
        ),
        LanguagePattern(
            language=Language.RUST,
            pattern=r"panic!\(",
            regex=True,
            category=VulnCategory.DOS,
            severity="MEDIUM",
            description="Explicit panic - DoS if reachable with user input",
            cwe_id="CWE-754",
            bounty_potential="medium",
            false_positive_risk="medium",
        ),
        # Transmute (type coercion)
        LanguagePattern(
            language=Language.RUST,
            pattern=r"std::mem::transmute",
            regex=True,
            category=VulnCategory.MEMORY_SAFETY,
            severity="CRITICAL",
            description="Transmute bypasses type system - potential UB",
            cwe_id="CWE-704",
            bounty_potential="extreme",
            false_positive_risk="low",
        ),
    ]

    def __init__(self, project_root: Path):
        self.project_root = project_root

    def scan(self) -> list[MultiLangFinding]:
        """Scan Rust files for security patterns."""
        findings = []

        # Find all .rs files
        rust_files = list(self.project_root.rglob("*.rs"))

        for file_path in rust_files:
            try:
                content = file_path.read_text(errors="ignore")
                lines = content.split("\n")

                for pattern in self.PATTERNS:
                    if pattern.regex:
                        matches = list(re.finditer(pattern.pattern, content))
                    else:
                        matches = [
                            m for m in re.finditer(re.escape(pattern.pattern), content)
                        ]

                    for match in matches:
                        # Calculate line number
                        line_num = content[:match.start()].count("\n") + 1

                        # Get context (3 lines before and after)
                        start_line = max(0, line_num - 4)
                        end_line = min(len(lines), line_num + 3)
                        context = "\n".join(lines[start_line:end_line])

                        findings.append(MultiLangFinding(
                            language=Language.RUST,
                            file_path=str(file_path.relative_to(self.project_root)),
                            line_number=line_num,
                            pattern=pattern,
                            code_snippet=lines[line_num - 1] if line_num <= len(lines) else "",
                            context=context,
                            severity=pattern.severity,
                            bounty_estimate=pattern.bounty_potential,
                        ))

            except Exception as e:
                continue

        return findings


class SolidityScanner:
    """
    Solidity/EVM Security Scanner

    Focuses on high-value DeFi vulnerabilities:
    1. Reentrancy (still #1 in 2026)
    2. Oracle Manipulation
    3. Access Control
    4. Integer Overflow (pre-0.8.0)
    """

    PATTERNS = [
        # Reentrancy patterns
        LanguagePattern(
            language=Language.SOLIDITY,
            pattern=r"\.call\{value:",
            regex=True,
            category=VulnCategory.REENTRANCY,
            severity="CRITICAL",
            description="External call with value - classic reentrancy vector",
            cwe_id="CWE-841",
            bounty_potential="extreme",
            false_positive_risk="medium",
        ),
        LanguagePattern(
            language=Language.SOLIDITY,
            pattern=r"\.call\(",
            regex=True,
            category=VulnCategory.REENTRANCY,
            severity="HIGH",
            description="Low-level call - verify state changes before call",
            cwe_id="CWE-841",
            bounty_potential="high",
            false_positive_risk="medium",
        ),
        LanguagePattern(
            language=Language.SOLIDITY,
            pattern=r"\.delegatecall\(",
            regex=True,
            category=VulnCategory.INJECTION,
            severity="CRITICAL",
            description="Delegatecall can execute arbitrary code in contract context",
            cwe_id="CWE-94",
            bounty_potential="extreme",
            false_positive_risk="low",
        ),
        # State after external call
        LanguagePattern(
            language=Language.SOLIDITY,
            pattern=r"\.transfer\([^)]+\);\s*\w+\s*=",
            regex=True,
            category=VulnCategory.REENTRANCY,
            severity="CRITICAL",
            description="State change after transfer - reentrancy vulnerability",
            cwe_id="CWE-841",
            bounty_potential="extreme",
            false_positive_risk="low",
        ),
        # Access control
        LanguagePattern(
            language=Language.SOLIDITY,
            pattern=r"function\s+\w+\s*\([^)]*\)\s*(public|external)\s+(?!view|pure|onlyOwner|onlyRole)",
            regex=True,
            category=VulnCategory.ACCESS_CONTROL,
            severity="HIGH",
            description="Public/external function without access modifier",
            cwe_id="CWE-284",
            bounty_potential="high",
            false_positive_risk="high",
        ),
        LanguagePattern(
            language=Language.SOLIDITY,
            pattern=r"tx\.origin",
            regex=True,
            category=VulnCategory.ACCESS_CONTROL,
            severity="HIGH",
            description="tx.origin for authorization is vulnerable to phishing",
            cwe_id="CWE-284",
            bounty_potential="high",
            false_positive_risk="low",
        ),
        # Oracle patterns
        LanguagePattern(
            language=Language.SOLIDITY,
            pattern=r"getPrice|latestAnswer|getReserves",
            regex=True,
            category=VulnCategory.ORACLE_MANIPULATION,
            severity="HIGH",
            description="Price oracle call - verify manipulation resistance",
            cwe_id="CWE-20",
            bounty_potential="extreme",
            false_positive_risk="medium",
        ),
        LanguagePattern(
            language=Language.SOLIDITY,
            pattern=r"block\.timestamp",
            regex=True,
            category=VulnCategory.LOGIC_ERROR,
            severity="MEDIUM",
            description="Block timestamp can be manipulated by miners (±15s)",
            cwe_id="CWE-367",
            bounty_potential="medium",
            false_positive_risk="high",
        ),
        # Unchecked return values
        LanguagePattern(
            language=Language.SOLIDITY,
            pattern=r"\.transfer\(",
            regex=True,
            category=VulnCategory.UNCHECKED_RETURN,
            severity="MEDIUM",
            description="Transfer reverts on failure - may break contract logic",
            cwe_id="CWE-252",
            bounty_potential="medium",
            false_positive_risk="medium",
        ),
        LanguagePattern(
            language=Language.SOLIDITY,
            pattern=r"\.send\(",
            regex=True,
            category=VulnCategory.UNCHECKED_RETURN,
            severity="HIGH",
            description="Send returns false on failure - check return value",
            cwe_id="CWE-252",
            bounty_potential="high",
            false_positive_risk="low",
        ),
        # Flash loan patterns
        LanguagePattern(
            language=Language.SOLIDITY,
            pattern=r"flashLoan|flashBorrow",
            regex=True,
            category=VulnCategory.FLASH_LOAN,
            severity="HIGH",
            description="Flash loan interaction - verify atomicity and price checks",
            cwe_id="CWE-362",
            bounty_potential="extreme",
            false_positive_risk="medium",
        ),
        # Selfdestruct
        LanguagePattern(
            language=Language.SOLIDITY,
            pattern=r"selfdestruct\(",
            regex=True,
            category=VulnCategory.ACCESS_CONTROL,
            severity="CRITICAL",
            description="Selfdestruct can destroy contract and force-send ETH",
            cwe_id="CWE-284",
            bounty_potential="extreme",
            false_positive_risk="low",
        ),
        # Assembly
        LanguagePattern(
            language=Language.SOLIDITY,
            pattern=r"assembly\s*\{",
            regex=True,
            category=VulnCategory.MEMORY_SAFETY,
            severity="HIGH",
            description="Inline assembly bypasses Solidity safety checks",
            cwe_id="CWE-119",
            bounty_potential="high",
            false_positive_risk="medium",
        ),
    ]

    def __init__(self, project_root: Path):
        self.project_root = project_root

    def scan(self) -> list[MultiLangFinding]:
        """Scan Solidity files for security patterns."""
        findings = []

        # Find all .sol files
        sol_files = list(self.project_root.rglob("*.sol"))

        for file_path in sol_files:
            try:
                content = file_path.read_text(errors="ignore")
                lines = content.split("\n")

                for pattern in self.PATTERNS:
                    if pattern.regex:
                        matches = list(re.finditer(pattern.pattern, content))
                    else:
                        matches = [
                            m for m in re.finditer(re.escape(pattern.pattern), content)
                        ]

                    for match in matches:
                        line_num = content[:match.start()].count("\n") + 1
                        start_line = max(0, line_num - 4)
                        end_line = min(len(lines), line_num + 3)
                        context = "\n".join(lines[start_line:end_line])

                        findings.append(MultiLangFinding(
                            language=Language.SOLIDITY,
                            file_path=str(file_path.relative_to(self.project_root)),
                            line_number=line_num,
                            pattern=pattern,
                            code_snippet=lines[line_num - 1] if line_num <= len(lines) else "",
                            context=context,
                            severity=pattern.severity,
                            bounty_estimate=pattern.bounty_potential,
                        ))

            except Exception as e:
                continue

        return findings

    def run_slither(self, target_path: Path) -> dict:
        """
        Run Slither static analysis on Solidity code.

        Requires: pip install slither-analyzer

        SECURITY FIX (VULN-LANG-001): Added path validation to prevent
        command injection and path traversal attacks.
        """
        try:
            # VULN-LANG-001 fix: Validate and sanitize target_path
            target_path = Path(target_path)

            # 1. Resolve to absolute path
            resolved_path = target_path.resolve()

            # 2. Verify path exists
            if not resolved_path.exists():
                return {"error": f"Target path does not exist: {target_path}"}

            # 3. Verify path is within project_root (prevent path traversal)
            project_root_resolved = self.project_root.resolve()
            try:
                # Python 3.9+ has is_relative_to
                if not resolved_path.is_relative_to(project_root_resolved):
                    return {"error": "Target path is outside project boundary"}
            except AttributeError:
                # Fallback for Python < 3.9
                try:
                    resolved_path.relative_to(project_root_resolved)
                except ValueError:
                    return {"error": "Target path is outside project boundary"}

            # 4. Check if it's a symlink pointing outside project
            if resolved_path.is_symlink():
                link_target = resolved_path.resolve()
                try:
                    if not link_target.is_relative_to(project_root_resolved):
                        return {"error": "Symlink points outside project boundary"}
                except AttributeError:
                    try:
                        link_target.relative_to(project_root_resolved)
                    except ValueError:
                        return {"error": "Symlink points outside project boundary"}

            # 5. Validate path string has no suspicious characters
            path_str = str(resolved_path)
            suspicious_chars = ['\x00', '\n', '\r', '|', '&', ';', '$', '`', '(', ')']
            for char in suspicious_chars:
                if char in path_str:
                    return {"error": "Target path contains invalid characters"}

            # Run slither with validated path
            result = subprocess.run(
                ["slither", path_str, "--json", "-"],
                capture_output=True,
                text=True,
                timeout=60,  # Reduced from 300s for DoS protection
            )

            if result.stdout:
                return json.loads(result.stdout)
            return {"error": result.stderr}

        except FileNotFoundError:
            return {"error": "Slither not installed. Run: pip install slither-analyzer"}
        except subprocess.TimeoutExpired:
            return {"error": "Slither analysis timed out (60s limit)"}
        except Exception as e:
            # Don't leak full exception details
            return {"error": "Slither analysis failed"}


class MotokoScanner:
    """
    Motoko/Internet Computer Security Scanner

    Focuses on ICP-specific vulnerabilities:
    1. Async Atomicity - State corruption across await
    2. Cycle Drain - Resource exhaustion attacks
    3. Access Control - Principal validation
    """

    PATTERNS = [
        # Async atomicity
        LanguagePattern(
            language=Language.MOTOKO,
            pattern=r"await\s+\w+",
            regex=True,
            category=VulnCategory.ASYNC_ATOMICITY,
            severity="HIGH",
            description="Await point - verify state consistency across async boundary",
            cwe_id="CWE-362",
            bounty_potential="extreme",
            false_positive_risk="high",
        ),
        LanguagePattern(
            language=Language.MOTOKO,
            pattern=r"var\s+\w+.*=.*;\s*.*await",
            regex=True,
            category=VulnCategory.ASYNC_ATOMICITY,
            severity="CRITICAL",
            description="Mutable state before await - potential race condition",
            cwe_id="CWE-362",
            bounty_potential="extreme",
            false_positive_risk="medium",
        ),
        # Access control
        LanguagePattern(
            language=Language.MOTOKO,
            pattern=r"shared\s+func\s+\w+",
            regex=True,
            category=VulnCategory.ACCESS_CONTROL,
            severity="MEDIUM",
            description="Shared function - verify caller validation",
            cwe_id="CWE-284",
            bounty_potential="high",
            false_positive_risk="high",
        ),
        LanguagePattern(
            language=Language.MOTOKO,
            pattern=r"Principal\.isAnonymous",
            regex=True,
            category=VulnCategory.ACCESS_CONTROL,
            severity="LOW",
            description="Anonymous principal check (good practice)",
            cwe_id="CWE-284",
            bounty_potential="low",
            false_positive_risk="high",
        ),
        # Cycle management
        LanguagePattern(
            language=Language.MOTOKO,
            pattern=r"Cycles\.accept",
            regex=True,
            category=VulnCategory.CYCLE_DRAIN,
            severity="MEDIUM",
            description="Cycle acceptance - verify amount validation",
            cwe_id="CWE-400",
            bounty_potential="high",
            false_positive_risk="medium",
        ),
        LanguagePattern(
            language=Language.MOTOKO,
            pattern=r"Cycles\.add",
            regex=True,
            category=VulnCategory.CYCLE_DRAIN,
            severity="MEDIUM",
            description="Cycle transfer - verify recipient and amount",
            cwe_id="CWE-400",
            bounty_potential="high",
            false_positive_risk="medium",
        ),
        # Trap/assert
        LanguagePattern(
            language=Language.MOTOKO,
            pattern=r"assert\s*\(",
            regex=True,
            category=VulnCategory.CANISTER_TRAP,
            severity="MEDIUM",
            description="Assert can trap canister - DoS if user-controlled",
            cwe_id="CWE-754",
            bounty_potential="medium",
            false_positive_risk="high",
        ),
        LanguagePattern(
            language=Language.MOTOKO,
            pattern=r"Debug\.trap",
            regex=True,
            category=VulnCategory.CANISTER_TRAP,
            severity="HIGH",
            description="Explicit trap - verify not reachable with user input",
            cwe_id="CWE-754",
            bounty_potential="medium",
            false_positive_risk="low",
        ),
        # Overflow (pre-Motoko overflow checks)
        LanguagePattern(
            language=Language.MOTOKO,
            pattern=r"\+\s*\d+|[\w]+\s*\+\s*[\w]+",
            regex=True,
            category=VulnCategory.INTEGER_OVERFLOW,
            severity="LOW",
            description="Addition operation - Motoko has overflow checks but verify",
            cwe_id="CWE-190",
            bounty_potential="medium",
            false_positive_risk="high",
        ),
    ]

    def __init__(self, project_root: Path):
        self.project_root = project_root

    def scan(self) -> list[MultiLangFinding]:
        """Scan Motoko files for security patterns."""
        findings = []

        # Find all .mo files
        mo_files = list(self.project_root.rglob("*.mo"))

        for file_path in mo_files:
            try:
                content = file_path.read_text(errors="ignore")
                lines = content.split("\n")

                for pattern in self.PATTERNS:
                    if pattern.regex:
                        matches = list(re.finditer(pattern.pattern, content))
                    else:
                        matches = [
                            m for m in re.finditer(re.escape(pattern.pattern), content)
                        ]

                    for match in matches:
                        line_num = content[:match.start()].count("\n") + 1
                        start_line = max(0, line_num - 4)
                        end_line = min(len(lines), line_num + 3)
                        context = "\n".join(lines[start_line:end_line])

                        findings.append(MultiLangFinding(
                            language=Language.MOTOKO,
                            file_path=str(file_path.relative_to(self.project_root)),
                            line_number=line_num,
                            pattern=pattern,
                            code_snippet=lines[line_num - 1] if line_num <= len(lines) else "",
                            context=context,
                            severity=pattern.severity,
                            bounty_estimate=pattern.bounty_potential,
                        ))

            except Exception as e:
                continue

        return findings


class MultiLanguageAuditor:
    """
    Multi-Language Security Auditor

    Coordinates scanning across Python, Rust, Solidity, and Motoko
    to provide comprehensive security analysis for bounty hunting.
    """

    def __init__(self, project_root: Path):
        self.project_root = project_root
        self.rust_scanner = RustScanner(project_root)
        self.solidity_scanner = SolidityScanner(project_root)
        self.motoko_scanner = MotokoScanner(project_root)

    def detect_languages(self) -> dict[Language, int]:
        """Detect which languages are present in the project."""
        counts = {}

        counts[Language.PYTHON] = len(list(self.project_root.rglob("*.py")))
        counts[Language.RUST] = len(list(self.project_root.rglob("*.rs")))
        counts[Language.SOLIDITY] = len(list(self.project_root.rglob("*.sol")))
        counts[Language.MOTOKO] = len(list(self.project_root.rglob("*.mo")))
        counts[Language.JAVASCRIPT] = len(list(self.project_root.rglob("*.js")))
        counts[Language.TYPESCRIPT] = len(list(self.project_root.rglob("*.ts")))

        return {k: v for k, v in counts.items() if v > 0}

    def full_scan(self) -> dict[str, Any]:
        """
        Run full multi-language security scan.

        Returns:
            Comprehensive scan results with bounty potential estimates
        """
        languages = self.detect_languages()
        all_findings: list[MultiLangFinding] = []

        # Scan each detected language
        if Language.RUST in languages:
            all_findings.extend(self.rust_scanner.scan())

        if Language.SOLIDITY in languages:
            all_findings.extend(self.solidity_scanner.scan())

        if Language.MOTOKO in languages:
            all_findings.extend(self.motoko_scanner.scan())

        # Calculate bounty potential
        bounty_estimates = {
            "extreme": 0,
            "high": 0,
            "medium": 0,
            "low": 0,
        }

        for finding in all_findings:
            bounty_estimates[finding.bounty_estimate] += 1

        # Estimate total potential (rough 2026 ranges)
        total_potential = (
            bounty_estimates["extreme"] * 100000 +
            bounty_estimates["high"] * 25000 +
            bounty_estimates["medium"] * 5000 +
            bounty_estimates["low"] * 1000
        )

        return {
            "scan_date": datetime.now().isoformat(),
            "project_root": str(self.project_root),
            "languages_detected": {k.value: v for k, v in languages.items()},
            "total_findings": len(all_findings),
            "findings_by_language": {
                lang.value: len([f for f in all_findings if f.language == lang])
                for lang in Language
            },
            "findings_by_severity": {
                sev: len([f for f in all_findings if f.severity == sev])
                for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
            },
            "bounty_potential": bounty_estimates,
            "estimated_total_potential": f"${total_potential:,}",
            "findings": [f.to_dict() for f in all_findings],
        }

    def generate_report(self, results: dict) -> str:
        """Generate markdown report from scan results."""
        lines = [
            "# Multi-Language Security Audit Report",
            "",
            f"**Scan Date:** {results['scan_date']}",
            f"**Project:** `{results['project_root']}`",
            "",
            "## Language Detection",
            "",
            "| Language | Files |",
            "|----------|-------|",
        ]

        for lang, count in results["languages_detected"].items():
            lines.append(f"| {lang.title()} | {count} |")

        lines.extend([
            "",
            "## Findings Summary",
            "",
            "| Severity | Count |",
            "|----------|-------|",
        ])

        for sev, count in results["findings_by_severity"].items():
            emoji = {"CRITICAL": "🚨", "HIGH": "🔴", "MEDIUM": "🟡", "LOW": "🟢"}.get(sev, "")
            lines.append(f"| {emoji} {sev} | {count} |")

        lines.extend([
            "",
            "## Bounty Potential",
            "",
            f"**Estimated Total:** {results['estimated_total_potential']}",
            "",
            "| Tier | Findings |",
            "|------|----------|",
        ])

        for tier, count in results["bounty_potential"].items():
            lines.append(f"| {tier.title()} | {count} |")

        lines.extend([
            "",
            "## Detailed Findings",
            "",
        ])

        for finding in results["findings"][:20]:  # Limit to top 20
            lines.extend([
                f"### [{finding['severity']}] {finding['category']}",
                "",
                f"**File:** `{finding['file_path']}:{finding['line_number']}`",
                f"**Language:** {finding['language'].title()}",
                f"**Bounty Tier:** {finding['bounty_estimate'].title()}",
                "",
                f"> {finding['description']}",
                "",
                "```",
                finding['code_snippet'],
                "```",
                "",
                "---",
                "",
            ])

        return "\n".join(lines)


# CLI interface
def main():
    """Run multi-language audit from command line."""
    import sys

    project_root = Path.cwd()
    if len(sys.argv) > 1:
        project_root = Path(sys.argv[1])

    print("=" * 60)
    print("MULTI-LANGUAGE SECURITY AUDITOR")
    print("=" * 60)

    auditor = MultiLanguageAuditor(project_root)

    print("\n[*] Detecting languages...")
    languages = auditor.detect_languages()

    for lang, count in languages.items():
        print(f"    {lang.value}: {count} files")

    print("\n[*] Running full scan...")
    results = auditor.full_scan()

    print(f"\n[*] Total Findings: {results['total_findings']}")
    print(f"[*] Estimated Bounty Potential: {results['estimated_total_potential']}")

    # Save report
    report = auditor.generate_report(results)
    report_path = project_root / "MULTILANG_AUDIT.md"
    report_path.write_text(report)
    print(f"\n[*] Report saved to: {report_path}")


if __name__ == "__main__":
    main()
