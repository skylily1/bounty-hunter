#!/usr/bin/env python3
"""
Bounty Scout Base - Abstract interface for exploit data sources.

This module defines the base class and data types for scouts that fetch
security vulnerability data from public sources like Code4rena, Rekt, and Immunefi.

The data is structured for pattern learning:
- Severity classification
- Vulnerable code snippets
- Root cause analysis
- Mitigation/fix information

Usage:
    from bounty_hunter.platforms.bounty_scout_base import BountyScout, Exploit

    class MyScout(BountyScout):
        async def fetch_exploits(self, ecosystem="all") -> list[Exploit]:
            ...
"""

from __future__ import annotations

import hashlib
import logging
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Optional

logger = logging.getLogger(__name__)


class ExploitSeverity(Enum):
    """Severity levels matching Code4rena and Immunefi conventions."""

    CRITICAL = "critical"  # Direct fund loss, protocol takeover
    HIGH = "high"          # Significant fund loss, major functionality broken
    MEDIUM = "medium"      # Limited fund loss, functionality impaired
    LOW = "low"            # Minor issues, best practices
    INFO = "info"          # Informational, gas optimizations

    @classmethod
    def from_string(cls, value: str) -> "ExploitSeverity":
        """Parse severity from various formats."""
        value = value.upper().strip()

        # Handle Code4rena format (H-01, M-05, etc.)
        if value.startswith("H") or "HIGH" in value:
            return cls.HIGH
        if value.startswith("M") or "MEDIUM" in value or "MED" in value:
            return cls.MEDIUM
        if value.startswith("L") or "LOW" in value:
            return cls.LOW
        if value.startswith("C") or "CRITICAL" in value or "CRIT" in value:
            return cls.CRITICAL
        if value.startswith("Q") or "QA" in value or "INFO" in value:
            return cls.INFO

        return cls.MEDIUM  # Default


class ExploitSource(Enum):
    """Sources of exploit data."""

    CODE4RENA = "code4rena"      # Audit competitions
    SHERLOCK = "sherlock"        # Audit contests
    IMMUNEFI = "immunefi"        # Bug bounties
    REKT = "rekt"                # On-chain exploits
    SLOWMIST = "slowmist"        # Hack database
    MANUAL = "manual"            # Manually curated


class VulnerabilityType(Enum):
    """Common vulnerability categories."""

    # Access Control
    ACCESS_CONTROL = "access_control"
    MISSING_AUTH = "missing_auth"
    PRIVILEGE_ESCALATION = "privilege_escalation"

    # Reentrancy
    REENTRANCY = "reentrancy"
    CROSS_FUNCTION_REENTRANCY = "cross_function_reentrancy"
    READ_ONLY_REENTRANCY = "read_only_reentrancy"

    # Arithmetic
    INTEGER_OVERFLOW = "integer_overflow"
    INTEGER_UNDERFLOW = "integer_underflow"
    PRECISION_LOSS = "precision_loss"
    ROUNDING_ERROR = "rounding_error"

    # Oracle/Price
    ORACLE_MANIPULATION = "oracle_manipulation"
    PRICE_MANIPULATION = "price_manipulation"
    FLASH_LOAN_ATTACK = "flash_loan_attack"

    # Logic
    BUSINESS_LOGIC = "business_logic"
    INCORRECT_CALCULATION = "incorrect_calculation"
    STATE_INCONSISTENCY = "state_inconsistency"

    # Input Validation
    INPUT_VALIDATION = "input_validation"
    UNCHECKED_RETURN = "unchecked_return"

    # DoS
    DOS = "dos"
    UNBOUNDED_LOOP = "unbounded_loop"
    BLOCK_GAS_LIMIT = "block_gas_limit"

    # Other
    FRONT_RUNNING = "front_running"
    SANDWICH_ATTACK = "sandwich_attack"
    SIGNATURE_REPLAY = "signature_replay"
    FLASH_LOAN = "flash_loan"
    GOVERNANCE_ATTACK = "governance_attack"

    # Generic
    OTHER = "other"
    UNKNOWN = "unknown"

    @classmethod
    def from_string(cls, value: str) -> "VulnerabilityType":
        """Parse vulnerability type from description."""
        value = value.lower()

        if "reentrancy" in value or "reentrant" in value:
            if "read" in value:
                return cls.READ_ONLY_REENTRANCY
            if "cross" in value:
                return cls.CROSS_FUNCTION_REENTRANCY
            return cls.REENTRANCY

        if "access" in value or "auth" in value or "permission" in value:
            return cls.ACCESS_CONTROL

        if "overflow" in value:
            return cls.INTEGER_OVERFLOW
        if "underflow" in value:
            return cls.INTEGER_UNDERFLOW

        if "oracle" in value:
            return cls.ORACLE_MANIPULATION
        if "price" in value and "manipul" in value:
            return cls.PRICE_MANIPULATION

        if "flash" in value and "loan" in value:
            return cls.FLASH_LOAN_ATTACK

        if "dos" in value or "denial" in value:
            return cls.DOS

        if "front" in value and "run" in value:
            return cls.FRONT_RUNNING

        if "logic" in value:
            return cls.BUSINESS_LOGIC

        return cls.OTHER


@dataclass
class CodeSnippet:
    """A code snippet from an exploit finding."""

    code: str
    language: str = "solidity"
    file_path: str = ""
    line_start: int = 0
    line_end: int = 0
    is_vulnerable: bool = True  # False if this is the fixed version
    context: str = ""  # Surrounding context or explanation

    def __post_init__(self) -> None:
        # Auto-detect language from file extension
        if self.file_path:
            ext = self.file_path.split(".")[-1].lower()
            lang_map = {
                "sol": "solidity",
                "vy": "vyper",
                "rs": "rust",
                "mo": "motoko",
                "ts": "typescript",
                "js": "javascript",
                "py": "python",
                "go": "go",
            }
            self.language = lang_map.get(ext, self.language)

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code[:2000],  # Truncate for serialization
            "language": self.language,
            "file_path": self.file_path,
            "line_start": self.line_start,
            "line_end": self.line_end,
            "is_vulnerable": self.is_vulnerable,
            "context": self.context[:500],
        }


@dataclass
class Exploit:
    """
    A security exploit/vulnerability finding.

    This is the core data structure returned by all bounty scouts.
    Contains everything needed for pattern learning:
    - What the vulnerability is (title, description, type)
    - Where it was found (source, project, file)
    - How severe it is (severity, impact)
    - The vulnerable code (code_snippets)
    - How to fix it (mitigation, fixed_code)
    """

    # Identification
    id: str = ""  # Unique ID (auto-generated if not provided)
    title: str = ""
    description: str = ""

    # Classification
    severity: ExploitSeverity = ExploitSeverity.MEDIUM
    vuln_type: VulnerabilityType = VulnerabilityType.OTHER

    # Source information
    source: ExploitSource = ExploitSource.MANUAL
    source_url: str = ""  # Link to original finding
    project_name: str = ""  # Affected project
    ecosystem: str = "ethereum"  # ethereum, solana, icp, etc.

    # Code evidence
    code_snippets: list[CodeSnippet] = field(default_factory=list)
    affected_files: list[str] = field(default_factory=list)
    affected_functions: list[str] = field(default_factory=list)

    # Root cause and fix
    root_cause: str = ""  # Technical explanation of why it's vulnerable
    mitigation: str = ""  # Recommended fix
    fixed_code: Optional[CodeSnippet] = None  # The fix if available

    # Impact
    impact: str = ""  # Description of potential damage
    funds_at_risk: Optional[float] = None  # Dollar value if known
    bounty_paid: Optional[float] = None  # Bounty payout if applicable

    # Metadata
    discovered_date: str = ""
    published_date: str = ""
    tags: list[str] = field(default_factory=list)
    raw_data: dict[str, Any] = field(default_factory=dict)  # Original data

    def __post_init__(self) -> None:
        if not self.id:
            # Generate deterministic ID from content
            content = f"{self.title}{self.description}{self.source_url}"
            self.id = f"EXP-{hashlib.sha256(content.encode()).hexdigest()[:12].upper()}"

        if not self.discovered_date:
            self.discovered_date = datetime.now(timezone.utc).isoformat()

    @property
    def vulnerable_code(self) -> str:
        """Get the first vulnerable code snippet as a string."""
        for snippet in self.code_snippets:
            if snippet.is_vulnerable:
                return snippet.code
        return ""

    @property
    def has_fix(self) -> bool:
        """Check if this exploit has fix information."""
        return bool(self.mitigation) or self.fixed_code is not None

    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary for serialization."""
        return {
            "id": self.id,
            "title": self.title,
            "description": self.description[:1000],
            "severity": self.severity.value,
            "vuln_type": self.vuln_type.value,
            "source": self.source.value,
            "source_url": self.source_url,
            "project_name": self.project_name,
            "ecosystem": self.ecosystem,
            "code_snippets": [s.to_dict() for s in self.code_snippets[:5]],
            "affected_files": self.affected_files[:10],
            "affected_functions": self.affected_functions[:10],
            "root_cause": self.root_cause[:500],
            "mitigation": self.mitigation[:500],
            "has_fix": self.has_fix,
            "impact": self.impact[:500],
            "funds_at_risk": self.funds_at_risk,
            "bounty_paid": self.bounty_paid,
            "discovered_date": self.discovered_date,
            "tags": self.tags[:10],
        }

    @classmethod
    def from_dict(cls, data: dict) -> "Exploit":
        """Create from dictionary."""
        return cls(
            id=data.get("id", ""),
            title=data.get("title", ""),
            description=data.get("description", ""),
            severity=ExploitSeverity.from_string(data.get("severity", "medium")),
            vuln_type=VulnerabilityType.from_string(data.get("vuln_type", "other")),
            source=ExploitSource(data.get("source", "manual")),
            source_url=data.get("source_url", ""),
            project_name=data.get("project_name", ""),
            ecosystem=data.get("ecosystem", "ethereum"),
            code_snippets=[],  # Would need nested parsing
            affected_files=data.get("affected_files", []),
            affected_functions=data.get("affected_functions", []),
            root_cause=data.get("root_cause", ""),
            mitigation=data.get("mitigation", ""),
            impact=data.get("impact", ""),
            funds_at_risk=data.get("funds_at_risk"),
            bounty_paid=data.get("bounty_paid"),
            discovered_date=data.get("discovered_date", ""),
            tags=data.get("tags", []),
            raw_data=data.get("raw_data", {}),
        )


class BountyScout(ABC):
    """
    Abstract base class for bounty/exploit data scouts.

    Subclasses implement fetch_exploits() to retrieve vulnerability
    data from their specific source (Code4rena, Immunefi, Rekt, etc.).

    All scouts return standardized Exploit objects regardless of source.
    """

    name: str = "bounty-scout-base"
    source: ExploitSource = ExploitSource.MANUAL

    def __init__(
        self,
        cache_dir: Optional[str] = None,
        rate_limit_delay: float = 1.0,
    ):
        """
        Initialize bounty scout.

        Args:
            cache_dir: Directory to cache fetched data (optional)
            rate_limit_delay: Seconds between requests to avoid rate limiting
        """
        self.cache_dir = cache_dir
        self.rate_limit_delay = rate_limit_delay
        self._session = None

    @abstractmethod
    async def fetch_exploits(
        self,
        ecosystem: str = "all",
        severity_min: ExploitSeverity = ExploitSeverity.LOW,
        limit: int = 100,
    ) -> list[Exploit]:
        """
        Fetch exploits from this source.

        Args:
            ecosystem: Filter by ecosystem ("ethereum", "solana", "icp", "all")
            severity_min: Minimum severity to include
            limit: Maximum number of exploits to return

        Returns:
            List of Exploit objects
        """
        pass

    async def fetch_by_type(
        self,
        vuln_type: VulnerabilityType,
        limit: int = 50,
    ) -> list[Exploit]:
        """
        Fetch exploits of a specific vulnerability type.

        Default implementation filters results from fetch_exploits.
        Subclasses can override for more efficient queries.
        """
        all_exploits = await self.fetch_exploits(limit=limit * 2)
        return [e for e in all_exploits if e.vuln_type == vuln_type][:limit]

    async def fetch_by_project(
        self,
        project_name: str,
        limit: int = 50,
    ) -> list[Exploit]:
        """
        Fetch exploits for a specific project.

        Default implementation filters results from fetch_exploits.
        """
        all_exploits = await self.fetch_exploits(limit=limit * 3)
        project_lower = project_name.lower()
        return [
            e for e in all_exploits
            if project_lower in e.project_name.lower()
        ][:limit]

    def _severity_to_int(self, severity: ExploitSeverity) -> int:
        """Convert severity to integer for comparison."""
        order = {
            ExploitSeverity.CRITICAL: 4,
            ExploitSeverity.HIGH: 3,
            ExploitSeverity.MEDIUM: 2,
            ExploitSeverity.LOW: 1,
            ExploitSeverity.INFO: 0,
        }
        return order.get(severity, 2)

    def _filter_by_severity(
        self,
        exploits: list[Exploit],
        min_severity: ExploitSeverity,
    ) -> list[Exploit]:
        """Filter exploits by minimum severity."""
        min_int = self._severity_to_int(min_severity)
        return [
            e for e in exploits
            if self._severity_to_int(e.severity) >= min_int
        ]
