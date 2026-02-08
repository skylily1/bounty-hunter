"""
Strategy Types - Data structures for Security Intelligence Layer.

Defines the core types used throughout the security intelligence pipeline:
- Signals: Raw threat data from feeds
- Clusters: Groups of related threats
- Reports: Synthesized threat intelligence
- Gaps: Missing pattern coverage
- Proposals: Suggested new patterns
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Optional


class SignalSource(str, Enum):
    """Sources of security signals."""

    NVD = "nvd"  # National Vulnerability Database
    GITHUB_ADVISORY = "github_advisory"  # GitHub Security Advisories
    EXPLOIT_DB = "exploit_db"  # Exploit Database
    OSS_SECURITY = "oss_security"  # oss-security mailing list
    CISA_KEV = "cisa_kev"  # CISA Known Exploited Vulnerabilities
    CUSTOM_FEED = "custom_feed"  # User-configured feeds


class ThreatSeverity(str, Enum):
    """Threat severity levels (aligned with CVSS)."""

    CRITICAL = "critical"  # CVSS 9.0-10.0
    HIGH = "high"  # CVSS 7.0-8.9
    MEDIUM = "medium"  # CVSS 4.0-6.9
    LOW = "low"  # CVSS 0.1-3.9
    UNKNOWN = "unknown"  # No CVSS available


class VulnerabilityCategory(str, Enum):
    """Categories of vulnerabilities (maps to our pattern categories)."""

    INJECTION = "injection"  # SQL, Command, LDAP, etc.
    XSS = "xss"  # Cross-site scripting
    AUTHENTICATION = "authentication"  # Auth bypass, weak credentials
    AUTHORIZATION = "authorization"  # Privilege escalation, access control
    CRYPTOGRAPHIC = "cryptographic"  # Weak crypto, key exposure
    DESERIALIZATION = "deserialization"  # Unsafe deserialization
    PATH_TRAVERSAL = "path_traversal"  # Directory traversal
    SSRF = "ssrf"  # Server-side request forgery
    MEMORY = "memory"  # Buffer overflow, use-after-free
    REENTRANCY = "reentrancy"  # Smart contract reentrancy
    ORACLE = "oracle"  # Price oracle manipulation
    FLASH_LOAN = "flash_loan"  # Flash loan attacks
    ACCESS_CONTROL = "access_control"  # Missing access checks
    DENIAL_OF_SERVICE = "denial_of_service"  # DoS vulnerabilities
    INFORMATION_DISCLOSURE = "information_disclosure"  # Data leaks
    OTHER = "other"


@dataclass
class SecuritySignal:
    """
    A single security signal from a feed.

    Represents a CVE, advisory, or exploit report.
    """

    id: str  # Unique identifier (e.g., CVE-2024-1234)
    source: SignalSource
    title: str
    description: str
    severity: ThreatSeverity
    cvss_score: Optional[float] = None

    # Affected components
    affected_products: list[str] = field(default_factory=list)
    affected_languages: list[str] = field(default_factory=list)
    cwe_ids: list[str] = field(default_factory=list)  # CWE identifiers

    # Classification
    categories: list[VulnerabilityCategory] = field(default_factory=list)

    # Metadata
    published_at: Optional[datetime] = None
    updated_at: Optional[datetime] = None
    references: list[str] = field(default_factory=list)
    exploit_available: bool = False
    exploit_url: Optional[str] = None

    # Processing metadata
    embedding: Optional[list[float]] = None
    ingested_at: datetime = field(default_factory=datetime.now)
    raw_data: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary for storage."""
        return {
            "id": self.id,
            "source": self.source.value,
            "title": self.title,
            "description": self.description,
            "severity": self.severity.value,
            "cvss_score": self.cvss_score,
            "affected_products": self.affected_products,
            "affected_languages": self.affected_languages,
            "cwe_ids": self.cwe_ids,
            "categories": [c.value for c in self.categories],
            "published_at": self.published_at.isoformat() if self.published_at else None,
            "references": self.references,
            "exploit_available": self.exploit_available,
            "ingested_at": self.ingested_at.isoformat(),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> SecuritySignal:
        """Create from dictionary."""
        return cls(
            id=data["id"],
            source=SignalSource(data["source"]),
            title=data["title"],
            description=data["description"],
            severity=ThreatSeverity(data["severity"]),
            cvss_score=data.get("cvss_score"),
            affected_products=data.get("affected_products", []),
            affected_languages=data.get("affected_languages", []),
            cwe_ids=data.get("cwe_ids", []),
            categories=[VulnerabilityCategory(c) for c in data.get("categories", [])],
            published_at=datetime.fromisoformat(data["published_at"]) if data.get("published_at") else None,
            references=data.get("references", []),
            exploit_available=data.get("exploit_available", False),
            ingested_at=datetime.fromisoformat(data["ingested_at"]) if data.get("ingested_at") else datetime.now(),
        )


@dataclass
class ThreatCluster:
    """
    A cluster of related security signals indicating an emerging pattern.

    Created by SignalProcessor when it detects multiple signals that share
    similar characteristics (same CWE, similar descriptions, same language).
    """

    id: str
    name: str  # Human-readable cluster name
    description: str

    # Cluster contents
    signals: list[SecuritySignal] = field(default_factory=list)
    signal_ids: list[str] = field(default_factory=list)

    # Cluster characteristics
    primary_category: Optional[VulnerabilityCategory] = None
    affected_languages: list[str] = field(default_factory=list)
    common_cwe_ids: list[str] = field(default_factory=list)

    # Metrics
    signal_count: int = 0
    avg_severity: float = 0.0
    exploit_percentage: float = 0.0  # % of signals with known exploits
    trend_velocity: float = 0.0  # Rate of new signals (signals/day)

    # Metadata
    first_seen: Optional[datetime] = None
    last_updated: Optional[datetime] = None
    centroid_embedding: Optional[list[float]] = None


@dataclass
class ThreatReport:
    """
    A synthesized threat intelligence report.

    Created by LLM analysis of a ThreatCluster. Provides human-readable
    summary and actionable recommendations.
    """

    id: str
    cluster_id: str
    title: str

    # Analysis
    executive_summary: str  # 2-3 sentence summary
    technical_analysis: str  # Detailed technical breakdown
    attack_vector: str  # How the vulnerability is exploited
    impact_assessment: str  # Potential damage

    # Recommendations
    recommended_mitigations: list[str] = field(default_factory=list)
    detection_strategies: list[str] = field(default_factory=list)

    # Context
    affected_languages: list[str] = field(default_factory=list)
    related_patterns: list[str] = field(default_factory=list)  # Existing pattern IDs
    confidence: float = 0.0  # 0.0-1.0

    # Metadata
    generated_at: datetime = field(default_factory=datetime.now)
    model_used: str = ""


@dataclass
class CoverageGap:
    """
    A gap in our pattern coverage.

    Represents a threat that our current patterns do not adequately detect.
    Identified by comparing ThreatReports against PatternTracker data.
    """

    id: str
    threat_report_id: str
    cluster_id: str

    # Gap description
    title: str
    description: str
    category: VulnerabilityCategory

    # Affected scope
    languages: list[str] = field(default_factory=list)
    frameworks: list[str] = field(default_factory=list)

    # Gap severity
    severity: ThreatSeverity = ThreatSeverity.MEDIUM
    exploit_in_wild: bool = False
    urgency_score: float = 0.0  # 0.0-1.0, higher = more urgent

    # Existing coverage (partial)
    partial_coverage_patterns: list[str] = field(default_factory=list)
    coverage_percentage: float = 0.0  # 0-100%

    # Metadata
    identified_at: datetime = field(default_factory=datetime.now)


@dataclass
class PatternProposal:
    """
    A proposal for a new vulnerability detection pattern.

    Generated by SecurityIntelAgent to fill a CoverageGap.
    Must be reviewed by human before being added to pattern library.
    """

    id: str
    gap_id: str
    title: str

    # Pattern definition
    language: str
    category: VulnerabilityCategory
    pattern_regex: str  # The detection regex
    description: str
    severity: ThreatSeverity

    # Test cases
    true_positive_examples: list[str] = field(default_factory=list)
    false_positive_examples: list[str] = field(default_factory=list)

    # Rationale
    rationale: str = ""  # Why this pattern is needed
    references: list[str] = field(default_factory=list)

    # Confidence metrics
    confidence: float = 0.0  # 0.0-1.0
    estimated_precision: float = 0.0  # Estimated true positive rate
    estimated_recall: float = 0.0  # Estimated coverage

    # Review status
    status: str = "proposed"  # proposed, approved, rejected, merged
    reviewed_by: Optional[str] = None
    review_notes: str = ""

    # Metadata
    proposed_at: datetime = field(default_factory=datetime.now)
    model_used: str = ""

    def to_pattern_dict(self) -> dict[str, Any]:
        """Convert to pattern format for PatternTracker."""
        return {
            "id": self.id,
            "title": self.title,
            "language": self.language,
            "category": self.category.value,
            "pattern": self.pattern_regex,
            "description": self.description,
            "severity": self.severity.value,
            "source": "security_intel",
            "confidence": self.confidence,
        }


@dataclass
class IntelScanResult:
    """Result of a security intelligence scan."""

    scan_id: str
    started_at: datetime
    completed_at: Optional[datetime] = None

    # Counts
    signals_ingested: int = 0
    signals_new: int = 0
    signals_updated: int = 0
    clusters_found: int = 0
    reports_generated: int = 0

    # Outputs
    signals: list[SecuritySignal] = field(default_factory=list)
    clusters: list[ThreatCluster] = field(default_factory=list)
    reports: list[ThreatReport] = field(default_factory=list)

    # Errors
    errors: list[str] = field(default_factory=list)
    sources_failed: list[SignalSource] = field(default_factory=list)


@dataclass
class GapAnalysisResult:
    """Result of pattern coverage gap analysis."""

    analysis_id: str
    threat_report_ids: list[str]
    analyzed_at: datetime = field(default_factory=datetime.now)

    # Results
    gaps: list[CoverageGap] = field(default_factory=list)
    total_gaps: int = 0
    critical_gaps: int = 0
    high_gaps: int = 0

    # Coverage summary
    languages_analyzed: list[str] = field(default_factory=list)
    overall_coverage: float = 0.0  # 0-100%


@dataclass
class ProposalBatch:
    """A batch of pattern proposals."""

    batch_id: str
    gap_ids: list[str]
    generated_at: datetime = field(default_factory=datetime.now)

    proposals: list[PatternProposal] = field(default_factory=list)
    total_proposals: int = 0

    # Model info
    model_used: str = ""
    generation_time_seconds: float = 0.0
