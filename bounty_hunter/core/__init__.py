"""
Scouts Module - Autonomous Security Monitoring & Bug Bounty Hunting

Scouts are specialized agents that monitor external threat feeds,
hunt for vulnerabilities, and trigger defensive actions.

Components:
- Watchtower: Monitors GitHub Security Advisory Database
- EPP: Emergency Patch Protocol for critical threats
- BountyScout: Bug bounty reconnaissance and target management (Mission C)
- ReputationTracker: Bug bounty reputation management
"""

from .watchtower import (
    Watchtower,
    SecurityAdvisory,
    ThreatLevel,
    AdvisoryMatch,
)

from .epp import (
    EmergencyPatchProtocol,
    EPPState,
    EPPResult,
    EPPEvent,
    ShadowDepsManager,
    SanitizationLayer,
)

from .bounty_hunter import (
    BountyScout,
    BountyProgram,
    BountyAsset,
    BountyPlatform,
    ProgramType,
    AssetType,
    TechStack,
    VRTCategory,
    VulnerabilityFinding,
    TargetIngestion,
    HackerOneClient,
)

from .reputation_tracker import (
    ReputationTracker,
    PlatformReputation,
    Submission,
    SubmissionStatus,
    ReputationTier,
    Milestone,
    ProgramRecommendation,
)

from .language_scanners import (
    MultiLanguageAuditor,
    RustScanner,
    SolidityScanner,
    MotokoScanner,
    Language,
    VulnCategory,
    LanguagePattern,
    MultiLangFinding,
)

from .submission_pipeline import (
    SubmissionPipeline,
    PoCGenerator,
    GoldReport,
    RemediationPatch,
    SubmissionPacket,
    PoCRecording,
    VRTSeverity,
    SubmissionStatus as PacketStatus,  # Renamed to avoid conflict with reputation_tracker
)

__all__ = [
    # Watchtower
    "Watchtower",
    "SecurityAdvisory",
    "ThreatLevel",
    "AdvisoryMatch",
    # EPP
    "EmergencyPatchProtocol",
    "EPPState",
    "EPPResult",
    "EPPEvent",
    "ShadowDepsManager",
    "SanitizationLayer",
    # Bounty Scout (Mission C)
    "BountyScout",
    "BountyProgram",
    "BountyAsset",
    "BountyPlatform",
    "ProgramType",
    "AssetType",
    "TechStack",
    "VRTCategory",
    "VulnerabilityFinding",
    "TargetIngestion",
    "HackerOneClient",
    # Reputation Tracker
    "ReputationTracker",
    "PlatformReputation",
    "Submission",
    "SubmissionStatus",
    "ReputationTier",
    "Milestone",
    "ProgramRecommendation",
    # Multi-Language Scanners
    "MultiLanguageAuditor",
    "RustScanner",
    "SolidityScanner",
    "MotokoScanner",
    "Language",
    "VulnCategory",
    "LanguagePattern",
    "MultiLangFinding",
    # Submission Pipeline
    "SubmissionPipeline",
    "PoCGenerator",
    "GoldReport",
    "RemediationPatch",
    "SubmissionPacket",
    "PoCRecording",
    "VRTSeverity",
    "PacketStatus",
]
