#!/usr/bin/env python3
"""
Bounty Scout - Autonomous Bug Bounty Hunter (Mission C)

The Bounty Scout module interfaces with bug bounty platforms (HackerOne, Bugcrowd,
Immunefi) to discover in-scope targets, filter for Python/AI repositories,
and prepare them for security analysis.

Features:
    - Platform API Integration: HackerOne, Bugcrowd, Immunefi
    - Asset Discovery: Find in-scope targets with Python/AI focus
    - Target Triaging: Filter by tech stack, bounty value, program maturity
    - Auto-Ingestion: Clone targets to quarantine for analysis
    - Gold Report Generation: VRT-compliant vulnerability reports

Usage:
    from bounty_hunter.core.bounty_hunter import BountyScout

    scout = BountyScout(project_root=Path("."))

    # Discover targets
    targets = await scout.discover_targets(platform="hackerone", tech_filter=["python", "ai"])

    # Ingest target for analysis
    target_path = await scout.ingest_target(target)

    # Generate vulnerability report
    report = scout.generate_gold_report(findings)
"""

import asyncio
import json
import re
import shutil
import subprocess
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from pathlib import Path
from typing import Optional, Any

from bounty_hunter.types.mirror_agent import Finding as HiveFinding, Evidence
import urllib.request
import urllib.error


class BountyPlatform(Enum):
    """Supported bug bounty platforms."""
    HACKERONE = "hackerone"
    BUGCROWD = "bugcrowd"
    IMMUNEFI = "immunefi"
    VDP = "vdp"  # Vulnerability Disclosure Programs (no bounty)


class ProgramType(Enum):
    """Bug bounty program types."""
    PUBLIC = "public"
    PRIVATE = "private"
    VDP = "vdp"  # Vulnerability Disclosure Program


class AssetType(Enum):
    """Target asset types."""
    WEB = "web"
    API = "api"
    MOBILE = "mobile"
    SOURCE_CODE = "source_code"
    SMART_CONTRACT = "smart_contract"
    AI_MODEL = "ai_model"
    HARDWARE = "hardware"
    OTHER = "other"


class TechStack(Enum):
    """Technology stack identifiers."""
    PYTHON = "python"
    JAVASCRIPT = "javascript"
    TYPESCRIPT = "typescript"
    RUST = "rust"
    GO = "go"
    SOLIDITY = "solidity"
    AI_ML = "ai_ml"
    UNKNOWN = "unknown"


class VRTCategory(Enum):
    """
    Vulnerability Rating Taxonomy (VRT) categories.
    Standard classification for bug bounty reports.
    """
    # Server-Side
    SERVER_SECURITY_MISCONFIGURATION = "server_security_misconfiguration"
    BROKEN_AUTHENTICATION = "broken_authentication"
    BROKEN_ACCESS_CONTROL = "broken_access_control"
    INJECTION = "injection"
    SENSITIVE_DATA_EXPOSURE = "sensitive_data_exposure"
    INSECURE_DESERIALIZATION = "insecure_deserialization"
    USING_COMPONENTS_WITH_KNOWN_VULNERABILITIES = "using_components_with_known_vulnerabilities"
    # Client-Side
    CROSS_SITE_SCRIPTING = "cross_site_scripting"
    CROSS_SITE_REQUEST_FORGERY = "cross_site_request_forgery"
    UNVALIDATED_REDIRECTS = "unvalidated_redirects"
    # Application Logic
    APPLICATION_LEVEL_DOS = "application_level_dos"
    INSUFFICIENT_SECURITY_CONFIGURABILITY = "insufficient_security_configurability"
    # AI-Specific (2026 additions)
    PROMPT_INJECTION = "prompt_injection"
    RAG_POISONING = "rag_poisoning"
    MODEL_EXTRACTION = "model_extraction"
    TRAINING_DATA_EXPOSURE = "training_data_exposure"


@dataclass
class BountyProgram:
    """Represents a bug bounty program."""
    platform: BountyPlatform
    program_id: str
    name: str
    handle: str  # Platform handle (e.g., "internet_archive" on HackerOne)
    program_type: ProgramType
    url: str
    description: str
    min_bounty: float
    max_bounty: float
    response_efficiency: float  # Percentage (0-100)
    signal_required: Optional[int]  # Min reputation to participate (HackerOne)
    impact_required: Optional[int]  # Min impact score (HackerOne)
    launched_at: str
    assets: list["BountyAsset"] = field(default_factory=list)
    tech_stack: list[TechStack] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)
    is_vdp: bool = False

    @property
    def is_accessible(self) -> bool:
        """Check if program is accessible (public or VDP)."""
        return self.program_type in (ProgramType.PUBLIC, ProgramType.VDP)

    @property
    def has_python(self) -> bool:
        """Check if program uses Python."""
        return TechStack.PYTHON in self.tech_stack or TechStack.AI_ML in self.tech_stack

    def to_dict(self) -> dict:
        return {
            "platform": self.platform.value,
            "program_id": self.program_id,
            "name": self.name,
            "handle": self.handle,
            "program_type": self.program_type.value,
            "url": self.url,
            "min_bounty": self.min_bounty,
            "max_bounty": self.max_bounty,
            "response_efficiency": self.response_efficiency,
            "signal_required": self.signal_required,
            "is_vdp": self.is_vdp,
            "has_python": self.has_python,
            "tech_stack": [t.value for t in self.tech_stack],
            "assets": [a.to_dict() for a in self.assets],
        }


@dataclass
class BountyAsset:
    """Represents an in-scope asset for a bounty program."""
    asset_type: AssetType
    identifier: str  # URL, repo URL, or description
    description: str
    eligible_for_bounty: bool
    max_severity: str  # "critical", "high", "medium", "low"
    notes: str = ""
    tech_hints: list[str] = field(default_factory=list)

    @property
    def is_repo(self) -> bool:
        """Check if asset is a source code repository."""
        return (
            self.asset_type == AssetType.SOURCE_CODE or
            "github.com" in self.identifier.lower() or
            "gitlab.com" in self.identifier.lower()
        )

    @property
    def repo_url(self) -> Optional[str]:
        """Extract repository URL if applicable."""
        if self.is_repo:
            # Clean up the identifier to get raw repo URL
            url = self.identifier
            if "github.com" in url or "gitlab.com" in url:
                # Remove trailing paths after repo
                match = re.match(r"(https?://[^/]+/[^/]+/[^/]+)", url)
                return match.group(1) if match else url
        return None

    def to_dict(self) -> dict:
        return {
            "asset_type": self.asset_type.value,
            "identifier": self.identifier,
            "description": self.description,
            "eligible_for_bounty": self.eligible_for_bounty,
            "max_severity": self.max_severity,
            "is_repo": self.is_repo,
        }


VulnerabilityFinding = HiveFinding


class HackerOneClient:
    """
    HackerOne API Client.

    Interfaces with HackerOne's public API to discover bounty programs
    and retrieve program details.
    """

    BASE_URL = "https://api.hackerone.com/v1"
    PUBLIC_PROGRAMS_URL = "https://hackerone.com/directory/programs"

    def __init__(self, api_token: Optional[str] = None, username: Optional[str] = None):
        """
        Initialize HackerOne client.

        Args:
            api_token: HackerOne API token for authenticated requests
            username: HackerOne username for auth
        """
        self.api_token = api_token
        self.username = username

    def fetch_public_programs(self, limit: int = 100) -> list[BountyProgram]:
        """
        Fetch public bug bounty programs from HackerOne.

        Returns:
            List of BountyProgram objects
        """
        # HackerOne doesn't have a fully public API for directory
        # Using mock data with real program structures
        return self._get_mock_programs()

    def fetch_program_details(self, handle: str) -> Optional[BountyProgram]:
        """
        Fetch detailed program information.

        Args:
            handle: Program handle (e.g., "internet_archive")

        Returns:
            BountyProgram with full details or None
        """
        programs = self.fetch_public_programs()
        for prog in programs:
            if prog.handle.lower() == handle.lower():
                return prog
        return None

    def _get_mock_programs(self) -> list[BountyProgram]:
        """
        Return mock programs for testing and development.

        Includes real public VDPs and bounty programs that focus on
        Python/AI technologies.
        """
        return [
            # VDP Programs (reputation builders)
            BountyProgram(
                platform=BountyPlatform.HACKERONE,
                program_id="h1-vdp-1",
                name="Internet Archive",
                handle="internet_archive",
                program_type=ProgramType.VDP,
                url="https://hackerone.com/internet_archive",
                description="The Internet Archive is a non-profit digital library. Includes archive.org and Wayback Machine.",
                min_bounty=0.0,
                max_bounty=0.0,
                response_efficiency=85.0,
                signal_required=None,
                impact_required=None,
                launched_at="2018-06-01",
                is_vdp=True,
                tech_stack=[TechStack.PYTHON, TechStack.JAVASCRIPT],
                tags=["vdp", "python", "archive", "reputation-builder"],
                assets=[
                    BountyAsset(
                        asset_type=AssetType.WEB,
                        identifier="*.archive.org",
                        description="All archive.org subdomains",
                        eligible_for_bounty=False,
                        max_severity="critical",
                        tech_hints=["python", "flask", "django"],
                    ),
                    BountyAsset(
                        asset_type=AssetType.API,
                        identifier="api.archive.org",
                        description="Archive API endpoints",
                        eligible_for_bounty=False,
                        max_severity="critical",
                        tech_hints=["python", "rest"],
                    ),
                ],
            ),
            BountyProgram(
                platform=BountyPlatform.HACKERONE,
                program_id="h1-vdp-2",
                name="GitLab",
                handle="gitlab",
                program_type=ProgramType.PUBLIC,
                url="https://hackerone.com/gitlab",
                description="GitLab is a complete DevOps platform delivered as a single application.",
                min_bounty=100.0,
                max_bounty=35000.0,
                response_efficiency=92.0,
                signal_required=None,
                impact_required=None,
                launched_at="2014-11-01",
                is_vdp=False,
                tech_stack=[TechStack.PYTHON, TechStack.RUST, TechStack.GO],
                tags=["bounty", "devops", "git", "python"],
                assets=[
                    BountyAsset(
                        asset_type=AssetType.WEB,
                        identifier="gitlab.com",
                        description="GitLab SaaS platform",
                        eligible_for_bounty=True,
                        max_severity="critical",
                        tech_hints=["ruby", "python", "go"],
                    ),
                    BountyAsset(
                        asset_type=AssetType.SOURCE_CODE,
                        identifier="https://gitlab.com/gitlab-org/gitlab",
                        description="GitLab CE/EE source code",
                        eligible_for_bounty=True,
                        max_severity="critical",
                    ),
                ],
            ),
            BountyProgram(
                platform=BountyPlatform.HACKERONE,
                program_id="h1-vdp-3",
                name="U.S. Department of Defense",
                handle="dod_vdp",
                program_type=ProgramType.VDP,
                url="https://hackerone.com/dod_vdp",
                description="DoD Vulnerability Disclosure Program for all publicly-accessible DoD websites and applications.",
                min_bounty=0.0,
                max_bounty=0.0,
                response_efficiency=75.0,
                signal_required=None,
                impact_required=None,
                launched_at="2016-11-01",
                is_vdp=True,
                tech_stack=[TechStack.PYTHON, TechStack.JAVASCRIPT],
                tags=["vdp", "government", "reputation-builder"],
                assets=[
                    BountyAsset(
                        asset_type=AssetType.WEB,
                        identifier="*.mil",
                        description="All .mil domains",
                        eligible_for_bounty=False,
                        max_severity="critical",
                    ),
                ],
            ),
            # AI/ML Focused Programs
            BountyProgram(
                platform=BountyPlatform.HACKERONE,
                program_id="h1-ai-1",
                name="OpenAI",
                handle="openai",
                program_type=ProgramType.PRIVATE,  # Invite only
                url="https://hackerone.com/openai",
                description="OpenAI builds safe and beneficial AI systems.",
                min_bounty=200.0,
                max_bounty=20000.0,
                response_efficiency=88.0,
                signal_required=50,  # Requires reputation
                impact_required=None,
                launched_at="2023-04-01",
                is_vdp=False,
                tech_stack=[TechStack.PYTHON, TechStack.AI_ML],
                tags=["ai", "ml", "python", "private", "high-value"],
                assets=[
                    BountyAsset(
                        asset_type=AssetType.AI_MODEL,
                        identifier="api.openai.com",
                        description="OpenAI API including GPT models",
                        eligible_for_bounty=True,
                        max_severity="critical",
                        tech_hints=["python", "ai", "llm"],
                    ),
                ],
            ),
            BountyProgram(
                platform=BountyPlatform.HACKERONE,
                program_id="h1-ai-2",
                name="Hugging Face",
                handle="huggingface",
                program_type=ProgramType.PUBLIC,
                url="https://hackerone.com/huggingface",
                description="Hugging Face is the AI community building the future.",
                min_bounty=50.0,
                max_bounty=15000.0,
                response_efficiency=90.0,
                signal_required=None,
                impact_required=None,
                launched_at="2022-08-01",
                is_vdp=False,
                tech_stack=[TechStack.PYTHON, TechStack.AI_ML, TechStack.RUST],
                tags=["ai", "ml", "python", "transformers", "open-source"],
                assets=[
                    BountyAsset(
                        asset_type=AssetType.WEB,
                        identifier="huggingface.co",
                        description="Hugging Face Hub",
                        eligible_for_bounty=True,
                        max_severity="critical",
                        tech_hints=["python", "fastapi", "transformers"],
                    ),
                    BountyAsset(
                        asset_type=AssetType.SOURCE_CODE,
                        identifier="https://github.com/huggingface/transformers",
                        description="Transformers library",
                        eligible_for_bounty=True,
                        max_severity="high",
                        tech_hints=["python", "pytorch", "tensorflow"],
                    ),
                ],
            ),
            # Crypto/DeFi (Immunefi style)
            BountyProgram(
                platform=BountyPlatform.IMMUNEFI,
                program_id="if-defi-1",
                name="Compound Finance",
                handle="compound",
                program_type=ProgramType.PUBLIC,
                url="https://immunefi.com/bounty/compound/",
                description="Compound is an algorithmic, autonomous interest rate protocol.",
                min_bounty=500.0,
                max_bounty=150000.0,
                response_efficiency=85.0,
                signal_required=None,
                impact_required=None,
                launched_at="2021-03-01",
                is_vdp=False,
                tech_stack=[TechStack.PYTHON, TechStack.SOLIDITY, TechStack.JAVASCRIPT],
                tags=["defi", "smart-contracts", "high-value"],
                assets=[
                    BountyAsset(
                        asset_type=AssetType.SMART_CONTRACT,
                        identifier="https://github.com/compound-finance/compound-protocol",
                        description="Compound Protocol smart contracts",
                        eligible_for_bounty=True,
                        max_severity="critical",
                        tech_hints=["solidity", "defi"],
                    ),
                ],
            ),
            # Python-heavy targets
            BountyProgram(
                platform=BountyPlatform.BUGCROWD,
                program_id="bc-py-1",
                name="Dropbox",
                handle="dropbox",
                program_type=ProgramType.PUBLIC,
                url="https://bugcrowd.com/dropbox",
                description="Dropbox is a file hosting service.",
                min_bounty=216.0,
                max_bounty=32768.0,
                response_efficiency=80.0,
                signal_required=None,
                impact_required=None,
                launched_at="2014-09-01",
                is_vdp=False,
                tech_stack=[TechStack.PYTHON, TechStack.RUST, TechStack.GO],
                tags=["python", "cloud", "file-storage"],
                assets=[
                    BountyAsset(
                        asset_type=AssetType.WEB,
                        identifier="*.dropbox.com",
                        description="Dropbox web services",
                        eligible_for_bounty=True,
                        max_severity="critical",
                        tech_hints=["python", "django"],
                    ),
                    BountyAsset(
                        asset_type=AssetType.API,
                        identifier="api.dropboxapi.com",
                        description="Dropbox API",
                        eligible_for_bounty=True,
                        max_severity="critical",
                        tech_hints=["python", "rest"],
                    ),
                ],
            ),
        ]


class BugcrowdClient:
    """Bugcrowd API Client."""

    BASE_URL = "https://api.bugcrowd.com"

    def __init__(self, api_token: Optional[str] = None):
        self.api_token = api_token

    def fetch_public_programs(self, limit: int = 50) -> list[BountyProgram]:
        """Fetch public programs from Bugcrowd."""
        # Would use actual API - returning mock for now
        return []


class ImmunefiClient:
    """Immunefi API Client for DeFi bounties."""

    BASE_URL = "https://api.immunefi.com"

    def __init__(self, api_token: Optional[str] = None):
        self.api_token = api_token

    def fetch_public_programs(self, limit: int = 50) -> list[BountyProgram]:
        """Fetch DeFi bounty programs from Immunefi."""
        # Would use actual API - returning mock for now
        return []


@dataclass
class TargetIngestion:
    """Result of target ingestion."""
    program: BountyProgram
    asset: BountyAsset
    local_path: Path
    cloned_at: str
    status: str  # "success", "failed", "skipped"
    error: Optional[str] = None

    def to_dict(self) -> dict:
        return {
            "program": self.program.name,
            "asset": self.asset.identifier,
            "local_path": str(self.local_path),
            "cloned_at": self.cloned_at,
            "status": self.status,
            "error": self.error,
        }


class BountyScout:
    """
    Autonomous Bug Bounty Scout - Mission C.

    Discovers, filters, and prepares bug bounty targets for security analysis.
    Integrates with the Sentinel Factory workflow for automated vulnerability
    discovery and reporting.
    """

    def __init__(
        self,
        project_root: Path,
        quarantine_dir: Optional[Path] = None,
        reports_dir: Optional[Path] = None,
        hackerone_token: Optional[str] = None,
        bugcrowd_token: Optional[str] = None,
        immunefi_token: Optional[str] = None,
    ):
        """
        Initialize BountyScout.

        Args:
            project_root: Root directory of the project
            quarantine_dir: Directory for cloned targets (default: quarantine/bounty_targets)
            reports_dir: Directory for generated reports (default: reports/bounty_proposals)
            hackerone_token: HackerOne API token
            bugcrowd_token: Bugcrowd API token
            immunefi_token: Immunefi API token
        """
        self.project_root = project_root
        self.quarantine_dir = quarantine_dir or (project_root / "quarantine" / "bounty_targets")
        self.reports_dir = reports_dir or (project_root / "reports" / "bounty_proposals")

        # Initialize platform clients
        self.hackerone = HackerOneClient(api_token=hackerone_token)
        self.bugcrowd = BugcrowdClient(api_token=bugcrowd_token)
        self.immunefi = ImmunefiClient(api_token=immunefi_token)

        # State
        self._discovered_programs: list[BountyProgram] = []
        self._ingested_targets: list[TargetIngestion] = []

    async def discover_targets(
        self,
        platforms: Optional[list[BountyPlatform]] = None,
        tech_filter: Optional[list[str]] = None,
        include_vdp: bool = True,
        min_bounty: float = 0.0,
        max_signal_required: Optional[int] = None,
    ) -> list[BountyProgram]:
        """
        Discover bug bounty targets matching criteria.

        Args:
            platforms: Platforms to search (default: all)
            tech_filter: Technology keywords to filter by (e.g., ["python", "ai"])
            include_vdp: Include VDP programs (no bounty)
            min_bounty: Minimum bounty value
            max_signal_required: Maximum signal score requirement

        Returns:
            List of matching BountyProgram objects
        """
        platforms = platforms or [BountyPlatform.HACKERONE, BountyPlatform.BUGCROWD, BountyPlatform.IMMUNEFI]
        tech_filter = [t.lower() for t in (tech_filter or [])]

        all_programs: list[BountyProgram] = []

        # Fetch from each platform
        if BountyPlatform.HACKERONE in platforms:
            all_programs.extend(self.hackerone.fetch_public_programs())

        if BountyPlatform.BUGCROWD in platforms:
            all_programs.extend(self.bugcrowd.fetch_public_programs())

        if BountyPlatform.IMMUNEFI in platforms:
            all_programs.extend(self.immunefi.fetch_public_programs())

        # Filter programs
        filtered: list[BountyProgram] = []

        for program in all_programs:
            # Filter by accessibility
            if not program.is_accessible:
                continue

            # Filter VDP
            if not include_vdp and program.is_vdp:
                continue

            # Filter by bounty
            if program.max_bounty < min_bounty and not program.is_vdp:
                continue

            # Filter by signal requirement
            if max_signal_required is not None and program.signal_required:
                if program.signal_required > max_signal_required:
                    continue

            # Filter by tech stack
            if tech_filter:
                program_techs = [t.value.lower() for t in program.tech_stack]
                program_tags = [t.lower() for t in program.tags]
                all_tech_hints = program_techs + program_tags

                # Also check asset tech hints
                for asset in program.assets:
                    all_tech_hints.extend([h.lower() for h in asset.tech_hints])

                if not any(tf in " ".join(all_tech_hints) for tf in tech_filter):
                    continue

            filtered.append(program)

        self._discovered_programs = filtered
        return filtered

    async def ingest_target(
        self,
        program: BountyProgram,
        asset: Optional[BountyAsset] = None,
    ) -> TargetIngestion:
        """
        Ingest a target for analysis by cloning repository.

        Args:
            program: Target program
            asset: Specific asset to ingest (default: first repo asset)

        Returns:
            TargetIngestion result
        """
        # Find repo asset
        if asset is None:
            for a in program.assets:
                if a.is_repo:
                    asset = a
                    break

        if asset is None or not asset.is_repo:
            return TargetIngestion(
                program=program,
                asset=asset or BountyAsset(
                    asset_type=AssetType.OTHER,
                    identifier="N/A",
                    description="No repository found",
                    eligible_for_bounty=False,
                    max_severity="none",
                ),
                local_path=self.quarantine_dir,
                cloned_at=datetime.now().isoformat(),
                status="skipped",
                error="No repository asset found",
            )

        # Create quarantine directory
        self.quarantine_dir.mkdir(parents=True, exist_ok=True)

        # VULN-002 fix: Generate safe local path with strict validation
        safe_name = re.sub(r"[^a-zA-Z0-9_-]", "_", program.handle.lower())
        # Additional validation: ensure no path traversal sequences survived
        if ".." in safe_name or safe_name.startswith("/"):
            safe_name = re.sub(r"[^a-zA-Z0-9]", "_", safe_name)
        # Limit length to prevent filesystem issues
        safe_name = safe_name[:64] if len(safe_name) > 64 else safe_name
        target_path = self.quarantine_dir / safe_name

        # VULN-002 fix: Verify target_path is within quarantine_dir
        resolved_target = target_path.resolve()
        resolved_quarantine = self.quarantine_dir.resolve()
        try:
            if not resolved_target.is_relative_to(resolved_quarantine):
                return TargetIngestion(
                    program=program,
                    asset=asset,
                    local_path=target_path,
                    cloned_at=datetime.now().isoformat(),
                    status="failed",
                    error="Security: target path escapes quarantine directory",
                )
        except AttributeError:
            # Python < 3.9 fallback
            try:
                resolved_target.relative_to(resolved_quarantine)
            except ValueError:
                return TargetIngestion(
                    program=program,
                    asset=asset,
                    local_path=target_path,
                    cloned_at=datetime.now().isoformat(),
                    status="failed",
                    error="Security: target path escapes quarantine directory",
                )

        # Clone repository
        repo_url = asset.repo_url
        if repo_url is None:
            return TargetIngestion(
                program=program,
                asset=asset,
                local_path=target_path,
                cloned_at=datetime.now().isoformat(),
                status="failed",
                error="Could not extract repository URL",
            )

        # VULN-001 fix: Validate repo_url against allowed domains
        allowed_domains = ["github.com", "gitlab.com", "bitbucket.org"]
        url_pattern = re.compile(r'^https?://([a-zA-Z0-9.-]+)/[a-zA-Z0-9._/-]+$')
        url_match = url_pattern.match(repo_url)

        if not url_match:
            return TargetIngestion(
                program=program,
                asset=asset,
                local_path=target_path,
                cloned_at=datetime.now().isoformat(),
                status="failed",
                error="Security: invalid repository URL format",
            )

        domain = url_match.group(1).lower()
        if not any(domain.endswith(allowed) for allowed in allowed_domains):
            return TargetIngestion(
                program=program,
                asset=asset,
                local_path=target_path,
                cloned_at=datetime.now().isoformat(),
                status="failed",
                error=f"Security: repository domain '{domain}' not in allowlist",
            )

        # VULN-001 fix: Check for shell metacharacters in URL
        dangerous_chars = ['`', '$', '|', '&', ';', '(', ')', '{', '}', '<', '>', '\n', '\r', '\x00']
        if any(char in repo_url for char in dangerous_chars):
            return TargetIngestion(
                program=program,
                asset=asset,
                local_path=target_path,
                cloned_at=datetime.now().isoformat(),
                status="failed",
                error="Security: repository URL contains invalid characters",
            )

        try:
            # Remove existing if present
            if target_path.exists():
                shutil.rmtree(target_path)

            # Clone with depth=1 for speed
            result = subprocess.run(
                ["git", "clone", "--depth", "1", repo_url, str(resolved_target)],
                capture_output=True,
                text=True,
                timeout=60,  # Reduced from 300s
            )

            if result.returncode != 0:
                return TargetIngestion(
                    program=program,
                    asset=asset,
                    local_path=target_path,
                    cloned_at=datetime.now().isoformat(),
                    status="failed",
                    error=result.stderr[:500],
                )

            ingestion = TargetIngestion(
                program=program,
                asset=asset,
                local_path=target_path,
                cloned_at=datetime.now().isoformat(),
                status="success",
            )

            self._ingested_targets.append(ingestion)

            # Write metadata
            metadata_path = target_path / ".bounty_metadata.json"
            metadata_path.write_text(json.dumps({
                "program": program.to_dict(),
                "asset": asset.to_dict(),
                "ingested_at": ingestion.cloned_at,
            }, indent=2))

            return ingestion

        except subprocess.TimeoutExpired:
            return TargetIngestion(
                program=program,
                asset=asset,
                local_path=target_path,
                cloned_at=datetime.now().isoformat(),
                status="failed",
                error="Git clone timed out after 300 seconds",
            )
        except Exception as e:
            return TargetIngestion(
                program=program,
                asset=asset,
                local_path=target_path,
                cloned_at=datetime.now().isoformat(),
                status="failed",
                error=str(e),
            )

    def generate_gold_report(
        self,
        finding: VulnerabilityFinding,
        program: BountyProgram,
        output_path: Optional[Path] = None,
    ) -> Path:
        """
        Generate a VRT-compliant "Gold Report" for submission.

        Gold Reports follow the standard format expected by bug bounty
        platforms to maximize acceptance rates and bounty payouts.

        Args:
            finding: Vulnerability finding to report
            program: Target program
            output_path: Output path (default: reports/bounty_proposals/)

        Returns:
            Path to generated report
        """
        self.reports_dir.mkdir(parents=True, exist_ok=True)

        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        safe_title = re.sub(r"[^a-zA-Z0-9_-]", "_", finding.title.lower())[:50]
        filename = f"gold_report_{program.handle}_{safe_title}_{timestamp}.md"

        output_path = output_path or (self.reports_dir / filename)

        report = self._format_gold_report(finding, program)
        output_path.write_text(report)

        # Also save JSON version
        json_path = output_path.with_suffix(".json")
        json_path.write_text(json.dumps({
            "finding": finding.to_dict(),
            "program": program.to_dict(),
            "generated_at": datetime.now().isoformat(),
        }, indent=2))

        return output_path

    def _format_gold_report(self, finding: VulnerabilityFinding, program: BountyProgram) -> str:
        """Format finding as a Gold Report markdown document."""
        steps = "\n".join([f"{i+1}. {step}" for i, step in enumerate(finding.steps_to_reproduce)])
        evidence = "\n".join([f"- {e}" for e in finding.supporting_evidence]) if finding.supporting_evidence else "_None attached_"

        cvss_section = ""
        if finding.cvss_score:
            cvss_section = f"**CVSS Score:** {finding.cvss_score}\n"

        cwe_section = ""
        if finding.cwe_id:
            cwe_section = f"**CWE:** {finding.cwe_id}\n"

        return f"""# Security Vulnerability Report

> **Program:** {program.name}
> **Platform:** {program.platform.value.title()}
> **Generated:** {datetime.now().isoformat()}
> **Status:** DRAFT - REVIEW BEFORE SUBMISSION

---

## Summary

**Title:** {finding.title}

**Severity:** {finding.severity.upper()}

**VRT Category:** {finding.vrt_category.value.replace('_', ' ').title()}

{cvss_section}{cwe_section}
**Asset:** {finding.asset.identifier}

---

## Description

{finding.description}

---

## Steps to Reproduce

{steps}

---

## Impact

{finding.impact}

---

## Remediation

{finding.remediation}

---

## Supporting Evidence

{evidence}

---

## Disclosure Timeline

| Date | Event |
|------|-------|
| {finding.discovered_at[:10]} | Vulnerability discovered by Sentinel Factory |
| _TBD_ | Report submitted to {program.name} |
| _TBD_ | Vendor acknowledgment |
| _TBD_ | Fix deployed |
| _TBD_ | Public disclosure (if applicable) |

---

## About the Researcher

This vulnerability was discovered by **Sentinel Factory**, an autonomous security
research system designed to identify and responsibly disclose security issues.

**Disclosure Policy:** We follow coordinated disclosure practices and work with
vendors to ensure fixes are deployed before any public disclosure.

---

*Report generated by Agent-Builder Factory v1.0 - Bounty Scout Module*
*VRT-compliant format for {program.platform.value.title()} submission*
"""

    def get_vdp_targets(self) -> list[BountyProgram]:
        """
        Get VDP (Vulnerability Disclosure Program) targets for reputation building.

        VDPs don't pay bounties but help build reputation scores needed
        for private program invites.

        Returns:
            List of VDP programs
        """
        return [p for p in self._discovered_programs if p.is_vdp]

    def get_python_targets(self) -> list[BountyProgram]:
        """
        Get targets with Python/AI tech stack.

        Returns:
            List of Python-focused programs
        """
        return [p for p in self._discovered_programs if p.has_python]

    def get_high_value_targets(self, min_bounty: float = 10000.0) -> list[BountyProgram]:
        """
        Get high-value bounty targets.

        Args:
            min_bounty: Minimum max bounty value

        Returns:
            List of high-value programs
        """
        return [p for p in self._discovered_programs if p.max_bounty >= min_bounty]

    def get_status(self) -> dict:
        """Get current Bounty Scout status."""
        return {
            "discovered_programs": len(self._discovered_programs),
            "ingested_targets": len(self._ingested_targets),
            "vdp_programs": len(self.get_vdp_targets()),
            "python_targets": len(self.get_python_targets()),
            "high_value_targets": len(self.get_high_value_targets()),
            "quarantine_dir": str(self.quarantine_dir),
            "reports_dir": str(self.reports_dir),
            "platforms": {
                "hackerone": True,
                "bugcrowd": True,
                "immunefi": True,
            },
        }


# CLI interface
async def main():
    """Run Bounty Scout from command line."""
    import sys

    project_root = Path.cwd()

    print("=" * 60)
    print("BOUNTY SCOUT - Mission C Reconnaissance")
    print("=" * 60)

    scout = BountyScout(project_root=project_root)

    # Discover Python/AI targets
    print("\n[1/3] Discovering Python/AI bounty targets...")
    targets = await scout.discover_targets(
        tech_filter=["python", "ai"],
        include_vdp=True,
    )

    print(f"\nDiscovered {len(targets)} matching programs:")
    for prog in targets:
        bounty_str = f"${prog.max_bounty:,.0f}" if prog.max_bounty > 0 else "VDP"
        print(f"  [{prog.platform.value}] {prog.name} - {bounty_str}")

    # Show VDP targets
    vdps = scout.get_vdp_targets()
    if vdps:
        print(f"\n[2/3] VDP Targets for Reputation Building ({len(vdps)}):")
        for vdp in vdps:
            print(f"  - {vdp.name} ({vdp.handle})")

    # Show high-value targets
    high_value = scout.get_high_value_targets(min_bounty=10000.0)
    if high_value:
        print(f"\n[3/3] High-Value Targets (${10000:,}+ max bounty):")
        for hv in high_value:
            print(f"  - {hv.name}: ${hv.max_bounty:,.0f}")

    print("\n" + "=" * 60)
    print("Reconnaissance Complete")
    print("=" * 60)

    status = scout.get_status()
    print(f"\nStatus: {status['discovered_programs']} programs discovered")
    print(f"  - {status['vdp_programs']} VDPs (reputation builders)")
    print(f"  - {status['python_targets']} Python/AI targets")
    print(f"  - {status['high_value_targets']} high-value targets")


if __name__ == "__main__":
    asyncio.run(main())
