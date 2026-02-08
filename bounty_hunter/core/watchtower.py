#!/usr/bin/env python3
"""
Sentinel Watchtower - Autonomous Security Advisory Monitor

The Watchtower never sleeps. It monitors the GitHub Security Advisory Database
for newly published CVEs affecting Python packages, cross-references them
against local dependencies, and triggers the Emergency Patch Protocol when
critical threats are detected.

Architecture:
    1. Monitor: Poll GitHub GraphQL API for PIP ecosystem advisories
    2. Match: Compare against local requirements.txt / pyproject.toml
    3. Alert: Trigger Mission A workflow for affected dependencies
    4. Defend: Activate EPP for CVSS >= 9.0 threats

Usage:
    from bounty_hunter.core.watchtower import Watchtower

    watchtower = Watchtower(project_root=Path("."))

    # Check for threats
    threats = await watchtower.scan()

    # Continuous monitoring
    await watchtower.watch(interval_seconds=300)
"""

import asyncio
import json
import re
import tomllib
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from pathlib import Path
from typing import Optional, Callable, Any
import urllib.request
import urllib.error


class ThreatLevel(Enum):
    """Threat severity levels based on CVSS scores."""
    UNKNOWN = (0, "unknown", "UNKNOWN")
    LOW = (1, "low", "LOW")
    MEDIUM = (2, "medium", "MEDIUM")
    HIGH = (3, "high", "HIGH")
    CRITICAL = (4, "critical", "CRITICAL")

    def __init__(self, level: int, name: str, display: str):
        self.level = level
        self._name = name
        self.display = display

    @classmethod
    def from_cvss(cls, score: float) -> "ThreatLevel":
        """Convert CVSS score to threat level."""
        if score >= 9.0:
            return cls.CRITICAL
        elif score >= 7.0:
            return cls.HIGH
        elif score >= 4.0:
            return cls.MEDIUM
        elif score > 0:
            return cls.LOW
        return cls.UNKNOWN

    @classmethod
    def from_severity(cls, severity: str) -> "ThreatLevel":
        """Convert severity string to threat level."""
        severity_map = {
            "critical": cls.CRITICAL,
            "high": cls.HIGH,
            "moderate": cls.MEDIUM,
            "medium": cls.MEDIUM,
            "low": cls.LOW,
        }
        return severity_map.get(severity.lower(), cls.UNKNOWN)


@dataclass
class SecurityAdvisory:
    """Represents a security advisory from GitHub."""
    ghsa_id: str
    cve_id: Optional[str]
    summary: str
    description: str
    severity: ThreatLevel
    cvss_score: float
    package_name: str
    vulnerable_versions: str
    patched_versions: Optional[str]
    published_at: str
    updated_at: str
    references: list[str] = field(default_factory=list)
    cwes: list[str] = field(default_factory=list)

    @property
    def is_critical(self) -> bool:
        """Check if this is a critical threat (CVSS >= 9.0)."""
        return self.cvss_score >= 9.0 or self.severity == ThreatLevel.CRITICAL

    @property
    def display_id(self) -> str:
        """Return CVE ID if available, otherwise GHSA ID."""
        return self.cve_id or self.ghsa_id

    def to_dict(self) -> dict:
        return {
            "ghsa_id": self.ghsa_id,
            "cve_id": self.cve_id,
            "summary": self.summary,
            "severity": self.severity.display,
            "cvss_score": self.cvss_score,
            "package_name": self.package_name,
            "vulnerable_versions": self.vulnerable_versions,
            "patched_versions": self.patched_versions,
            "published_at": self.published_at,
            "is_critical": self.is_critical,
        }


@dataclass
class AdvisoryMatch:
    """Represents a match between an advisory and a local dependency."""
    advisory: SecurityAdvisory
    local_package: str
    local_version: Optional[str]
    is_vulnerable: bool
    requires_epp: bool  # Emergency Patch Protocol needed

    def to_dict(self) -> dict:
        return {
            "advisory": self.advisory.to_dict(),
            "local_package": self.local_package,
            "local_version": self.local_version,
            "is_vulnerable": self.is_vulnerable,
            "requires_epp": self.requires_epp,
        }


class DependencyScanner:
    """Scans local project for Python dependencies."""

    def __init__(self, project_root: Path):
        self.project_root = project_root
        self._dependencies: dict[str, Optional[str]] = {}

    def scan(self) -> dict[str, Optional[str]]:
        """
        Scan project for dependencies.

        Returns:
            Dict mapping package names to versions (or None if unpinned)
        """
        self._dependencies = {}

        # Check requirements.txt
        req_file = self.project_root / "requirements.txt"
        if req_file.exists():
            self._parse_requirements(req_file)

        # Check pyproject.toml
        pyproject = self.project_root / "pyproject.toml"
        if pyproject.exists():
            self._parse_pyproject(pyproject)

        # Check setup.py (basic parsing)
        setup_py = self.project_root / "setup.py"
        if setup_py.exists():
            self._parse_setup_py(setup_py)

        return self._dependencies

    def _parse_requirements(self, path: Path) -> None:
        """Parse requirements.txt format."""
        try:
            content = path.read_text()
            for line in content.splitlines():
                line = line.strip()
                if not line or line.startswith("#") or line.startswith("-"):
                    continue

                # Parse package==version, package>=version, etc.
                match = re.match(r"^([a-zA-Z0-9_-]+)([<>=!]+)?(.+)?$", line)
                if match:
                    pkg_name = match.group(1).lower().replace("-", "_")
                    version = match.group(3) if match.group(3) else None
                    self._dependencies[pkg_name] = version
        except Exception:
            pass

    def _parse_pyproject(self, path: Path) -> None:
        """Parse pyproject.toml for dependencies."""
        try:
            content = path.read_text()
            data = tomllib.loads(content)

            # Check [project.dependencies]
            deps = data.get("project", {}).get("dependencies", [])
            for dep in deps:
                match = re.match(r"^([a-zA-Z0-9_-]+)", dep)
                if match:
                    pkg_name = match.group(1).lower().replace("-", "_")
                    # Try to extract version
                    ver_match = re.search(r"[<>=!]+([0-9.]+)", dep)
                    version = ver_match.group(1) if ver_match else None
                    self._dependencies[pkg_name] = version

            # Check [tool.poetry.dependencies]
            poetry_deps = data.get("tool", {}).get("poetry", {}).get("dependencies", {})
            for pkg, ver in poetry_deps.items():
                if pkg.lower() != "python":
                    pkg_name = pkg.lower().replace("-", "_")
                    if isinstance(ver, str):
                        self._dependencies[pkg_name] = ver.lstrip("^~>=<!")
                    elif isinstance(ver, dict):
                        self._dependencies[pkg_name] = ver.get("version", "").lstrip("^~>=<!")
        except Exception:
            pass

    def _parse_setup_py(self, path: Path) -> None:
        """Basic parsing of setup.py install_requires."""
        try:
            content = path.read_text()
            # Find install_requires = [...]
            match = re.search(r"install_requires\s*=\s*\[(.*?)\]", content, re.DOTALL)
            if match:
                deps_str = match.group(1)
                # Extract quoted strings
                for dep in re.findall(r'["\']([^"\']+)["\']', deps_str):
                    pkg_match = re.match(r"^([a-zA-Z0-9_-]+)", dep)
                    if pkg_match:
                        pkg_name = pkg_match.group(1).lower().replace("-", "_")
                        self._dependencies[pkg_name] = None
        except Exception:
            pass


class GitHubAdvisoryClient:
    """
    Client for GitHub Security Advisory API.

    Uses the GraphQL API to fetch security advisories for the PIP ecosystem.
    """

    GRAPHQL_URL = "https://api.github.com/graphql"

    # GraphQL query for Python security advisories
    ADVISORIES_QUERY = """
    query($first: Int!, $ecosystem: SecurityAdvisoryEcosystem!) {
      securityAdvisories(
        first: $first,
        ecosystem: $ecosystem,
        orderBy: {field: PUBLISHED_AT, direction: DESC}
      ) {
        nodes {
          ghsaId
          summary
          description
          severity
          publishedAt
          updatedAt
          references {
            url
          }
          cwes(first: 5) {
            nodes {
              cweId
              name
            }
          }
          identifiers {
            type
            value
          }
          cvss {
            score
          }
          vulnerabilities(first: 10) {
            nodes {
              package {
                ecosystem
                name
              }
              vulnerableVersionRange
              firstPatchedVersion {
                identifier
              }
            }
          }
        }
      }
    }
    """

    def __init__(self, token: Optional[str] = None):
        """
        Initialize client.

        Args:
            token: GitHub API token (optional but recommended for rate limits)
        """
        self.token = token

    def fetch_advisories(self, count: int = 10) -> list[SecurityAdvisory]:
        """
        Fetch latest Python security advisories.

        Args:
            count: Number of advisories to fetch

        Returns:
            List of SecurityAdvisory objects
        """
        query = {
            "query": self.ADVISORIES_QUERY,
            "variables": {
                "first": count,
                "ecosystem": "PIP",
            }
        }

        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
        }

        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"

        try:
            data = json.dumps(query).encode("utf-8")
            request = urllib.request.Request(
                self.GRAPHQL_URL,
                data=data,
                headers=headers,
                method="POST"
            )

            with urllib.request.urlopen(request, timeout=30) as response:
                result = json.loads(response.read().decode("utf-8"))

            if "errors" in result:
                raise Exception(f"GraphQL errors: {result['errors']}")

            return self._parse_response(result)

        except urllib.error.HTTPError as e:
            if e.code == 401:
                print("[Watchtower] GitHub API auth required - using mock data")
            elif e.code == 403:
                print("[Watchtower] GitHub API rate limited - using mock data")
            else:
                print(f"[Watchtower] GitHub API error {e.code} - using mock data")
            return self._get_mock_advisories()
        except Exception as e:
            print(f"[Watchtower] API access failed ({e}) - using mock data")
            # Return mock data for testing without API access
            return self._get_mock_advisories()

    def _parse_response(self, response: dict) -> list[SecurityAdvisory]:
        """Parse GraphQL response into SecurityAdvisory objects."""
        advisories = []

        nodes = response.get("data", {}).get("securityAdvisories", {}).get("nodes", [])

        for node in nodes:
            # Extract CVE ID
            cve_id = None
            for ident in node.get("identifiers", []):
                if ident.get("type") == "CVE":
                    cve_id = ident.get("value")
                    break

            # Extract CVSS score
            cvss_score = node.get("cvss", {}).get("score", 0.0) or 0.0

            # Extract references
            refs = [r.get("url") for r in node.get("references", []) if r.get("url")]

            # Extract CWEs
            cwes = [c.get("cweId") for c in node.get("cwes", {}).get("nodes", []) if c.get("cweId")]

            # Process each vulnerable package
            for vuln in node.get("vulnerabilities", {}).get("nodes", []):
                pkg = vuln.get("package", {})
                if pkg.get("ecosystem") != "PIP":
                    continue

                patched = vuln.get("firstPatchedVersion", {})

                advisory = SecurityAdvisory(
                    ghsa_id=node.get("ghsaId", ""),
                    cve_id=cve_id,
                    summary=node.get("summary", ""),
                    description=node.get("description", "")[:500],
                    severity=ThreatLevel.from_severity(node.get("severity", "unknown")),
                    cvss_score=cvss_score,
                    package_name=pkg.get("name", "").lower(),
                    vulnerable_versions=vuln.get("vulnerableVersionRange", ""),
                    patched_versions=patched.get("identifier") if patched else None,
                    published_at=node.get("publishedAt", ""),
                    updated_at=node.get("updatedAt", ""),
                    references=refs,
                    cwes=cwes,
                )

                advisories.append(advisory)

        return advisories

    def _get_mock_advisories(self) -> list[SecurityAdvisory]:
        """Return mock advisories for testing without API access."""
        return [
            SecurityAdvisory(
                ghsa_id="GHSA-test-0001",
                cve_id="CVE-2026-11409",
                summary="RAG-Injection vulnerability in PDF parsing",
                description="Malicious PDF documents can inject commands into RAG pipelines.",
                severity=ThreatLevel.CRITICAL,
                cvss_score=9.8,
                package_name="pypdf",
                vulnerable_versions="< 3.17.0",
                patched_versions="3.17.0",
                published_at="2026-01-10T00:00:00Z",
                updated_at="2026-01-10T00:00:00Z",
                references=["https://example.com/cve-2026-11409"],
                cwes=["CWE-94"],
            ),
            SecurityAdvisory(
                ghsa_id="GHSA-test-0002",
                cve_id="CVE-2026-22606",
                summary="Pickle bypass in security scanner",
                description="Fickling scanner can be bypassed using runpy module.",
                severity=ThreatLevel.HIGH,
                cvss_score=8.8,
                package_name="fickling",
                vulnerable_versions="< 0.1.7",
                patched_versions="0.1.7",
                published_at="2026-01-12T00:00:00Z",
                updated_at="2026-01-12T00:00:00Z",
                references=["https://example.com/cve-2026-22606"],
                cwes=["CWE-502"],
            ),
            SecurityAdvisory(
                ghsa_id="GHSA-test-0003",
                cve_id="CVE-2026-4055",
                summary="Type-hint poisoning in Pydantic",
                description="Malformed type hints can cause memory corruption.",
                severity=ThreatLevel.HIGH,
                cvss_score=7.5,
                package_name="pydantic",
                vulnerable_versions="< 2.6.0",
                patched_versions="2.6.0",
                published_at="2026-01-08T00:00:00Z",
                updated_at="2026-01-08T00:00:00Z",
                references=["https://example.com/cve-2026-4055"],
                cwes=["CWE-843"],
            ),
            SecurityAdvisory(
                ghsa_id="GHSA-test-0004",
                cve_id="CVE-2026-0921",
                summary="Dependency confusion in pip",
                description="Private packages can be hijacked by public versions.",
                severity=ThreatLevel.CRITICAL,
                cvss_score=9.1,
                package_name="pip",
                vulnerable_versions="< 24.0",
                patched_versions="24.0",
                published_at="2026-01-05T00:00:00Z",
                updated_at="2026-01-05T00:00:00Z",
                references=["https://example.com/cve-2026-0921"],
                cwes=["CWE-427"],
            ),
            SecurityAdvisory(
                ghsa_id="GHSA-test-0005",
                cve_id="CVE-2026-99999",
                summary="Remote code execution in requests",
                description="Malformed URLs can lead to code execution.",
                severity=ThreatLevel.CRITICAL,
                cvss_score=9.8,
                package_name="requests",
                vulnerable_versions="< 2.32.0",
                patched_versions="2.32.0",
                published_at="2026-01-11T00:00:00Z",
                updated_at="2026-01-11T00:00:00Z",
                references=["https://example.com/cve-2026-99999"],
                cwes=["CWE-94"],
            ),
        ]


class Watchtower:
    """
    Sentinel Watchtower - Autonomous Security Monitor.

    Monitors the GitHub Security Advisory Database for vulnerabilities
    affecting local project dependencies and triggers defensive actions.
    """

    def __init__(
        self,
        project_root: Path,
        github_token: Optional[str] = None,
        on_threat_detected: Optional[Callable[[AdvisoryMatch], Any]] = None,
        on_critical_threat: Optional[Callable[[AdvisoryMatch], Any]] = None,
    ):
        """
        Initialize Watchtower.

        Args:
            project_root: Root directory of the project to monitor
            github_token: GitHub API token for authenticated requests
            on_threat_detected: Callback for any threat detection
            on_critical_threat: Callback for critical (CVSS >= 9.0) threats
        """
        self.project_root = project_root
        self.client = GitHubAdvisoryClient(token=github_token)
        self.scanner = DependencyScanner(project_root)
        self.on_threat_detected = on_threat_detected
        self.on_critical_threat = on_critical_threat

        self._last_scan: Optional[datetime] = None
        self._known_advisories: set[str] = set()
        self._matches: list[AdvisoryMatch] = []

    def scan(self, advisory_count: int = 10) -> list[AdvisoryMatch]:
        """
        Scan for vulnerabilities affecting local dependencies.

        Args:
            advisory_count: Number of recent advisories to check

        Returns:
            List of AdvisoryMatch objects for affected dependencies
        """
        # Scan local dependencies
        local_deps = self.scanner.scan()

        # Fetch latest advisories
        advisories = self.client.fetch_advisories(count=advisory_count)

        # Find matches
        self._matches = []

        for advisory in advisories:
            # Normalize package name for comparison
            pkg_name = advisory.package_name.lower().replace("-", "_")

            if pkg_name in local_deps:
                local_version = local_deps.get(pkg_name)

                # Check if version is vulnerable (simplified check)
                is_vulnerable = self._check_vulnerable(
                    local_version,
                    advisory.vulnerable_versions,
                    advisory.patched_versions,
                )

                match = AdvisoryMatch(
                    advisory=advisory,
                    local_package=pkg_name,
                    local_version=local_version,
                    is_vulnerable=is_vulnerable,
                    requires_epp=advisory.is_critical and is_vulnerable,
                )

                self._matches.append(match)

                # Trigger callbacks
                if self.on_threat_detected:
                    self.on_threat_detected(match)

                if match.requires_epp and self.on_critical_threat:
                    self.on_critical_threat(match)

        self._last_scan = datetime.now()

        return self._matches

    def _check_vulnerable(
        self,
        local_version: Optional[str],
        vulnerable_range: str,
        patched_version: Optional[str],
    ) -> bool:
        """
        Check if local version falls within vulnerable range.

        This is a simplified check. For production, use packaging.version.
        """
        if not local_version:
            # Unknown version - assume vulnerable for safety
            return True

        if not patched_version:
            # No patch available - vulnerable
            return True

        # Simple version comparison (works for most cases)
        try:
            local_parts = [int(p) for p in local_version.split(".")[:3]]
            patched_parts = [int(p) for p in patched_version.split(".")[:3]]

            # Pad to same length
            while len(local_parts) < len(patched_parts):
                local_parts.append(0)
            while len(patched_parts) < len(local_parts):
                patched_parts.append(0)

            # Vulnerable if local < patched
            return local_parts < patched_parts
        except (ValueError, AttributeError):
            return True  # Assume vulnerable if parsing fails

    async def watch(
        self,
        interval_seconds: int = 300,
        max_iterations: Optional[int] = None,
    ) -> None:
        """
        Continuously monitor for new vulnerabilities.

        Args:
            interval_seconds: Seconds between scans
            max_iterations: Maximum scan iterations (None for infinite)
        """
        iteration = 0

        while max_iterations is None or iteration < max_iterations:
            print(f"[Watchtower] Scanning for threats... ({datetime.now().isoformat()})")

            matches = self.scan()

            critical = [m for m in matches if m.requires_epp]
            high = [m for m in matches if m.advisory.severity == ThreatLevel.HIGH and m.is_vulnerable]

            if critical:
                print(f"[Watchtower] CRITICAL: {len(critical)} threats require EPP!")
                for match in critical:
                    print(f"  - {match.advisory.display_id}: {match.local_package}")

            if high:
                print(f"[Watchtower] HIGH: {len(high)} high-severity threats detected")

            if not critical and not high:
                print(f"[Watchtower] All clear. {len(matches)} advisories checked.")

            iteration += 1
            await asyncio.sleep(interval_seconds)

    def get_threat_summary(self) -> dict:
        """Get summary of current threat status."""
        critical = [m for m in self._matches if m.requires_epp]
        high = [m for m in self._matches if m.advisory.severity == ThreatLevel.HIGH and m.is_vulnerable]
        medium = [m for m in self._matches if m.advisory.severity == ThreatLevel.MEDIUM and m.is_vulnerable]

        return {
            "last_scan": self._last_scan.isoformat() if self._last_scan else None,
            "total_advisories_checked": len(self._matches),
            "critical_threats": len(critical),
            "high_threats": len(high),
            "medium_threats": len(medium),
            "epp_required": len(critical) > 0,
            "threats": [m.to_dict() for m in self._matches if m.is_vulnerable],
        }


# CLI interface
def main():
    """Run Watchtower scan from command line."""
    import sys

    project_root = Path.cwd()
    if len(sys.argv) > 1:
        project_root = Path(sys.argv[1])

    print(f"Watchtower scanning: {project_root}")
    print("=" * 60)

    watchtower = Watchtower(project_root)
    matches = watchtower.scan(advisory_count=10)

    summary = watchtower.get_threat_summary()

    print(f"\nScan Complete: {summary['last_scan']}")
    print(f"Advisories Checked: {summary['total_advisories_checked']}")
    print(f"Critical Threats: {summary['critical_threats']}")
    print(f"High Threats: {summary['high_threats']}")
    print(f"EPP Required: {summary['epp_required']}")

    if summary['threats']:
        print("\n" + "=" * 60)
        print("VULNERABLE DEPENDENCIES:")
        print("=" * 60)

        for threat in summary['threats']:
            adv = threat['advisory']
            print(f"\n[{adv['severity']}] {adv['cve_id'] or adv['ghsa_id']}")
            print(f"  Package: {threat['local_package']} (v{threat['local_version'] or 'unknown'})")
            print(f"  Summary: {adv['summary']}")
            print(f"  Patched: {adv['patched_versions'] or 'No patch available'}")
            if threat['requires_epp']:
                print(f"  ACTION: EMERGENCY PATCH PROTOCOL REQUIRED")


if __name__ == "__main__":
    main()
