"""
Security Feeds - Ingesters for structured security data sources.

Ingests CVE data, security advisories, and exploit information from
well-defined, reliable sources:
- NVD (National Vulnerability Database): Official CVE data
- GitHub Security Advisories: Open source vulnerability data
- Exploit-DB: Known exploits and PoCs

All ingesters produce SecuritySignal objects for downstream processing.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import re
from abc import ABC, abstractmethod
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Optional
from urllib.parse import urljoin

import aiohttp

from bounty_hunter.strategy.types import (
    SecuritySignal,
    SignalSource,
    ThreatSeverity,
    VulnerabilityCategory,
)

logger = logging.getLogger(__name__)


# CWE to Category mapping
CWE_CATEGORY_MAP: dict[str, VulnerabilityCategory] = {
    # Injection
    "CWE-78": VulnerabilityCategory.INJECTION,  # OS Command Injection
    "CWE-79": VulnerabilityCategory.XSS,  # XSS
    "CWE-89": VulnerabilityCategory.INJECTION,  # SQL Injection
    "CWE-90": VulnerabilityCategory.INJECTION,  # LDAP Injection
    "CWE-91": VulnerabilityCategory.INJECTION,  # XML Injection
    "CWE-94": VulnerabilityCategory.INJECTION,  # Code Injection
    "CWE-95": VulnerabilityCategory.INJECTION,  # Eval Injection
    "CWE-96": VulnerabilityCategory.INJECTION,  # Static Code Injection
    "CWE-917": VulnerabilityCategory.INJECTION,  # Expression Language Injection
    # Authentication/Authorization
    "CWE-287": VulnerabilityCategory.AUTHENTICATION,  # Improper Authentication
    "CWE-306": VulnerabilityCategory.AUTHENTICATION,  # Missing Authentication
    "CWE-862": VulnerabilityCategory.AUTHORIZATION,  # Missing Authorization
    "CWE-863": VulnerabilityCategory.AUTHORIZATION,  # Incorrect Authorization
    "CWE-269": VulnerabilityCategory.AUTHORIZATION,  # Improper Privilege Management
    # Path Traversal
    "CWE-22": VulnerabilityCategory.PATH_TRAVERSAL,  # Path Traversal
    "CWE-23": VulnerabilityCategory.PATH_TRAVERSAL,  # Relative Path Traversal
    "CWE-36": VulnerabilityCategory.PATH_TRAVERSAL,  # Absolute Path Traversal
    # Deserialization
    "CWE-502": VulnerabilityCategory.DESERIALIZATION,  # Unsafe Deserialization
    # Cryptographic
    "CWE-326": VulnerabilityCategory.CRYPTOGRAPHIC,  # Inadequate Encryption
    "CWE-327": VulnerabilityCategory.CRYPTOGRAPHIC,  # Use of Broken Crypto
    "CWE-328": VulnerabilityCategory.CRYPTOGRAPHIC,  # Reversible One-Way Hash
    "CWE-330": VulnerabilityCategory.CRYPTOGRAPHIC,  # Insufficient Randomness
    # Memory
    "CWE-119": VulnerabilityCategory.MEMORY,  # Buffer Overflow
    "CWE-120": VulnerabilityCategory.MEMORY,  # Buffer Copy
    "CWE-125": VulnerabilityCategory.MEMORY,  # Out-of-bounds Read
    "CWE-416": VulnerabilityCategory.MEMORY,  # Use After Free
    "CWE-787": VulnerabilityCategory.MEMORY,  # Out-of-bounds Write
    # SSRF
    "CWE-918": VulnerabilityCategory.SSRF,  # SSRF
    # Information Disclosure
    "CWE-200": VulnerabilityCategory.INFORMATION_DISCLOSURE,  # Info Exposure
    "CWE-209": VulnerabilityCategory.INFORMATION_DISCLOSURE,  # Error Message Info Leak
    # DoS
    "CWE-400": VulnerabilityCategory.DENIAL_OF_SERVICE,  # Resource Exhaustion
    "CWE-770": VulnerabilityCategory.DENIAL_OF_SERVICE,  # Allocation without Limits
}

# Language detection patterns
LANGUAGE_PATTERNS: dict[str, list[str]] = {
    "python": ["python", "django", "flask", "fastapi", "pip", "pypi", ".py"],
    "javascript": ["javascript", "node", "npm", "react", "vue", "angular", "express", ".js"],
    "rust": ["rust", "cargo", "crate", ".rs"],
    "solidity": ["solidity", "ethereum", "smart contract", "evm", ".sol"],
    "go": ["golang", "go module", ".go"],
    "java": ["java", "maven", "gradle", "spring", ".jar"],
    "ruby": ["ruby", "rails", "gem", ".rb"],
    "php": ["php", "composer", "laravel", "symfony", ".php"],
}


def cvss_to_severity(score: Optional[float]) -> ThreatSeverity:
    """Convert CVSS score to ThreatSeverity."""
    if score is None:
        return ThreatSeverity.UNKNOWN
    if score >= 9.0:
        return ThreatSeverity.CRITICAL
    if score >= 7.0:
        return ThreatSeverity.HIGH
    if score >= 4.0:
        return ThreatSeverity.MEDIUM
    if score > 0:
        return ThreatSeverity.LOW
    return ThreatSeverity.UNKNOWN


def detect_languages(text: str) -> list[str]:
    """Detect programming languages mentioned in text."""
    text_lower = text.lower()
    detected = []
    for lang, patterns in LANGUAGE_PATTERNS.items():
        if any(p in text_lower for p in patterns):
            detected.append(lang)
    return detected


def cwe_to_categories(cwe_ids: list[str]) -> list[VulnerabilityCategory]:
    """Map CWE IDs to vulnerability categories."""
    categories = set()
    for cwe in cwe_ids:
        # Normalize CWE format
        if not cwe.startswith("CWE-"):
            cwe = f"CWE-{cwe}"
        if cwe in CWE_CATEGORY_MAP:
            categories.add(CWE_CATEGORY_MAP[cwe])
    return list(categories) if categories else [VulnerabilityCategory.OTHER]


class SecurityFeedIngester(ABC):
    """Base class for security feed ingesters."""

    source: SignalSource = SignalSource.CUSTOM_FEED

    def __init__(
        self,
        cache_dir: Optional[Path] = None,
        cache_ttl_hours: int = 24,
    ):
        """
        Initialize the ingester.

        Args:
            cache_dir: Directory to cache feed data
            cache_ttl_hours: Cache time-to-live in hours
        """
        self.cache_dir = cache_dir or Path(".agent-builder/intel_cache")
        self.cache_ttl = timedelta(hours=cache_ttl_hours)
        self.cache_dir.mkdir(parents=True, exist_ok=True)

    @abstractmethod
    async def fetch_signals(
        self,
        since: Optional[datetime] = None,
        limit: int = 100,
    ) -> list[SecuritySignal]:
        """
        Fetch security signals from the feed.

        Args:
            since: Only fetch signals published after this time
            limit: Maximum number of signals to fetch

        Returns:
            List of SecuritySignal objects
        """
        pass

    def _cache_key(self, params: dict) -> str:
        """Generate cache key from parameters."""
        key_str = json.dumps(params, sort_keys=True)
        return hashlib.md5(key_str.encode()).hexdigest()

    def _get_cached(self, key: str) -> Optional[dict]:
        """Get cached data if not expired."""
        cache_file = self.cache_dir / f"{key}.json"
        if not cache_file.exists():
            return None

        try:
            data = json.loads(cache_file.read_text())
            cached_at = datetime.fromisoformat(data["cached_at"])
            if datetime.now() - cached_at < self.cache_ttl:
                return data["payload"]
        except (json.JSONDecodeError, KeyError):
            pass
        return None

    def _set_cached(self, key: str, payload: dict) -> None:
        """Cache data."""
        cache_file = self.cache_dir / f"{key}.json"
        data = {
            "cached_at": datetime.now().isoformat(),
            "payload": payload,
        }
        cache_file.write_text(json.dumps(data))


class NVDFeedIngester(SecurityFeedIngester):
    """
    National Vulnerability Database (NVD) feed ingester.

    Uses NVD 2.0 API to fetch CVE data. This is the authoritative source
    for CVE information in the US.

    API docs: https://nvd.nist.gov/developers/vulnerabilities
    """

    source = SignalSource.NVD
    BASE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

    def __init__(
        self,
        api_key: Optional[str] = None,
        cache_dir: Optional[Path] = None,
        cache_ttl_hours: int = 6,
    ):
        """
        Initialize NVD ingester.

        Args:
            api_key: NVD API key (optional, but recommended for higher rate limits)
            cache_dir: Cache directory
            cache_ttl_hours: Cache TTL
        """
        super().__init__(cache_dir, cache_ttl_hours)
        self.api_key = api_key
        # NVD rate limits: 5 requests/30s without key, 50 requests/30s with key
        self._rate_limit_delay = 6.0 if not api_key else 0.6

    async def fetch_signals(
        self,
        since: Optional[datetime] = None,
        limit: int = 100,
    ) -> list[SecuritySignal]:
        """Fetch CVEs from NVD."""
        signals = []

        # Build query parameters
        params: dict[str, Any] = {
            "resultsPerPage": min(limit, 2000),  # NVD max is 2000
        }

        if since:
            # NVD uses pubStartDate/pubEndDate format
            params["pubStartDate"] = since.strftime("%Y-%m-%dT%H:%M:%S.000")
            params["pubEndDate"] = datetime.now().strftime("%Y-%m-%dT%H:%M:%S.000")

        # Check cache
        cache_key = self._cache_key({"source": "nvd", **params})
        cached = self._get_cached(cache_key)

        if cached:
            logger.info(f"Using cached NVD data ({len(cached.get('vulnerabilities', []))} CVEs)")
            return self._parse_nvd_response(cached)

        # Fetch from API
        headers = {}
        if self.api_key:
            headers["apiKey"] = self.api_key

        try:
            async with aiohttp.ClientSession() as session:
                async with session.get(
                    self.BASE_URL,
                    params=params,
                    headers=headers,
                    timeout=aiohttp.ClientTimeout(total=60),
                ) as response:
                    if response.status == 200:
                        data = await response.json()
                        self._set_cached(cache_key, data)
                        signals = self._parse_nvd_response(data)
                        logger.info(f"Fetched {len(signals)} CVEs from NVD")
                    elif response.status == 403:
                        logger.warning("NVD API rate limited. Consider using an API key.")
                    else:
                        logger.error(f"NVD API error: {response.status}")

        except asyncio.TimeoutError:
            logger.error("NVD API timeout")
        except aiohttp.ClientError as e:
            logger.error(f"NVD API connection error: {e}")

        return signals[:limit]

    def _parse_nvd_response(self, data: dict) -> list[SecuritySignal]:
        """Parse NVD API response into SecuritySignal objects."""
        signals = []

        for item in data.get("vulnerabilities", []):
            cve = item.get("cve", {})
            cve_id = cve.get("id", "")

            if not cve_id:
                continue

            # Get description (prefer English)
            descriptions = cve.get("descriptions", [])
            description = ""
            for desc in descriptions:
                if desc.get("lang") == "en":
                    description = desc.get("value", "")
                    break
            if not description and descriptions:
                description = descriptions[0].get("value", "")

            # Get CVSS score
            cvss_score = None
            metrics = cve.get("metrics", {})

            # Try CVSS v3.1, then v3.0, then v2
            for version in ["cvssMetricV31", "cvssMetricV30", "cvssMetricV2"]:
                if version in metrics and metrics[version]:
                    cvss_data = metrics[version][0].get("cvssData", {})
                    cvss_score = cvss_data.get("baseScore")
                    break

            # Get CWE IDs
            cwe_ids = []
            for weakness in cve.get("weaknesses", []):
                for desc in weakness.get("description", []):
                    if desc.get("value", "").startswith("CWE-"):
                        cwe_ids.append(desc["value"])

            # Get published date
            published_str = cve.get("published")
            published_at = None
            if published_str:
                try:
                    published_at = datetime.fromisoformat(published_str.replace("Z", "+00:00"))
                except ValueError:
                    pass

            # Get references
            references = [
                ref.get("url", "")
                for ref in cve.get("references", [])
                if ref.get("url")
            ]

            # Check for exploit references
            exploit_available = any(
                "exploit" in ref.lower() or "poc" in ref.lower()
                for ref in references
            )

            # Create signal
            signal = SecuritySignal(
                id=cve_id,
                source=self.source,
                title=cve_id,  # CVE ID as title
                description=description,
                severity=cvss_to_severity(cvss_score),
                cvss_score=cvss_score,
                cwe_ids=cwe_ids,
                categories=cwe_to_categories(cwe_ids),
                affected_languages=detect_languages(description),
                published_at=published_at,
                references=references[:10],  # Limit references
                exploit_available=exploit_available,
                raw_data={"cve": cve},
            )
            signals.append(signal)

        return signals


class GitHubAdvisoryIngester(SecurityFeedIngester):
    """
    GitHub Security Advisories ingester.

    Uses GitHub's GraphQL API to fetch security advisories from the
    GitHub Advisory Database. Excellent source for open source vulnerabilities.

    API docs: https://docs.github.com/en/graphql/reference/objects#securityadvisory
    """

    source = SignalSource.GITHUB_ADVISORY
    GRAPHQL_URL = "https://api.github.com/graphql"

    QUERY = """
    query($first: Int!, $after: String, $publishedSince: DateTime) {
      securityAdvisories(
        first: $first
        after: $after
        publishedSince: $publishedSince
        orderBy: {field: PUBLISHED_AT, direction: DESC}
      ) {
        pageInfo {
          hasNextPage
          endCursor
        }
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
          cwes(first: 10) {
            nodes {
              cweId
              name
            }
          }
          vulnerabilities(first: 20) {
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

    def __init__(
        self,
        github_token: Optional[str] = None,
        cache_dir: Optional[Path] = None,
        cache_ttl_hours: int = 1,
    ):
        """
        Initialize GitHub Advisory ingester.

        Args:
            github_token: GitHub personal access token (required)
            cache_dir: Cache directory
            cache_ttl_hours: Cache TTL
        """
        super().__init__(cache_dir, cache_ttl_hours)
        self.github_token = github_token

    async def fetch_signals(
        self,
        since: Optional[datetime] = None,
        limit: int = 100,
    ) -> list[SecuritySignal]:
        """Fetch advisories from GitHub."""
        if not self.github_token:
            logger.warning("GitHub token not provided. Skipping GitHub Advisory feed.")
            return []

        signals = []

        # Build query variables
        variables: dict[str, Any] = {
            "first": min(limit, 100),  # GitHub max is 100 per page
        }
        if since:
            variables["publishedSince"] = since.isoformat()

        # Check cache
        cache_key = self._cache_key({"source": "github", **variables})
        cached = self._get_cached(cache_key)

        if cached:
            logger.info(f"Using cached GitHub Advisory data")
            return self._parse_github_response(cached)

        # Fetch from API
        headers = {
            "Authorization": f"Bearer {self.github_token}",
            "Content-Type": "application/json",
        }

        try:
            async with aiohttp.ClientSession() as session:
                async with session.post(
                    self.GRAPHQL_URL,
                    json={"query": self.QUERY, "variables": variables},
                    headers=headers,
                    timeout=aiohttp.ClientTimeout(total=30),
                ) as response:
                    if response.status == 200:
                        data = await response.json()
                        if "errors" in data:
                            logger.error(f"GitHub GraphQL errors: {data['errors']}")
                        else:
                            self._set_cached(cache_key, data)
                            signals = self._parse_github_response(data)
                            logger.info(f"Fetched {len(signals)} advisories from GitHub")
                    else:
                        logger.error(f"GitHub API error: {response.status}")

        except asyncio.TimeoutError:
            logger.error("GitHub API timeout")
        except aiohttp.ClientError as e:
            logger.error(f"GitHub API connection error: {e}")

        return signals[:limit]

    def _parse_github_response(self, data: dict) -> list[SecuritySignal]:
        """Parse GitHub GraphQL response into SecuritySignal objects."""
        signals = []

        advisories = data.get("data", {}).get("securityAdvisories", {}).get("nodes", [])

        for advisory in advisories:
            ghsa_id = advisory.get("ghsaId", "")
            if not ghsa_id:
                continue

            # Map GitHub severity to our severity
            gh_severity = advisory.get("severity", "MODERATE").upper()
            severity_map = {
                "CRITICAL": ThreatSeverity.CRITICAL,
                "HIGH": ThreatSeverity.HIGH,
                "MODERATE": ThreatSeverity.MEDIUM,
                "LOW": ThreatSeverity.LOW,
            }
            severity = severity_map.get(gh_severity, ThreatSeverity.MEDIUM)

            # Get CWE IDs
            cwe_ids = [
                cwe.get("cweId", "")
                for cwe in advisory.get("cwes", {}).get("nodes", [])
                if cwe.get("cweId")
            ]

            # Get affected packages and detect languages
            affected_products = []
            affected_languages = set()
            ecosystem_lang_map = {
                "npm": "javascript",
                "pip": "python",
                "go": "go",
                "maven": "java",
                "nuget": "csharp",
                "rubygems": "ruby",
                "composer": "php",
                "cargo": "rust",
            }

            for vuln in advisory.get("vulnerabilities", {}).get("nodes", []):
                pkg = vuln.get("package", {})
                ecosystem = pkg.get("ecosystem", "").lower()
                pkg_name = pkg.get("name", "")

                if pkg_name:
                    affected_products.append(f"{ecosystem}:{pkg_name}")
                if ecosystem in ecosystem_lang_map:
                    affected_languages.add(ecosystem_lang_map[ecosystem])

            # Parse dates
            published_str = advisory.get("publishedAt")
            published_at = None
            if published_str:
                try:
                    published_at = datetime.fromisoformat(published_str.replace("Z", "+00:00"))
                except ValueError:
                    pass

            # Get references
            references = [
                ref.get("url", "")
                for ref in advisory.get("references", [])
                if ref.get("url")
            ]

            signal = SecuritySignal(
                id=ghsa_id,
                source=self.source,
                title=advisory.get("summary", ghsa_id),
                description=advisory.get("description", ""),
                severity=severity,
                cwe_ids=cwe_ids,
                categories=cwe_to_categories(cwe_ids),
                affected_products=affected_products,
                affected_languages=list(affected_languages),
                published_at=published_at,
                references=references[:10],
                raw_data={"advisory": advisory},
            )
            signals.append(signal)

        return signals


class ExploitDBIngester(SecurityFeedIngester):
    """
    Exploit Database ingester.

    Fetches known exploits from Exploit-DB. This is valuable for identifying
    vulnerabilities that have active exploits in the wild.

    Note: Uses the exploit-db CSV files (updated daily) rather than scraping.
    Files available at: https://gitlab.com/exploit-database/exploitdb
    """

    source = SignalSource.EXPLOIT_DB
    CSV_URL = "https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv"

    def __init__(
        self,
        cache_dir: Optional[Path] = None,
        cache_ttl_hours: int = 24,
    ):
        """Initialize Exploit-DB ingester."""
        super().__init__(cache_dir, cache_ttl_hours)

    async def fetch_signals(
        self,
        since: Optional[datetime] = None,
        limit: int = 100,
    ) -> list[SecuritySignal]:
        """Fetch exploits from Exploit-DB."""
        signals = []

        # Check cache
        cache_key = self._cache_key({"source": "exploitdb", "date": datetime.now().date().isoformat()})
        cached = self._get_cached(cache_key)

        if cached:
            logger.info("Using cached Exploit-DB data")
            return self._filter_by_date(cached, since, limit)

        try:
            async with aiohttp.ClientSession() as session:
                async with session.get(
                    self.CSV_URL,
                    timeout=aiohttp.ClientTimeout(total=120),
                ) as response:
                    if response.status == 200:
                        csv_text = await response.text()
                        signals = self._parse_csv(csv_text)
                        # Cache the parsed signals
                        self._set_cached(cache_key, [s.to_dict() for s in signals])
                        logger.info(f"Fetched {len(signals)} exploits from Exploit-DB")
                    else:
                        logger.error(f"Exploit-DB error: {response.status}")

        except asyncio.TimeoutError:
            logger.error("Exploit-DB timeout")
        except aiohttp.ClientError as e:
            logger.error(f"Exploit-DB connection error: {e}")

        return self._filter_by_date([s.to_dict() for s in signals], since, limit)

    def _parse_csv(self, csv_text: str) -> list[SecuritySignal]:
        """Parse Exploit-DB CSV into SecuritySignal objects."""
        import csv
        from io import StringIO

        signals = []
        reader = csv.DictReader(StringIO(csv_text))

        for row in reader:
            try:
                exploit_id = row.get("id", "")
                if not exploit_id:
                    continue

                # Parse date
                date_str = row.get("date_published", "")
                published_at = None
                if date_str:
                    try:
                        published_at = datetime.strptime(date_str, "%Y-%m-%d")
                    except ValueError:
                        pass

                # Detect language from platform/type
                platform = row.get("platform", "").lower()
                exploit_type = row.get("type", "").lower()
                description = row.get("description", "")

                languages = detect_languages(f"{platform} {exploit_type} {description}")

                # Determine category from type
                categories = [VulnerabilityCategory.OTHER]
                if "sql" in exploit_type:
                    categories = [VulnerabilityCategory.INJECTION]
                elif "xss" in exploit_type:
                    categories = [VulnerabilityCategory.XSS]
                elif "overflow" in exploit_type:
                    categories = [VulnerabilityCategory.MEMORY]
                elif "traversal" in exploit_type or "lfi" in exploit_type:
                    categories = [VulnerabilityCategory.PATH_TRAVERSAL]
                elif "injection" in exploit_type:
                    categories = [VulnerabilityCategory.INJECTION]

                signal = SecuritySignal(
                    id=f"EDB-{exploit_id}",
                    source=self.source,
                    title=description[:200] if description else f"Exploit {exploit_id}",
                    description=description,
                    severity=ThreatSeverity.HIGH,  # Exploits are generally high severity
                    affected_languages=languages,
                    categories=categories,
                    published_at=published_at,
                    exploit_available=True,
                    exploit_url=f"https://www.exploit-db.com/exploits/{exploit_id}",
                    raw_data=dict(row),
                )
                signals.append(signal)

            except Exception as e:
                logger.debug(f"Error parsing exploit row: {e}")
                continue

        return signals

    def _filter_by_date(
        self,
        signals_data: list[dict],
        since: Optional[datetime],
        limit: int,
    ) -> list[SecuritySignal]:
        """Filter cached signals by date and limit."""
        signals = [SecuritySignal.from_dict(s) for s in signals_data]

        if since:
            signals = [
                s for s in signals
                if s.published_at and s.published_at >= since
            ]

        # Sort by date descending
        signals.sort(key=lambda s: s.published_at or datetime.min, reverse=True)

        return signals[:limit]


class AggregatedFeedIngester:
    """
    Aggregates signals from multiple security feeds.

    Provides a single interface to fetch from all configured sources.
    """

    def __init__(
        self,
        nvd_api_key: Optional[str] = None,
        github_token: Optional[str] = None,
        cache_dir: Optional[Path] = None,
    ):
        """
        Initialize aggregated ingester.

        Args:
            nvd_api_key: NVD API key (optional)
            github_token: GitHub token (required for GitHub feed)
            cache_dir: Cache directory
        """
        self.ingesters: list[SecurityFeedIngester] = [
            NVDFeedIngester(api_key=nvd_api_key, cache_dir=cache_dir),
            GitHubAdvisoryIngester(github_token=github_token, cache_dir=cache_dir),
            ExploitDBIngester(cache_dir=cache_dir),
        ]

    async def fetch_all(
        self,
        since: Optional[datetime] = None,
        limit_per_source: int = 50,
    ) -> tuple[list[SecuritySignal], list[SignalSource]]:
        """
        Fetch signals from all sources.

        Args:
            since: Only fetch signals after this time
            limit_per_source: Maximum signals per source

        Returns:
            Tuple of (signals, failed_sources)
        """
        all_signals: list[SecuritySignal] = []
        failed_sources: list[SignalSource] = []

        # Fetch from all sources concurrently
        tasks = [
            ingester.fetch_signals(since=since, limit=limit_per_source)
            for ingester in self.ingesters
        ]

        results = await asyncio.gather(*tasks, return_exceptions=True)

        for ingester, result in zip(self.ingesters, results):
            if isinstance(result, Exception):
                logger.error(f"Failed to fetch from {ingester.source}: {result}")
                failed_sources.append(ingester.source)
            else:
                all_signals.extend(result)

        # Deduplicate by ID
        seen_ids = set()
        unique_signals = []
        for signal in all_signals:
            if signal.id not in seen_ids:
                seen_ids.add(signal.id)
                unique_signals.append(signal)

        logger.info(
            f"Aggregated {len(unique_signals)} unique signals from "
            f"{len(self.ingesters) - len(failed_sources)} sources"
        )

        return unique_signals, failed_sources
