#!/usr/bin/env python3
"""
Code4rena Scout - Fetch audit findings from Code4rena competitions.

Code4rena is a competitive audit platform where security researchers
compete to find vulnerabilities. All findings are publicly available
after the contest ends.

Data source: https://github.com/code-423n4/
Finding format: Markdown with structured sections (Summary, Vulnerability Detail, etc.)

Usage:
    from bounty_hunter.platforms import Code4renaScout

    scout = Code4renaScout()
    exploits = await scout.fetch_exploits(ecosystem="ethereum", limit=50)
"""

from __future__ import annotations

import asyncio
import logging
import re
from typing import Optional
from pathlib import Path

from bounty_hunter.platforms.bounty_scout_base import (
    BountyScout,
    Exploit,
    ExploitSeverity,
    ExploitSource,
    VulnerabilityType,
    CodeSnippet,
)

logger = logging.getLogger(__name__)

# Code4rena GitHub API endpoints
C4_API_BASE = "https://api.github.com"
C4_ORG = "code-423n4"
C4_RAW_BASE = "https://raw.githubusercontent.com/code-423n4"


class Code4renaScout(BountyScout):
    """
    Scout for fetching Code4rena audit findings.

    Code4rena publishes all contest findings on GitHub in markdown format.
    This scout fetches and parses those findings into structured Exploit objects.
    """

    name = "code4rena-scout"
    source = ExploitSource.CODE4RENA

    # Known C4 finding repos (recent contests)
    # In production, this would be dynamically fetched from GitHub API
    KNOWN_REPOS = [
        "2024-01-salty-findings",
        "2024-01-decent-findings",
        "2024-02-ai-arena-findings",
        "2024-03-revert-lend-findings",
        "2024-03-zksync-findings",
        "2024-04-panoptic-findings",
        "2024-05-loop-findings",
        "2024-06-size-findings",
        "2024-07-traitforge-findings",
        "2024-08-superposition-findings",
    ]

    def __init__(
        self,
        github_token: Optional[str] = None,
        cache_dir: Optional[str] = None,
        rate_limit_delay: float = 1.0,
    ):
        """
        Initialize Code4rena scout.

        Args:
            github_token: Optional GitHub API token for higher rate limits
            cache_dir: Directory to cache fetched findings
            rate_limit_delay: Seconds between API requests
        """
        super().__init__(cache_dir=cache_dir, rate_limit_delay=rate_limit_delay)
        self.github_token = github_token
        self._headers = {"Accept": "application/vnd.github.v3+json"}
        if github_token:
            self._headers["Authorization"] = f"token {github_token}"

    async def fetch_exploits(
        self,
        ecosystem: str = "all",
        severity_min: ExploitSeverity = ExploitSeverity.LOW,
        limit: int = 100,
    ) -> list[Exploit]:
        """
        Fetch exploits from Code4rena findings repos.

        Args:
            ecosystem: Filter by ecosystem (currently all C4 is Ethereum/EVM)
            severity_min: Minimum severity to include
            limit: Maximum number of exploits to return

        Returns:
            List of Exploit objects
        """
        exploits: list[Exploit] = []

        # For each known repo, fetch findings
        for repo_name in self.KNOWN_REPOS:
            if len(exploits) >= limit:
                break

            try:
                repo_exploits = await self._fetch_repo_findings(repo_name)
                exploits.extend(repo_exploits)

                # Rate limiting
                await asyncio.sleep(self.rate_limit_delay)

            except Exception as e:
                logger.warning(f"Failed to fetch {repo_name}: {e}")
                continue

        # Filter by severity
        exploits = self._filter_by_severity(exploits, severity_min)

        # Filter by ecosystem (C4 is mostly Ethereum)
        if ecosystem != "all":
            exploits = [e for e in exploits if e.ecosystem == ecosystem]

        return exploits[:limit]

    async def _fetch_repo_findings(self, repo_name: str) -> list[Exploit]:
        """
        Fetch all findings from a single contest repo.

        C4 repo structure:
        - data/*.json files contain finding metadata + issue URL
        - Full finding content is in the GitHub Issue body

        Args:
            repo_name: Name of the findings repo (e.g., "2024-01-salty-findings")

        Returns:
            List of Exploit objects from this repo
        """
        import aiohttp

        exploits = []
        project_name = self._extract_project_name(repo_name)

        try:
            async with aiohttp.ClientSession(headers=self._headers) as session:
                # Fetch data/ directory contents
                data_url = f"{C4_API_BASE}/repos/{C4_ORG}/{repo_name}/contents/data"

                async with session.get(data_url) as resp:
                    if resp.status != 200:
                        logger.debug(f"No data/ dir in {repo_name}: {resp.status}")
                        return []

                    contents = await resp.json()

                # Filter to JSON files only
                json_files = [c for c in contents if c["name"].endswith(".json")]
                logger.debug(f"Found {len(json_files)} JSON files in {repo_name}")

                # Fetch up to 20 findings per repo
                for file_info in json_files[:20]:
                    try:
                        # Fetch the JSON metadata
                        raw_url = f"{C4_RAW_BASE}/{repo_name}/main/data/{file_info['name']}"
                        async with session.get(raw_url) as json_resp:
                            if json_resp.status != 200:
                                continue
                            metadata = await json_resp.json(content_type=None)

                        # Extract issue number from URL
                        issue_url = metadata.get("issueUrl", "")
                        match = re.search(r"/issues/(\d+)", issue_url)
                        if not match:
                            continue

                        issue_num = match.group(1)
                        risk = metadata.get("risk", 3)  # Default to high

                        # Fetch the full issue content
                        issue_api_url = f"{C4_API_BASE}/repos/{C4_ORG}/{repo_name}/issues/{issue_num}"
                        async with session.get(issue_api_url) as issue_resp:
                            if issue_resp.status != 200:
                                continue
                            issue_data = await issue_resp.json()

                        # Parse the finding
                        exploit = self._parse_issue_finding(
                            issue_data,
                            metadata,
                            project_name,
                            issue_url,
                        )
                        if exploit:
                            exploits.append(exploit)

                        await asyncio.sleep(0.3)  # Rate limiting

                    except Exception as e:
                        logger.debug(f"Failed to parse {file_info['name']}: {e}")
                        continue

        except ImportError:
            logger.error("aiohttp not installed - run: pip install aiohttp")
        except Exception as e:
            logger.warning(f"Error fetching {repo_name}: {e}")

        return exploits

    def _parse_issue_finding(
        self,
        issue_data: dict,
        metadata: dict,
        project_name: str,
        issue_url: str,
    ) -> Optional[Exploit]:
        """
        Parse a Code4rena finding from GitHub issue data.

        Args:
            issue_data: GitHub issue API response
            metadata: Finding metadata from JSON file
            project_name: Name of the audited project
            issue_url: URL to the issue

        Returns:
            Exploit object or None
        """
        title = issue_data.get("title", "")
        body = issue_data.get("body", "")
        labels = [l["name"] for l in issue_data.get("labels", [])]

        if not title or not body:
            return None

        # Parse severity from labels (e.g., "3 (High Risk)", "2 (Med Risk)")
        severity = ExploitSeverity.MEDIUM
        for label in labels:
            if "High" in label or label.startswith("3"):
                severity = ExploitSeverity.HIGH
                break
            elif "Med" in label or label.startswith("2"):
                severity = ExploitSeverity.MEDIUM
                break
            elif "Low" in label or "QA" in label:
                severity = ExploitSeverity.LOW
                break

        # Parse sections from body
        sections = self._extract_sections(body)

        # Get vulnerability type from title/description
        description = sections.get("vulnerability details", "")
        if not description:
            description = sections.get("impact", body[:500])
        vuln_type = VulnerabilityType.from_string(f"{title} {description}")

        # Extract code snippets
        code_snippets = self._extract_code_snippets(body)

        return Exploit(
            title=title[:200],
            description=description[:2000],
            severity=severity,
            vuln_type=vuln_type,
            source=ExploitSource.CODE4RENA,
            source_url=issue_url,
            project_name=project_name,
            ecosystem="ethereum",
            code_snippets=code_snippets,
            root_cause=sections.get("vulnerability details", "")[:2000],
            mitigation=sections.get("recommended mitigation steps", "")[:2000],
            impact=sections.get("impact", "")[:1000],
            tags=["code4rena", "audit", project_name.lower()] + labels[:5],
            raw_data={"metadata": metadata, "labels": labels},
        )

    async def _fetch_repo_findings_sync(self, repo_name: str) -> list[Exploit]:
        """Synchronous fallback using requests."""
        import requests

        exploits = []
        project_name = self._extract_project_name(repo_name)

        try:
            contents_url = f"{C4_API_BASE}/repos/{C4_ORG}/{repo_name}/contents"
            resp = requests.get(contents_url, headers=self._headers, timeout=30)

            if resp.status_code != 200:
                return []

            contents = resp.json()

            for item in contents:
                if item.get("type") == "file" and item["name"].endswith(".md"):
                    name = item["name"]
                    if re.match(r"^[HMLQG]-\d+", name):
                        download_url = item.get("download_url")
                        if download_url:
                            file_resp = requests.get(download_url, timeout=30)
                            if file_resp.status_code == 200:
                                exploit = self._parse_finding_markdown(
                                    file_resp.text,
                                    name,
                                    project_name,
                                    f"https://github.com/{C4_ORG}/{repo_name}"
                                )
                                if exploit:
                                    exploits.append(exploit)

        except Exception as e:
            logger.warning(f"Sync fetch failed for {repo_name}: {e}")

        return exploits

    def _extract_project_name(self, repo_name: str) -> str:
        """Extract project name from repo name."""
        # "2024-01-salty-findings" -> "salty"
        match = re.search(r"\d{4}-\d{2}-(.+)-findings?", repo_name)
        if match:
            return match.group(1).replace("-", " ").title()
        return repo_name

    def _parse_finding_markdown(
        self,
        content: str,
        filename: str,
        project_name: str,
        source_url: str,
    ) -> Optional[Exploit]:
        """
        Parse a Code4rena finding markdown file.

        C4 finding format typically includes:
        - # or ## Title with severity (e.g., "[H-01] Reentrancy in withdraw")
        - ### Summary
        - ### Vulnerability Detail
        - ### Impact
        - ### Proof of Concept (with code)
        - ### Tools Used
        - ### Recommended Mitigation

        Args:
            content: Raw markdown content
            filename: Original filename
            project_name: Name of the audited project
            source_url: URL to the finding

        Returns:
            Exploit object or None if parsing fails
        """
        if not content.strip():
            return None

        # Extract severity from filename or title
        severity = ExploitSeverity.MEDIUM
        severity_match = re.match(r"^([HMLQC])-?(\d+)", filename)
        if severity_match:
            severity_char = severity_match.group(1)
            severity_map = {
                "H": ExploitSeverity.HIGH,
                "M": ExploitSeverity.MEDIUM,
                "L": ExploitSeverity.LOW,
                "Q": ExploitSeverity.INFO,
                "C": ExploitSeverity.CRITICAL,
            }
            severity = severity_map.get(severity_char, ExploitSeverity.MEDIUM)

        # Extract title
        title = ""
        title_match = re.search(r"^#+ *\[?[HMLQC]-?\d*\]? *(.+)$", content, re.MULTILINE)
        if title_match:
            title = title_match.group(1).strip()
        else:
            # Fallback: use first line
            first_line = content.strip().split("\n")[0]
            title = re.sub(r"^#+\s*", "", first_line).strip()

        # Extract sections
        sections = self._extract_sections(content)

        # Get description from Summary or first paragraph
        description = sections.get("summary", "")
        if not description:
            description = sections.get("vulnerability detail", "")
        if not description:
            # Get first non-header paragraph
            paragraphs = re.split(r"\n\n+", content)
            for p in paragraphs:
                if not p.strip().startswith("#") and len(p.strip()) > 50:
                    description = p.strip()
                    break

        # Extract code snippets
        code_snippets = self._extract_code_snippets(content)

        # Get vulnerability type from title/description
        vuln_type = VulnerabilityType.from_string(f"{title} {description}")

        # Get mitigation
        mitigation = sections.get("recommended mitigation", "")
        if not mitigation:
            mitigation = sections.get("mitigation", "")

        # Get impact
        impact = sections.get("impact", "")

        # Get root cause from vulnerability detail
        root_cause = sections.get("vulnerability detail", "")
        if not root_cause:
            root_cause = sections.get("root cause", "")

        return Exploit(
            title=title[:200],
            description=description[:2000],
            severity=severity,
            vuln_type=vuln_type,
            source=ExploitSource.CODE4RENA,
            source_url=source_url,
            project_name=project_name,
            ecosystem="ethereum",  # C4 is primarily Ethereum
            code_snippets=code_snippets,
            root_cause=root_cause[:2000],
            mitigation=mitigation[:2000],
            impact=impact[:1000],
            tags=["code4rena", "audit", project_name.lower()],
            raw_data={"filename": filename, "sections": list(sections.keys())},
        )

    def _extract_sections(self, content: str) -> dict[str, str]:
        """Extract named sections from markdown."""
        sections = {}
        current_section = ""
        current_content = []

        for line in content.split("\n"):
            # Check for section header
            header_match = re.match(r"^#{2,4}\s+(.+)$", line)
            if header_match:
                # Save previous section
                if current_section:
                    sections[current_section.lower()] = "\n".join(current_content).strip()

                current_section = header_match.group(1).strip()
                current_content = []
            else:
                current_content.append(line)

        # Save last section
        if current_section:
            sections[current_section.lower()] = "\n".join(current_content).strip()

        return sections

    def _extract_code_snippets(self, content: str) -> list[CodeSnippet]:
        """Extract code blocks from markdown."""
        snippets = []

        # Match fenced code blocks
        code_pattern = r"```(\w*)\n(.*?)```"
        matches = re.findall(code_pattern, content, re.DOTALL)

        for lang, code in matches:
            if not lang:
                lang = "solidity"  # Default for C4

            # Skip very short snippets (likely inline examples)
            if len(code.strip()) < 20:
                continue

            snippets.append(CodeSnippet(
                code=code.strip(),
                language=lang,
                is_vulnerable=True,  # Assume vulnerable unless in mitigation section
            ))

        return snippets[:10]  # Limit to 10 snippets

    async def fetch_recent_contests(self, days: int = 90) -> list[str]:
        """
        Fetch list of recent contest repo names from GitHub.

        Args:
            days: Look back this many days

        Returns:
            List of repo names
        """
        import aiohttp
        from datetime import datetime, timedelta

        repos = []
        cutoff = datetime.now() - timedelta(days=days)

        try:
            async with aiohttp.ClientSession(headers=self._headers) as session:
                # Search for findings repos
                search_url = f"{C4_API_BASE}/orgs/{C4_ORG}/repos"
                params = {"type": "public", "sort": "created", "per_page": 100}

                async with session.get(search_url, params=params) as resp:
                    if resp.status == 200:
                        all_repos = await resp.json()
                        for repo in all_repos:
                            name = repo["name"]
                            if "findings" in name.lower():
                                # Check date
                                created = datetime.fromisoformat(
                                    repo["created_at"].replace("Z", "+00:00")
                                )
                                if created.replace(tzinfo=None) > cutoff:
                                    repos.append(name)

        except Exception as e:
            logger.warning(f"Failed to fetch recent contests: {e}")

        return repos
