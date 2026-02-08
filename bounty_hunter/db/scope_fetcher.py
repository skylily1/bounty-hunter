#!/usr/bin/env python3
"""
ScopeFetcher - Scrape bounty program scope and rules from public pages.

Heuristic parser for Immunefi/HackerOne pages (no external deps).
"""

from __future__ import annotations

import json
import logging
import re
from dataclasses import dataclass
from html import unescape
from typing import Any, Optional

import httpx


_USER_AGENT = "agent-builder/0.3.0 scope-fetcher"
logger = logging.getLogger(__name__)


@dataclass
class ScopeResult:
    in_scope: dict[str, list[str]] | list[str]
    out_of_scope: list[str]
    program_rules: str
    max_payout: str
    program_url: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "in_scope": self.in_scope,
            "out_of_scope": self.out_of_scope,
            "program_rules": self.program_rules,
            "max_payout": self.max_payout,
            "program_url": self.program_url,
        }


class ScopeFetcher:
    """Fetch and parse scope data from bounty program pages."""

    def fetch(self, program_url: str, timeout: float = 10.0) -> ScopeResult:
        if "immunefi.com" in program_url:
            result = self._fetch_immunefi(program_url)
            if result is not None:
                return result
        html = self._fetch_html(program_url, timeout)
        if "immunefi.com" in program_url:
            return self._parse_immunefi(program_url, html)
        if "hackerone.com" in program_url:
            return self._parse_hackerone(program_url, html)
        return self._fallback_parse(program_url, html)

    def fetch_scope(self, program_url: str, timeout: float = 10.0) -> ScopeResult:
        """Compatibility alias for fetch()."""
        return self.fetch(program_url, timeout=timeout)

    def _fetch_immunefi(self, program_url: str) -> Optional[ScopeResult]:
        """Try Playwright first, fall back to httpx if Playwright unavailable."""
        try:
            from bs4 import BeautifulSoup
            from playwright.sync_api import sync_playwright
        except Exception as exc:
            logger.warning("Playwright/BeautifulSoup unavailable: %s", exc)
        else:
            try:
                with sync_playwright() as p:
                    browser = p.chromium.launch(headless=True)
                    page = browser.new_page()
                    page.goto(program_url, wait_until="domcontentloaded", timeout=30000)
                    html = page.content()
                    browser.close()
                return self._parse_immunefi_html(html, program_url)
            except Exception as exc:
                logger.warning("Playwright failed (%s), trying httpx fallback", exc)

        try:
            response = httpx.get(program_url, timeout=30, follow_redirects=True)
            response.raise_for_status()
            return self._parse_immunefi_html(response.text, program_url)
        except Exception as exc:
            logger.error("httpx fallback also failed: %s", exc)
            return None

    def _fetch_html(self, program_url: str, timeout: float) -> str:
        response = httpx.get(
            program_url,
            headers={"User-Agent": _USER_AGENT},
            timeout=timeout,
            follow_redirects=True,
        )
        response.raise_for_status()
        return response.text

    def _parse_immunefi(self, program_url: str, html: str) -> ScopeResult:
        return self._parse_immunefi_html(html, program_url)

    def _parse_immunefi_html(self, html: str, program_url: str) -> ScopeResult:
        from bs4 import BeautifulSoup

        bounty = self._extract_immunefi_bounty(html)
        if bounty:
            assets = {
                "web": [],
                "code": [],
                "contracts": [],
            }
            for asset in bounty.get("assets") or []:
                url = asset.get("url") or ""
                if "github.com" in url:
                    assets["code"].append(url)
                elif url.startswith("http"):
                    assets["web"].append(url)
                for field in ("description", "info", "url"):
                    value = asset.get(field)
                    if not isinstance(value, str):
                        continue
                    contract_matches = re.findall(r"0x[a-fA-F0-9]{40}", value)
                    if contract_matches:
                        assets["contracts"].extend(contract_matches)
            serialized = json.dumps(bounty, default=str)
            contract_matches = re.findall(r"0x[a-fA-F0-9]{40}", serialized)
            assets["contracts"].extend(contract_matches)
            assets["contracts"] = sorted(set(assets["contracts"]))
            out_scope = self._extract_out_of_scope(bounty)
            max_bounty = bounty.get("maxBounty")
            max_payout = f"${max_bounty:,.0f}" if isinstance(max_bounty, (int, float)) else ""
            program_rules = bounty.get("outOfScopeAndRules") or bounty.get("eligibilityCriteria") or ""
            if isinstance(program_rules, str):
                program_rules = program_rules.strip()
                if not program_rules or program_rules == "." or program_rules.startswith("$"):
                    program_rules = ""
            return ScopeResult(assets, out_scope, program_rules, max_payout, program_url)

        soup = BeautifulSoup(html, "html.parser")
        assets = {
            "web": [],
            "code": [],
            "contracts": [],
        }

        for link in soup.find_all("a", href=True):
            href = link.get("href", "")
            if "github.com" in href:
                assets["code"].append(href)
            elif href.startswith("http"):
                assets["web"].append(href)

        text = soup.get_text(" ", strip=True)
        contract_matches = re.findall(r"0x[a-fA-F0-9]{40}", text)
        assets["contracts"] = sorted(set(contract_matches))

        github_matches = re.findall(r"https?://github\.com/[^\s)]+", text)
        if not github_matches:
            github_matches = re.findall(r"github\.com/[^\s)]+", text)
            github_matches = [f"https://{match}" for match in github_matches]
        assets["code"].extend(github_matches)

        domain_matches = re.findall(r"\*?\.[a-zA-Z0-9-]+\.[a-zA-Z]{2,}", text)
        assets["web"].extend(domain_matches)

        out_scope = self._collect_list_after_heading(soup, ["out of scope", "out-of-scope"])
        rules = self._collect_text_after_heading(soup, ["rules", "program rules"])
        max_payout = self._extract_payout(text)

        if out_scope:
            assets["web"] = [item for item in assets["web"] if item not in out_scope]

        return ScopeResult(assets, out_scope, rules, max_payout, program_url)

    def _parse_hackerone(self, program_url: str, html: str) -> ScopeResult:
        in_scope = self._extract_list_section(html, ["in scope", "scope"])
        out_scope = self._extract_list_section(html, ["out of scope"])
        rules = self._extract_text_block(html, ["rules", "policy", "guidelines"])
        max_payout = self._extract_payout(html)
        return ScopeResult(in_scope, out_scope, rules, max_payout, program_url)

    def _fallback_parse(self, program_url: str, html: str) -> ScopeResult:
        in_scope = self._extract_list_section(html, ["in scope", "scope"])
        out_scope = self._extract_list_section(html, ["out of scope"])
        rules = self._extract_text_block(html, ["rules", "policy", "guidelines"])
        max_payout = self._extract_payout(html)
        return ScopeResult(in_scope, out_scope, rules, max_payout, program_url)

    def _extract_list_section(self, html: str, headings: list[str]) -> list[str]:
        lower_html = html.lower()
        for heading in headings:
            idx = lower_html.find(heading)
            if idx == -1:
                continue
            snippet = html[idx: idx + 20000]
            items = re.findall(r"<li[^>]*>(.*?)</li>", snippet, flags=re.IGNORECASE | re.DOTALL)
            cleaned = [self._clean_text(item) for item in items]
            cleaned = [item for item in cleaned if item]
            if cleaned:
                return cleaned
        return []

    def _extract_text_block(self, html: str, headings: list[str]) -> str:
        lower_html = html.lower()
        for heading in headings:
            idx = lower_html.find(heading)
            if idx == -1:
                continue
            snippet = html[idx: idx + 4000]
            text = self._clean_text(snippet)
            if text:
                return text[:2000]
        return ""

    def _extract_payout(self, html: str) -> str:
        match = re.search(r"\$[0-9,.]+", html)
        return match.group(0) if match else ""

    def _collect_list_after_heading(self, soup: Any, headings: list[str]) -> list[str]:
        for heading in headings:
            node = soup.find(
                lambda tag: tag.name in {"h1", "h2", "h3", "h4"} and heading in tag.get_text(strip=True).lower()
            )
            if not node:
                continue
            list_block = node.find_next(["ul", "ol"])
            if not list_block:
                continue
            items = [self._clean_text(li.get_text(" ")) for li in list_block.find_all("li")]
            items = [item for item in items if item]
            if items:
                return items
        return []

    def _collect_text_after_heading(self, soup: Any, headings: list[str]) -> str:
        for heading in headings:
            node = soup.find(
                lambda tag: tag.name in {"h1", "h2", "h3", "h4"} and heading in tag.get_text(strip=True).lower()
            )
            if not node:
                continue
            paragraph = node.find_next(["p", "div"])
            if not paragraph:
                continue
            text = self._clean_text(paragraph.get_text(" "))
            if text:
                return text[:2000]
        return ""

    def _extract_immunefi_bounty(self, html: str) -> Optional[dict[str, Any]]:
        marker = "\\\"bounty\\\":"
        start = html.find(marker)
        if start == -1:
            return None
        idx = start + len(marker)
        brace = 0
        end = None
        for i in range(idx, len(html)):
            ch = html[i]
            if ch == "{":
                brace += 1
            elif ch == "}":
                brace -= 1
                if brace == 0:
                    end = i + 1
                    break
        if end is None:
            return None
        raw_obj = html[idx:end]
        try:
            unescaped = raw_obj.encode("utf-8").decode("unicode_escape")
            return json.loads(unescaped)
        except Exception as exc:
            logger.warning("Failed to decode Immunefi bounty JSON: %s", exc)
            return None

    def _extract_out_of_scope(self, bounty: dict[str, Any]) -> list[str]:
        custom = bounty.get("customOutOfScopeInformation") or ""
        if isinstance(custom, str) and custom.strip():
            return [
                line.strip()
                for line in custom.splitlines()
                if line.strip() and not line.strip().startswith("$")
            ]
        out_scope = []
        for key in (
            "defaultOutOfScopeBlockchain",
            "defaultOutOfScopeSmartContract",
            "defaultOutOfScopeGeneral",
            "defaultOutOfScopeWebAndApplications",
        ):
            value = bounty.get(key)
            if isinstance(value, str) and value.strip():
                if not value.strip().startswith("$"):
                    out_scope.append(value.strip())
            elif isinstance(value, list):
                out_scope.extend(
                    [
                        str(item).strip()
                        for item in value
                        if str(item).strip() and not str(item).strip().startswith("$")
                    ]
                )
        return out_scope

    def _clean_text(self, text: str) -> str:
        text = re.sub(r"<[^>]+>", " ", text)
        text = unescape(text)
        text = re.sub(r"\s+", " ", text).strip()
        return text

    @staticmethod
    def serialize_list(values: list[str]) -> str:
        return json.dumps(values)

    @staticmethod
    def serialize_scope(value: dict[str, list[str]] | list[str]) -> str:
        return json.dumps(value)
