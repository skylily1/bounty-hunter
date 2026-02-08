from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import os
import re
import sqlite3
import threading
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

import httpx

from bounty_hunter.db.bounty_db import ensure_bounty_db

try:
    from playwright.async_api import async_playwright
    HAS_PLAYWRIGHT = True
except ImportError:
    HAS_PLAYWRIGHT = False

try:
    from bs4 import BeautifulSoup
    HAS_BEAUTIFULSOUP = True
except ImportError:
    HAS_BEAUTIFULSOUP = False

try:
    from github import Github  # type: ignore
    HAS_PYGITHUB = True
except ImportError:
    HAS_PYGITHUB = False

logger = logging.getLogger(__name__)


def _serialize_json(value: Any, default: str) -> str:
    if value is None:
        return default
    if isinstance(value, str):
        return value
    return json.dumps(value)


def _infer_language(repo_url: Optional[str], name: str, category: str) -> Optional[str]:
    """Infer primary language from repo URL, name, or category."""
    name_lower = (name or "").lower()

    # Smart contract indicators
    if any(kw in name_lower for kw in ["solidity", "evm", "ethereum", "defi", "swap", "vault", "lending"]):
        return "solidity"
    if any(kw in name_lower for kw in ["rust", "solana", "anchor"]):
        return "rust"
    if any(kw in name_lower for kw in ["move", "aptos", "sui"]):
        return "move"
    if any(kw in name_lower for kw in ["cairo", "starknet"]):
        return "cairo"

    # Category-based inference
    if category in ("defi", "smart_contract", "contest"):
        return "solidity"  # Most common

    return None


def normalize_bounty(raw: Dict[str, Any], platform: str) -> Dict[str, Any]:
    name = raw.get("program_name") or raw.get("name") or raw.get("program") or raw.get("title") or "unknown"
    bounty_id = f"{platform}-{hashlib.md5(name.encode()).hexdigest()[:8]}"
    url = raw.get("url") or raw.get("program_url") or raw.get("website")
    max_payout = raw.get("max_payout") or raw.get("max_bounty") or raw.get("maxReward")
    scope_json = _serialize_json(raw.get("scope") or raw.get("scope_json"), "{}")
    tags_value = raw.get("tags") or []
    repo_url = raw.get("repo_url") or raw.get("github") or raw.get("repository")
    category = raw.get("category") or "web"
    audit_type = raw.get("audit_type") or _infer_audit_type(platform, category, repo_url)
    reward_range = raw.get("reward_range") or _infer_reward_range(max_payout)
    domains_json = _serialize_json(raw.get("domains") or raw.get("domains_json"), "[]")
    if isinstance(tags_value, list):
        for tag in (audit_type, category):
            if tag and tag not in tags_value:
                tags_value.append(tag)
    tags = _serialize_json(tags_value, "[]")

    # Quick-win fields
    contest_end_date = raw.get("end_time") or raw.get("contest_end_date") or raw.get("end_date")
    language = raw.get("language") or _infer_language(repo_url, name, category)
    total_paid_out = raw.get("total_paid_out") or raw.get("total_bounties_paid") or 0

    # Calculate scope count from domains
    domains_list = raw.get("domains") or []
    if isinstance(domains_list, str):
        try:
            domains_list = json.loads(domains_list)
        except Exception:
            domains_list = []
    scope_count = len(domains_list) if isinstance(domains_list, list) else 0

    return {
        "id": bounty_id,
        "program_name": name,
        "platform": platform,
        "url": url,
        "max_payout": max_payout,
        "scope_json": scope_json,
        "repo_url": repo_url,
        "category": category,
        "audit_type": audit_type,
        "reward_range": reward_range,
        "domains_json": domains_json,
        "tags": tags,
        "raw_data_json": _serialize_json(raw, "{}"),
        "last_fetched_at": datetime.now().isoformat(),
        "contest_end_date": contest_end_date,
        "language": language,
        "total_paid_out": total_paid_out,
        "scope_count": scope_count,
    }


class CollectorWorker:
    INTERVALS = {
        "immunefi": 3600,
        "hackerone": 3600,
        "bugcrowd": 3600,
        "code4rena": 1800,
        "sherlock": 1800,
        "defillama": 7200,
        "github": 14400,
        "google_fu": 86400,
        "chaos": 86400,
    }

    def __init__(self, db_path: Path):
        self.db_path = Path(db_path)
        self._ensure_db()
        self._client = httpx.AsyncClient(timeout=60.0)
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._last_immunefi_request: Optional[float] = None
        self._collector_state: Dict[str, Dict[str, float]] = {
            collector: {"next_run": time.monotonic(), "error_count": 0}
            for collector in self.INTERVALS
        }

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            logger.debug("Collector worker already running")
            return
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._run_loop, name="collector-worker", daemon=True)
        self._thread.start()
        logger.info("Collector worker started")

    def stop(self) -> None:
        if not self._thread:
            return
        self._stop_event.set()
        self._thread.join(timeout=2.0)
        self._thread = None
        try:
            asyncio.run(self._client.aclose())
        except RuntimeError:
            pass
        logger.info("Collector worker stopped")

    def _run_loop(self) -> None:
        while not self._stop_event.is_set():
            now = time.monotonic()
            for collector_type, interval_s in self.INTERVALS.items():
                state = self._collector_state[collector_type]
                if now < state["next_run"]:
                    continue
                run_id = self._log_run_start(collector_type)
                try:
                    records = self._run_collector(collector_type)
                    fetched = len(records)
                    new_count, updated_count = self._store_records(collector_type, records)
                    self._log_run_end(run_id, fetched, new_count, updated_count, "success")
                    state["error_count"] = 0
                    state["next_run"] = time.monotonic() + interval_s
                except Exception as exc:
                    state["error_count"] += 1
                    backoff = min(interval_s * (2 ** state["error_count"]), interval_s * 12)
                    state["next_run"] = time.monotonic() + backoff
                    self._log_run_end(run_id, 0, 0, 0, "error", error=str(exc))
                    logger.exception("Collector %s failed: %s", collector_type, exc)
            self._stop_event.wait(60)

    def _ensure_db(self) -> None:
        ensure_bounty_db(self.db_path)

    def _log_run_start(self, collector_type: str) -> int:
        conn = sqlite3.connect(self.db_path)
        try:
            cursor = conn.execute(
                """
                INSERT INTO collector_runs (collector_type, started_at, status)
                VALUES (?, ?, 'running')
                """,
                (collector_type, datetime.now().isoformat()),
            )
            conn.commit()
            return int(cursor.lastrowid)
        finally:
            conn.close()

    def _log_run_end(
        self,
        run_id: int,
        fetched: int,
        new: int,
        updated: int,
        status: str,
        error: Optional[str] = None,
    ) -> None:
        conn = sqlite3.connect(self.db_path)
        try:
            conn.execute(
                """
                UPDATE collector_runs
                SET finished_at = ?,
                    records_fetched = ?,
                    records_new = ?,
                    records_updated = ?,
                    error_message = ?,
                    status = ?
                WHERE id = ?
                """,
                (datetime.now().isoformat(), fetched, new, updated, error, status, run_id),
            )
            conn.commit()
        finally:
            conn.close()

    def _run_collector(self, collector_type: str) -> List[Dict[str, Any]]:
        return asyncio.run(self._run_collector_async(collector_type))

    async def _run_collector_async(self, collector_type: str) -> List[Dict[str, Any]]:
        logger.info("Starting %s collector", collector_type)
        handler = getattr(self, f"_collect_{collector_type}", None)
        if not handler:
            logger.warning("No collector implemented for %s", collector_type)
            return []
        if asyncio.iscoroutinefunction(handler):
            records = await handler()
        else:
            records = handler()
        logger.info("Got %d records from %s", len(records), collector_type)
        return records

    def _store_records(self, collector_type: str, records: Iterable[Dict[str, Any]]) -> Tuple[int, int]:
        if collector_type == "defillama":
            table = "raw_defi_protocols"
            key_fields = ("protocol_name", "chain")
            columns = [
                "id",
                "protocol_name",
                "chain",
                "tvl_usd",
                "launch_date",
                "contract_addresses_json",
                "category",
                "has_bounty",
                "bounty_id",
                "raw_data_json",
                "first_seen_at",
                "last_fetched_at",
            ]
        else:
            table = "raw_bounties"
            key_fields = ("platform", "program_name")
            columns = [
                "id",
                "program_name",
                "platform",
                "url",
                "max_payout",
                "scope_json",
                "repo_url",
                "category",
                "audit_type",
                "reward_range",
                "domains_json",
                "tags",
                "raw_data_json",
                "first_seen_at",
                "last_fetched_at",
                "status",
                "contest_end_date",
                "language",
                "total_paid_out",
                "scope_count",
            ]

        new_count = 0
        updated_count = 0
        conn = sqlite3.connect(self.db_path)
        try:
            for record in records:
                payload = self._normalize_record(table, record)
                exists = self._record_exists(conn, table, key_fields, payload)
                if not exists and not payload.get("first_seen_at"):
                    payload["first_seen_at"] = datetime.now().isoformat()
                if exists:
                    updated_count += 1
                else:
                    new_count += 1

                placeholders = ", ".join(["?"] * len(columns))
                update_columns = [col for col in columns if col not in key_fields]
                update_clause = ", ".join([f"{col} = excluded.{col}" for col in update_columns])

                upsert = (
                    f"INSERT OR REPLACE INTO {table} ({', '.join(columns)}) VALUES ({placeholders}) "
                    f"ON CONFLICT({', '.join(key_fields)}) DO UPDATE SET {update_clause}"
                )
                conn.execute(upsert, [payload.get(col) for col in columns])
            conn.commit()
        finally:
            conn.close()
        return new_count, updated_count

    def _normalize_record(self, table: str, record: Dict[str, Any]) -> Dict[str, Any]:
        normalized = dict(record)
        if table == "raw_bounties":
            normalized["scope_json"] = _serialize_json(normalized.get("scope_json"), "{}")
            normalized["tags"] = _serialize_json(normalized.get("tags"), "[]")
            normalized["domains_json"] = _serialize_json(normalized.get("domains_json"), "[]")
            normalized["raw_data_json"] = _serialize_json(normalized.get("raw_data_json"), "{}")
            normalized.setdefault("audit_type", "blackbox")
            normalized.setdefault("reward_range", "unknown")
            normalized.setdefault("status", "active")
        else:
            normalized["contract_addresses_json"] = _serialize_json(
                normalized.get("contract_addresses_json"), "[]"
            )
            normalized["raw_data_json"] = _serialize_json(normalized.get("raw_data_json"), "{}")
            normalized.setdefault("has_bounty", 0)
        normalized.setdefault("last_fetched_at", datetime.now().isoformat())
        return normalized

    def _record_exists(
        self, conn: sqlite3.Connection, table: str, key_fields: Tuple[str, ...], payload: Dict[str, Any]
    ) -> bool:
        where_clause = " AND ".join([f"{field} = ?" for field in key_fields])
        values = [payload.get(field) for field in key_fields]
        cursor = conn.execute(f"SELECT 1 FROM {table} WHERE {where_clause} LIMIT 1", values)
        return cursor.fetchone() is not None

    async def _collect_immunefi(self) -> List[Dict[str, Any]]:
        if not HAS_PLAYWRIGHT:
            logger.warning("Playwright not installed, skipping Immunefi collector")
            return []
        logger.info("Starting immunefi collector")
        await self._respect_immunefi_rate_limit()
        url = "https://immunefi.com/explore/"

        html = ""
        try:
            logger.info("Fetching %s", url)
            async with async_playwright() as p:
                browser = await p.chromium.launch(headless=True)
                page = await browser.new_page()
                await page.goto(url, wait_until="domcontentloaded", timeout=30000)
                html = await page.content()
                await browser.close()
        except Exception as exc:
            logger.error("Immunefi playwright fetch failed: %s", exc)
            return []

        self._last_immunefi_request = time.monotonic()
        programs = self._parse_immunefi_html(html)
        results = [normalize_bounty(program, "immunefi") for program in programs]
        logger.info("Immunefi collector parsed %d programs", len(results))
        return results

    async def _collect_hackerone(self) -> List[Dict[str, Any]]:
        logger.info("HackerOne collector not implemented yet")
        return []

    async def _collect_bugcrowd(self) -> List[Dict[str, Any]]:
        logger.info("Bugcrowd collector not implemented yet")
        return []

    async def _collect_code4rena(self) -> List[Dict[str, Any]]:
        urls = [
            "https://api.code4rena.com/api/v0/contests",
            "https://code4rena.com/api/v0/contests",
            "https://code4rena.com/contests.json",
            "https://code4rena.com/api/v1/contests",
            "https://code4rena.com/api/contests",
            "https://raw.githubusercontent.com/code-423n4/code423n4.com/main/_data/contests/contests.json",
        ]

        data = None
        for url in urls:
            try:
                logger.info("Trying Code4rena URL: %s", url)
                response = await self._client.get(url)
                if response.status_code == 200:
                    data = response.json()
                    logger.info("Code4rena success from %s", url)
                    break
                logger.warning("Code4rena %s returned %d", url, response.status_code)
            except Exception as exc:
                logger.warning("Code4rena %s failed: %s", url, exc)
                continue

        if not data:
            logger.info("Trying Code4rena HTML scrape fallback")
            try:
                response = await self._client.get("https://code4rena.com/audits")
                if response.status_code == 200:
                    data = self._parse_code4rena_html(response.text)
                else:
                    logger.warning("Code4rena audits page returned %d", response.status_code)
            except Exception as exc:
                logger.warning("Code4rena scrape failed: %s", exc)

        if not data:
            logger.error("All Code4rena endpoints failed")
            return []

        records: List[Dict[str, Any]] = []
        contests = data if isinstance(data, list) else data.get("contests") or data.get("items") or []
        for contest in contests or []:
            if not isinstance(contest, dict):
                continue
            status = (contest.get("status") or "active").lower()
            if status not in {"active", "upcoming"}:
                continue
            title = contest.get("title") or contest.get("name") or "Code4rena contest"
            slug = contest.get("slug")
            contest_url = contest.get("url") or (f"https://code4rena.com/contests/{slug}" if slug else None)
            record = {
                "program_name": title,
                "url": contest_url,
                "max_payout": contest.get("total_award_pool"),
                "repo_url": contest.get("repo") or contest.get("repo_url"),
                "category": "contest",
                "tags": ["code4rena", status],
                "start_time": contest.get("start_time"),
                "end_time": contest.get("end_time"),
            }
            records.append(normalize_bounty(record, "code4rena"))

        logger.info("Code4rena collector parsed %d contests", len(records))
        return records

    async def _collect_sherlock(self) -> List[Dict[str, Any]]:
        url = "https://mainnet-contest.sherlock.xyz/contests"
        try:
            logger.info("Fetching %s", url)
            response = await self._client.get(url)
            logger.info("Sherlock status %s", response.status_code)
            response.raise_for_status()
            data = response.json()
        except Exception as exc:
            logger.error("Sherlock fetch failed: %s", exc)
            return []

        if isinstance(data, dict):
            contests = data.get("items") or data.get("contests") or []
        else:
            contests = data or []

        records: List[Dict[str, Any]] = []
        for contest in contests or []:
            status = (contest.get("status") or "").lower()
            record = {
                "program_name": contest.get("name") or contest.get("title") or "Sherlock contest",
                "url": contest.get("url") or contest.get("contestUrl"),
                "max_payout": contest.get("prize_pool") or contest.get("awardPool"),
                "repo_url": contest.get("repo_url") or contest.get("repo"),
                "category": "contest",
                "tags": ["sherlock", status] if status else ["sherlock"],
                "end_time": contest.get("end_date") or contest.get("endDate") or contest.get("end_time"),
                "start_time": contest.get("start_date") or contest.get("startDate") or contest.get("start_time"),
            }
            records.append(normalize_bounty(record, "sherlock"))

        logger.info("Sherlock collector parsed %d contests", len(records))
        return records

    async def _collect_defillama(self) -> List[Dict[str, Any]]:
        url = "https://api.llama.fi/protocols"
        try:
            logger.info("Fetching %s", url)
            response = await self._client.get(url)
            logger.info("DeFiLlama status %s", response.status_code)
            response.raise_for_status()
            data = response.json()
        except Exception as exc:
            logger.error("DeFiLlama fetch failed: %s", exc)
            return []

        protocols = sorted(data or [], key=lambda p: p.get("tvl", 0) or 0, reverse=True)[:500]
        records: List[Dict[str, Any]] = []
        for proto in protocols:
            name = proto.get("name") or proto.get("slug") or "protocol"
            proto_id = f"defillama-{hashlib.md5(name.encode()).hexdigest()[:8]}"
            record = {
                "id": proto_id,
                "protocol_name": name,
                "chain": proto.get("chain") or proto.get("chains", [None])[0],
                "tvl_usd": proto.get("tvl"),
                "launch_date": proto.get("launchDate"),
                "contract_addresses_json": proto.get("chains") or [],
                "category": proto.get("category"),
                "has_bounty": 1 if proto.get("bounty") else 0,
                "bounty_id": proto.get("bountyId"),
                "raw_data_json": proto,
                "last_fetched_at": datetime.now().isoformat(),
            }
            records.append(record)

        logger.info("DeFiLlama collector parsed %d protocols", len(records))
        return records

    async def _collect_github(self) -> List[Dict[str, Any]]:
        if not HAS_PYGITHUB:
            logger.warning("PyGithub not installed, skipping GitHub collector")
            return []
        token = os.getenv("GITHUB_TOKEN")
        if not token:
            logger.warning("GITHUB_TOKEN not set; skipping GitHub collector")
            return []
        headers = {
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
        }
        queries = [
            "security audit language:solidity pushed:>2024-01-01",
            "smart contract vulnerability stars:>50",
        ]
        records: List[Dict[str, Any]] = []

        for query in queries:
            params = {"q": query, "sort": "stars", "order": "desc", "per_page": 20}
            try:
                logger.info("Fetching https://api.github.com/search/repositories (q=%s)", query)
                response = await self._client.get(
                    "https://api.github.com/search/repositories",
                    headers=headers,
                    params=params,
                )
                logger.info("GitHub status %s", response.status_code)
                response.raise_for_status()
                data = response.json()
            except Exception as exc:
                logger.error("GitHub search failed (%s): %s", query, exc)
                continue

            for repo in data.get("items", []) or []:
                raw = {
                    "program_name": repo.get("full_name"),
                    "url": repo.get("html_url"),
                    "category": "github",
                    "tags": repo.get("topics") or [],
                    "description": repo.get("description"),
                    "stars": repo.get("stargazers_count"),
                    "language": repo.get("language"),
                    "repo_url": repo.get("html_url"),
                }
                records.append(normalize_bounty(raw, "github"))

        logger.info("GitHub collector parsed %d repositories", len(records))
        return records

    async def _collect_google_fu(self) -> List[Dict[str, Any]]:
        logger.info("Google-fu collector not implemented yet")
        return []

    async def _collect_chaos(self) -> List[Dict[str, Any]]:
        """Fetch programs from ProjectDiscovery Chaos bug bounty list."""
        url = "https://raw.githubusercontent.com/projectdiscovery/public-bugbounty-programs/main/chaos-bugbounty-list.json"
        try:
            logger.info("Fetching %s", url)
            response = await self._client.get(url)
            response.raise_for_status()
            data = response.json()
        except Exception as exc:
            logger.error("Chaos fetch failed: %s", exc)
            return []

        programs = data.get("programs", []) if isinstance(data, dict) else data
        records: List[Dict[str, Any]] = []

        for prog in programs or []:
            if not isinstance(prog, dict):
                continue

            name = prog.get("name", "Unknown")
            has_bounty = bool(prog.get("bounty", False))
            domains = prog.get("domains", []) or []

            category = _infer_category_from_domains(name, domains)
            audit_type = "blackbox"
            reward_range = "medium" if has_bounty else "none"

            record = {
                "program_name": name,
                "url": prog.get("url"),
                "max_payout": _estimate_payout(has_bounty, name),
                "category": category,
                "audit_type": audit_type,
                "reward_range": reward_range,
                "tags": [audit_type, category, "chaos"],
                "domains": domains,
                "has_bounty": has_bounty,
                "has_swag": bool(prog.get("swag", False)),
            }
            records.append(normalize_bounty(record, "chaos"))

        logger.info("Chaos collector parsed %d programs", len(records))
        return records

    async def _respect_immunefi_rate_limit(self) -> None:
        if self._last_immunefi_request is None:
            return
        wait_s = 6.0 - (time.monotonic() - self._last_immunefi_request)
        if wait_s > 0:
            await asyncio.sleep(wait_s)


def _infer_category_from_domains(name: str, domains: list) -> str:
    """Infer category from program name and domains."""
    name_lower = name.lower()
    domains_str = " ".join(domains).lower()

    if any(kw in name_lower for kw in ["crypto", "chain", "defi", "swap", "token", "dao", "nft", "wallet"]):
        return "blockchain"
    if any(kw in domains_str for kw in ["swap", "finance", "defi", "chain"]):
        return "defi"

    if any(kw in name_lower for kw in ["api", "platform", "cloud", "aws", "azure"]):
        return "api"

    if any(kw in name_lower for kw in ["mobile", "ios", "android", "app"]):
        return "mobile"

    if any(kw in name_lower for kw in ["infra", "network", "vpn", "dns", "cdn"]):
        return "infrastructure"

    return "web"


def _infer_audit_type(platform: str, category: str, repo_url: Optional[str]) -> str:
    platform_lower = platform.lower()
    category_lower = (category or "").lower()
    if platform_lower in {"code4rena", "sherlock"}:
        return "smart_contract"
    if any(kw in category_lower for kw in ("smart", "contract", "defi", "blockchain")):
        return "smart_contract"
    if repo_url:
        return "whitebox"
    return "blackbox"


def _infer_reward_range(max_payout: Optional[float]) -> str:
    if not max_payout:
        return "none"
    try:
        payout = float(max_payout)
    except (TypeError, ValueError):
        return "unknown"
    if payout < 5000:
        return "low"
    if payout < 50000:
        return "medium"
    return "high"


def _estimate_payout(has_bounty: bool, name: str) -> float:
    """Estimate payout based on company size/reputation."""
    if not has_bounty:
        return 0.0

    big_tech = ["google", "apple", "microsoft", "meta", "facebook", "amazon", "netflix", "uber", "airbnb"]
    lower_name = name.lower()
    if any(company in lower_name for company in big_tech):
        return 100000.0

    if any(kw in lower_name for kw in ["crypto", "chain", "defi", "binance", "coinbase"]):
        return 50000.0

    return 10000.0

    def _parse_immunefi_html(self, html: str) -> List[Dict[str, Any]]:
        payload = self._extract_next_data(html)
        if payload:
            programs = self._extract_immunefi_programs(payload)
            if programs:
                return programs

        if not HAS_BEAUTIFULSOUP:
            logger.warning("BeautifulSoup not installed, skipping Immunefi HTML parsing")
            return []

        soup = BeautifulSoup(html, "html.parser")
        programs = []
        for card in soup.select("a[href*='/bounty/']"):
            name = card.get_text(" ", strip=True)
            if not name:
                continue
            max_payout = None
            payout_match = re.search(r"\$?([0-9,.]+[kKmM]?)", name)
            if payout_match:
                max_payout = payout_match.group(1)
            programs.append({
                "program_name": name,
                "url": f"https://immunefi.com{card.get('href')}",
                "max_payout": max_payout,
                "category": "bounty",
            })
        return programs

    def _extract_next_data(self, html: str) -> Optional[Dict[str, Any]]:
        match = re.search(r"<script id=\"__NEXT_DATA__\"[^>]*>(.*?)</script>", html, re.DOTALL)
        if not match:
            return None
        try:
            return json.loads(match.group(1))
        except json.JSONDecodeError:
            return None

    def _extract_immunefi_programs(self, payload: Dict[str, Any]) -> List[Dict[str, Any]]:
        programs: List[Dict[str, Any]] = []
        seen = set()

        def walk(node: Any) -> None:
            if isinstance(node, dict):
                if {"project", "maxBounty"}.issubset(node.keys()) or {"name", "maxBounty"}.issubset(node.keys()):
                    name = node.get("project") or node.get("name")
                    if not name or name in seen:
                        return
                    seen.add(name)
                    programs.append({
                        "program_name": name,
                        "url": f"https://immunefi.com/bounty/{node.get('slug')}" if node.get("slug") else None,
                        "max_payout": node.get("maxBounty"),
                        "category": node.get("category") or node.get("type"),
                        "tags": node.get("tags") or [],
                    })
                for value in node.values():
                    walk(value)
            elif isinstance(node, list):
                for item in node:
                    walk(item)

        walk(payload)
        return programs

    def _parse_code4rena_html(self, html: str) -> List[Dict[str, Any]]:
        if not HAS_BEAUTIFULSOUP:
            logger.warning("BeautifulSoup not available for Code4rena scrape")
            return []
        soup = BeautifulSoup(html, "html.parser")
        contests: List[Dict[str, Any]] = []
        for card in soup.select("a[href*='/audits/'], a[href*='/contests/']"):
            title = card.get_text(strip=True)
            href = card.get("href", "")
            if not title or not href:
                continue
            if "/audits/" not in href and "/contests/" not in href:
                continue
            url = f"https://code4rena.com{href}" if href.startswith("/") else href
            contests.append({"title": title, "url": url, "status": "active"})
        return contests
