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
from typing import Any, Dict, List, Optional, Tuple

from bounty_hunter.db.bounty_db import ensure_bounty_db

from bounty_hunter.infra.claude_cli import call_claude_cli_json, is_claude_cli_available

logger = logging.getLogger(__name__)


class DataEnricher:
    def __init__(self, db_path: Path):
        self.db_path = Path(db_path)

    async def enrich(self, bounty: Dict[str, Any]) -> Dict[str, Any]:
        repo_url = bounty.get("repo_url") or ""
        repo_stats = await self._analyze_github_repo(repo_url) if repo_url else {}
        similar_audits = await self._find_similar_audits(bounty)
        memory_context = await self._query_memory(bounty)
        enriched = dict(bounty)
        enriched.update(
            {
                "repo_stats": repo_stats,
                "similar_audits": similar_audits,
                "memory_context": memory_context,
            }
        )
        return enriched

    async def _analyze_github_repo(self, repo_url: str) -> Dict[str, Any]:
        match = re.search(r"github\.com/([^/]+/[^/]+)", repo_url)
        if not match:
            return {}
        repo_slug = match.group(1).rstrip("/")
        token = os.getenv("GITHUB_TOKEN")
        headers = {
            "Accept": "application/vnd.github+json",
        }
        if token:
            headers["Authorization"] = f"Bearer {token}"

        url = f"https://api.github.com/repos/{repo_slug}"
        try:
            import httpx

            async with httpx.AsyncClient(timeout=15.0) as client:
                response = await client.get(url, headers=headers)
                response.raise_for_status()
                data = response.json()
        except Exception as exc:
            logger.warning("GitHub repo analysis failed for %s: %s", repo_url, exc)
            return {}

        created_at = data.get("created_at")
        pushed_at = data.get("pushed_at")
        age_days = _days_since(created_at)
        last_commit_days = _days_since(pushed_at)

        contributors = None
        try:
            import httpx

            async with httpx.AsyncClient(timeout=15.0) as client:
                resp = await client.get(
                    f"https://api.github.com/repos/{repo_slug}/contributors",
                    headers=headers,
                    params={"per_page": 1, "anon": "1"},
                )
                resp.raise_for_status()
                contributors = len(resp.json())
        except Exception:
            contributors = None

        return {
            "age_days": age_days,
            "stars": data.get("stargazers_count"),
            "contributors": contributors,
            "last_commit_days": last_commit_days,
            "language": data.get("language"),
            "loc": data.get("size"),
        }

    async def _find_similar_audits(self, bounty: Dict[str, Any]) -> List[Dict[str, Any]]:
        audit_db_path = self.db_path.parent / "audit_ledger.db"
        if not audit_db_path.exists():
            return []
        conn = sqlite3.connect(audit_db_path)
        conn.row_factory = sqlite3.Row
        try:
            rows = conn.execute(
                """
                SELECT id, project_id, timestamp, phase, provider, duration_ms
                FROM audit_runs
                ORDER BY timestamp DESC
                LIMIT 5
                """
            ).fetchall()
            return [dict(row) for row in rows]
        except sqlite3.Error as exc:
            logger.warning("Audit history lookup failed: %s", exc)
            return []
        finally:
            conn.close()

    async def _query_memory(self, bounty: Dict[str, Any]) -> str:
        return ""


class ExpectedValueCalculator:
    AUDIT_COSTS = {
        "code_audit": {"base": 12.0, "per_unit": 0.12},
        "blackbox_audit": {"base": 8.0, "per_unit": 0.2},
        "smart_contract": {"base": 18.0, "per_unit": 0.15},
    }

    def calculate(
        self, probability: float, max_payout: float, audit_type: str, target_size: float
    ) -> Tuple[float, float]:
        costs = self.AUDIT_COSTS.get(audit_type, self.AUDIT_COSTS["code_audit"])
        estimated_cost = costs["base"] + costs["per_unit"] * max(target_size, 0)
        estimated_cost = min(50.0, estimated_cost)
        expected_value = (probability * max_payout) - estimated_cost
        return expected_value, estimated_cost


class VulnerabilityPredictor:
    """Predicts vulnerability probability using Claude CLI (Pro subscription)."""

    PROBABILITY_PROMPT = """
You are an expert bug bounty strategist. Score the probability that a target will yield a valid, reportable vuln.

Target:
- Name: {name}
- Platform: {platform}
- Category: {category}
- Max payout: {max_payout}
- Repo URL: {repo_url}
- Repo stats: {repo_stats}
- Scope: {scope}

Similar audits:
{similar_audits}

Memory context:
{memory_context}

Consider complexity, familiarity, competition, freshness, and scope clarity.
Return JSON only in this format:
{{
  "probability": 0.0,
  "reasoning": "...",
  "factors": {{"complexity": 0.0, "freshness": 0.0, "competition": 0.0}},
  "recommended_audit_type": "code_audit|blackbox_audit|smart_contract",
  "estimated_hours": 0.0
}}
"""

    def __init__(self) -> None:
        self._cli_available = is_claude_cli_available()
        if not self._cli_available:
            logger.warning("Claude CLI not available - VulnerabilityPredictor will use heuristics")

    async def predict(self, enriched_target: Dict[str, Any]) -> Dict[str, Any]:
        if not self._cli_available:
            return {
                "probability": 0.1,
                "reasoning": "Claude CLI not available - using heuristics",
                "factors": {},
                "recommended_audit_type": "code_audit",
                "estimated_hours": 8.0,
            }

        prompt = self.PROBABILITY_PROMPT.format(
            name=enriched_target.get("program_name") or enriched_target.get("name"),
            platform=enriched_target.get("platform"),
            category=enriched_target.get("category"),
            max_payout=enriched_target.get("max_payout"),
            repo_url=enriched_target.get("repo_url"),
            repo_stats=enriched_target.get("repo_stats"),
            scope=enriched_target.get("scope_json"),
            similar_audits=enriched_target.get("similar_audits"),
            memory_context=enriched_target.get("memory_context"),
        )

        try:
            parsed = await call_claude_cli_json(prompt, timeout=60)
        except Exception as exc:
            logger.error("Predictor CLI error: %s", exc)
            return {
                "probability": 0.1,
                "reasoning": f"Predictor error: {exc}",
                "factors": {},
                "recommended_audit_type": "code_audit",
                "estimated_hours": 8.0,
            }

        if not parsed or not isinstance(parsed, dict):
            return {
                "probability": 0.1,
                "reasoning": "Predictor JSON parse failed",
                "factors": {},
                "recommended_audit_type": "code_audit",
                "estimated_hours": 8.0,
            }

        return {
            "probability": float(parsed.get("probability", 0.1)),
            "reasoning": parsed.get("reasoning", ""),
            "factors": parsed.get("factors", {}),
            "recommended_audit_type": parsed.get("recommended_audit_type", "code_audit"),
            "estimated_hours": float(parsed.get("estimated_hours", 8.0)),
        }

    def predict_heuristic(self, enriched_target: Dict[str, Any]) -> Dict[str, Any]:
        """Fast heuristic scoring without LLM calls."""
        probability = 0.15
        audit_type = (enriched_target.get("audit_type") or "blackbox").lower()
        if audit_type == "blackbox":
            probability += 0.05
        elif audit_type == "smart_contract":
            probability += 0.08
        max_payout = float(enriched_target.get("max_payout") or 0)
        if max_payout > 100000:
            probability += 0.1
        elif max_payout > 50000:
            probability += 0.05

        platform = enriched_target.get("platform", "")
        if platform in ("code4rena", "sherlock"):
            probability += 0.05

        repo_stats = enriched_target.get("repo_stats") or {}
        if repo_stats.get("stars", 0) < 100:
            probability += 0.03
        if repo_stats.get("age_days", 365) < 180:
            probability += 0.05

        category = (enriched_target.get("category") or "").lower()
        if "smart" in category or "contract" in category or "defi" in category:
            recommended_type = "smart_contract"
        elif "web" in category or "api" in category:
            recommended_type = "blackbox_audit"
        else:
            recommended_type = "code_audit"

        probability = min(0.4, probability)

        return {
            "probability": probability,
            "reasoning": f"Heuristic scoring ({audit_type})",
            "factors": {"heuristic": True, "audit_type": audit_type},
            "recommended_audit_type": recommended_type,
            "estimated_hours": 8.0,
        }


class AnalystWorker:
    TOP_N = 10

    def __init__(self, db_path: Path):
        self.db_path = Path(db_path)
        self._ensure_db()
        self._thread: Optional[threading.Thread] = None
        self._stop_event = threading.Event()
        self._interval_s = 600
        self._enricher = DataEnricher(db_path)
        self._predictor = VulnerabilityPredictor()
        self._calculator = ExpectedValueCalculator()

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            logger.debug("Analyst worker already running")
            return
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._run_loop, name="analyst-worker", daemon=True)
        self._thread.start()
        logger.info("Analyst worker started")

    def stop(self) -> None:
        if not self._thread:
            return
        self._stop_event.set()
        self._thread.join(timeout=2.0)
        self._thread = None
        logger.info("Analyst worker stopped")

    def _run_loop(self) -> None:
        while not self._stop_event.is_set():
            start = time.monotonic()
            try:
                asyncio.run(self.analyze_all())
            except Exception as exc:
                logger.error("Analyst worker error: %s", exc)
            elapsed = time.monotonic() - start
            wait_time = max(0.0, self._interval_s - elapsed)
            self._stop_event.wait(wait_time)

    def _get_unanalyzed_bounties(self) -> List[Dict[str, Any]]:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        try:
            rows = conn.execute(
                """
                SELECT * FROM raw_bounties
                WHERE id NOT IN (
                    SELECT source_id FROM alpha_opportunities WHERE source_table = 'raw_bounties'
                )
                ORDER BY last_fetched_at DESC
                """
            ).fetchall()
            return [dict(row) for row in rows]
        finally:
            conn.close()

    async def analyze_all(self, quick_mode: bool = False, limit: int = 0) -> List[Dict[str, Any]]:
        self._ensure_db()
        bounties = self._get_unanalyzed_bounties()
        if not bounties:
            logger.info("No new bounties to analyze")
            return []

        if limit > 0:
            bounties = bounties[:limit]

        logger.info("Analyzing %d bounties (quick_mode=%s)", len(bounties), quick_mode)
        opportunities = []
        for idx, bounty in enumerate(bounties, start=1):
            logger.info("Analyzing %d/%d: %s", idx, len(bounties), bounty.get("program_name"))
            enriched = await self._enricher.enrich(bounty)
            if quick_mode:
                prediction = self._predictor.predict_heuristic(enriched)
            else:
                prediction = await self._predictor.predict(enriched)
            probability = float(prediction.get("probability", 0.1))
            max_payout = float(bounty.get("max_payout") or 0)
            audit_type = prediction.get("recommended_audit_type", "code_audit")
            target_size = float(prediction.get("estimated_hours", 1.0))
            ev, cost = self._calculator.calculate(probability, max_payout, audit_type, target_size)

            opp = {
                "id": _alpha_id("raw_bounties", bounty.get("id")),
                "source_table": "raw_bounties",
                "source_id": bounty.get("id"),
                "name": bounty.get("program_name") or bounty.get("name"),
                "type": bounty.get("category") or bounty.get("platform") or "bounty",
                "expected_value_usd": ev,
                "probability_score": probability,
                "max_payout_usd": max_payout,
                "estimated_cost_usd": cost,
                "reasoning": prediction.get("reasoning", ""),
                "factors_json": prediction.get("factors", {}),
                "status": "new",
                "created_at": datetime.now().isoformat(),
                "last_scored_at": datetime.now().isoformat(),
            }
            opportunities.append(opp)

        opportunities.sort(key=lambda o: o.get("expected_value_usd", 0), reverse=True)
        for idx, opp in enumerate(opportunities[: self.TOP_N], start=1):
            opp["priority_rank"] = idx
            self._upsert_opportunity(opp)

        return opportunities

    def _upsert_opportunity(self, opp: Dict[str, Any]) -> None:
        conn = sqlite3.connect(self.db_path)
        try:
            conn.execute(
                """
                INSERT OR REPLACE INTO alpha_opportunities
                (id, source_table, source_id, name, type, expected_value_usd, probability_score,
                 max_payout_usd, estimated_cost_usd, reasoning, factors_json, priority_rank,
                 status, created_at, last_scored_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    opp.get("id"),
                    opp.get("source_table"),
                    opp.get("source_id"),
                    opp.get("name"),
                    opp.get("type"),
                    opp.get("expected_value_usd"),
                    opp.get("probability_score"),
                    opp.get("max_payout_usd"),
                    opp.get("estimated_cost_usd"),
                    opp.get("reasoning"),
                    json.dumps(opp.get("factors_json") or {}),
                    opp.get("priority_rank"),
                    opp.get("status", "new"),
                    opp.get("created_at"),
                    opp.get("last_scored_at"),
                ),
            )
            conn.commit()
        finally:
            conn.close()

    def on_collection_complete(self, collector_type: str) -> None:
        if collector_type in {"immunefi", "code4rena", "sherlock"}:
            try:
                asyncio.run(self.analyze_all())
            except Exception as exc:
                logger.error("On-collection analysis failed: %s", exc)

    def _ensure_db(self) -> None:
        ensure_bounty_db(self.db_path)


def _parse_json(text: str) -> Optional[Dict[str, Any]]:
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        match = re.search(r"\{.*\}", text, re.DOTALL)
        if not match:
            return None
        try:
            return json.loads(match.group(0))
        except json.JSONDecodeError:
            return None


def _alpha_id(source_table: str, source_id: Optional[str]) -> str:
    key = f"{source_table}:{source_id or ''}"
    return f"alpha-{hashlib.md5(key.encode()).hexdigest()[:10]}"


def _days_since(timestamp: Optional[str]) -> Optional[int]:
    if not timestamp:
        return None
    try:
        dt = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
    except ValueError:
        return None
    return max(0, (datetime.now(dt.tzinfo) - dt).days)
