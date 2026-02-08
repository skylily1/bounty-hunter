#!/usr/bin/env python3
"""
AgentMemoryBridge - Automatically store agent actions as Episodes.

Hooks into agent execution flow to capture experiences in HiveMemory,
enabling the Hive to learn from every operation it performs.

Enhanced features:
- Auto-recording of findings from audit runs
- Finding deduplication awareness in memory
- Regression tracking via episodic comparison
- Scheduled audit result persistence
"""

import hashlib
import json
import logging
from datetime import datetime, timezone
from typing import Any, Optional, Union

from agent_builder.agents.base import AgentResult, AgentStatus
from bounty_hunter.memory.memory_tiers import (
    HiveMemory,
    Episode,
    EpisodeType,
    DecayPriority,
)

logger = logging.getLogger(__name__)


def _finding_signature(finding: dict[str, Any]) -> str:
    """Generate a unique signature for a finding for deduplication."""
    file_path = str(finding.get("file") or finding.get("affected_file") or "")
    line = str(finding.get("line") or finding.get("affected_line") or "")
    title = str(finding.get("title") or "")
    pattern = str(finding.get("pattern") or "")

    sig_data = f"{file_path}:{line}:{title}:{pattern}"
    return hashlib.sha256(sig_data.encode()).hexdigest()[:16]


class AgentMemoryBridge:
    """Bridge between agent execution and long-term memory storage."""

    def __init__(self, memory: HiveMemory):
        self.memory = memory
        self._vector_store = getattr(memory.l2, "vector_store", None)
        self._embed_model = getattr(memory.l2, "_embed_model", None)

    async def record_action(
        self,
        agent_result: AgentResult,
        task: str = "",
        context: Optional[dict[str, Any]] = None,
        compute_embedding: bool = False,
    ) -> None:
        """
        Translate AgentResult into Episode and store in HiveMemory.

        Args:
            agent_result: The result from agent execution
            task: Description of the task performed
            context: Additional context (finding_id, file paths, etc.)
            compute_embedding: If True, compute embedding synchronously.
                              If False (default), defer for better throughput.
        """
        episode_type, decay_priority = self._classify_result(agent_result)

        status_val = (
            agent_result.status.value
            if isinstance(agent_result.status, AgentStatus)
            else str(agent_result.status)
        )
        summary = f"Agent '{agent_result.agent}' completed task with status '{status_val}'."
        if task:
            summary = f"{task} - {summary}"

        content = agent_result.summary or agent_result.raw_output or str(agent_result.outputs or "")

        tags = [agent_result.agent, status_val]
        if context:
            if context.get("finding_id"):
                tags.append(context["finding_id"])
            if context.get("vulnerability_type"):
                tags.append(context["vulnerability_type"])

        episode = Episode(
            event_type=episode_type,
            summary=summary,
            content=content,
            source=agent_result.agent,
            tags=tags,
            metadata={
                "duration_ms": getattr(agent_result, "duration_ms", None),
                "outputs": getattr(agent_result, "outputs", {}),
                "task": task,
                "context": context,
            },
            decay_priority=decay_priority,
        )

        try:
            self.memory.store_episode(episode, compute_embedding=compute_embedding)
            logger.info(
                "Recorded episode for agent '%s': %s",
                agent_result.agent,
                episode.episode_id,
            )
        except Exception as exc:
            logger.warning("Failed to record episode for agent '%s': %s", agent_result.agent, exc)

    async def record_findings(
        self,
        findings: list[dict[str, Any]],
        source_agent: str = "AuditAgent",
        task: str = "Security scan",
        compute_embedding: bool = True,
    ) -> None:
        """
        Store audit findings as episodic memories.

        Findings are stored with embeddings by default since they're intended
        for semantic recall via recall_similar_findings().
        """
        if not findings:
            return

        for finding in findings:
            try:
                episode = self._finding_to_episode(finding, source_agent, task)
                # Findings benefit from embeddings for deduplication/recall
                self.memory.store_episode(episode, compute_embedding=compute_embedding)
            except Exception as exc:
                logger.warning("Failed to record finding episode: %s", exc)

    def recall_similar_findings(
        self,
        query: str,
        limit: int = 5,
        min_score: float = 0.1,
        include_scores: bool = False,
    ) -> Union[list[Episode], list[tuple[Episode, float]]]:
        """Recall similar findings using semantic search."""
        if not self._vector_store or not self._embed_model:
            logger.warning("VectorStore or embed model unavailable; cannot run semantic recall.")
            return []

        try:
            query_embedding = self._embed_model.embed_query(query)
            results = self._vector_store.query(
                query_embedding=query_embedding,
                top_k=limit,
                min_score=min_score,
                filter={
                    "doc_type": "episode",
                    "event_type": EpisodeType.FINDING_DISCOVERED.value,
                },
            )
        except Exception as exc:
            logger.warning("Semantic recall failed: %s", exc)
            return []

        episodes_with_scores: list[tuple[Episode, float]] = []
        for res in results:
            if res.document.metadata.get("doc_type") != "episode":
                continue
            episode_id = res.document.metadata.get("episode_id")
            if not episode_id:
                continue
            episode = self.memory.l2.get(episode_id)
            if episode:
                self.memory.l2._update_access(episode.episode_id)
                episodes_with_scores.append((episode, res.score))

        if include_scores:
            return episodes_with_scores
        return [ep for ep, _ in episodes_with_scores]

    def recall_episodic(
        self,
        filter: dict[str, Any],
        limit: int = 5,
        scan_limit: int = 200,
    ) -> list[dict[str, Any]]:
        """Recall episodic memories using simple filter matching."""
        results: list[dict[str, Any]] = []
        if not filter:
            return results

        try:
            cursor = self.memory.l2._conn.cursor()
            cursor.execute(
                "SELECT * FROM episodes ORDER BY timestamp DESC LIMIT ?",
                (scan_limit,),
            )
            rows = cursor.fetchall()
        except Exception as exc:
            logger.warning("Episodic recall failed: %s", exc)
            return results

        for row in rows:
            try:
                episode = Episode.from_row(row)
            except Exception:
                continue
            data = episode.to_dict()
            if self._matches_filter(data, filter):
                results.append(data)
                if len(results) >= limit:
                    break

        return results

    def recall_semantic(self, query: str, limit: int = 5) -> list[dict[str, Any]]:
        """Recall semantically similar episodes using L2 memory."""
        if not query:
            return []
        try:
            episodes = self.memory.recall(query, limit=limit)
        except Exception as exc:
            logger.warning("Semantic recall failed: %s", exc)
            return []
        return [ep.to_dict() for ep in episodes]

    def get_context_for_audit(self, files: list[str], patterns: Optional[list[str]] = None) -> str:
        """Get relevant memory context for an audit task."""
        context_parts: list[str] = []
        normalized_files = [f for f in (files or []) if f]

        if normalized_files:
            findings = self.recall_episodic(
                filter={"files": normalized_files, "event_type": "finding"},
                limit=5,
            )
            if findings:
                context_parts.append("## Previous Findings in These Files:")
                for f in findings:
                    meta = f.get("metadata", {})
                    context_parts.append(
                        f"- [{meta.get('severity', 'UNKNOWN')}] {meta.get('title', 'Unknown')} "
                        f"in {meta.get('file_path', meta.get('file', '?'))}:{meta.get('line', '?')}"
                    )

            query = f"security vulnerabilities in {' '.join(normalized_files)}"
            similar = self.recall_semantic(query=query, limit=5)
            if similar:
                context_parts.append("\n## Similar Vulnerabilities Found Elsewhere:")
                for s in similar:
                    summary = s.get("summary") or s.get("content", "")[:100]
                    if summary:
                        context_parts.append(f"- {summary}")

        if patterns:
            failed = self.recall_episodic(
                filter={"event_type": "failed_fix"},
                limit=10,
            )
            relevant_failed = [
                f for f in failed
                if any(p in json.dumps(f, default=str) for p in patterns)
            ]
            if relevant_failed:
                context_parts.append("\n## WARNING - Previous Fix Attempts Failed:")
                for fix in relevant_failed[:3]:
                    context_parts.append(f"- {fix.get('summary', 'Unknown fix')}")

        return "\n".join(context_parts).strip()

    def _matches_filter(self, episode: dict[str, Any], filter: dict[str, Any]) -> bool:
        event_type = (episode.get("event_type") or "").lower()
        summary = (episode.get("summary") or "").lower()
        content = (episode.get("content") or "").lower()
        tags = [str(t).lower() for t in episode.get("tags") or []]
        metadata = episode.get("metadata") or {}

        for key, value in filter.items():
            if key == "event_type":
                normalized = str(value).lower()
                if normalized == "finding":
                    normalized = EpisodeType.FINDING_DISCOVERED.value
                if normalized and normalized not in event_type:
                    return False
            elif key == "files":
                files = [str(f).lower() for f in value or []]
                if not any(
                    f in summary
                    or f in content
                    or f in str(metadata.get("file_path", "")).lower()
                    or f in str(metadata.get("file", "")).lower()
                    for f in files
                ):
                    return False
            elif key == "patterns":
                patterns = [str(p).lower() for p in value or []]
                if not any(
                    p in summary or p in content or p in json.dumps(metadata, default=str).lower()
                    for p in patterns
                ):
                    return False
            else:
                if str(value).lower() not in json.dumps(metadata, default=str).lower():
                    return False

        return True

    def _classify_result(self, result: AgentResult) -> tuple[EpisodeType, DecayPriority]:
        """Determine EpisodeType and DecayPriority based on AgentResult."""
        if result.status == AgentStatus.PASS:
            return EpisodeType.PROGRAM_INTERACTION, DecayPriority.MEDIUM
        if result.status == AgentStatus.FAIL:
            # Learn from failures, but decay them quickly
            return EpisodeType.PROGRAM_INTERACTION, DecayPriority.EPHEMERAL
        if result.status == AgentStatus.SKIP:
            return EpisodeType.PROGRAM_INTERACTION, DecayPriority.LOW

        # Default case
        return EpisodeType.PROGRAM_INTERACTION, DecayPriority.MEDIUM

    def _finding_to_episode(
        self,
        finding: dict[str, Any],
        source_agent: str,
        task: str,
    ) -> Episode:
        title = str(finding.get("title") or "Security finding")
        severity = str(finding.get("severity") or "medium").lower()
        file_path = str(finding.get("file") or finding.get("affected_file") or "")
        line = finding.get("line") or finding.get("affected_line")
        description = str(finding.get("description") or "")
        code_snippet = self._extract_snippet(finding)
        timestamp = datetime.now().isoformat()

        summary = f"{title} ({severity})"
        if file_path:
            summary = f"{summary} in {file_path}"

        content_parts = [description, code_snippet]
        content = "\n".join([p for p in content_parts if p]).strip()

        finding_id = finding.get("id") or finding.get("finding_id")
        return Episode(
            event_type=EpisodeType.FINDING_DISCOVERED,
            summary=summary,
            content=content,
            source=source_agent,
            tags=[severity, file_path] if file_path else [severity],
            metadata={
                "finding_id": finding_id,
                "title": title,
                "severity": severity,
                "file_path": file_path,
                "line": line,
                "code_snippet": code_snippet,
                "task": task,
                "generated_at": timestamp,
                "duplicate_of": finding.get("duplicate_of"),
                "is_new": finding.get("is_new"),
            },
            decay_priority=self._severity_decay(severity),
        )

    def _extract_snippet(self, finding: dict[str, Any]) -> str:
        for key in ("code_snippet", "context_snippet", "snippet", "code"):
            value = finding.get(key)
            if value:
                return str(value)
        return ""

    def _severity_decay(self, severity: str) -> DecayPriority:
        severity = severity.lower()
        if severity == "critical":
            return DecayPriority.HIGH
        if severity == "high":
            return DecayPriority.HIGH
        if severity == "medium":
            return DecayPriority.MEDIUM
        if severity == "low":
            return DecayPriority.LOW
        return DecayPriority.EPHEMERAL

    # =========================================================================
    # Auto-Recording Methods
    # =========================================================================

    async def auto_record_audit_result(
        self,
        findings: list[dict[str, Any]],
        project_id: str,
        run_id: str,
        phase: str = "run",
        source_agent: str = "AuditAgent",
    ) -> dict[str, int]:
        """
        Auto-record all findings from an audit run with deduplication awareness.

        Args:
            findings: List of finding dicts from audit
            project_id: Project identifier
            run_id: Unique run identifier
            phase: Audit phase (run, scheduled, ci, post-fix)
            source_agent: Agent that produced findings

        Returns:
            Dict with counts: {"recorded": N, "skipped_duplicates": M}
        """
        stats = {"recorded": 0, "skipped_duplicates": 0, "errors": 0}

        for finding in findings:
            try:
                # Generate signature for deduplication tracking
                sig = _finding_signature(finding)

                # Check if this exact finding was already recorded
                existing = self._find_existing_by_signature(sig)
                if existing and not finding.get("is_new", True):
                    stats["skipped_duplicates"] += 1
                    continue

                # Enrich finding with run context
                finding["run_id"] = run_id
                finding["project_id"] = project_id
                finding["phase"] = phase
                finding["signature"] = sig

                episode = self._finding_to_episode(
                    finding,
                    source_agent,
                    f"Security audit ({phase})",
                )
                self.memory.store_episode(episode)
                stats["recorded"] += 1

            except Exception as exc:
                logger.warning("Failed to auto-record finding: %s", exc)
                stats["errors"] += 1

        logger.info(
            "Auto-recorded audit results: %d recorded, %d skipped duplicates",
            stats["recorded"],
            stats["skipped_duplicates"],
        )
        return stats

    def _find_existing_by_signature(self, signature: str) -> Optional[Episode]:
        """Find an existing episode by finding signature."""
        try:
            # Search in L2 memory for matching signature
            for episode in self.memory.l2._get_all_episodes():
                if episode.metadata.get("signature") == signature:
                    return episode
        except Exception:
            pass
        return None

    async def record_regression_event(
        self,
        project_id: str,
        current_run_id: str,
        previous_run_id: str,
        delta_critical: int,
        delta_high: int,
        new_findings: list[dict[str, Any]],
    ) -> None:
        """Record a regression event when new vulnerabilities are detected."""
        summary = f"Security regression in {project_id}: +{delta_critical} critical, +{delta_high} high"

        content_parts = [
            f"Regression detected comparing run {current_run_id} to {previous_run_id}",
            f"Critical delta: +{delta_critical}",
            f"High delta: +{delta_high}",
            "",
            "New findings:",
        ]

        for f in new_findings[:10]:  # Limit to first 10
            title = f.get("title", "Unknown")
            sev = f.get("severity", "unknown")
            file_path = f.get("file", "")
            content_parts.append(f"  - [{sev}] {title} in {file_path}")

        if len(new_findings) > 10:
            content_parts.append(f"  ... and {len(new_findings) - 10} more")

        episode = Episode(
            event_type=EpisodeType.SCAN_COMPLETED,  # Use existing type for regression events
            summary=summary,
            content="\n".join(content_parts),
            source="AuditScheduler",
            tags=["regression", "security-incident", project_id, current_run_id],
            metadata={
                "project_id": project_id,
                "current_run_id": current_run_id,
                "previous_run_id": previous_run_id,
                "delta_critical": delta_critical,
                "delta_high": delta_high,
                "new_finding_count": len(new_findings),
            },
            decay_priority=DecayPriority.HIGH,
        )

        try:
            self.memory.store_episode(episode)
            logger.info("Recorded regression event: %s", episode.episode_id)
        except Exception as exc:
            logger.warning("Failed to record regression event: %s", exc)

    async def record_scheduled_run(
        self,
        schedule_id: str,
        project_id: str,
        run_id: str,
        status: str,
        findings_count: int,
        critical_count: int,
        high_count: int,
        regression_detected: bool,
    ) -> None:
        """Record a scheduled audit run completion."""
        summary = f"Scheduled audit {schedule_id}: {status}"
        if regression_detected:
            summary += " (regression detected)"

        episode = Episode(
            event_type=EpisodeType.PROGRAM_INTERACTION,
            summary=summary,
            content=(
                f"Schedule: {schedule_id}\n"
                f"Project: {project_id}\n"
                f"Run: {run_id}\n"
                f"Status: {status}\n"
                f"Findings: {findings_count}\n"
                f"Critical: {critical_count}\n"
                f"High: {high_count}\n"
                f"Regression: {regression_detected}"
            ),
            source="AuditScheduler",
            tags=["scheduled-audit", project_id, schedule_id],
            metadata={
                "schedule_id": schedule_id,
                "project_id": project_id,
                "run_id": run_id,
                "status": status,
                "findings_count": findings_count,
                "critical_count": critical_count,
                "high_count": high_count,
                "regression_detected": regression_detected,
            },
            decay_priority=DecayPriority.MEDIUM,
        )

        try:
            self.memory.store_episode(episode)
        except Exception as exc:
            logger.warning("Failed to record scheduled run: %s", exc)

    def get_finding_history(
        self,
        signature: Optional[str] = None,
        project_id: Optional[str] = None,
        severity: Optional[str] = None,
        limit: int = 20,
    ) -> list[Episode]:
        """
        Retrieve finding history from memory.

        Args:
            signature: Filter by finding signature
            project_id: Filter by project
            severity: Filter by severity
            limit: Max results

        Returns:
            List of matching episodes
        """
        results = []

        try:
            for episode in self.memory.l2._get_all_episodes():
                if episode.event_type != EpisodeType.FINDING_DISCOVERED:
                    continue

                meta = episode.metadata or {}

                if signature and meta.get("signature") != signature:
                    continue
                if project_id and meta.get("project_id") != project_id:
                    continue
                if severity and meta.get("severity", "").lower() != severity.lower():
                    continue

                results.append(episode)

                if len(results) >= limit:
                    break

        except Exception as exc:
            logger.warning("Failed to get finding history: %s", exc)

        return results

    def get_regression_history(
        self,
        project_id: Optional[str] = None,
        limit: int = 10,
    ) -> list[Episode]:
        """Get history of regression events."""
        results = []

        try:
            for episode in self.memory.l2._get_all_episodes():
                # Look for episodes tagged as regressions
                if "regression" not in episode.tags:
                    continue

                if project_id and project_id not in episode.tags:
                    continue

                results.append(episode)

                if len(results) >= limit:
                    break

        except Exception as exc:
            logger.warning("Failed to get regression history: %s", exc)

        return results

    def auto_record_debate_result(self, result: Any) -> None:
        """Record a debate result as an Episode for cross-session learning.

        Accepts either orchestrator.DebateResult or debate_loop.DebateResult.
        Extracts key fields and stores as a FINDING_APPROVED or
        PROGRAM_INTERACTION episode.
        """
        # Extract fields from either DebateResult variant
        approved = getattr(result, "approved", None)
        if approved is None:
            approved = getattr(result, "accepted", False)

        groundedness = getattr(result, "final_groundedness", None)
        if groundedness is None:
            gr = getattr(result, "groundedness", None)
            if gr is not None:
                groundedness = getattr(gr, "score", 0.0)
            else:
                groundedness = 0.0

        rounds = len(getattr(result, "rounds", []))
        finding_id = getattr(result, "finding_id", "")
        task = getattr(result, "task", "")
        duration = getattr(result, "total_debate_time_ms",
                           getattr(result, "total_duration_ms", 0.0))

        tag = "debate-approved" if approved else "debate-rejected"
        event_type = (
            EpisodeType.FINDING_APPROVED
            if approved and hasattr(EpisodeType, "FINDING_APPROVED")
            else EpisodeType.PROGRAM_INTERACTION
        )

        episode = Episode(
            event_type=event_type,
            summary=f"Debate {'approved' if approved else 'rejected'}: "
                    f"groundedness={groundedness:.2f}, rounds={rounds}",
            content=f"Finding: {finding_id}\nTask: {task[:200]}\n"
                    f"Duration: {duration:.0f}ms",
            source="DebateLoop",
            tags=["debate", tag],
            metadata={
                "finding_id": finding_id,
                "approved": approved,
                "groundedness": groundedness,
                "rounds": rounds,
                "duration_ms": duration,
            },
            decay_priority=DecayPriority.MEDIUM,
        )

        try:
            self.memory.store_episode(episode)
            logger.info("Recorded debate result: %s (%s)", finding_id, tag)
        except Exception as exc:
            logger.warning("Failed to record debate result: %s", exc)
