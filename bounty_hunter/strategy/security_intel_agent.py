"""
Security Intelligence Agent - Proactive threat detection and pattern gap analysis.

The brain of the Security Intelligence Layer. Compares incoming threat data
against our pattern coverage to identify gaps and propose new patterns.

Core workflow:
1. Scan feeds for new threats
2. Process signals into clusters and reports
3. Compare threats against pattern coverage (via PatternTracker)
4. Identify coverage gaps
5. Propose new patterns to fill gaps
"""

from __future__ import annotations

import json
import logging
import uuid
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Optional

from bounty_hunter.strategy.types import (
    SecuritySignal,
    ThreatCluster,
    ThreatReport,
    CoverageGap,
    PatternProposal,
    ThreatSeverity,
    VulnerabilityCategory,
    IntelScanResult,
    GapAnalysisResult,
    ProposalBatch,
)
from bounty_hunter.strategy.security_feeds import (
    AggregatedFeedIngester,
    NVDFeedIngester,
    GitHubAdvisoryIngester,
    ExploitDBIngester,
)
from bounty_hunter.strategy.signal_processor import SignalProcessor

logger = logging.getLogger(__name__)


# Mapping from VulnerabilityCategory to pattern categories
CATEGORY_TO_PATTERN_MAP: dict[VulnerabilityCategory, list[str]] = {
    VulnerabilityCategory.INJECTION: ["command_injection", "sql_injection", "code_injection"],
    VulnerabilityCategory.XSS: ["xss", "cross_site_scripting"],
    VulnerabilityCategory.AUTHENTICATION: ["authentication", "auth_bypass"],
    VulnerabilityCategory.AUTHORIZATION: ["authorization", "access_control", "privilege_escalation"],
    VulnerabilityCategory.CRYPTOGRAPHIC: ["crypto", "cryptographic", "weak_crypto"],
    VulnerabilityCategory.DESERIALIZATION: ["deserialization", "pickle", "yaml_load"],
    VulnerabilityCategory.PATH_TRAVERSAL: ["path_traversal", "directory_traversal", "lfi"],
    VulnerabilityCategory.SSRF: ["ssrf", "server_side_request_forgery"],
    VulnerabilityCategory.MEMORY: ["memory", "buffer_overflow", "use_after_free"],
    VulnerabilityCategory.REENTRANCY: ["reentrancy"],
    VulnerabilityCategory.ORACLE: ["oracle", "price_oracle"],
    VulnerabilityCategory.FLASH_LOAN: ["flash_loan"],
    VulnerabilityCategory.ACCESS_CONTROL: ["access_control", "onlyowner", "authorization"],
    VulnerabilityCategory.DENIAL_OF_SERVICE: ["dos", "denial_of_service", "resource_exhaustion"],
    VulnerabilityCategory.INFORMATION_DISCLOSURE: ["information_disclosure", "data_leak"],
}


class SecurityIntelAgent:
    """
    Security Intelligence Agent.

    Orchestrates the security intelligence pipeline:
    - Feed ingestion
    - Signal processing
    - Gap analysis
    - Pattern proposal
    """

    def __init__(
        self,
        nvd_api_key: Optional[str] = None,
        github_token: Optional[str] = None,
        data_dir: Optional[Path] = None,
        use_llm: bool = True,
    ):
        """
        Initialize the Security Intelligence Agent.

        Args:
            nvd_api_key: NVD API key for higher rate limits
            github_token: GitHub token for advisory access
            data_dir: Directory for data storage
            use_llm: Use LLM for report/proposal generation
        """
        self.data_dir = data_dir or Path(".agent-builder/intel")
        self.data_dir.mkdir(parents=True, exist_ok=True)

        self.ingester = AggregatedFeedIngester(
            nvd_api_key=nvd_api_key,
            github_token=github_token,
            cache_dir=self.data_dir / "cache",
        )

        self.processor = SignalProcessor(
            db_path=self.data_dir / "signals.db",
            use_llm=use_llm,
        )

        self.use_llm = use_llm

        logger.info("SecurityIntelAgent initialized")

    async def scan_feeds(
        self,
        since: Optional[datetime] = None,
        limit_per_source: int = 50,
    ) -> IntelScanResult:
        """
        Scan security feeds for new threats.

        Args:
            since: Only fetch signals after this time (default: 7 days ago)
            limit_per_source: Max signals per source

        Returns:
            IntelScanResult with signals, clusters, and reports
        """
        scan_id = f"scan-{uuid.uuid4().hex[:8]}"
        started_at = datetime.now()

        if since is None:
            since = datetime.now() - timedelta(days=7)

        logger.info(f"Starting intel scan {scan_id} (since {since.date()})")

        # Fetch signals from all sources
        signals, failed_sources = await self.ingester.fetch_all(
            since=since,
            limit_per_source=limit_per_source,
        )

        # Process signals
        clusters, reports = await self.processor.process_signals(signals)

        result = IntelScanResult(
            scan_id=scan_id,
            started_at=started_at,
            completed_at=datetime.now(),
            signals_ingested=len(signals),
            signals_new=len(signals),  # All are new in this batch
            clusters_found=len(clusters),
            reports_generated=len(reports),
            signals=signals,
            clusters=clusters,
            reports=reports,
            sources_failed=failed_sources,
        )

        logger.info(
            f"Scan {scan_id} complete: {len(signals)} signals, "
            f"{len(clusters)} clusters, {len(reports)} reports"
        )

        return result

    async def identify_coverage_gaps(
        self,
        threat_reports: Optional[list[ThreatReport]] = None,
    ) -> GapAnalysisResult:
        """
        Identify gaps in our pattern coverage.

        Compares threat reports against existing patterns to find
        vulnerabilities we cannot currently detect.

        Args:
            threat_reports: Reports to analyze (fetches recent if None)

        Returns:
            GapAnalysisResult with coverage gaps
        """
        analysis_id = f"gap-{uuid.uuid4().hex[:8]}"

        # Get threat reports if not provided
        if threat_reports is None:
            clusters = self.processor.get_recent_clusters(limit=20)
            threat_reports = []
            for cluster in clusters:
                report = await self.processor.reporter.generate_report(cluster)
                threat_reports.append(report)

        if not threat_reports:
            return GapAnalysisResult(
                analysis_id=analysis_id,
                threat_report_ids=[],
                gaps=[],
                overall_coverage=100.0,  # No threats = 100% coverage
            )

        # Load pattern coverage data
        pattern_coverage = await self._get_pattern_coverage()

        gaps: list[CoverageGap] = []

        for report in threat_reports:
            # Get the cluster for this report
            clusters = self.processor.get_recent_clusters(limit=100)
            cluster = next(
                (c for c in clusters if c.id == report.cluster_id),
                None,
            )

            if not cluster:
                continue

            # Check coverage for each affected language
            for lang in cluster.affected_languages:
                gap = self._check_coverage(
                    report=report,
                    cluster=cluster,
                    language=lang,
                    pattern_coverage=pattern_coverage,
                )
                if gap:
                    gaps.append(gap)

        # Calculate statistics
        critical_gaps = sum(1 for g in gaps if g.severity == ThreatSeverity.CRITICAL)
        high_gaps = sum(1 for g in gaps if g.severity == ThreatSeverity.HIGH)

        result = GapAnalysisResult(
            analysis_id=analysis_id,
            threat_report_ids=[r.id for r in threat_reports],
            gaps=gaps,
            total_gaps=len(gaps),
            critical_gaps=critical_gaps,
            high_gaps=high_gaps,
            languages_analyzed=list(set(g.languages[0] for g in gaps if g.languages)),
            overall_coverage=self._calculate_overall_coverage(gaps, threat_reports),
        )

        logger.info(
            f"Gap analysis complete: {len(gaps)} gaps found "
            f"({critical_gaps} critical, {high_gaps} high)"
        )

        return result

    async def propose_patterns(
        self,
        gaps: list[CoverageGap],
        max_proposals: int = 5,
    ) -> ProposalBatch:
        """
        Propose new patterns to fill coverage gaps.

        Uses LLM to generate pattern definitions including:
        - Detection regex
        - Test cases (true/false positives)
        - Rationale

        Args:
            gaps: Coverage gaps to fill
            max_proposals: Maximum proposals to generate

        Returns:
            ProposalBatch with pattern proposals
        """
        batch_id = f"batch-{uuid.uuid4().hex[:8]}"
        started_at = datetime.now()

        # Sort gaps by urgency
        sorted_gaps = sorted(gaps, key=lambda g: g.urgency_score, reverse=True)
        gaps_to_process = sorted_gaps[:max_proposals]

        proposals: list[PatternProposal] = []

        for gap in gaps_to_process:
            proposal = await self._generate_proposal(gap)
            if proposal:
                proposals.append(proposal)

        batch = ProposalBatch(
            batch_id=batch_id,
            gap_ids=[g.id for g in gaps_to_process],
            proposals=proposals,
            total_proposals=len(proposals),
            model_used="claude" if self.use_llm else "template",
            generation_time_seconds=(datetime.now() - started_at).total_seconds(),
        )

        logger.info(f"Generated {len(proposals)} pattern proposals")

        return batch

    async def _get_pattern_coverage(self) -> dict[str, dict[str, Any]]:
        """
        Get current pattern coverage from PatternTracker.

        Returns dict mapping language -> category -> pattern count
        """
        coverage: dict[str, dict[str, Any]] = {}

        try:
            from agent_builder.core.pattern_tracker import PatternTracker

            tracker = PatternTracker()
            stats = tracker.get_language_stats()

            for lang, lang_stats in stats.items():
                coverage[lang] = {
                    "total_patterns": lang_stats.get("total_patterns", 0),
                    "categories": lang_stats.get("categories", {}),
                    "reliable_patterns": lang_stats.get("reliable_patterns", 0),
                }

        except Exception as e:
            logger.warning(f"Could not load pattern coverage: {e}")
            # Return empty coverage
            coverage = {}

        return coverage

    def _check_coverage(
        self,
        report: ThreatReport,
        cluster: ThreatCluster,
        language: str,
        pattern_coverage: dict[str, dict[str, Any]],
    ) -> Optional[CoverageGap]:
        """
        Check if we have pattern coverage for a threat.

        Returns a CoverageGap if coverage is insufficient.
        """
        category = cluster.primary_category
        if not category:
            return None

        # Get pattern categories that match this vulnerability category
        pattern_categories = CATEGORY_TO_PATTERN_MAP.get(category, [])

        # Check coverage for this language
        lang_coverage = pattern_coverage.get(language, {})
        covered_categories = lang_coverage.get("categories", {})

        # Count how many relevant patterns we have
        relevant_patterns = sum(
            covered_categories.get(cat, 0)
            for cat in pattern_categories
        )

        # Calculate coverage percentage (rough estimate)
        # We consider 3+ patterns as good coverage
        coverage_pct = min(100.0, (relevant_patterns / 3.0) * 100)

        # Only flag as gap if coverage is below 50%
        if coverage_pct >= 50:
            return None

        # Calculate urgency score
        urgency = 0.0
        if cluster.exploit_percentage > 50:
            urgency += 0.3
        if cluster.trend_velocity > 0.5:
            urgency += 0.2
        if cluster.avg_severity >= 3.0:  # HIGH or CRITICAL
            urgency += 0.3
        if coverage_pct < 20:
            urgency += 0.2

        # Determine severity based on cluster
        severity = ThreatSeverity.MEDIUM
        if cluster.avg_severity >= 3.5:
            severity = ThreatSeverity.CRITICAL
        elif cluster.avg_severity >= 3.0:
            severity = ThreatSeverity.HIGH

        return CoverageGap(
            id=f"gap-{uuid.uuid4().hex[:8]}",
            threat_report_id=report.id,
            cluster_id=cluster.id,
            title=f"Missing {category.value} detection for {language}",
            description=(
                f"Emerging {category.value} vulnerabilities detected in {language} ecosystem. "
                f"Current pattern coverage: {coverage_pct:.0f}%. "
                f"{cluster.signal_count} related signals with {cluster.exploit_percentage:.0f}% exploit availability."
            ),
            category=category,
            languages=[language],
            severity=severity,
            exploit_in_wild=cluster.exploit_percentage > 50,
            urgency_score=urgency,
            partial_coverage_patterns=pattern_categories[:relevant_patterns],
            coverage_percentage=coverage_pct,
        )

    def _calculate_overall_coverage(
        self,
        gaps: list[CoverageGap],
        reports: list[ThreatReport],
    ) -> float:
        """Calculate overall coverage percentage."""
        if not reports:
            return 100.0

        if not gaps:
            return 100.0

        # Simple: 100 - (gaps / reports) * 100
        gap_ratio = len(gaps) / len(reports)
        return max(0.0, 100.0 - (gap_ratio * 100))

    async def _generate_proposal(
        self,
        gap: CoverageGap,
    ) -> Optional[PatternProposal]:
        """
        Generate a pattern proposal for a coverage gap.

        Uses LLM if available, otherwise returns a template.
        """
        if not gap.languages:
            return None

        language = gap.languages[0]

        if self.use_llm:
            return await self._generate_llm_proposal(gap, language)
        else:
            return self._generate_template_proposal(gap, language)

    async def _generate_llm_proposal(
        self,
        gap: CoverageGap,
        language: str,
    ) -> Optional[PatternProposal]:
        """Generate proposal using LLM."""
        prompt = f"""Generate a vulnerability detection pattern for the following gap:

Gap: {gap.title}
Description: {gap.description}
Category: {gap.category.value}
Language: {language}
Severity: {gap.severity.value}

Generate a detection pattern that can identify this type of vulnerability in {language} code.
The pattern should be specific enough to avoid false positives but general enough to catch variants.

Return JSON with:
- pattern_regex: A regex pattern to detect the vulnerability
- description: What the pattern detects
- true_positive_examples: Array of 2-3 code snippets that SHOULD match (vulnerable code)
- false_positive_examples: Array of 2-3 code snippets that should NOT match (safe code)
- rationale: Why this pattern is needed
- estimated_precision: 0.0-1.0 estimate of true positive rate
- estimated_recall: 0.0-1.0 estimate of coverage"""

        try:
            from bounty_hunter.infra.claude_cli import call_claude_cli

            response = await call_claude_cli(prompt=prompt, timeout=60)

            # Parse JSON response
            import re
            json_match = re.search(r'\{[\s\S]*\}', response)
            if json_match:
                data = json.loads(json_match.group())

                return PatternProposal(
                    id=f"proposal-{uuid.uuid4().hex[:8]}",
                    gap_id=gap.id,
                    title=f"Detect {gap.category.value} in {language}",
                    language=language,
                    category=gap.category,
                    pattern_regex=data.get("pattern_regex", ""),
                    description=data.get("description", ""),
                    severity=gap.severity,
                    true_positive_examples=data.get("true_positive_examples", []),
                    false_positive_examples=data.get("false_positive_examples", []),
                    rationale=data.get("rationale", ""),
                    confidence=0.7,
                    estimated_precision=data.get("estimated_precision", 0.5),
                    estimated_recall=data.get("estimated_recall", 0.5),
                    references=[],
                    model_used="claude",
                )

        except Exception as e:
            logger.warning(f"LLM proposal generation failed: {e}")

        return self._generate_template_proposal(gap, language)

    def _generate_template_proposal(
        self,
        gap: CoverageGap,
        language: str,
    ) -> PatternProposal:
        """Generate a template-based proposal (fallback)."""
        # Basic pattern templates by category
        pattern_templates = {
            VulnerabilityCategory.INJECTION: r"(exec|eval|system|popen)\s*\([^)]*\$",
            VulnerabilityCategory.XSS: r"innerHTML\s*=|document\.write\s*\(",
            VulnerabilityCategory.PATH_TRAVERSAL: r"\.\./|\.\.\\\\",
            VulnerabilityCategory.DESERIALIZATION: r"(pickle\.loads?|yaml\.load|unserialize)\s*\(",
            VulnerabilityCategory.SSRF: r"(requests?\.(get|post)|urllib\.request\.urlopen)\s*\(",
        }

        pattern = pattern_templates.get(gap.category, r"TODO_PATTERN")

        return PatternProposal(
            id=f"proposal-{uuid.uuid4().hex[:8]}",
            gap_id=gap.id,
            title=f"Detect {gap.category.value} in {language}",
            language=language,
            category=gap.category,
            pattern_regex=pattern,
            description=f"Detect potential {gap.category.value} vulnerabilities",
            severity=gap.severity,
            true_positive_examples=["# TODO: Add vulnerable code example"],
            false_positive_examples=["# TODO: Add safe code example"],
            rationale=f"Address coverage gap for {gap.category.value} in {language}",
            confidence=0.3,  # Low confidence for template
            estimated_precision=0.5,
            estimated_recall=0.3,
            references=[],
            model_used="template",
        )

    async def run_full_cycle(
        self,
        since: Optional[datetime] = None,
    ) -> dict[str, Any]:
        """
        Run the full intelligence cycle.

        1. Scan feeds
        2. Identify gaps
        3. Generate proposals

        Returns summary of all outputs.
        """
        logger.info("Starting full intelligence cycle...")

        # Step 1: Scan feeds
        scan_result = await self.scan_feeds(since=since)

        # Step 2: Identify gaps
        gap_result = await self.identify_coverage_gaps(scan_result.reports)

        # Step 3: Generate proposals
        proposal_batch = await self.propose_patterns(gap_result.gaps)

        return {
            "scan": {
                "id": scan_result.scan_id,
                "signals": scan_result.signals_ingested,
                "clusters": scan_result.clusters_found,
                "reports": scan_result.reports_generated,
            },
            "gaps": {
                "id": gap_result.analysis_id,
                "total": gap_result.total_gaps,
                "critical": gap_result.critical_gaps,
                "high": gap_result.high_gaps,
                "coverage": gap_result.overall_coverage,
            },
            "proposals": {
                "id": proposal_batch.batch_id,
                "count": proposal_batch.total_proposals,
                "proposals": [
                    {
                        "id": p.id,
                        "title": p.title,
                        "language": p.language,
                        "confidence": p.confidence,
                    }
                    for p in proposal_batch.proposals
                ],
            },
        }

    async def generate_security_proposal(
        self,
        gaps: list[CoverageGap],
        pattern_proposals: list[PatternProposal],
    ) -> "SecurityProposal":
        """
        Generate a formal security proposal from gaps and pattern proposals.

        This creates a SecurityProposal that can be submitted for approval
        and then executed by the MetaOrchestrator.

        Args:
            gaps: Coverage gaps to address
            pattern_proposals: Pattern proposals to implement

        Returns:
            SecurityProposal ready for review
        """
        from bounty_hunter.strategy.proposals import (
            ProposalGenerator,
            ProposalStore,
            ProposalStatus,
        )

        generator = ProposalGenerator(use_llm=self.use_llm)
        proposal = await generator.generate_proposal(gaps, pattern_proposals)

        # Set to pending review
        proposal.status = ProposalStatus.PENDING_REVIEW

        # Save to store
        store = ProposalStore(self.data_dir / "proposals")
        store.save(proposal)

        logger.info(f"Generated security proposal {proposal.id}: {proposal.title}")

        return proposal

    async def run_full_cycle_with_proposal(
        self,
        since: Optional[datetime] = None,
        auto_approve: bool = False,
    ) -> dict[str, Any]:
        """
        Run full intelligence cycle and generate a security proposal.

        This is the complete pipeline:
        1. Scan feeds for threats
        2. Identify coverage gaps
        3. Generate pattern proposals
        4. Create formal security proposal
        5. Optionally auto-approve for execution

        Args:
            since: Scan signals since this time
            auto_approve: Auto-approve the proposal (skip human review)

        Returns:
            Summary including proposal details
        """
        from bounty_hunter.strategy.proposals import ProposalStatus

        logger.info("Starting full intelligence cycle with proposal generation...")

        # Run base cycle
        summary = await self.run_full_cycle(since=since)

        # Get the actual gaps and proposals from storage
        gap_result = await self.identify_coverage_gaps()
        proposal_batch = await self.propose_patterns(gap_result.gaps)

        if not gap_result.gaps or not proposal_batch.proposals:
            summary["proposal"] = None
            return summary

        # Generate security proposal
        proposal = await self.generate_security_proposal(
            gaps=gap_result.gaps,
            pattern_proposals=proposal_batch.proposals,
        )

        if auto_approve:
            proposal.status = ProposalStatus.APPROVED
            proposal.approved_by = "auto"
            proposal.approved_at = datetime.now()
            from bounty_hunter.strategy.proposals import ProposalStore
            store = ProposalStore(self.data_dir / "proposals")
            store.save(proposal)

        summary["proposal"] = {
            "id": proposal.id,
            "title": proposal.title,
            "status": proposal.status.value,
            "priority": proposal.priority.value,
            "gaps_addressed": len(proposal.target_gaps),
            "patterns_proposed": len(proposal.pattern_proposals),
        }

        return summary
