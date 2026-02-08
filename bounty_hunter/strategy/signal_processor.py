"""
Signal Processor - Analyze and cluster security signals.

Processes incoming security signals to:
1. Generate embeddings for semantic similarity
2. Cluster related signals into threat groups
3. Detect emerging patterns (velocity-based)
4. Synthesize human-readable threat reports via LLM

Uses lightweight local clustering (no external vector DB required).
"""

from __future__ import annotations

import hashlib
import json
import logging
import math
import uuid
from collections import defaultdict
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Optional

from bounty_hunter.strategy.types import (
    SecuritySignal,
    ThreatCluster,
    ThreatReport,
    ThreatSeverity,
    VulnerabilityCategory,
)

logger = logging.getLogger(__name__)


class SignalStore:
    """
    Local storage for security signals with embeddings.

    Uses SQLite for persistence and simple JSON for embeddings.
    Designed for local-first operation without external dependencies.
    """

    def __init__(self, db_path: Optional[Path] = None):
        """
        Initialize signal store.

        Args:
            db_path: Path to SQLite database
        """
        self.db_path = db_path or Path(".agent-builder/intel/signals.db")
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _init_db(self) -> None:
        """Initialize database schema."""
        import sqlite3

        with sqlite3.connect(self.db_path) as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS signals (
                    id TEXT PRIMARY KEY,
                    source TEXT,
                    title TEXT,
                    description TEXT,
                    severity TEXT,
                    cvss_score REAL,
                    categories TEXT,
                    affected_languages TEXT,
                    cwe_ids TEXT,
                    published_at TEXT,
                    ingested_at TEXT,
                    embedding TEXT,
                    cluster_id TEXT,
                    raw_json TEXT
                )
            """)
            conn.execute("""
                CREATE INDEX IF NOT EXISTS idx_signals_published
                ON signals(published_at)
            """)
            conn.execute("""
                CREATE INDEX IF NOT EXISTS idx_signals_cluster
                ON signals(cluster_id)
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS clusters (
                    id TEXT PRIMARY KEY,
                    name TEXT,
                    description TEXT,
                    primary_category TEXT,
                    signal_count INTEGER,
                    first_seen TEXT,
                    last_updated TEXT,
                    centroid TEXT,
                    metadata TEXT
                )
            """)

    def store_signal(self, signal: SecuritySignal) -> None:
        """Store a signal in the database."""
        import sqlite3

        with sqlite3.connect(self.db_path) as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO signals
                (id, source, title, description, severity, cvss_score,
                 categories, affected_languages, cwe_ids, published_at,
                 ingested_at, embedding, raw_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    signal.id,
                    signal.source.value,
                    signal.title,
                    signal.description,
                    signal.severity.value,
                    signal.cvss_score,
                    json.dumps([c.value for c in signal.categories]),
                    json.dumps(signal.affected_languages),
                    json.dumps(signal.cwe_ids),
                    signal.published_at.isoformat() if signal.published_at else None,
                    signal.ingested_at.isoformat(),
                    json.dumps(signal.embedding) if signal.embedding else None,
                    json.dumps(signal.raw_data),
                ),
            )

    def get_signal(self, signal_id: str) -> Optional[SecuritySignal]:
        """Get a signal by ID."""
        import sqlite3

        with sqlite3.connect(self.db_path) as conn:
            conn.row_factory = sqlite3.Row
            row = conn.execute(
                "SELECT * FROM signals WHERE id = ?", (signal_id,)
            ).fetchone()

            if row:
                return self._row_to_signal(row)
        return None

    def get_signals_since(
        self,
        since: datetime,
        limit: int = 1000,
    ) -> list[SecuritySignal]:
        """Get signals published since a given time."""
        import sqlite3

        with sqlite3.connect(self.db_path) as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute(
                """
                SELECT * FROM signals
                WHERE published_at >= ?
                ORDER BY published_at DESC
                LIMIT ?
                """,
                (since.isoformat(), limit),
            ).fetchall()

            return [self._row_to_signal(row) for row in rows]

    def get_signals_by_category(
        self,
        category: VulnerabilityCategory,
        limit: int = 100,
    ) -> list[SecuritySignal]:
        """Get signals by vulnerability category."""
        import sqlite3

        with sqlite3.connect(self.db_path) as conn:
            conn.row_factory = sqlite3.Row
            # SQLite JSON contains check
            rows = conn.execute(
                """
                SELECT * FROM signals
                WHERE categories LIKE ?
                ORDER BY published_at DESC
                LIMIT ?
                """,
                (f'%"{category.value}"%', limit),
            ).fetchall()

            return [self._row_to_signal(row) for row in rows]

    def get_all_with_embeddings(self, limit: int = 5000) -> list[SecuritySignal]:
        """Get all signals that have embeddings."""
        import sqlite3

        with sqlite3.connect(self.db_path) as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute(
                """
                SELECT * FROM signals
                WHERE embedding IS NOT NULL
                ORDER BY published_at DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()

            return [self._row_to_signal(row) for row in rows]

    def update_cluster_assignment(self, signal_id: str, cluster_id: str) -> None:
        """Update a signal's cluster assignment."""
        import sqlite3

        with sqlite3.connect(self.db_path) as conn:
            conn.execute(
                "UPDATE signals SET cluster_id = ? WHERE id = ?",
                (cluster_id, signal_id),
            )

    def store_cluster(self, cluster: ThreatCluster) -> None:
        """Store a cluster in the database."""
        import sqlite3

        with sqlite3.connect(self.db_path) as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO clusters
                (id, name, description, primary_category, signal_count,
                 first_seen, last_updated, centroid, metadata)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    cluster.id,
                    cluster.name,
                    cluster.description,
                    cluster.primary_category.value if cluster.primary_category else None,
                    cluster.signal_count,
                    cluster.first_seen.isoformat() if cluster.first_seen else None,
                    cluster.last_updated.isoformat() if cluster.last_updated else None,
                    json.dumps(cluster.centroid_embedding) if cluster.centroid_embedding else None,
                    json.dumps({
                        "affected_languages": cluster.affected_languages,
                        "common_cwe_ids": cluster.common_cwe_ids,
                        "avg_severity": cluster.avg_severity,
                        "exploit_percentage": cluster.exploit_percentage,
                        "trend_velocity": cluster.trend_velocity,
                    }),
                ),
            )

    def get_clusters(self, limit: int = 100) -> list[ThreatCluster]:
        """Get all clusters."""
        import sqlite3

        with sqlite3.connect(self.db_path) as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute(
                """
                SELECT * FROM clusters
                ORDER BY last_updated DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()

            return [self._row_to_cluster(row) for row in rows]

    def _row_to_signal(self, row) -> SecuritySignal:
        """Convert database row to SecuritySignal."""
        from bounty_hunter.strategy.types import SignalSource

        embedding = json.loads(row["embedding"]) if row["embedding"] else None
        categories = [
            VulnerabilityCategory(c) for c in json.loads(row["categories"] or "[]")
        ]

        return SecuritySignal(
            id=row["id"],
            source=SignalSource(row["source"]),
            title=row["title"],
            description=row["description"],
            severity=ThreatSeverity(row["severity"]),
            cvss_score=row["cvss_score"],
            categories=categories,
            affected_languages=json.loads(row["affected_languages"] or "[]"),
            cwe_ids=json.loads(row["cwe_ids"] or "[]"),
            published_at=datetime.fromisoformat(row["published_at"]) if row["published_at"] else None,
            ingested_at=datetime.fromisoformat(row["ingested_at"]) if row["ingested_at"] else datetime.now(),
            embedding=embedding,
            raw_data=json.loads(row["raw_json"] or "{}"),
        )

    def _row_to_cluster(self, row) -> ThreatCluster:
        """Convert database row to ThreatCluster."""
        metadata = json.loads(row["metadata"] or "{}")
        centroid = json.loads(row["centroid"]) if row["centroid"] else None

        return ThreatCluster(
            id=row["id"],
            name=row["name"],
            description=row["description"],
            primary_category=VulnerabilityCategory(row["primary_category"]) if row["primary_category"] else None,
            signal_count=row["signal_count"],
            first_seen=datetime.fromisoformat(row["first_seen"]) if row["first_seen"] else None,
            last_updated=datetime.fromisoformat(row["last_updated"]) if row["last_updated"] else None,
            centroid_embedding=centroid,
            affected_languages=metadata.get("affected_languages", []),
            common_cwe_ids=metadata.get("common_cwe_ids", []),
            avg_severity=metadata.get("avg_severity", 0.0),
            exploit_percentage=metadata.get("exploit_percentage", 0.0),
            trend_velocity=metadata.get("trend_velocity", 0.0),
        )


class EmbeddingGenerator:
    """
    Generates embeddings for security signals.

    Uses a lightweight approach:
    1. If available, use local sentence-transformers
    2. Fall back to TF-IDF based embeddings
    3. Optionally use Claude for high-quality embeddings
    """

    def __init__(self, use_local: bool = True):
        """
        Initialize embedding generator.

        Args:
            use_local: Use local embeddings (faster, no API calls)
        """
        self.use_local = use_local
        self._tfidf_vectorizer = None
        self._model = None

    def _get_text_for_embedding(self, signal: SecuritySignal) -> str:
        """Extract text for embedding from a signal."""
        parts = [
            signal.title,
            signal.description,
            " ".join(signal.cwe_ids),
            " ".join(signal.affected_languages),
            " ".join(c.value for c in signal.categories),
        ]
        return " ".join(p for p in parts if p)

    async def generate(self, signals: list[SecuritySignal]) -> list[SecuritySignal]:
        """
        Generate embeddings for signals.

        Args:
            signals: Signals to embed

        Returns:
            Signals with embeddings populated
        """
        if not signals:
            return signals

        texts = [self._get_text_for_embedding(s) for s in signals]

        try:
            # Try sentence-transformers first
            embeddings = self._generate_local(texts)
        except ImportError:
            # Fall back to TF-IDF
            logger.info("sentence-transformers not available, using TF-IDF")
            embeddings = self._generate_tfidf(texts)

        for signal, embedding in zip(signals, embeddings):
            signal.embedding = embedding

        return signals

    def _generate_local(self, texts: list[str]) -> list[list[float]]:
        """Generate embeddings using sentence-transformers."""
        from sentence_transformers import SentenceTransformer

        if self._model is None:
            # Use a small, fast model
            self._model = SentenceTransformer("all-MiniLM-L6-v2")

        embeddings = self._model.encode(texts, convert_to_numpy=True)
        return [emb.tolist() for emb in embeddings]

    def _generate_tfidf(self, texts: list[str]) -> list[list[float]]:
        """Generate TF-IDF based embeddings (fallback)."""
        from sklearn.feature_extraction.text import TfidfVectorizer

        if self._tfidf_vectorizer is None:
            self._tfidf_vectorizer = TfidfVectorizer(
                max_features=256,  # Limit dimensionality
                stop_words="english",
            )
            # Fit on texts
            self._tfidf_vectorizer.fit(texts)

        # Transform texts
        tfidf_matrix = self._tfidf_vectorizer.transform(texts)
        return [row.toarray().flatten().tolist() for row in tfidf_matrix]


class ClusteringEngine:
    """
    Clusters security signals based on embeddings.

    Uses simple, interpretable clustering:
    1. Group by category + CWE as primary key
    2. Within groups, use cosine similarity for fine-grained clustering
    3. Detect emerging trends via velocity (new signals/day)
    """

    def __init__(
        self,
        similarity_threshold: float = 0.7,
        min_cluster_size: int = 3,
    ):
        """
        Initialize clustering engine.

        Args:
            similarity_threshold: Minimum cosine similarity for clustering
            min_cluster_size: Minimum signals to form a cluster
        """
        self.similarity_threshold = similarity_threshold
        self.min_cluster_size = min_cluster_size

    def cluster_signals(
        self,
        signals: list[SecuritySignal],
    ) -> list[ThreatCluster]:
        """
        Cluster signals into threat groups.

        Args:
            signals: Signals with embeddings

        Returns:
            List of ThreatCluster objects
        """
        if not signals:
            return []

        # Phase 1: Group by category + primary CWE
        category_groups = self._group_by_category(signals)

        clusters = []

        for group_key, group_signals in category_groups.items():
            if len(group_signals) < self.min_cluster_size:
                continue

            # Phase 2: Sub-cluster by embedding similarity
            sub_clusters = self._cluster_by_similarity(group_signals)

            for sub_cluster in sub_clusters:
                if len(sub_cluster) >= self.min_cluster_size:
                    cluster = self._create_cluster(group_key, sub_cluster)
                    clusters.append(cluster)

        # Sort by trend velocity (emerging threats first)
        clusters.sort(key=lambda c: c.trend_velocity, reverse=True)

        return clusters

    def _group_by_category(
        self,
        signals: list[SecuritySignal],
    ) -> dict[str, list[SecuritySignal]]:
        """Group signals by category and primary CWE."""
        groups: dict[str, list[SecuritySignal]] = defaultdict(list)

        for signal in signals:
            # Use primary category + first CWE as group key
            category = signal.categories[0].value if signal.categories else "other"
            cwe = signal.cwe_ids[0] if signal.cwe_ids else "unknown"
            group_key = f"{category}:{cwe}"
            groups[group_key].append(signal)

        return groups

    def _cluster_by_similarity(
        self,
        signals: list[SecuritySignal],
    ) -> list[list[SecuritySignal]]:
        """Sub-cluster signals by embedding similarity."""
        if not signals or not signals[0].embedding:
            return [signals]

        # Simple greedy clustering
        clusters: list[list[SecuritySignal]] = []
        assigned = set()

        for i, signal in enumerate(signals):
            if i in assigned:
                continue

            cluster = [signal]
            assigned.add(i)

            for j, other in enumerate(signals[i + 1:], i + 1):
                if j in assigned:
                    continue

                similarity = self._cosine_similarity(
                    signal.embedding or [],
                    other.embedding or [],
                )

                if similarity >= self.similarity_threshold:
                    cluster.append(other)
                    assigned.add(j)

            clusters.append(cluster)

        return clusters

    def _cosine_similarity(self, a: list[float], b: list[float]) -> float:
        """Calculate cosine similarity between two vectors."""
        if not a or not b or len(a) != len(b):
            return 0.0

        dot_product = sum(x * y for x, y in zip(a, b))
        norm_a = math.sqrt(sum(x * x for x in a))
        norm_b = math.sqrt(sum(x * x for x in b))

        if norm_a == 0 or norm_b == 0:
            return 0.0

        return dot_product / (norm_a * norm_b)

    def _create_cluster(
        self,
        group_key: str,
        signals: list[SecuritySignal],
    ) -> ThreatCluster:
        """Create a ThreatCluster from a group of signals."""
        category_str, cwe = group_key.split(":", 1)

        # Collect statistics
        dates = [s.published_at for s in signals if s.published_at]
        severities = [self._severity_to_score(s.severity) for s in signals]
        exploits = sum(1 for s in signals if s.exploit_available)

        # Calculate trend velocity (signals per day in last week)
        week_ago = datetime.now() - timedelta(days=7)
        recent = [s for s in signals if s.published_at and s.published_at >= week_ago]
        velocity = len(recent) / 7.0 if recent else 0.0

        # Aggregate languages and CWEs
        all_languages = set()
        all_cwes = set()
        for s in signals:
            all_languages.update(s.affected_languages)
            all_cwes.update(s.cwe_ids)

        # Calculate centroid embedding
        centroid = None
        embeddings = [s.embedding for s in signals if s.embedding]
        if embeddings:
            dim = len(embeddings[0])
            centroid = [
                sum(e[i] for e in embeddings) / len(embeddings)
                for i in range(dim)
            ]

        # Generate cluster name
        primary_category = VulnerabilityCategory(category_str) if category_str != "other" else VulnerabilityCategory.OTHER
        name = f"Emerging {primary_category.value.replace('_', ' ').title()} Pattern"
        if all_languages:
            name += f" ({', '.join(sorted(all_languages)[:3])})"

        return ThreatCluster(
            id=f"cluster-{uuid.uuid4().hex[:8]}",
            name=name,
            description=f"Cluster of {len(signals)} related {category_str} vulnerabilities",
            signals=signals,
            signal_ids=[s.id for s in signals],
            primary_category=primary_category,
            affected_languages=sorted(all_languages),
            common_cwe_ids=sorted(all_cwes),
            signal_count=len(signals),
            avg_severity=sum(severities) / len(severities) if severities else 0.0,
            exploit_percentage=(exploits / len(signals)) * 100 if signals else 0.0,
            trend_velocity=velocity,
            first_seen=min(dates) if dates else None,
            last_updated=max(dates) if dates else None,
            centroid_embedding=centroid,
        )

    def _severity_to_score(self, severity: ThreatSeverity) -> float:
        """Convert severity to numeric score."""
        scores = {
            ThreatSeverity.CRITICAL: 4.0,
            ThreatSeverity.HIGH: 3.0,
            ThreatSeverity.MEDIUM: 2.0,
            ThreatSeverity.LOW: 1.0,
            ThreatSeverity.UNKNOWN: 0.0,
        }
        return scores.get(severity, 0.0)


class ReportGenerator:
    """
    Generates human-readable threat reports from clusters.

    Uses LLM to synthesize cluster data into actionable intelligence.
    """

    def __init__(self, use_llm: bool = True):
        """
        Initialize report generator.

        Args:
            use_llm: Use LLM for report generation
        """
        self.use_llm = use_llm

    async def generate_report(
        self,
        cluster: ThreatCluster,
    ) -> ThreatReport:
        """
        Generate a threat report for a cluster.

        Args:
            cluster: The threat cluster to analyze

        Returns:
            ThreatReport object
        """
        if self.use_llm:
            return await self._generate_llm_report(cluster)
        else:
            return self._generate_template_report(cluster)

    async def _generate_llm_report(
        self,
        cluster: ThreatCluster,
    ) -> ThreatReport:
        """Generate report using LLM."""
        # Prepare context
        signal_summaries = []
        for signal in cluster.signals[:10]:  # Limit to top 10
            summary = f"- {signal.id}: {signal.title[:100]}"
            if signal.cvss_score:
                summary += f" (CVSS: {signal.cvss_score})"
            signal_summaries.append(summary)

        prompt = f"""Analyze this cluster of related security vulnerabilities and generate a threat intelligence report.

Cluster: {cluster.name}
Category: {cluster.primary_category.value if cluster.primary_category else 'unknown'}
Affected Languages: {', '.join(cluster.affected_languages) or 'various'}
Common CWEs: {', '.join(cluster.common_cwe_ids[:5]) or 'various'}
Signal Count: {cluster.signal_count}
Exploit Availability: {cluster.exploit_percentage:.0f}%
Trend Velocity: {cluster.trend_velocity:.2f} signals/day

Sample Vulnerabilities:
{chr(10).join(signal_summaries)}

Generate a concise threat report with:
1. Executive Summary (2-3 sentences)
2. Technical Analysis (how these vulnerabilities work)
3. Attack Vector (how attackers exploit this)
4. Impact Assessment (potential damage)
5. Recommended Mitigations (3-5 actionable items)
6. Detection Strategies (how to detect this in code)

Format as JSON with keys: executive_summary, technical_analysis, attack_vector, impact_assessment, mitigations (array), detection_strategies (array)"""

        try:
            from bounty_hunter.infra.claude_cli import call_claude_cli

            response = await call_claude_cli(prompt=prompt, timeout=60)

            # Parse JSON response
            import re
            json_match = re.search(r'\{[\s\S]*\}', response)
            if json_match:
                data = json.loads(json_match.group())
                return ThreatReport(
                    id=f"report-{uuid.uuid4().hex[:8]}",
                    cluster_id=cluster.id,
                    title=cluster.name,
                    executive_summary=data.get("executive_summary", ""),
                    technical_analysis=data.get("technical_analysis", ""),
                    attack_vector=data.get("attack_vector", ""),
                    impact_assessment=data.get("impact_assessment", ""),
                    recommended_mitigations=data.get("mitigations", []),
                    detection_strategies=data.get("detection_strategies", []),
                    affected_languages=cluster.affected_languages,
                    confidence=0.8,
                    model_used="claude",
                )

        except Exception as e:
            logger.warning(f"LLM report generation failed: {e}")

        # Fall back to template
        return self._generate_template_report(cluster)

    def _generate_template_report(
        self,
        cluster: ThreatCluster,
    ) -> ThreatReport:
        """Generate report using templates (fallback)."""
        category = cluster.primary_category.value if cluster.primary_category else "security"

        return ThreatReport(
            id=f"report-{uuid.uuid4().hex[:8]}",
            cluster_id=cluster.id,
            title=cluster.name,
            executive_summary=(
                f"Detected {cluster.signal_count} related {category} vulnerabilities "
                f"affecting {', '.join(cluster.affected_languages[:3]) or 'multiple languages'}. "
                f"{cluster.exploit_percentage:.0f}% have known exploits in the wild."
            ),
            technical_analysis=(
                f"This cluster contains {category} vulnerabilities primarily related to "
                f"CWE patterns: {', '.join(cluster.common_cwe_ids[:3]) or 'various'}. "
                f"Average severity is {cluster.avg_severity:.1f}/4.0."
            ),
            attack_vector=f"Attackers exploit these {category} issues through common attack patterns.",
            impact_assessment=(
                f"Potential impact includes security breaches in applications using "
                f"{', '.join(cluster.affected_languages[:3]) or 'affected technologies'}."
            ),
            recommended_mitigations=[
                f"Review code for {category} vulnerabilities",
                "Update vulnerable dependencies",
                "Implement input validation",
                "Enable security scanning in CI/CD",
            ],
            detection_strategies=[
                f"Add {category} detection patterns to scanner",
                "Review related CWE patterns in codebase",
            ],
            affected_languages=cluster.affected_languages,
            confidence=0.5,  # Lower confidence for template
            model_used="template",
        )


class SignalProcessor:
    """
    Main signal processing pipeline.

    Coordinates ingestion, embedding, clustering, and reporting.
    """

    def __init__(
        self,
        db_path: Optional[Path] = None,
        use_llm: bool = True,
    ):
        """
        Initialize signal processor.

        Args:
            db_path: Path to signal database
            use_llm: Use LLM for report generation
        """
        self.store = SignalStore(db_path)
        self.embedder = EmbeddingGenerator()
        self.clusterer = ClusteringEngine()
        self.reporter = ReportGenerator(use_llm=use_llm)

    async def process_signals(
        self,
        signals: list[SecuritySignal],
    ) -> tuple[list[ThreatCluster], list[ThreatReport]]:
        """
        Process a batch of signals.

        Args:
            signals: New signals to process

        Returns:
            Tuple of (clusters, reports)
        """
        if not signals:
            return [], []

        logger.info(f"Processing {len(signals)} signals...")

        # Generate embeddings
        signals = await self.embedder.generate(signals)

        # Store signals
        for signal in signals:
            self.store.store_signal(signal)

        # Cluster all recent signals (including new ones)
        week_ago = datetime.now() - timedelta(days=7)
        recent_signals = self.store.get_signals_since(week_ago)

        # If recent signals don't have embeddings, use the new ones
        for signal in recent_signals:
            if not signal.embedding:
                for new_signal in signals:
                    if new_signal.id == signal.id:
                        signal.embedding = new_signal.embedding
                        break

        # Cluster
        clusters = self.clusterer.cluster_signals(recent_signals)
        logger.info(f"Found {len(clusters)} clusters")

        # Store clusters
        for cluster in clusters:
            self.store.store_cluster(cluster)
            for signal_id in cluster.signal_ids:
                self.store.update_cluster_assignment(signal_id, cluster.id)

        # Generate reports for high-velocity clusters
        reports = []
        for cluster in clusters[:5]:  # Top 5 by velocity
            if cluster.trend_velocity > 0.1 or cluster.exploit_percentage > 50:
                report = await self.reporter.generate_report(cluster)
                reports.append(report)

        logger.info(f"Generated {len(reports)} threat reports")

        return clusters, reports

    def get_recent_clusters(self, limit: int = 10) -> list[ThreatCluster]:
        """Get recent clusters from storage."""
        return self.store.get_clusters(limit)

    def get_signals_by_category(
        self,
        category: VulnerabilityCategory,
        limit: int = 100,
    ) -> list[SecuritySignal]:
        """Get signals by category."""
        return self.store.get_signals_by_category(category, limit)
