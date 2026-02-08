#!/usr/bin/env python3
"""
Scout Agent Base Class

Base class for Research Scout agents that gather and index knowledge.
Scouts can:
1. Search external sources (web, APIs)
2. Analyze local code/docs
3. Sanitize and index findings into RAG

All external content goes through IPI sanitization before storage.

Usage:
    from bounty_hunter.platforms.scout_base import ScoutAgent, ResearchFinding

    class WebResearchScout(ScoutAgent):
        name = "web-research-scout"

        async def research(self, topic: str) -> list[ResearchFinding]:
            # Fetch, sanitize, return findings
            ...
"""

import logging
from abc import abstractmethod
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from pathlib import Path
from typing import Any, Optional

try:
    from .base import BaseAgent, AgentContext, AgentResult, AgentStatus, Finding, FindingSeverity
except ImportError:
    # Fallback for direct execution
    from agent_builder.agents.base import BaseAgent, AgentContext, AgentResult, AgentStatus, Finding, FindingSeverity

logger = logging.getLogger(__name__)


class ResearchSource(Enum):
    """Sources of research data."""
    WEB = "web"
    LOCAL_CODE = "local_code"
    LOCAL_DOCS = "local_docs"
    API = "api"
    EXTERNAL_DOCS = "external_docs"


@dataclass
class ScoutConfig:
    """Configuration for scout agents."""
    # RAG engine project root
    project_root: Optional[Path] = None

    # Network settings (for web scouts)
    proxy_url: Optional[str] = None  # e.g., "http://localhost:8080"
    timeout_seconds: int = 30
    max_retries: int = 3

    # Indexing settings
    auto_index: bool = True
    min_content_length: int = 50
    max_content_length: int = 10000

    # Trust settings
    default_trust_level: str = "semi_trusted"


@dataclass
class ResearchFinding:
    """
    A research finding from a scout.

    Contains raw content plus metadata for RAG indexing.
    """
    id: str
    content: str
    source_url: str
    source_type: ResearchSource
    title: str = ""
    trust_level: str = "untrusted"
    timestamp: str = field(default_factory=lambda: datetime.now().isoformat())
    metadata: dict[str, Any] = field(default_factory=dict)

    # Sanitization status
    sanitized: bool = False
    injection_attempts_blocked: int = 0

    # Indexing status
    indexed: bool = False
    chunks_created: int = 0

    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary."""
        return {
            "id": self.id,
            "content": self.content[:500] + "..." if len(self.content) > 500 else self.content,
            "source_url": self.source_url,
            "source_type": self.source_type.value,
            "title": self.title,
            "trust_level": self.trust_level,
            "timestamp": self.timestamp,
            "sanitized": self.sanitized,
            "indexed": self.indexed,
            "chunks_created": self.chunks_created,
        }


@dataclass
class ScoutResult:
    """Result of a scout research mission."""
    scout_name: str
    topic: str
    findings: list[ResearchFinding] = field(default_factory=list)
    total_indexed: int = 0
    total_chunks: int = 0
    errors: list[str] = field(default_factory=list)
    timestamp: str = field(default_factory=lambda: datetime.now().isoformat())

    @property
    def success(self) -> bool:
        """Whether the mission was successful."""
        return len(self.findings) > 0 and len(self.errors) == 0

    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary."""
        return {
            "scout_name": self.scout_name,
            "topic": self.topic,
            "findings_count": len(self.findings),
            "findings": [f.to_dict() for f in self.findings],
            "total_indexed": self.total_indexed,
            "total_chunks": self.total_chunks,
            "errors": self.errors,
            "success": self.success,
            "timestamp": self.timestamp,
        }


class ScoutAgent(BaseAgent):
    """
    Base class for Research Scout agents.

    Scouts autonomously gather information from various sources,
    sanitize it for IPI protection, and index it into the RAG store.

    Subclasses must implement:
    - research(): Gather findings on a topic
    """

    name: str = "scout-base"
    description: str = "Base scout agent"
    scout_type: ResearchSource = ResearchSource.WEB

    def __init__(
        self,
        config: Optional[ScoutConfig] = None,
        rag_engine: Optional[Any] = None,
        definition_path: Optional[Path] = None,
    ):
        """
        Initialize scout agent.

        Args:
            config: Scout configuration
            rag_engine: RAGEngine instance for indexing
            definition_path: Path to agent definition file
        """
        super().__init__(definition_path)
        self.config = config or ScoutConfig()
        self._rag_engine = rag_engine
        self._sanitizer = None

    def _get_sanitizer(self):
        """Lazy-load sanitizer."""
        if self._sanitizer is None:
            try:
                from knowledge.sanitizer import ContentSanitizer
                self._sanitizer = ContentSanitizer()
            except ImportError:
                logger.warning("ContentSanitizer not available")
        return self._sanitizer

    def _get_rag_engine(self, project_root: Path):
        """Get or create RAG engine."""
        if self._rag_engine is not None:
            return self._rag_engine

        try:
            from knowledge.rag import RAGEngine, RAGConfig

            config = RAGConfig(
                db_path=project_root / ".agent-builder" / "knowledge.db",
                embedding_backend="tfidf",
            )
            self._rag_engine = RAGEngine(project_root=project_root, config=config)
            return self._rag_engine
        except Exception as e:
            logger.error(f"Failed to initialize RAG engine: {e}")
            return None

    def _get_trust_level(self, source_url: str):
        """Determine trust level for a source."""
        try:
            from knowledge.trust import SourceTrustManager, TrustLevel

            manager = SourceTrustManager()
            assessment = manager.get_trust_level(source_url)
            return assessment.level
        except ImportError:
            # Fallback to untrusted
            from enum import Enum

            class FallbackTrust(Enum):
                UNTRUSTED = "untrusted"

            return FallbackTrust.UNTRUSTED

    @abstractmethod
    async def research(self, topic: str) -> list[ResearchFinding]:
        """
        Perform research on a topic.

        Subclasses implement this to fetch data from their specific sources.

        Args:
            topic: The research topic

        Returns:
            List of ResearchFinding objects (not yet sanitized)
        """
        pass

    async def sanitize_finding(self, finding: ResearchFinding) -> ResearchFinding:
        """
        Sanitize a research finding for IPI protection.

        Args:
            finding: Raw research finding

        Returns:
            Sanitized finding
        """
        sanitizer = self._get_sanitizer()
        if sanitizer is None:
            finding.sanitized = False
            return finding

        result = sanitizer.sanitize(finding.content, finding.source_url)
        finding.content = result.content
        finding.sanitized = True
        finding.injection_attempts_blocked = result.injection_attempts_blocked

        return finding

    async def index_finding(
        self,
        finding: ResearchFinding,
        project_root: Path,
    ) -> int:
        """
        Index a finding into the RAG store.

        Args:
            finding: Sanitized finding to index
            project_root: Project root for RAG engine

        Returns:
            Number of chunks created
        """
        engine = self._get_rag_engine(project_root)
        if engine is None:
            return 0

        try:
            from knowledge.trust import TrustLevel

            # Map string trust level to enum
            trust_map = {
                "trusted": TrustLevel.TRUSTED,
                "semi_trusted": TrustLevel.SEMI_TRUSTED,
                "untrusted": TrustLevel.UNTRUSTED,
            }
            trust = trust_map.get(finding.trust_level, TrustLevel.UNTRUSTED)

            chunks = engine.add_external(
                content=finding.content,
                source=finding.source_url,
                trust_level=trust,
            )

            finding.indexed = True
            finding.chunks_created = chunks
            return chunks

        except Exception as e:
            logger.error(f"Failed to index finding: {e}")
            return 0

    async def perform_mission(
        self,
        topic: str,
        project_root: Path,
    ) -> ScoutResult:
        """
        Perform a complete research mission.

        1. Research the topic
        2. Sanitize all findings
        3. Fit TF-IDF on all content (if using TF-IDF backend)
        4. Index into RAG store

        Args:
            topic: Research topic
            project_root: Project root for RAG engine

        Returns:
            ScoutResult with mission summary
        """
        result = ScoutResult(scout_name=self.name, topic=topic)

        try:
            # 1. Research
            logger.info(f"Scout {self.name} researching: {topic}")
            findings = await self.research(topic)
            result.findings = findings

            # 2. Sanitize
            for finding in result.findings:
                await self.sanitize_finding(finding)

            # 3. Index (if auto_index enabled)
            if self.config.auto_index:
                # For TF-IDF: collect all content and fit before indexing
                engine = self._get_rag_engine(project_root)
                if engine and hasattr(engine.embedder, 'fit_tfidf'):
                    # Collect all content for TF-IDF fitting
                    corpus = [f.content for f in result.findings if f.sanitized]
                    # Also include existing content from store
                    try:
                        cursor = engine.store._conn.cursor()
                        cursor.execute("SELECT content FROM documents")
                        existing = [row[0] for row in cursor.fetchall()]
                        corpus.extend(existing)
                    except Exception:
                        pass
                    if corpus:
                        logger.info(f"Fitting TF-IDF on {len(corpus)} documents")
                        engine.embedder.fit_tfidf(corpus)

                for finding in result.findings:
                    if finding.sanitized:
                        chunks = await self.index_finding(finding, project_root)
                        result.total_chunks += chunks
                        if chunks > 0:
                            result.total_indexed += 1

            logger.info(
                f"Scout {self.name} complete: "
                f"{len(findings)} findings, {result.total_indexed} indexed"
            )

        except Exception as e:
            logger.error(f"Scout mission failed: {e}")
            result.errors.append(str(e))

        return result

    async def invoke(self, task: str, context: AgentContext) -> AgentResult:
        """
        Execute scout as a standard agent.

        Args:
            task: Research task (topic)
            context: Agent context with project info

        Returns:
            AgentResult with research summary
        """
        # Determine project root
        project_root = Path(context.scope.get("project_root", "."))

        # Perform mission
        scout_result = await self.perform_mission(task, project_root)

        # Convert to AgentResult
        findings = []
        for rf in scout_result.findings:
            findings.append(Finding(
                id=rf.id,
                severity=FindingSeverity.INFO,
                title=rf.title or f"Research: {rf.source_url[:50]}",
                description=f"Indexed {rf.chunks_created} chunks from {rf.source_type.value}",
                metadata=rf.to_dict(),
            ))

        status = AgentStatus.PASS if scout_result.success else AgentStatus.FAIL

        return AgentResult(
            agent=self.name,
            status=status,
            summary=f"Researched '{task}': {len(scout_result.findings)} findings, "
            f"{scout_result.total_indexed} indexed, {scout_result.total_chunks} chunks",
            findings=findings,
            artifacts=[scout_result.to_dict()],
        )


class WebResearchScout(ScoutAgent):
    """
    Scout for researching external web sources.

    Uses the Phase 3 Network Gatekeeper proxy for secure fetching.
    All requests go through the configured proxy to enforce domain whitelist.
    """

    name = "web-research-scout"
    description = "Researches external web documentation and APIs"
    scout_type = ResearchSource.WEB

    # Trusted documentation domains (GREEN tier)
    TRUSTED_DOMAINS = [
        "docs.python.org",
        "pypi.org",
        "github.com",
        "developer.mozilla.org",
        "rust-lang.org",
        "go.dev",
    ]

    # Semi-trusted domains (YELLOW tier)
    SEMI_TRUSTED_DOMAINS = [
        "stackoverflow.com",
        "dev.to",
        "medium.com",
        "readthedocs.io",
    ]

    def _get_proxies(self) -> Optional[dict]:
        """Get proxy configuration for requests."""
        if self.config.proxy_url:
            return {
                "http": self.config.proxy_url,
                "https": self.config.proxy_url,
            }
        return None

    def _determine_trust(self, url: str) -> str:
        """Determine trust level based on URL domain."""
        url_lower = url.lower()

        for domain in self.TRUSTED_DOMAINS:
            if domain in url_lower:
                return "trusted"

        for domain in self.SEMI_TRUSTED_DOMAINS:
            if domain in url_lower:
                return "semi_trusted"

        return "untrusted"

    async def _fetch_url(self, url: str) -> Optional[str]:
        """
        Fetch content from a URL through the proxy.

        Args:
            url: URL to fetch

        Returns:
            Content string or None if failed
        """
        try:
            import requests

            response = requests.get(
                url,
                proxies=self._get_proxies(),
                timeout=self.config.timeout_seconds,
                headers={
                    "User-Agent": "AgentBuilder-Scout/1.0 (Research Agent)",
                    "Accept": "text/html,application/json,text/plain",
                },
            )
            response.raise_for_status()

            # Handle different content types
            content_type = response.headers.get("Content-Type", "")

            if "application/json" in content_type:
                import json
                return json.dumps(response.json(), indent=2)
            else:
                return response.text

        except ImportError:
            logger.error("requests library not installed")
            return None
        except Exception as e:
            logger.warning(f"Failed to fetch {url}: {e}")
            return None

    async def _extract_text(self, html_content: str) -> str:
        """
        Extract readable text from HTML content.

        Args:
            html_content: Raw HTML

        Returns:
            Extracted text
        """
        try:
            from html.parser import HTMLParser
            import re

            class TextExtractor(HTMLParser):
                def __init__(self):
                    super().__init__()
                    self.text_parts = []
                    self.skip_tags = {"script", "style", "nav", "footer", "header"}
                    self.current_tag = None

                def handle_starttag(self, tag, attrs):
                    self.current_tag = tag

                def handle_endtag(self, tag):
                    if tag in ("p", "div", "br", "li", "h1", "h2", "h3", "h4"):
                        self.text_parts.append("\n")
                    self.current_tag = None

                def handle_data(self, data):
                    if self.current_tag not in self.skip_tags:
                        text = data.strip()
                        if text:
                            self.text_parts.append(text + " ")

            extractor = TextExtractor()
            extractor.feed(html_content)
            text = "".join(extractor.text_parts)

            # Clean up whitespace
            text = re.sub(r'\n\s*\n', '\n\n', text)
            text = re.sub(r' +', ' ', text)

            return text.strip()

        except Exception as e:
            logger.warning(f"Text extraction failed: {e}")
            # Fallback: strip HTML tags with regex
            import re
            text = re.sub(r'<[^>]+>', ' ', html_content)
            text = re.sub(r'\s+', ' ', text)
            return text.strip()

    async def research(self, topic: str) -> list[ResearchFinding]:
        """
        Research a topic via web fetching.

        Fetches content from provided URLs or searches for documentation.

        Args:
            topic: Topic to research (can be a URL or search term)

        Returns:
            List of research findings
        """
        findings = []
        finding_id = 0

        logger.info(f"WebResearchScout researching: {topic}")
        logger.info(f"Proxy: {self.config.proxy_url or 'None (direct)'}")

        # Check if topic is a URL
        if topic.startswith(("http://", "https://")):
            urls = [topic]
        else:
            # Generate documentation URLs to check
            urls = self._generate_doc_urls(topic)

        for url in urls:
            content = await self._fetch_url(url)

            if content and len(content) >= self.config.min_content_length:
                # Extract text if HTML
                if "<html" in content.lower() or "<body" in content.lower():
                    content = await self._extract_text(content)

                # Truncate if too long
                if len(content) > self.config.max_content_length:
                    content = content[:self.config.max_content_length] + "\n[TRUNCATED]"

                # Skip if still too short after extraction
                if len(content) < self.config.min_content_length:
                    continue

                finding_id += 1
                findings.append(ResearchFinding(
                    id=f"web-{finding_id}",
                    content=content,
                    source_url=url,
                    source_type=ResearchSource.WEB,
                    title=f"Web: {url[:60]}",
                    trust_level=self._determine_trust(url),
                    metadata={
                        "content_length": len(content),
                        "fetch_method": "proxied" if self.config.proxy_url else "direct",
                    },
                ))

                logger.info(f"Found content from {url} ({len(content)} chars)")

        logger.info(f"WebResearchScout found {len(findings)} findings")
        return findings

    def _generate_doc_urls(self, topic: str) -> list[str]:
        """
        Generate potential documentation URLs for a topic.

        Args:
            topic: Search topic

        Returns:
            List of URLs to try
        """
        # Clean topic for URL
        topic_slug = topic.lower().replace(" ", "-").replace("_", "-")
        topic_path = topic.lower().replace(" ", "/").replace("-", "/")

        urls = []

        # Python docs
        if "python" in topic.lower() or not any(x in topic.lower() for x in ["rust", "go", "javascript", "js"]):
            urls.extend([
                f"https://docs.python.org/3/library/{topic_slug}.html",
                f"https://docs.python.org/3/search.html?q={topic}",
                f"https://pypi.org/project/{topic_slug}/",
            ])

        # GitHub (for libraries)
        urls.append(f"https://github.com/search?q={topic}&type=repositories")

        # ReadTheDocs
        urls.append(f"https://{topic_slug}.readthedocs.io/")

        return urls[:5]  # Limit to prevent too many requests


class CodeAnalysisScout(ScoutAgent):
    """
    AST-aware scout for structural code analysis.

    Uses Python's AST module to extract logical code units (classes, functions)
    rather than arbitrary text chunks. This ensures RAG queries return
    complete, contextual code blocks.
    """

    name = "code-analysis-scout"
    description = "AST-aware code analyzer for Python source indexing"
    scout_type = ResearchSource.LOCAL_CODE

    # Directories to exclude from scanning
    EXCLUDE_DIRS = {'.git', '__pycache__', '.venv', 'venv', 'node_modules',
                    '.agent-builder', '.sovereign', 'quarantine', '.tox', 'dist',
                    'build', 'eggs', '.eggs', 'playwright-report', 'test-results',
                    '.next', 'coverage'}

    # File extensions to analyze - multi-language support
    CODE_EXTENSIONS = {
        '.py',   # Python
        '.mo',   # Motoko (Internet Computer)
        '.ts',   # TypeScript
        '.tsx',  # TypeScript React
        '.js',   # JavaScript
        '.jsx',  # JavaScript React
        '.rs',   # Rust
        '.sol',  # Solidity
        '.go',   # Go
    }

    def _extract_python_symbols(
        self,
        content: str,
        file_path: str
    ) -> list[ResearchFinding]:
        """
        Parse Python code into logical findings based on Classes and Functions.

        Uses AST to identify structural boundaries, ensuring each finding
        represents a complete, self-contained code unit.
        """
        import ast

        findings = []
        try:
            tree = ast.parse(content)
            lines = content.splitlines()

            for node in ast.walk(tree):
                # Extract classes and functions (including async)
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    start_line = node.lineno
                    end_line = getattr(node, "end_lineno", start_line + 10)

                    # Reconstruct the code block
                    code_block = "\n".join(lines[start_line - 1:end_line])

                    # Determine symbol type
                    if isinstance(node, ast.ClassDef):
                        symbol_type = "class"
                    elif isinstance(node, ast.AsyncFunctionDef):
                        symbol_type = "async_function"
                    else:
                        symbol_type = "function"

                    # Get decorators if present
                    decorators = []
                    for decorator in node.decorator_list:
                        if isinstance(decorator, ast.Name):
                            decorators.append(decorator.id)
                        elif isinstance(decorator, ast.Attribute):
                            decorators.append(decorator.attr)

                    # Get docstring if present
                    docstring = ast.get_docstring(node) or ""

                    findings.append(ResearchFinding(
                        id=f"code-{file_path}::{node.name}",
                        content=code_block,
                        source_url=f"{file_path}::{node.name}",
                        source_type=ResearchSource.LOCAL_CODE,
                        title=f"{symbol_type.title()}: {node.name}",
                        trust_level="trusted",  # Local code is trusted
                        metadata={
                            "symbol_name": node.name,
                            "symbol_type": symbol_type,
                            "file": file_path,
                            "line_start": start_line,
                            "line_end": end_line,
                            "decorators": decorators,
                            "has_docstring": bool(docstring),
                            "docstring_preview": docstring[:100] if docstring else None,
                        }
                    ))

            return findings

        except SyntaxError as e:
            logger.warning(f"Syntax error parsing {file_path}: {e}")
            return []
        except Exception as e:
            logger.warning(f"AST parse failed for {file_path}: {e}")
            return []

    def _text_search_file(
        self,
        content: str,
        file_path: str,
        topic: str
    ) -> list[ResearchFinding]:
        """
        Fallback text-based search for non-Python files or AST failures.
        """
        findings = []

        # Simple topic matching
        if topic.lower() in content.lower() or topic.lower() in file_path.lower():
            # Create a single finding for the whole file (will be chunked by RAG)
            findings.append(ResearchFinding(
                id=f"code-{file_path}",
                content=content[:10000],  # Limit size
                source_url=file_path,
                source_type=ResearchSource.LOCAL_CODE,
                title=f"Source: {Path(file_path).name}",
                trust_level="trusted",
                metadata={
                    "file": file_path,
                    "file_size": len(content),
                    "match_type": "text_search",
                }
            ))

        return findings

    async def research(self, topic: str, include_files: Optional[set[str]] = None) -> list[ResearchFinding]:
        """
        Walk the project tree, using AST for Python files.

        Args:
            topic: Search term (e.g., "ScoutAgent", "authentication", "all")
                   Use "all" to index the entire codebase.
            include_files: Optional set of relative file paths to scan.

        Returns:
            List of code findings with structural metadata
        """
        import os

        all_findings = []
        project_root = self.config.project_root or Path(".")
        index_all = topic.lower() == "all"

        logger.info(f"CodeAnalysisScout scanning {project_root} for: {topic}")

        files_scanned = 0
        symbols_found = 0

        for root, dirs, files in os.walk(project_root):
            # Prune excluded directories
            dirs[:] = [d for d in dirs if d not in self.EXCLUDE_DIRS]

            for file in files:
                file_path = Path(root) / file

                # Only process code files
                if file_path.suffix not in self.CODE_EXTENSIONS:
                    continue

                try:
                    content = file_path.read_text(errors='ignore')
                    relative_path = str(file_path.relative_to(project_root))
                    files_scanned += 1
                    if include_files is not None and relative_path not in include_files:
                        continue

                    if file_path.suffix == '.py':
                        # Use AST for Python files
                        symbols = self._extract_python_symbols(content, relative_path)

                        if index_all:
                            # Index everything
                            all_findings.extend(symbols)
                            symbols_found += len(symbols)
                        else:
                            # Filter by topic
                            for symbol in symbols:
                                if (topic.lower() in symbol.content.lower() or
                                    topic.lower() in symbol.source_url.lower()):
                                    all_findings.append(symbol)
                                    symbols_found += 1
                    else:
                        # Text search for other files
                        if index_all or topic.lower() in content.lower():
                            text_findings = self._text_search_file(
                                content, relative_path, topic
                            )
                            all_findings.extend(text_findings)

                except Exception as e:
                    logger.warning(f"Could not read {file_path}: {e}")

        logger.info(
            f"CodeAnalysisScout complete: {files_scanned} files scanned, "
            f"{symbols_found} symbols found"
        )

        return all_findings


class DocScout(ScoutAgent):
    """
    Scout for indexing project documentation.

    Specifically targets CLAUDE.md and .claude/docs/ as the Source of Truth.
    """

    name = "doc-scout"
    description = "Indexes project documentation (CLAUDE.md, .claude/docs/)"
    scout_type = ResearchSource.LOCAL_DOCS

    async def research(self, topic: str) -> list[ResearchFinding]:
        """
        Index project documentation.

        Args:
            topic: Not used - indexes all project docs

        Returns:
            List of documentation findings
        """
        findings = []

        # Get project root from config
        project_root = self.config.project_root or Path(".")

        # Index CLAUDE.md
        claude_md = project_root / "CLAUDE.md"
        if claude_md.exists():
            content = claude_md.read_text()
            findings.append(ResearchFinding(
                id=f"doc-{claude_md.name}",
                content=content,
                source_url=str(claude_md),
                source_type=ResearchSource.LOCAL_DOCS,
                title="Project Knowledge Index",
                trust_level="trusted",  # Local docs are trusted
            ))

        # Index .claude/docs/
        docs_dir = project_root / ".claude" / "docs"
        if docs_dir.exists():
            for doc_file in docs_dir.glob("*.md"):
                try:
                    content = doc_file.read_text()
                    findings.append(ResearchFinding(
                        id=f"doc-{doc_file.name}",
                        content=content,
                        source_url=str(doc_file),
                        source_type=ResearchSource.LOCAL_DOCS,
                        title=f"Documentation: {doc_file.stem}",
                        trust_level="trusted",
                    ))
                except Exception as e:
                    logger.warning(f"Failed to read {doc_file}: {e}")

        logger.info(f"DocScout found {len(findings)} documentation files")
        return findings


class ResearchCoordinator:
    """
    Orchestrates multiple scouts to provide a 360-degree view of a topic.

    The coordinator runs all scouts (Docs, Web, Code) in parallel and
    merges their findings into a unified knowledge base.

    Usage:
        coordinator = ResearchCoordinator(project_root, config)
        summary = await coordinator.run_comprehensive_mission("RAG Engine")
    """

    def __init__(self, project_root: Path, config: ScoutConfig):
        """
        Initialize the research coordinator with all scout types.

        Args:
            project_root: Root directory of the project
            config: Scout configuration
        """
        self.project_root = project_root
        self.config = config

        # Initialize all scouts
        self.scouts = {
            "docs": DocScout(config=config),
            "web": WebResearchScout(config=config),
            "code": CodeAnalysisScout(config=config),
        }

    async def run_comprehensive_mission(
        self,
        topic: str,
        include_web: bool = True,
        include_code: bool = True,
        include_docs: bool = True,
    ) -> dict:
        """
        Execute all scouts in parallel and merge findings.

        Args:
            topic: Research topic
            include_web: Whether to include web research
            include_code: Whether to include code analysis
            include_docs: Whether to include documentation

        Returns:
            Summary dict with total findings and breakdown by source
        """
        import asyncio

        print(f"\n[*] Starting Master Mission: '{topic}'")
        print("[*] Deploying scouts...")

        # Build list of tasks based on what's enabled
        tasks = []
        scout_names = []

        if include_docs:
            tasks.append(self.scouts["docs"].perform_mission(topic, self.project_root))
            scout_names.append("docs")
            print("    → DocScout: Indexing project documentation")

        if include_code:
            tasks.append(self.scouts["code"].perform_mission(topic, self.project_root))
            scout_names.append("code")
            print("    → CodeScout: AST-parsing source files")

        if include_web:
            tasks.append(self.scouts["web"].perform_mission(topic, self.project_root))
            scout_names.append("web")
            print("    → WebScout: Researching external sources")

        # Run all scouts concurrently
        print("\n[*] Executing parallel research...")
        results = await asyncio.gather(*tasks, return_exceptions=True)

        # Process results
        summary = {
            "topic": topic,
            "success": True,
            "total_findings": 0,
            "total_indexed": 0,
            "total_chunks": 0,
            "breakdown": {},
            "errors": [],
        }

        for name, result in zip(scout_names, results):
            if isinstance(result, Exception):
                summary["errors"].append(f"{name}: {str(result)}")
                summary["breakdown"][name] = {"error": str(result)}
            else:
                summary["breakdown"][name] = {
                    "findings": len(result.findings),
                    "indexed": result.total_indexed,
                    "chunks": result.total_chunks,
                }
                summary["total_findings"] += len(result.findings)
                summary["total_indexed"] += result.total_indexed
                summary["total_chunks"] += result.total_chunks

        if summary["errors"]:
            summary["success"] = False

        # Print summary
        print("\n" + "=" * 60)
        print("MASTER MISSION COMPLETE")
        print("=" * 60)
        print(f"\n  Topic: {topic}")
        print(f"  Total Findings: {summary['total_findings']}")
        print(f"  Total Indexed: {summary['total_indexed']}")
        print(f"  Total Chunks: {summary['total_chunks']}")
        print("\n  Breakdown:")
        for name, data in summary["breakdown"].items():
            if "error" in data:
                print(f"    {name}: ERROR - {data['error']}")
            else:
                print(f"    {name}: {data['findings']} findings, {data['chunks']} chunks")

        if summary["errors"]:
            print("\n  Errors:")
            for err in summary["errors"]:
                print(f"    - {err}")

        print("=" * 60)

        return summary

    async def quick_research(self, topic: str) -> dict:
        """
        Fast research using only docs and code (no web).

        Useful for quick local-only searches.
        """
        return await self.run_comprehensive_mission(
            topic,
            include_web=False,
            include_code=True,
            include_docs=True,
        )
