"""Stub implementations for when agent-builder is not installed.

These provide minimal functionality to allow bounty-hunter to run standalone.
"""

from dataclasses import dataclass, field
from enum import Enum, auto
from typing import Any, Optional
from pathlib import Path


# ============================================================================
# Base Agent Stubs
# ============================================================================


class AgentStatus(Enum):
    """Agent execution status."""
    PENDING = auto()
    RUNNING = auto()
    SUCCESS = auto()
    FAILURE = auto()
    CANCELLED = auto()


class FindingSeverity(Enum):
    """Severity levels for findings."""
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


@dataclass
class Finding:
    """A security finding."""
    id: str
    title: str
    severity: FindingSeverity
    description: str = ""
    file: str = ""
    line: int = 0
    pattern_id: str = ""
    confidence: float = 0.5
    recommendation: str = ""
    fixed_code: str = ""
    metadata: dict = field(default_factory=dict)


@dataclass
class AgentContext:
    """Context for agent execution."""
    project_root: Path
    config: dict = field(default_factory=dict)
    metadata: dict = field(default_factory=dict)


@dataclass
class AgentResult:
    """Result from agent execution."""
    status: AgentStatus
    findings: list[Finding] = field(default_factory=list)
    message: str = ""
    metadata: dict = field(default_factory=dict)


class BaseAgent:
    """Base class for agents."""

    def __init__(self, context: AgentContext):
        self.context = context

    async def run(self) -> AgentResult:
        """Run the agent."""
        raise NotImplementedError


# ============================================================================
# Memory Stubs
# ============================================================================


class MemorySanitizer:
    """Stub for memory sanitization."""

    @staticmethod
    def sanitize(text: str) -> str:
        """Basic sanitization."""
        return text.strip()


class BackgroundEmbeddingWorker:
    """Stub for background embedding worker."""

    def __init__(self, *args, **kwargs):
        pass

    async def generate_embedding(self, text: str) -> list[float]:
        """Return empty embedding."""
        return [0.0] * 384


# ============================================================================
# Knowledge Stubs
# ============================================================================


class ProjectKnowledgeGraph:
    """Stub for knowledge graph."""

    def __init__(self, project_root: Path):
        self.project_root = project_root

    def get_hotspots(self, limit: int = 10) -> list[dict]:
        """Return empty hotspots."""
        return []


class GraphQueryEngine:
    """Stub for graph query engine."""

    def __init__(self, graph: ProjectKnowledgeGraph):
        self.graph = graph

    def query(self, query: str) -> list[dict]:
        """Return empty results."""
        return []


# ============================================================================
# Other Stubs
# ============================================================================


class AgentKeyManager:
    """Stub for key manager."""

    def __init__(self):
        pass

    def get_key(self, agent_id: str) -> Optional[str]:
        return None


class ProjectDetector:
    """Stub for project detector."""

    def __init__(self, project_root: Path):
        self.project_root = project_root

    def detect(self) -> dict:
        """Detect project type."""
        return {"type": "unknown", "languages": []}


def detect_language(file_path: str) -> str:
    """Detect language from file extension."""
    ext = Path(file_path).suffix.lower()
    return {
        ".py": "python",
        ".sol": "solidity",
        ".rs": "rust",
        ".js": "javascript",
        ".ts": "typescript",
        ".go": "go",
        ".mo": "motoko",
    }.get(ext, "unknown")


# ============================================================================
# Observability Stubs
# ============================================================================


@dataclass
class PipelineStep:
    """A step in the pipeline."""
    id: str
    name: str
    status: str = "pending"
    error: Optional[str] = None
    duration_ms: int = 0


@dataclass
class PipelineRun:
    """A pipeline run."""
    id: str
    steps: list[PipelineStep] = field(default_factory=list)
    status: str = "pending"
