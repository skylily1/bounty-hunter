"""Ground truth loading and matching for benchmark comparison."""

from pathlib import Path
from typing import Optional

import yaml
from pydantic import BaseModel, Field


class Vulnerability(BaseModel):
    """Known vulnerability in ground truth."""

    id: str
    title: str
    file: str
    line_range: tuple[int, int]
    severity: str
    cwe: Optional[str] = None
    vuln_type: Optional[str] = None
    description: Optional[str] = None
    pattern_hints: list[str] = Field(default_factory=list)
    code_detectable: bool = True  # False for runtime/external vulns
    detection_note: Optional[str] = None  # Why not code-detectable


class SecondaryVuln(BaseModel):
    """Secondary vulnerability location."""

    file: str
    line_range: tuple[int, int]
    description: Optional[str] = None


class GroundTruth(BaseModel):
    """Complete ground truth for a project."""

    project_name: str
    project_version: Optional[str] = None
    vulnerabilities: list[Vulnerability]
    safe_patterns: list[str] = Field(default_factory=list)


def load_ground_truth(path: Path) -> GroundTruth:
    """Load and parse ground truth from YAML file."""
    with open(path) as f:
        data = yaml.safe_load(f)

    project = data.get("project", {})
    vulns_data = data.get("vulnerabilities", [])

    vulnerabilities = []
    for v in vulns_data:
        # Convert line_range from list to tuple
        if "line_range" in v and isinstance(v["line_range"], list):
            v["line_range"] = tuple(v["line_range"])
        vulnerabilities.append(Vulnerability(**v))

    return GroundTruth(
        project_name=project.get("name", "Unknown"),
        project_version=project.get("version"),
        vulnerabilities=vulnerabilities,
        safe_patterns=data.get("safe_files", []),
    )
