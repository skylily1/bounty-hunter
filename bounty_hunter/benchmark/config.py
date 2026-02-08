"""Configuration parsing for benchmark experiments."""

from pathlib import Path
from typing import Optional

import yaml
from pydantic import BaseModel, Field


class TargetConfig(BaseModel):
    """Target project configuration."""

    path: Path
    ground_truth: Path
    name: str


class DefaultsConfig(BaseModel):
    """Default settings for all experiments."""

    timeout: int = 600
    temperature: float = 0.0
    clear_cache: bool = False
    clear_feedback: bool = False


class ExperimentConfig(BaseModel):
    """Single experiment configuration."""

    id: str
    name: str
    scan_mode: str = "unified"
    llm: Optional[str] = None
    ollama_model: Optional[str] = None
    adversarial: bool = True
    confidence_threshold: Optional[float] = None
    clear_feedback: bool = False
    clear_metalearner: bool = False
    timeout: int = 600


class ComparisonConfig(BaseModel):
    """Comparison settings."""

    baseline_experiment: str = "baseline"
    metrics: list[str] = Field(
        default_factory=lambda: [
            "precision",
            "recall",
            "f1_score",
            "time_seconds",
            "findings_count",
        ]
    )


class BenchmarkConfig(BaseModel):
    """Complete benchmark configuration."""

    target: TargetConfig
    defaults: DefaultsConfig = Field(default_factory=DefaultsConfig)
    experiments: list[ExperimentConfig]
    comparison: ComparisonConfig = Field(default_factory=ComparisonConfig)


def load_config(path: Path) -> BenchmarkConfig:
    """Load and parse benchmark configuration from YAML file."""
    with open(path) as f:
        data = yaml.safe_load(f)

    # Apply defaults to each experiment
    defaults = data.get("defaults", {})
    for exp in data.get("experiments", []):
        for key, value in defaults.items():
            if key not in exp:
                exp[key] = value

    return BenchmarkConfig(**data)
