"""
Brain Integration Layer — Unified Memory for All Systems

Three complementary systems:
1. BrainBridge: Explicit record_*() calls for high-value domain events
2. EventHook: Auto-capture all events flowing through event bus
3. SemanticMemory: Patterns and facts extracted from episodic memory

Connects isolated data stores to the HiveMemory brain:
- Pipeline Observability → Pipeline episodes
- Pipeline Advisor → Diagnosis episodes
- Tuning Action Store → Tuning episodes
- Benchmark History → Benchmark episodes
- Event Bus → Auto-captured episodes
- Consolidation → Semantic patterns

This enables cross-system learning:
- "Last time Slither failed with this error, we fixed it by..."
- "This tuning action improved precision by 15% on similar repos"
- "We've seen this benchmark regression pattern before"
- "When X happens, Y fixes it 85% of the time"

Usage:
    from bounty_hunter.brain import BrainBridge, start_brain_capture

    # Start auto-capture at app startup
    start_brain_capture()

    # Explicit high-value recording
    bridge = BrainBridge()
    bridge.record_pipeline_failure(step_id="2.4", error="solc not found")

    # Recall similar failures
    similar = bridge.recall_similar_failures("solc version mismatch")

    # Find patterns for errors
    from bounty_hunter.brain import find_pattern_for_error
    pattern = find_pattern_for_error("solc not found")
    if pattern:
        print(f"Try: {pattern.resolution} ({pattern.success_rate:.0%} success)")
"""

from .bridge import (
    BrainBridge,
    get_brain_bridge,
    PipelineFailureEvent,
    TuningEvent,
    BenchmarkEvent,
    DiagnosisEvent,
)
from .episode_types import (
    BrainEpisodeType,
)
from .event_hook import (
    BrainEventHook,
    get_brain_hook,
    start_brain_capture,
    stop_brain_capture,
    get_capture_stats,
)
from .consolidation import (
    ConsolidationDaemon,
    ConsolidationResult,
    get_consolidation_daemon,
    start_consolidation,
    stop_consolidation,
    run_consolidation_once,
    get_consolidation_status,
)
from .semantic_memory import (
    SemanticMemory,
    Pattern,
    Fact,
    get_semantic_memory,
    find_pattern_for_error,
    extract_patterns,
)
from .attention import (
    AttentionSystem,
    ContextBundle,
    get_attention_system,
    get_brain_context,
    get_context_for_error,
)
from .procedural_memory import (
    ProceduralMemory,
    Procedure,
    Step,
    get_procedural_memory,
    find_procedure_for_trigger,
    learn_procedure,
)

__all__ = [
    # BrainBridge (explicit recording)
    "BrainBridge",
    "get_brain_bridge",
    "PipelineFailureEvent",
    "TuningEvent",
    "BenchmarkEvent",
    "DiagnosisEvent",
    # Episode types
    "BrainEpisodeType",
    # Event hook (auto-capture)
    "BrainEventHook",
    "get_brain_hook",
    "start_brain_capture",
    "stop_brain_capture",
    "get_capture_stats",
    # Consolidation daemon
    "ConsolidationDaemon",
    "ConsolidationResult",
    "get_consolidation_daemon",
    "start_consolidation",
    "stop_consolidation",
    "run_consolidation_once",
    "get_consolidation_status",
    # Semantic memory (patterns and facts)
    "SemanticMemory",
    "Pattern",
    "Fact",
    "get_semantic_memory",
    "find_pattern_for_error",
    "extract_patterns",
    # Attention system (proactive context)
    "AttentionSystem",
    "ContextBundle",
    "get_attention_system",
    "get_brain_context",
    "get_context_for_error",
    # Procedural memory (how-to knowledge)
    "ProceduralMemory",
    "Procedure",
    "Step",
    "get_procedural_memory",
    "find_procedure_for_trigger",
    "learn_procedure",
]
