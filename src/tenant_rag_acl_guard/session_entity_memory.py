"""Compatibility facade for session-bound entity memory adjudication."""

from .entity_memory_guard import (
    DISPOSITION_DYNAMIC_MASK,
    DISPOSITION_RETAIN_VISIBLE,
    DISPOSITION_SCRUB_ACTIVE_PROJECTION,
    AskGate,
    AdjudicationReport,
    EntityDispositionRecord,
    EntityMemoryGuardService,
    SessionBindingRecord,
)

SessionEntityMemoryService = EntityMemoryGuardService
EntityMemoryAdjudicator = EntityMemoryGuardService

__all__ = [
    "EntityMemoryGuardService",
    "SessionEntityMemoryService",
    "EntityMemoryAdjudicator",
    "AskGate",
    "AdjudicationReport",
    "EntityDispositionRecord",
    "SessionBindingRecord",
    "DISPOSITION_DYNAMIC_MASK",
    "DISPOSITION_RETAIN_VISIBLE",
    "DISPOSITION_SCRUB_ACTIVE_PROJECTION",
]
