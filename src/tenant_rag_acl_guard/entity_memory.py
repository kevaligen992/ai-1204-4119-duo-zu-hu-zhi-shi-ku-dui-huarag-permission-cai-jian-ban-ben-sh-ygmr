"""Compatibility facade for the M8 entity-memory guard under the short module name.

The canonical implementation lives in :mod:`tenant_rag_acl_guard.entity_memory_guard`.
"""

from .entity_memory_guard import (
    DISPOSITION_DYNAMIC_MASK,
    DISPOSITION_RETAIN_VISIBLE,
    DISPOSITION_SCRUB_ACTIVE_PROJECTION,
    GATE_REASON_ENTITY_ACCESS_REVOKED,
    AskGate,
    AdjudicationReport,
    EntityDispositionRecord,
    EntityMemoryGuardService,
    SessionBindingRecord,
    canonical_entity_key,
    mask_token_for_key,
)

# Descriptive aliases for callers that name the service after the capability.
EntityMemoryService = EntityMemoryGuardService
EntityMemoryGuard = EntityMemoryGuardService

__all__ = [
    "EntityMemoryGuardService",
    "EntityMemoryService",
    "EntityMemoryGuard",
    "AskGate",
    "AdjudicationReport",
    "EntityDispositionRecord",
    "SessionBindingRecord",
    "DISPOSITION_DYNAMIC_MASK",
    "DISPOSITION_RETAIN_VISIBLE",
    "DISPOSITION_SCRUB_ACTIVE_PROJECTION",
    "GATE_REASON_ENTITY_ACCESS_REVOKED",
    "canonical_entity_key",
    "mask_token_for_key",
]
