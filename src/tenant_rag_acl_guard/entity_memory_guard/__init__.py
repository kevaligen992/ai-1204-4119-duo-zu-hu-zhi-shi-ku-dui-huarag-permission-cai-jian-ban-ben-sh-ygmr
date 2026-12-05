"""M8: session-bound entity memory adjudication with verified latest-permission masking."""

from .contracts import (
    DISPOSITION_DYNAMIC_MASK,
    DISPOSITION_RETAIN_VISIBLE,
    DISPOSITION_SCRUB_ACTIVE_PROJECTION,
    GATE_REASON_ENTITY_ACCESS_REVOKED,
    TRIGGER_ACL_DENY,
    TRIGGER_REVISION_REVOKED,
    AskGate,
    AdjudicationReport,
    EntityDispositionRecord,
    SessionBindingRecord,
    canonical_entity_key,
    mask_token_for_key,
)
from .service import EntityMemoryGuardService

__all__ = [
    "EntityMemoryGuardService",
    "AskGate",
    "AdjudicationReport",
    "EntityDispositionRecord",
    "SessionBindingRecord",
    "DISPOSITION_DYNAMIC_MASK",
    "DISPOSITION_RETAIN_VISIBLE",
    "DISPOSITION_SCRUB_ACTIVE_PROJECTION",
    "GATE_REASON_ENTITY_ACCESS_REVOKED",
    "TRIGGER_ACL_DENY",
    "TRIGGER_REVISION_REVOKED",
    "canonical_entity_key",
    "mask_token_for_key",
]
