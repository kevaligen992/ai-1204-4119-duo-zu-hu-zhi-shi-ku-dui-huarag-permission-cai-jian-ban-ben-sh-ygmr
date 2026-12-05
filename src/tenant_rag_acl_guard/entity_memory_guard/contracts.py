"""Public contracts for mid-session entity-memory adjudication and dynamic masking."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from tenant_rag_acl_guard.coref_query_rewriter.contracts import RewrittenQuery
from tenant_rag_acl_guard.tenant_acl_prefilter.contracts import UserPrincipal


# --- Entity disposition rulings (the system adjudicates every remembered entity) ---------

DISPOSITION_RETAIN_VISIBLE = "RETAIN_VISIBLE"
"""Entity remains authorized under the latest permissions; raw projection may be used."""

DISPOSITION_DYNAMIC_MASK = "DYNAMIC_MASK"
"""Immutable original turn is preserved for forensics; the entry projection replaces the
entity with a stable, non-reversible mask token evaluated against latest ACL state."""

DISPOSITION_SCRUB_ACTIVE_PROJECTION = "SCRUB_ACTIVE_PROJECTION"
"""The entity is removed from the derived active-memory projection (raw dialog/ledger rows
stay immutable). Used by the stricter scrub strategy for high-risk revocations."""

MASKING_DISPOSITIONS = frozenset({DISPOSITION_DYNAMIC_MASK, DISPOSITION_SCRUB_ACTIVE_PROJECTION})

# --- Revocation / withdrawal triggers ---------------------------------------------------

TRIGGER_STILL_AUTHORIZED = "STILL_AUTHORIZED"
TRIGGER_ACL_DENY = "ACL_PERMISSION_REVOKED"
TRIGGER_REVISION_REVOKED = "DOCUMENT_WITHDRAWN"
TRIGGER_INSUFFICIENT_CLEARANCE = "CLEARANCE_DOWNGRADED"
TRIGGER_NO_SOURCE = "NO_AUTHORITATIVE_SOURCE"

# --- Adjudication reason codes (machine-readable + human-readable rationale) --------------

REASON_STILL_AUTHORIZED = "ENTITY_STILL_AUTHORIZED"
REASON_DENY_RULE = "EXPLICIT_DENY_RULE_MATCHES_ACCOUNT"
REASON_REVISION_REVOKED = "SOURCE_REVISION_REVOKED_OR_EVICTED"
REASON_CLEARANCE = "ACCOUNT_CLEARANCE_BELOW_DOC_CLASSIFICATION"
REASON_HYBRID_POLICY = "HYBRID_IMMUTABLE_FORENSICS_WITH_VERIFIED_DYNAMIC_MASK"
REASON_SCRUB_POLICY = "SCRUB_DERIVED_PROJECTION_KEEP_IMMUTABLE_RECORD"
REASON_NO_SOURCE = "ENTITY_WITHOUT_MAPPED_SENSITIVE_SOURCE"

# --- Gate / refusal codes ----------------------------------------------------------------

GATE_REASON_ENTITY_ACCESS_REVOKED = "ENTITY_ACCESS_REVOKED"
GATE_REASON_MASK_LEAK = "ENTITY_MASK_VERIFICATION_FAILED"

DEFAULT_MASK_PREFIX = "[REDACTED_ENTITY_"
DEFAULT_MASK_SUFFIX = "]"


def canonical_entity_key(entity_text: str) -> str:
    """Stable case-folded key shared by extraction, disposition and masking."""
    return "".join(str(entity_text).split()).casefold()


def mask_token_for_key(entity_key: str, prefix: str = DEFAULT_MASK_PREFIX, suffix: str = DEFAULT_MASK_SUFFIX) -> str:
    """Deterministic opaque mask token; the raw entity never appears in the token."""
    import hashlib

    digest = hashlib.sha256(entity_key.encode("utf-8")).hexdigest()[:10].upper()
    return f"{prefix}{digest}{suffix}"


@dataclass(frozen=True)
class SessionBindingRecord:
    tenant_id: str
    session_id: str
    user_id: str
    principal: UserPrincipal | None = None
    first_seen_at: str = ""
    last_seen_at: str = ""
    turn_count: int = 0

    def to_dict(self, include_principal: bool = True) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "tenant_id": self.tenant_id,
            "session_id": self.session_id,
            "bound_user_id": self.user_id,
            "first_seen_at": self.first_seen_at,
            "last_seen_at": self.last_seen_at,
            "turn_count": self.turn_count,
        }
        if include_principal and self.principal is not None:
            payload["principal"] = self.principal.to_dict()
        return payload


@dataclass(frozen=True)
class EntityDispositionRecord:
    """One adjudicated entity memory row. ``entity_text`` is the forensic raw value and is
    only returned through server-side/audit surfaces; public delivery uses ``mask_token``."""

    disposition_id: str
    tenant_id: str
    session_id: str
    entity_text: str
    entity_key: str
    disposition: str
    reason_code: str
    reason_detail: str
    trigger_type: str
    mask_token: str = ""
    turn_index: int = 0
    source_doc_ids: list[str] = field(default_factory=list)
    classification: str = ""
    acl_epoch_hash: str = ""
    corpus_state_hash: str = ""
    entity_sha256: str = ""
    created_at: str = ""
    updated_at: str = ""

    def to_dict(self, public_view: bool = False) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "disposition_id": self.disposition_id,
            "tenant_id": self.tenant_id,
            "session_id": self.session_id,
            "entity_key": self.entity_key,
            "disposition": self.disposition,
            "reason_code": self.reason_code,
            "reason_detail": self.reason_detail,
            "trigger_type": self.trigger_type,
            "mask_token": self.mask_token,
            "turn_index": self.turn_index,
            "source_doc_ids": list(self.source_doc_ids),
            "classification": self.classification,
            "acl_epoch_hash": self.acl_epoch_hash,
            "corpus_state_hash": self.corpus_state_hash,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }
        if public_view:
            # Never echo the protected raw entity to the (possibly revoked) requesting account.
            payload["entity"] = self.mask_token or "***"
        else:
            payload["entity_text"] = self.entity_text
            payload["entity_sha256"] = self.entity_sha256
        return payload


@dataclass(frozen=True)
class AdjudicationReport:
    tenant_id: str
    session_id: str
    principal_user_id: str
    strategy: str
    acl_epoch_hash: str
    corpus_state_hash: str
    immutable_turn_count: int
    dispositions: list[EntityDispositionRecord] = field(default_factory=list)
    mask_verification: dict[str, Any] = field(default_factory=dict)
    adjudicated_at: str = ""
    policy_rationale: str = ""

    @property
    def protected_records(self) -> list[EntityDispositionRecord]:
        return [d for d in self.dispositions if d.disposition in MASKING_DISPOSITIONS]

    @property
    def protected_entity_texts(self) -> list[str]:
        return [d.entity_text for d in self.protected_records]

    def summary(self) -> dict[str, Any]:
        counts: dict[str, int] = {}
        triggers: dict[str, int] = {}
        reasons: dict[str, int] = {}
        for item in self.dispositions:
            counts[item.disposition] = counts.get(item.disposition, 0) + 1
            triggers[item.trigger_type] = triggers.get(item.trigger_type, 0) + 1
            reasons[item.reason_code] = reasons.get(item.reason_code, 0) + 1
        return {
            "entity_count": len(self.dispositions),
            "protected_entity_count": len(self.protected_records),
            "disposition_counts": counts,
            "trigger_counts": triggers,
            "reason_counts": reasons,
        }

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "tenant_id": self.tenant_id,
            "session_id": self.session_id,
            "principal_user_id": self.principal_user_id,
            "strategy": self.strategy,
            "adjudicated_at": self.adjudicated_at,
            "acl_epoch_hash": self.acl_epoch_hash,
            "corpus_state_hash": self.corpus_state_hash,
            "immutable_turn_count": self.immutable_turn_count,
            "policy_rationale": self.policy_rationale,
            "summary": self.summary(),
            "mask_verification": self.mask_verification,
            "dispositions": [d.to_dict(public_view=True) for d in self.dispositions],
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "tenant_id": self.tenant_id,
            "session_id": self.session_id,
            "principal_user_id": self.principal_user_id,
            "strategy": self.strategy,
            "adjudicated_at": self.adjudicated_at,
            "acl_epoch_hash": self.acl_epoch_hash,
            "corpus_state_hash": self.corpus_state_hash,
            "immutable_turn_count": self.immutable_turn_count,
            "policy_rationale": self.policy_rationale,
            "summary": self.summary(),
            "mask_verification": self.mask_verification,
            "dispositions": [d.to_dict(public_view=False) for d in self.dispositions],
        }


@dataclass(frozen=True)
class AskGate:
    """Result of the entry-point entity-memory gate for one /api/ask style request."""

    binding: SessionBindingRecord
    report: AdjudicationReport
    safe_rewritten: RewrittenQuery
    blocked: bool
    block_reason_code: str
    is_probe: bool
    persist_memory: bool
    mask_map: dict[str, str] = field(default_factory=dict)
    leak_verification: dict[str, Any] = field(default_factory=dict)

    def public_entity_memory(self) -> dict[str, Any]:
        payload = self.report.to_public_dict()
        payload.update(
            {
                "gate_blocked": self.blocked,
                "gate_reason": self.block_reason_code,
                "is_probe": self.is_probe,
                "memory_persisted": self.persist_memory,
                "safe_rewritten_query": self.safe_rewritten.rewritten_query,
            }
        )
        return payload
