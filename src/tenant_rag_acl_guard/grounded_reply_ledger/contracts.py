"""Public contracts for grounded reply slips, citations, and audit ledger entries."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from tenant_rag_acl_guard.tenant_acl_prefilter.contracts import UserPrincipal


@dataclass(frozen=True)
class AskRequest:
    principal: UserPrincipal
    session_id: str
    query: str
    as_of: str = ""
    top_k: int = 5
    use_cache: bool = True


@dataclass(frozen=True)
class CitationAnchor:
    citation_id: str
    doc_id: str
    revision_id: str
    chunk_id: str
    title: str
    section_path: str
    clause_number: str
    char_start: int
    char_end: int
    raw_excerpt: str
    excerpt_sha256: str
    confidence: float
    grounding_coverage: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "citation_id": self.citation_id,
            "doc_id": self.doc_id,
            "revision_id": self.revision_id,
            "chunk_id": self.chunk_id,
            "title": self.title,
            "section_path": self.section_path,
            "clause_number": self.clause_number,
            "char_start": self.char_start,
            "char_end": self.char_end,
            "raw_excerpt": self.raw_excerpt,
            "excerpt_sha256": self.excerpt_sha256,
            "confidence": self.confidence,
            "grounding_coverage": self.grounding_coverage,
        }


@dataclass(frozen=True)
class GroundedReplySlip:
    ledger_id: str
    tenant_id: str
    session_id: str
    user_id: str
    as_of: str
    original_query: str
    rewritten_query: str
    was_rewritten: bool
    resolved_antecedent: str
    acl_epoch_hash: str
    corpus_state_hash: str
    cache_hit: bool
    refused: bool
    refusal_reason: str
    confidence: float
    grounding_coverage: float
    reply_text: str
    citations: list[CitationAnchor] = field(default_factory=list)
    authorized_doc_ids: list[str] = field(default_factory=list)
    blocked_doc_reasons: dict[str, str] = field(default_factory=dict)
    evicted_revisions: list[str] = field(default_factory=list)
    entry_hash: str = ""
    created_at: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "ledger_id": self.ledger_id,
            "tenant_id": self.tenant_id,
            "session_id": self.session_id,
            "user_id": self.user_id,
            "as_of": self.as_of,
            "original_query": self.original_query,
            "rewritten_query": self.rewritten_query,
            "was_rewritten": self.was_rewritten,
            "resolved_antecedent": self.resolved_antecedent,
            "acl_epoch_hash": self.acl_epoch_hash,
            "corpus_state_hash": self.corpus_state_hash,
            "cache_hit": self.cache_hit,
            "refused": self.refused,
            "refusal_reason": self.refusal_reason,
            "confidence": self.confidence,
            "grounding_coverage": self.grounding_coverage,
            "reply_text": self.reply_text,
            "citations": [c.to_dict() for c in self.citations],
            "authorized_doc_ids": list(self.authorized_doc_ids),
            "blocked_doc_reasons": dict(self.blocked_doc_reasons),
            "evicted_revisions": list(self.evicted_revisions),
            "entry_hash": self.entry_hash,
            "created_at": self.created_at,
        }


@dataclass(frozen=True)
class LedgerAuditEntry:
    ledger_id: str
    tenant_id: str
    session_id: str
    user_id: str
    as_of: str
    original_query: str
    rewritten_query: str
    corpus_state_hash: str
    acl_epoch_hash: str
    refused: bool
    refusal_reason: str
    confidence: float
    citations: list[dict[str, Any]]
    reply_text: str
    prev_hash: str
    entry_hash: str
    created_at: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "ledger_id": self.ledger_id,
            "tenant_id": self.tenant_id,
            "session_id": self.session_id,
            "user_id": self.user_id,
            "as_of": self.as_of,
            "original_query": self.original_query,
            "rewritten_query": self.rewritten_query,
            "corpus_state_hash": self.corpus_state_hash,
            "acl_epoch_hash": self.acl_epoch_hash,
            "refused": self.refused,
            "refusal_reason": self.refusal_reason,
            "confidence": self.confidence,
            "citations": list(self.citations),
            "reply_text": self.reply_text,
            "prev_hash": self.prev_hash,
            "entry_hash": self.entry_hash,
            "created_at": self.created_at,
        }
