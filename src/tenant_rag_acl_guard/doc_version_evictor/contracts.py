"""Public contracts for document revision tracking, expiry, and cache-hash invalidation."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class DocumentRevisionRecord:
    tenant_id: str
    doc_id: str
    revision_id: str
    title: str
    classification: str
    status: str
    effective_from: str
    effective_until: str | None
    lock_version: int
    content_sha256: str
    revoked_reason: str = ""
    created_at: str = ""
    updated_at: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "tenant_id": self.tenant_id,
            "doc_id": self.doc_id,
            "revision_id": self.revision_id,
            "title": self.title,
            "classification": self.classification,
            "status": self.status,
            "effective_from": self.effective_from,
            "effective_until": self.effective_until,
            "lock_version": self.lock_version,
            "content_sha256": self.content_sha256,
            "revoked_reason": self.revoked_reason,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }


@dataclass(frozen=True)
class RevisionIngestRequest:
    tenant_id: str
    doc_id: str
    revision_id: str
    title: str
    raw_text: str
    classification: str = "internal"
    effective_from: str = "2026-01-01T00:00:00Z"
    effective_until: str | None = None
    supersede_active: bool = False
    actor_id: str = "doc_publisher"


@dataclass(frozen=True)
class RevisionRevokeRequest:
    tenant_id: str
    doc_id: str
    revision_id: str
    expected_lock_version: int
    reason: str = "SUPERSEDED_OR_REVOKED"
    actor_id: str = "doc_admin"


@dataclass(frozen=True)
class ActiveRevisionSnapshot:
    tenant_id: str
    as_of: str
    acl_epoch_hash: str
    corpus_state_hash: str
    active_revisions: list[DocumentRevisionRecord] = field(default_factory=list)
    evicted_revisions: list[str] = field(default_factory=list)

    def active_key_set(self) -> set[tuple[str, str]]:
        return {(r.doc_id, r.revision_id) for r in self.active_revisions}
