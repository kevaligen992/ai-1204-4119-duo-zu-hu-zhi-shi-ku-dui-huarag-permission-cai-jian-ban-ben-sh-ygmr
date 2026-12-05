"""Public contracts for tenant and row-level ACL pre-filtering."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class UserPrincipal:
    tenant_id: str
    user_id: str
    roles: tuple[str, ...] = ()
    department: str = ""
    clearance: str = "internal"

    def fingerprint(self) -> str:
        canonical = "|".join(
            [
                self.tenant_id.strip(),
                self.user_id.strip(),
                ",".join(sorted(r.strip() for r in self.roles)),
                self.department.strip(),
                self.clearance.strip().lower(),
            ]
        )
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:24]

    def to_dict(self) -> dict[str, Any]:
        return {
            "tenant_id": self.tenant_id,
            "user_id": self.user_id,
            "roles": list(self.roles),
            "department": self.department,
            "clearance": self.clearance,
        }


@dataclass(frozen=True)
class AclPolicyRule:
    rule_id: str
    tenant_id: str
    doc_id: str
    subject_type: str
    subject_value: str
    effect: str
    chunk_id: str = "*"
    priority: int = 100
    updated_by: str = "system"
    updated_at: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "tenant_id": self.tenant_id,
            "doc_id": self.doc_id,
            "chunk_id": self.chunk_id,
            "subject_type": self.subject_type,
            "subject_value": self.subject_value,
            "effect": self.effect,
            "priority": self.priority,
            "updated_by": self.updated_by,
            "updated_at": self.updated_at,
        }


@dataclass(frozen=True)
class AclEvaluation:
    doc_id: str
    chunk_id: str
    allowed: bool
    decision_reason: str
    matched_deny_rules: list[str] = field(default_factory=list)
    matched_allow_rules: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class PrefilterMask:
    tenant_id: str
    principal_fingerprint: str
    acl_epoch_hash: str
    allowed_doc_ids: set[str] = field(default_factory=set)
    denied_chunk_ids: set[str] = field(default_factory=set)
    blocked_doc_reasons: dict[str, str] = field(default_factory=dict)

    def is_chunk_authorized(self, doc_id: str, chunk_id: str) -> bool:
        return doc_id in self.allowed_doc_ids and chunk_id not in self.denied_chunk_ids
