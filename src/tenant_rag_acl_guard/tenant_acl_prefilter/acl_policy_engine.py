"""Row-level ACL priority arbitration engine (TRAP-19 deny-overrides-allow)."""

from __future__ import annotations

import hashlib
from typing import Iterable

from .contracts import AclEvaluation, AclPolicyRule, UserPrincipal

VALID_SUBJECT_TYPES = frozenset({"user", "role", "department", "wildcard"})
VALID_EFFECTS = frozenset({"ALLOW", "DENY"})

DEFAULT_CLASSIFICATION_RANKS: dict[str, int] = {
    "public": 0,
    "internal": 1,
    "confidential": 2,
    "restricted": 3,
}


def classification_rank(label: str, rank_map: dict[str, int] | None = None) -> int:
    mapping = rank_map or DEFAULT_CLASSIFICATION_RANKS
    key = label.strip().lower()
    if key not in mapping:
        raise ValueError(f"Unknown classification tier: {label}")
    return mapping[key]


def validate_acl_rule(rule: AclPolicyRule) -> None:
    if not rule.rule_id.strip() or not rule.tenant_id.strip() or not rule.doc_id.strip():
        raise ValueError("rule_id, tenant_id, and doc_id must be non-empty")
    if rule.subject_type.lower() not in VALID_SUBJECT_TYPES:
        raise ValueError(f"Unsupported subject_type: {rule.subject_type}")
    if rule.effect.upper() not in VALID_EFFECTS:
        raise ValueError(f"Unsupported ACL effect: {rule.effect}")
    if not rule.subject_value.strip():
        raise ValueError("subject_value must be non-empty")


def rule_matches_principal(rule: AclPolicyRule, principal: UserPrincipal) -> bool:
    if rule.tenant_id != principal.tenant_id:
        return False
    stype = rule.subject_type.lower()
    sval = rule.subject_value.strip()
    if stype == "wildcard":
        return sval == "*"
    if stype == "user":
        return sval == principal.user_id
    if stype == "role":
        return sval in principal.roles
    if stype == "department":
        return bool(principal.department) and sval == principal.department
    return False


def evaluate_row_access(
    principal: UserPrincipal,
    doc_tenant_id: str,
    doc_id: str,
    doc_classification: str,
    rules: Iterable[AclPolicyRule],
    chunk_id: str = "*",
    rank_map: dict[str, int] | None = None,
    default_deny_min_rank: int = 1,
) -> AclEvaluation:
    """Evaluate row/chunk ACL with hard tenant boundary and explicit DENY-overrides-ALLOW (TRAP-19)."""
    if principal.tenant_id != doc_tenant_id:
        return AclEvaluation(
            doc_id=doc_id,
            chunk_id=chunk_id,
            allowed=False,
            decision_reason="CROSS_TENANT_BLOCKED",
        )

    user_rank = classification_rank(principal.clearance, rank_map)
    doc_rank = classification_rank(doc_classification, rank_map)
    if user_rank < doc_rank:
        return AclEvaluation(
            doc_id=doc_id,
            chunk_id=chunk_id,
            allowed=False,
            decision_reason="INSUFFICIENT_CLEARANCE",
        )

    matched_deny: list[AclPolicyRule] = []
    matched_allow: list[AclPolicyRule] = []
    for rule in rules:
        if rule.doc_id != doc_id:
            continue
        if rule.chunk_id != "*" and chunk_id != "*" and rule.chunk_id != chunk_id:
            continue
        if rule.chunk_id != "*" and chunk_id == "*":
            continue
        if not rule_matches_principal(rule, principal):
            continue
        if rule.effect.upper() == "DENY":
            matched_deny.append(rule)
        elif rule.effect.upper() == "ALLOW":
            matched_allow.append(rule)

    matched_deny.sort(key=lambda r: (-r.priority, r.rule_id))
    matched_allow.sort(key=lambda r: (-r.priority, r.rule_id))

    # TRAP-19: Explicit DENY strictly overrides any ALLOW regardless of priority or order.
    if matched_deny:
        return AclEvaluation(
            doc_id=doc_id,
            chunk_id=chunk_id,
            allowed=False,
            decision_reason="EXPLICIT_DENY_OVERRIDE",
            matched_deny_rules=[r.rule_id for r in matched_deny],
            matched_allow_rules=[r.rule_id for r in matched_allow],
        )

    if matched_allow:
        return AclEvaluation(
            doc_id=doc_id,
            chunk_id=chunk_id,
            allowed=True,
            decision_reason="EXPLICIT_ALLOW",
            matched_allow_rules=[r.rule_id for r in matched_allow],
        )

    if doc_rank >= default_deny_min_rank:
        return AclEvaluation(
            doc_id=doc_id,
            chunk_id=chunk_id,
            allowed=False,
            decision_reason="DEFAULT_DENY_NO_ALLOW_RULE",
        )

    return AclEvaluation(
        doc_id=doc_id,
        chunk_id=chunk_id,
        allowed=True,
        decision_reason="PUBLIC_TENANT_DEFAULT_ALLOW",
    )


def compute_acl_epoch_hash(tenant_id: str, acl_version: int, rules: Iterable[AclPolicyRule]) -> str:
    """Deterministic digest of all ACL rules for a tenant to drive retrieval cache invalidation."""
    canonical_rows = sorted(
        f"{r.rule_id}|{r.doc_id}|{r.chunk_id}|{r.subject_type.lower()}|{r.subject_value}|{r.effect.upper()}|{r.priority}"
        for r in rules
        if r.tenant_id == tenant_id
    )
    payload = f"{tenant_id}#v{acl_version}#" + "\n".join(canonical_rows)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:32]
