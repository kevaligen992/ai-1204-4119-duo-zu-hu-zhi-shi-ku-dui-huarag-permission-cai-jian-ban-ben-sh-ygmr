"""Pure entity disposition adjudication, deterministic masking, and leak verification.

The ruling reconciles the two recalled designs:

* Immediate raw-history scrubbing blocks leakage but destroys the forensic original;
* Immutable raw dialog plus latest-permission dynamic masking preserves forensics but
  only works if every mask is provably applied (a single missed mask is a side channel).

The system therefore keeps ``dialog_turns`` / ``reply_ledger`` / disposition rows
immutable as the forensic record and projects a verified, latest-permission masked view
into the coreference/retrieval entry. Every outward text is scanned for residual raw
entities and the pipeline fails closed on any hit.
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass

from .contracts import (
    DEFAULT_MASK_PREFIX,
    DEFAULT_MASK_SUFFIX,
    DISPOSITION_DYNAMIC_MASK,
    DISPOSITION_RETAIN_VISIBLE,
    DISPOSITION_SCRUB_ACTIVE_PROJECTION,
    REASON_CLEARANCE,
    REASON_DENY_RULE,
    REASON_HYBRID_POLICY,
    REASON_NO_SOURCE,
    REASON_REVISION_REVOKED,
    REASON_SCRUB_POLICY,
    REASON_STILL_AUTHORIZED,
    TRIGGER_ACL_DENY,
    TRIGGER_INSUFFICIENT_CLEARANCE,
    TRIGGER_NO_SOURCE,
    TRIGGER_REVISION_REVOKED,
    TRIGGER_STILL_AUTHORIZED,
    canonical_entity_key,
    mask_token_for_key,
)

STRATEGY_HYBRID_MASK = "HYBRID_IMMUTABLE_MASK"
STRATEGY_SCRUB_PROJECTION = "SCRUB_ACTIVE_PROJECTION"

POLICY_RATIONALE_HYBRID = (
    "系统裁定采用『不可变原始对话 + 最新权限动态遮蔽 + 全量漏遮校验』："
    "原始 dialog_turns/reply_ledger 与处置记录只追加不改写，保全取证链；"
    "指代改写与检索入口只消费按当前账号最新 ACL/版本状态生成的遮蔽投影，"
    "受保护实体替换为稳定掩码令牌，且输出前执行残留实体扫描，任一漏遮即 fail-closed 拒答，"
    "从而消除『漏遮即侧信道』。不采用撤权瞬间物理清洗历史实体，以免破坏取证原始记录。"
)

POLICY_RATIONALE_SCRUB = (
    "系统裁定采用『派生实体记忆投影清除 + 不可变原始记录保留』："
    "高风险撤权场景下将受保护实体从活动实体状态投影中剔除（不进入指代消解先验），"
    "原始对话与台账仍完整保留用于取证；输出前同样执行漏遮扫描并 fail-closed。"
)


@dataclass(frozen=True)
class EntityAccessFacts:
    """Current access facts for one remembered entity against the latest state."""

    entity_text: str
    source_doc_ids: list[str]
    accessible_source_count: int
    denied_by_rule_ids: list[str]
    revoked_source_ids: list[str]
    clearance_blocked: bool
    classification: str


@dataclass(frozen=True)
class DispositionRuling:
    disposition: str
    trigger_type: str
    reason_code: str
    reason_detail: str
    mask_token: str


def entity_appears_in_text(entity_text: str, text: str) -> bool:
    """Case-insensitive, whitespace/zero-width-tolerant containment test."""
    if not entity_text or not text:
        return False
    needle = unicodedata.normalize("NFKC", entity_text).casefold()
    hay = unicodedata.normalize("NFKC", text).casefold()
    if needle in hay:
        return True
    # Tolerate inserted whitespace / zero-width separators inside the codename.
    compact_needle = re.sub(r"[\s​-‏‪-‮﻿]+", "", needle)
    compact_hay = re.sub(r"[\s​-‏‪-‮﻿]+", "", hay)
    return compact_needle in compact_hay


def build_mask_map(
    protected_entities: list[str],
    strategy: str = STRATEGY_HYBRID_MASK,
    prefix: str = DEFAULT_MASK_PREFIX,
    suffix: str = DEFAULT_MASK_SUFFIX,
) -> dict[str, str]:
    """Map raw entity text -> stable mask token (keyed by canonical key)."""
    mapping: dict[str, str] = {}
    for entity in protected_entities:
        key = canonical_entity_key(entity)
        mapping[entity] = mask_token_for_key(key, prefix=prefix, suffix=suffix)
    return mapping


def apply_entity_masks(text: str, mask_map: dict[str, str]) -> tuple[str, list[str]]:
    """Replace every protected entity occurrence (longest first) with its mask token.

    Returns the masked text and the list of entities actually replaced. Replacement is
    plain substring substitution after an optional case-insensitive Latin-boundary pass.
    """
    if not text or not mask_map:
        return text, []
    masked = text
    applied: list[str] = []
    for entity in sorted(mask_map.keys(), key=len, reverse=True):
        token = mask_map[entity]
        if not entity:
            continue
        if entity in masked:
            masked = masked.replace(entity, token)
            applied.append(entity)
            continue
        # Case-insensitive pass for Latin codenames (e.g. user typed "project-orion").
        pattern = re.compile(r"(?<![A-Za-z0-9])" + re.escape(entity) + r"(?![A-Za-z0-9])", re.IGNORECASE)
        if pattern.search(masked):
            masked = pattern.sub(token, masked)
            applied.append(entity)
    return masked, applied


def scan_entity_leaks(texts: list[str], protected_entities: list[str]) -> list[str]:
    """Return the protected raw entities that still appear in any outward text (side-channel scan)."""
    leaks: list[str] = []
    for entity in protected_entities:
        for text in texts:
            if entity_appears_in_text(entity, text or ""):
                if entity not in leaks:
                    leaks.append(entity)
                break
    return leaks


def rule_ids_matching_deny(evaluation_reason: str, matched_deny_rules: list[str]) -> list[str]:
    return list(matched_deny_rules or []) if evaluation_reason == "EXPLICIT_DENY_OVERRIDE" else []


def adjudicate_entity(facts: EntityAccessFacts, strategy: str = STRATEGY_HYBRID_MASK) -> DispositionRuling:
    """System ruling for a single entity given its latest-permission access facts.

    The adjudication is deterministic and always carries a machine reason code plus a
    human-readable rationale so every disposition is auditable.
    """
    key = canonical_entity_key(facts.entity_text)
    token = mask_token_for_key(key)

    # Entity cannot be tied to any governed source document: nothing to mask at this layer.
    if not facts.source_doc_ids:
        return DispositionRuling(
            disposition=DISPOSITION_RETAIN_VISIBLE,
            trigger_type=TRIGGER_NO_SOURCE,
            reason_code=REASON_NO_SOURCE,
            reason_detail=(
                f"实体『{facts.entity_text}』未映射到任何受管文档来源，"
                "检索链路仍由 ACL/版本前置裁剪兜底，实体记忆保持可见。"
            ),
            mask_token="",
        )

    # Still at least one currently effective source the account may read -> retain.
    if facts.accessible_source_count > 0:
        return DispositionRuling(
            disposition=DISPOSITION_RETAIN_VISIBLE,
            trigger_type=TRIGGER_STILL_AUTHORIZED,
            reason_code=REASON_STILL_AUTHORIZED,
            reason_detail=(
                f"实体关联来源 {facts.source_doc_ids} 中仍有 {facts.accessible_source_count} 个"
                "在最新权限与有效版本窗内可访问，无需遮蔽。"
            ),
            mask_token="",
        )

    # All sources are unavailable. Pick the dominant trigger for the written reason.
    if facts.denied_by_rule_ids:
        trigger = TRIGGER_ACL_DENY
        reason_code = REASON_DENY_RULE
        detail = (
            f"账号命中显式 DENY 规则 {facts.denied_by_rule_ids}，对来源文档 "
            f"{facts.source_doc_ids} 的访问已在会话中途被收回（撤权）；"
            "历史实体不得再经指代消解注入后续追问。"
        )
    elif facts.revoked_source_ids:
        trigger = TRIGGER_REVISION_REVOKED
        reason_code = REASON_REVISION_REVOKED
        detail = (
            f"实体来源修订 {facts.revoked_source_ids} 已撤销/过期（撤稿），"
            f"来源文档 {facts.source_doc_ids} 全部移出有效检索池。"
        )
    elif facts.clearance_blocked:
        trigger = TRIGGER_INSUFFICIENT_CLEARANCE
        reason_code = REASON_CLEARANCE
        detail = (
            f"账号密级低于实体来源文档分级 '{facts.classification}'，最新权限下不可见；"
            "按撤权等价处理并动态遮蔽。"
        )
    else:
        trigger = TRIGGER_REVISION_REVOKED
        reason_code = REASON_REVISION_REVOKED
        detail = f"实体全部来源 {facts.source_doc_ids} 在最新状态下均不可访问，按撤稿/失效处理。"

    if strategy == STRATEGY_SCRUB_PROJECTION:
        return DispositionRuling(
            disposition=DISPOSITION_SCRUB_ACTIVE_PROJECTION,
            trigger_type=trigger,
            reason_code=REASON_SCRUB_POLICY,
            reason_detail=detail + POLICY_RATIONALE_SCRUB,
            mask_token=token,
        )

    return DispositionRuling(
        disposition=DISPOSITION_DYNAMIC_MASK,
        trigger_type=trigger,
        reason_code=reason_code,
        reason_detail=detail + POLICY_RATIONALE_HYBRID,
        mask_token=token,
    )
