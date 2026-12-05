"""Grounded reply synthesizer, zero-leak citation verifier, and hash-chain ledger composer."""

from __future__ import annotations

import hashlib
import json

from tenant_rag_acl_guard.core.rag_acl_db import AclViolationError
from tenant_rag_acl_guard.cross_evidence_rerank.contracts import EvidenceAssessment, RerankDecision

from .contracts import CitationAnchor, LedgerAuditEntry

REFUSAL_MESSAGES: dict[str, str] = {
    "NO_AUTHORIZED_EVIDENCE": "当前账号在有效文档版本与权限范围内无可用依据，已拒答并记录审计回执。",
    "ENTITY_GROUNDING_MISS": "已授权文档中未检出与问题关键实体匹配的条款依据，为避免编造已执行拒答。",
    "LOW_CALIBRATED_CONFIDENCE": "候选条款的校准置信度低于安全阈值，证据不足，已执行拒答。",
    "ENTITY_ACCESS_REVOKED": (
        "检测到本次追问锚定的会话实体已随中途撤权或撤稿失去最新访问授权；"
        "系统已保留不可变原始对话用于取证，并按最新权限对实体记忆执行动态遮蔽与漏遮校验，"
        "敏感实体不会经指代改写或回复外泄，本次追问已拒答并写入审计台账。"
    ),
    "ENTITY_MASK_VERIFICATION_FAILED": "实体遮蔽校验未通过，为防止侧信道泄露已 fail-closed 拒答并告警。",
}


def build_verified_citations(
    tenant_id: str,
    authorized_doc_ids: set[str],
    assessments: list[EvidenceAssessment],
) -> list[CitationAnchor]:
    """Build traceable citations with defense-in-depth tenant, ACL, and digest verification."""
    citations: list[CitationAnchor] = []
    for idx, item in enumerate(assessments, 1):
        cand = item.candidate
        if cand.tenant_id != tenant_id:
            raise AclViolationError(
                f"Cross-tenant citation leak blocked: expected {tenant_id}, got {cand.tenant_id}"
            )
        if cand.doc_id not in authorized_doc_ids:
            raise AclViolationError(
                f"Unauthorized document citation blocked: {cand.doc_id}"
            )
        actual_hash = hashlib.sha256(cand.raw_excerpt.encode("utf-8")).hexdigest()[:24]
        if actual_hash != cand.excerpt_sha256:
            raise AclViolationError(
                f"Citation excerpt integrity mismatch on {cand.chunk_id}"
            )
        citations.append(
            CitationAnchor(
                citation_id=f"C{idx}",
                doc_id=cand.doc_id,
                revision_id=cand.revision_id,
                chunk_id=cand.chunk_id,
                title=cand.title,
                section_path=cand.section_path,
                clause_number=cand.clause_number,
                char_start=cand.char_start,
                char_end=cand.char_end,
                raw_excerpt=cand.raw_excerpt,
                excerpt_sha256=cand.excerpt_sha256,
                confidence=item.calibrated_confidence,
                grounding_coverage=item.grounding_coverage,
            )
        )
    return citations


def compose_grounded_reply_text(
    decision: RerankDecision,
    citations: list[CitationAnchor],
) -> str:
    """Synthesize a strictly grounded reply text with inline [C1]..[Cn] clause anchors."""
    if decision.refused or not citations:
        reason = decision.refusal_reason or "NO_AUTHORIZED_EVIDENCE"
        base = REFUSAL_MESSAGES.get(reason, "当前权限与有效版本范围内无充分依据，已执行拒答。")
        return f"[REFUSED:{reason}] {base}"

    segments: list[str] = []
    for cite in citations:
        excerpt_compact = " ".join(cite.raw_excerpt.splitlines()).strip()
        if len(excerpt_compact) > 160:
            excerpt_compact = excerpt_compact[:157] + "..."
        segments.append(
            f"[{cite.citation_id}] ({cite.doc_id}@{cite.revision_id} {cite.clause_number}, "
            f"offset={cite.char_start}..{cite.char_end}) {excerpt_compact}"
        )
    return "依据已授权的有效条款答复如下：" + "；".join(segments)


def compute_ledger_entry_hash(
    prev_hash: str,
    ledger_id: str,
    tenant_id: str,
    user_id: str,
    corpus_state_hash: str,
    acl_epoch_hash: str,
    refused: bool,
    citations_json: str,
    reply_text: str,
) -> str:
    """Compute SHA-256 hash-chain link over immutable ledger row fields."""
    payload = "|".join(
        [
            prev_hash,
            ledger_id,
            tenant_id,
            user_id,
            corpus_state_hash,
            acl_epoch_hash,
            "1" if refused else "0",
            citations_json,
            reply_text,
        ]
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:32]


def verify_ledger_hash_chain(entries: list[LedgerAuditEntry]) -> dict[str, object]:
    """Verify sequential integrity of a tenant's reply audit ledger chain."""
    expected_prev = "GENESIS"
    broken_ids: list[str] = []
    for entry in entries:
        if entry.prev_hash != expected_prev:
            broken_ids.append(entry.ledger_id)
        citations_json = json.dumps(entry.citations, ensure_ascii=False, sort_keys=True)
        recomputed = compute_ledger_entry_hash(
            prev_hash=entry.prev_hash,
            ledger_id=entry.ledger_id,
            tenant_id=entry.tenant_id,
            user_id=entry.user_id,
            corpus_state_hash=entry.corpus_state_hash,
            acl_epoch_hash=entry.acl_epoch_hash,
            refused=entry.refused,
            citations_json=citations_json,
            reply_text=entry.reply_text,
        )
        if recomputed != entry.entry_hash:
            if entry.ledger_id not in broken_ids:
                broken_ids.append(entry.ledger_id)
        expected_prev = entry.entry_hash
    return {
        "checked_entries": len(entries),
        "chain_valid": len(broken_ids) == 0,
        "broken_ledger_ids": broken_ids,
    }
