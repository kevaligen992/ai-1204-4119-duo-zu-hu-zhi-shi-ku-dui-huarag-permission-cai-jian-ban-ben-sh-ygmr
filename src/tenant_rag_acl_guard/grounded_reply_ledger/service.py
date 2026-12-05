"""End-to-end grounded RAG orchestrator and SQLite WAL audit ledger service."""

from __future__ import annotations

import json
import uuid
from pathlib import Path
from typing import Any

from tenant_rag_acl_guard.core.rag_acl_db import (
    RagAclDatabase,
    load_runtime_config,
    utc_now_iso,
    write_json_atomic,
)
from tenant_rag_acl_guard.coref_query_rewriter.contracts import QueryRewriteRequest
from tenant_rag_acl_guard.coref_query_rewriter.service import CorefQueryRewriterService
from tenant_rag_acl_guard.cross_evidence_rerank.service import CrossEvidenceRerankService
from tenant_rag_acl_guard.doc_clause_chunker.contracts import ChunkingPolicy
from tenant_rag_acl_guard.doc_clause_chunker.service import DocClauseChunkerService
from tenant_rag_acl_guard.doc_version_evictor.service import DocVersionEvictorService
from tenant_rag_acl_guard.hybrid_bm25_vec_search.contracts import HybridSearchRequest
from tenant_rag_acl_guard.hybrid_bm25_vec_search.service import HybridBm25VecSearchService
from tenant_rag_acl_guard.tenant_acl_prefilter.service import TenantAclPrefilterService

from .contracts import AskRequest, GroundedReplySlip, LedgerAuditEntry
from .ledger_composer import (
    build_verified_citations,
    compose_grounded_reply_text,
    compute_ledger_entry_hash,
    verify_ledger_hash_chain,
)


class GroundedReplyLedgerService:
    """Coordinates M1..M6 and records tamper-evident grounded reply slips in SQLite WAL."""

    def __init__(
        self,
        db: RagAclDatabase,
        rewriter_service: CorefQueryRewriterService,
        acl_service: TenantAclPrefilterService,
        evictor_service: DocVersionEvictorService,
        search_service: HybridBm25VecSearchService,
        rerank_service: CrossEvidenceRerankService,
    ) -> None:
        self.db = db
        self.rewriter_service = rewriter_service
        self.acl_service = acl_service
        self.evictor_service = evictor_service
        self.search_service = search_service
        self.rerank_service = rerank_service

    @classmethod
    def build_stack(
        cls,
        db_path: str | Path,
        config_path: str | Path | None = None,
    ) -> "GroundedReplyLedgerService":
        cfg = load_runtime_config(config_path)
        db = RagAclDatabase(db_path)
        chunk_cfg = cfg["chunking"]
        chunker = DocClauseChunkerService(
            db=db,
            policy=ChunkingPolicy(
                max_clause_chars=int(chunk_cfg["max_clause_chars"]),
                overlap_chars=int(chunk_cfg["overlap_chars"]),
                min_clause_chars=int(chunk_cfg["min_clause_chars"]),
            ),
        )
        coref_cfg = cfg["coref"]
        rewriter = CorefQueryRewriterService(
            db=db,
            max_history_turns=int(coref_cfg["max_history_turns"]),
            entity_decay=float(coref_cfg["entity_decay"]),
        )
        acl_cfg = cfg["acl"]
        acl = TenantAclPrefilterService(
            db=db,
            classification_ranks=dict(acl_cfg["classification_ranks"]),
            default_deny_min_rank=int(acl_cfg["default_deny_min_rank"]),
        )
        evictor = DocVersionEvictorService(db=db, chunker_service=chunker, acl_service=acl)
        search = HybridBm25VecSearchService(
            db=db,
            acl_service=acl,
            evictor_service=evictor,
            config=cfg["hybrid_search"],
        )
        rerank = CrossEvidenceRerankService.from_config(cfg["rerank"])
        return cls(
            db=db,
            rewriter_service=rewriter,
            acl_service=acl,
            evictor_service=evictor,
            search_service=search,
            rerank_service=rerank,
        )

    def ask(self, request: AskRequest) -> GroundedReplySlip:
        as_of = request.as_of.strip() if request.as_of else utc_now_iso()
        rewritten = self.rewriter_service.rewrite_and_record(
            QueryRewriteRequest(
                tenant_id=request.principal.tenant_id,
                session_id=request.session_id,
                user_query=request.query,
            ),
            persist_turn=True,
        )
        search_result = self.search_service.search(
            HybridSearchRequest(
                principal=request.principal,
                query_text=rewritten.rewritten_query,
                as_of=as_of,
                top_k=request.top_k,
                use_cache=request.use_cache,
            )
        )
        decision = self.rerank_service.rerank(
            query_text=rewritten.rewritten_query,
            candidates=search_result.candidates,
        )
        citations = (
            []
            if decision.refused
            else build_verified_citations(
                tenant_id=request.principal.tenant_id,
                authorized_doc_ids=set(search_result.authorized_doc_ids),
                assessments=decision.selected_evidence,
            )
        )
        reply_text = compose_grounded_reply_text(decision, citations)
        ledger_id = f"slip-{uuid.uuid4().hex[:16]}"
        created_at = utc_now_iso()
        citations_json = json.dumps([c.to_dict() for c in citations], ensure_ascii=False, sort_keys=True)

        with self.db.transaction() as conn:
            prev_row = conn.execute(
                """
                SELECT entry_hash FROM reply_ledger
                WHERE tenant_id = ?
                ORDER BY rowid DESC
                LIMIT 1
                """,
                (request.principal.tenant_id,),
            ).fetchone()
            prev_hash = str(prev_row["entry_hash"]) if prev_row else "GENESIS"
            entry_hash = compute_ledger_entry_hash(
                prev_hash=prev_hash,
                ledger_id=ledger_id,
                tenant_id=request.principal.tenant_id,
                user_id=request.principal.user_id,
                corpus_state_hash=search_result.corpus_state_hash,
                acl_epoch_hash=search_result.acl_epoch_hash,
                refused=decision.refused,
                citations_json=citations_json,
                reply_text=reply_text,
            )
            conn.execute(
                """
                INSERT INTO reply_ledger (
                    ledger_id, tenant_id, session_id, user_id, as_of,
                    original_query, rewritten_query, corpus_state_hash, acl_epoch_hash,
                    refused, refusal_reason, confidence, citations_json,
                    reply_text, prev_hash, entry_hash, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ledger_id,
                    request.principal.tenant_id,
                    request.session_id,
                    request.principal.user_id,
                    as_of,
                    rewritten.original_query,
                    rewritten.rewritten_query,
                    search_result.corpus_state_hash,
                    search_result.acl_epoch_hash,
                    1 if decision.refused else 0,
                    decision.refusal_reason,
                    decision.top_confidence,
                    citations_json,
                    reply_text,
                    prev_hash,
                    entry_hash,
                    created_at,
                ),
            )

        return GroundedReplySlip(
            ledger_id=ledger_id,
            tenant_id=request.principal.tenant_id,
            session_id=request.session_id,
            user_id=request.principal.user_id,
            as_of=as_of,
            original_query=rewritten.original_query,
            rewritten_query=rewritten.rewritten_query,
            was_rewritten=rewritten.was_rewritten,
            resolved_antecedent=rewritten.resolved_antecedent,
            acl_epoch_hash=search_result.acl_epoch_hash,
            corpus_state_hash=search_result.corpus_state_hash,
            cache_hit=search_result.cache_hit,
            refused=decision.refused,
            refusal_reason=decision.refusal_reason,
            confidence=decision.top_confidence,
            grounding_coverage=decision.top_grounding_coverage,
            reply_text=reply_text,
            citations=citations,
            authorized_doc_ids=search_result.authorized_doc_ids,
            blocked_doc_reasons=search_result.blocked_doc_reasons,
            evicted_revisions=search_result.evicted_revisions,
            entry_hash=entry_hash,
            created_at=created_at,
        )

    def list_ledger(self, tenant_id: str, limit: int = 50) -> list[LedgerAuditEntry]:
        with self.db.transaction() as conn:
            rows = conn.execute(
                """
                SELECT ledger_id, tenant_id, session_id, user_id, as_of,
                       original_query, rewritten_query, corpus_state_hash, acl_epoch_hash,
                       refused, refusal_reason, confidence, citations_json,
                       reply_text, prev_hash, entry_hash, created_at
                FROM reply_ledger
                WHERE tenant_id = ?
                ORDER BY rowid ASC
                LIMIT ?
                """,
                (tenant_id, limit),
            ).fetchall()
        return [
            LedgerAuditEntry(
                ledger_id=row["ledger_id"],
                tenant_id=row["tenant_id"],
                session_id=row["session_id"],
                user_id=row["user_id"],
                as_of=row["as_of"],
                original_query=row["original_query"],
                rewritten_query=row["rewritten_query"],
                corpus_state_hash=row["corpus_state_hash"],
                acl_epoch_hash=row["acl_epoch_hash"],
                refused=bool(row["refused"]),
                refusal_reason=row["refusal_reason"],
                confidence=float(row["confidence"]),
                citations=json.loads(row["citations_json"]),
                reply_text=row["reply_text"],
                prev_hash=row["prev_hash"],
                entry_hash=row["entry_hash"],
                created_at=row["created_at"],
            )
            for row in rows
        ]

    def verify_tenant_ledger(self, tenant_id: str) -> dict[str, Any]:
        entries = self.list_ledger(tenant_id, limit=10000)
        return verify_ledger_hash_chain(entries)

    def list_audit_events(self, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
        with self.db.transaction() as conn:
            rows = conn.execute(
                """
                SELECT event_id, tenant_id, event_type, target_doc_id,
                       target_revision_id, actor_id, detail_json, created_at
                FROM acl_audit_events
                WHERE tenant_id = ?
                ORDER BY event_id ASC
                LIMIT ?
                """,
                (tenant_id, limit),
            ).fetchall()
        return [
            {
                "event_id": int(r["event_id"]),
                "tenant_id": r["tenant_id"],
                "event_type": r["event_type"],
                "target_doc_id": r["target_doc_id"],
                "target_revision_id": r["target_revision_id"],
                "actor_id": r["actor_id"],
                "detail": json.loads(r["detail_json"]),
                "created_at": r["created_at"],
            }
            for r in rows
        ]

    def export_ledger_manifest(self, tenant_id: str, target_path: str | Path) -> dict[str, Any]:
        entries = self.list_ledger(tenant_id, limit=10000)
        chain_check = verify_ledger_hash_chain(entries)
        events = self.list_audit_events(tenant_id, limit=10000)
        payload = {
            "tenant_id": tenant_id,
            "exported_at": utc_now_iso(),
            "chain_verification": chain_check,
            "ledger_entries": [e.to_dict() for e in entries],
            "audit_events": events,
        }
        out = write_json_atomic(target_path, payload)
        return {
            "path": str(out),
            "entry_count": len(entries),
            "audit_event_count": len(events),
            "chain_valid": chain_check["chain_valid"],
        }
