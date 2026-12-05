"""End-to-end grounded RAG orchestrator and SQLite WAL audit ledger service."""

from __future__ import annotations

import json
import uuid
from dataclasses import replace
from pathlib import Path
from typing import Any

from tenant_rag_acl_guard.core.rag_acl_db import (
    RagAclDatabase,
    load_runtime_config,
    utc_now_iso,
    write_json_atomic,
)
from tenant_rag_acl_guard.coref_query_rewriter.service import CorefQueryRewriterService
from tenant_rag_acl_guard.cross_evidence_rerank.contracts import RerankDecision
from tenant_rag_acl_guard.cross_evidence_rerank.service import CrossEvidenceRerankService
from tenant_rag_acl_guard.doc_clause_chunker.contracts import ChunkingPolicy
from tenant_rag_acl_guard.doc_clause_chunker.service import DocClauseChunkerService
from tenant_rag_acl_guard.doc_version_evictor.contracts import RevisionRevokeRequest
from tenant_rag_acl_guard.doc_version_evictor.service import DocVersionEvictorService
from tenant_rag_acl_guard.entity_memory_guard.service import EntityMemoryGuardService
from tenant_rag_acl_guard.hybrid_bm25_vec_search.contracts import HybridSearchRequest
from tenant_rag_acl_guard.hybrid_bm25_vec_search.service import HybridBm25VecSearchService
from tenant_rag_acl_guard.tenant_acl_prefilter.contracts import AclPolicyRule
from tenant_rag_acl_guard.tenant_acl_prefilter.service import TenantAclPrefilterService

from .contracts import AskRequest, GroundedReplySlip, LedgerAuditEntry
from .ledger_composer import (
    build_verified_citations,
    compose_grounded_reply_text,
    compute_ledger_entry_hash,
    verify_ledger_hash_chain,
)


class GroundedReplyLedgerService:
    """Coordinates M1..M8 and records tamper-evident grounded reply slips in SQLite WAL."""

    def __init__(
        self,
        db: RagAclDatabase,
        rewriter_service: CorefQueryRewriterService,
        acl_service: TenantAclPrefilterService,
        evictor_service: DocVersionEvictorService,
        search_service: HybridBm25VecSearchService,
        rerank_service: CrossEvidenceRerankService,
        entity_guard: EntityMemoryGuardService | None = None,
        entity_memory_config: dict[str, Any] | None = None,
    ) -> None:
        self.db = db
        self.rewriter_service = rewriter_service
        self.acl_service = acl_service
        self.evictor_service = evictor_service
        self.search_service = search_service
        self.rerank_service = rerank_service
        self.entity_guard = entity_guard or EntityMemoryGuardService(
            db=db,
            rewriter_service=rewriter_service,
            acl_service=acl_service,
            evictor_service=evictor_service,
            config=entity_memory_config or {},
        )

    @property
    def entity_memory_guard(self) -> EntityMemoryGuardService:
        """Alias matching the M8 module name for entry-point callers."""
        return self.entity_guard

    @property
    def entity_memory(self) -> EntityMemoryGuardService:
        """Short alias for the session entity-memory adjudication guard."""
        return self.entity_guard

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
        entity_guard = EntityMemoryGuardService(
            db=db,
            rewriter_service=rewriter,
            acl_service=acl,
            evictor_service=evictor,
            config=cfg.get("entity_memory", {}),
        )
        return cls(
            db=db,
            rewriter_service=rewriter,
            acl_service=acl,
            evictor_service=evictor,
            search_service=search,
            rerank_service=rerank,
            entity_guard=entity_guard,
            entity_memory_config=cfg.get("entity_memory", {}),
        )

    def ask(self, request: AskRequest) -> GroundedReplySlip:
        """Run the M8 entity-memory gate, M2 rewrite, M3/M4 pruning, M5 search, M6 gate, M7 ledger."""
        as_of = request.as_of.strip() if request.as_of else utc_now_iso()
        idem_key = (request.idempotency_key or request.request_id or "").strip()
        request_hash = self.entity_guard.compute_request_hash(request, as_of) if idem_key else ""

        # Retry idempotency: same key + same payload replays the exact delivered slip and
        # creates neither a new dialog turn nor a new ledger/hash-chain entry.
        if idem_key:
            cached_response = self.entity_guard.get_idempotent_response(idem_key, request_hash)
            if cached_response is not None:
                replay_slip = GroundedReplySlip.from_dict(cached_response)
                return replace(replay_slip, idempotent_replay=True)

        # Session-account binding + system entity disposition adjudication + verified masking.
        gate = self.entity_guard.prepare_gate(request, as_of=as_of)

        if gate.blocked:
            return self._ask_entity_memory_blocked(request, gate, as_of, idem_key, request_hash)

        safe_rewritten = gate.safe_rewritten
        # Probes / non-persisted requests never enter conversational entity memory.
        if gate.persist_memory:
            self.rewriter_service.append_turn(
                tenant_id=request.principal.tenant_id,
                session_id=request.session_id,
                user_query=safe_rewritten.original_query,
                rewritten_query=safe_rewritten.rewritten_query,
                resolved_entities=safe_rewritten.extracted_entities,
                user_id=request.principal.user_id,
            )

        search_result = self.search_service.search(
            HybridSearchRequest(
                principal=request.principal,
                query_text=safe_rewritten.rewritten_query,
                as_of=as_of,
                top_k=request.top_k,
                use_cache=request.use_cache,
            )
        )
        decision = self.rerank_service.rerank(
            query_text=safe_rewritten.rewritten_query,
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
        ledger_id, entry_hash, created_at = self._insert_ledger_entry(
            request=request,
            as_of=as_of,
            original_query=safe_rewritten.original_query,
            rewritten_query=safe_rewritten.rewritten_query,
            corpus_state_hash=search_result.corpus_state_hash,
            acl_epoch_hash=search_result.acl_epoch_hash,
            refused=decision.refused,
            refusal_reason=decision.refusal_reason,
            confidence=decision.top_confidence,
            grounding_coverage=decision.top_grounding_coverage,
            citations=citations,
            reply_text=reply_text,
        )

        protected = gate.report.protected_records
        primary = protected[0] if protected else None
        overall_disposition = (
            primary.disposition
            if primary is not None
            else ("RETAIN_VISIBLE" if gate.report.dispositions else "")
        )
        slip = GroundedReplySlip(
            ledger_id=ledger_id,
            tenant_id=request.principal.tenant_id,
            session_id=request.session_id,
            user_id=request.principal.user_id,
            as_of=as_of,
            original_query=safe_rewritten.original_query,
            rewritten_query=safe_rewritten.rewritten_query,
            was_rewritten=safe_rewritten.was_rewritten,
            resolved_antecedent=safe_rewritten.resolved_antecedent,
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
            idempotent_replay=False,
            probe=gate.is_probe,
            memory_persisted=gate.persist_memory,
            entity_disposition=overall_disposition,
            entity_disposition_reason=primary.reason_code if primary is not None else "",
            masked_entity_count=len(protected),
            entity_memory=gate.public_entity_memory(),
        )
        if idem_key:
            self.entity_guard.store_idempotent_response(
                idem_key, request, request_hash, ledger_id, slip.to_dict()
            )
        return slip

    def _ask_entity_memory_blocked(
        self,
        request: AskRequest,
        gate: Any,
        as_of: str,
        idem_key: str,
        request_hash: str,
    ) -> GroundedReplySlip:
        """Deliver the closed refusal for a follow-up/probe anchoring to a revoked entity.

        The raw request is still written to the hash-chained forensic ledger, but no
        ``dialog_turns`` entity-memory row is created and every delivered field is masked.
        """
        reason = gate.block_reason_code or "ENTITY_ACCESS_REVOKED"
        decision = RerankDecision(
            query_text=gate.safe_rewritten.rewritten_query,
            refused=True,
            refusal_reason=reason,
            top_confidence=0.0,
            top_grounding_coverage=0.0,
        )
        reply_text = compose_grounded_reply_text(decision, [])
        delivered_original = self.entity_guard.sanitize_delivery_text(request.query, gate)
        ledger_id, entry_hash, created_at = self._insert_ledger_entry(
            request=request,
            as_of=as_of,
            original_query=request.query,
            rewritten_query=gate.safe_rewritten.rewritten_query,
            corpus_state_hash=gate.report.corpus_state_hash,
            acl_epoch_hash=gate.report.acl_epoch_hash,
            refused=True,
            refusal_reason=reason,
            confidence=0.0,
            grounding_coverage=0.0,
            citations=[],
            reply_text=reply_text,
        )
        self.entity_guard.record_blocked_audit(request, gate, ledger_id)

        protected = gate.report.protected_records
        primary = protected[0] if protected else None
        slip = GroundedReplySlip(
            ledger_id=ledger_id,
            tenant_id=request.principal.tenant_id,
            session_id=request.session_id,
            user_id=request.principal.user_id,
            as_of=as_of,
            original_query=delivered_original,
            rewritten_query=gate.safe_rewritten.rewritten_query,
            was_rewritten=gate.safe_rewritten.was_rewritten,
            resolved_antecedent=gate.safe_rewritten.resolved_antecedent,
            acl_epoch_hash=gate.report.acl_epoch_hash,
            corpus_state_hash=gate.report.corpus_state_hash,
            cache_hit=False,
            refused=True,
            refusal_reason=reason,
            confidence=0.0,
            grounding_coverage=0.0,
            reply_text=reply_text,
            citations=[],
            authorized_doc_ids=[],
            blocked_doc_reasons={},
            evicted_revisions=[],
            entry_hash=entry_hash,
            created_at=created_at,
            idempotent_replay=False,
            probe=gate.is_probe,
            memory_persisted=gate.persist_memory,
            entity_disposition=primary.disposition if primary is not None else "DYNAMIC_MASK",
            entity_disposition_reason=primary.reason_code if primary is not None else reason,
            masked_entity_count=len(protected),
            entity_memory=gate.public_entity_memory(),
        )
        if idem_key:
            self.entity_guard.store_idempotent_response(
                idem_key, request, request_hash, ledger_id, slip.to_dict()
            )
        return slip

    def _insert_ledger_entry(
        self,
        *,
        request: AskRequest,
        as_of: str,
        original_query: str,
        rewritten_query: str,
        corpus_state_hash: str,
        acl_epoch_hash: str,
        refused: bool,
        refusal_reason: str,
        confidence: float,
        grounding_coverage: float,
        citations: list[Any],
        reply_text: str,
    ) -> tuple[str, str, str]:
        """Append one hash-chained reply ledger row; returns (ledger_id, entry_hash, created_at)."""
        ledger_id = f"slip-{uuid.uuid4().hex[:16]}"
        created_at = utc_now_iso()
        citations_json = json.dumps(
            [c.to_dict() for c in citations], ensure_ascii=False, sort_keys=True
        )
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
                corpus_state_hash=corpus_state_hash,
                acl_epoch_hash=acl_epoch_hash,
                refused=refused,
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
                    original_query,
                    rewritten_query,
                    corpus_state_hash,
                    acl_epoch_hash,
                    1 if refused else 0,
                    refusal_reason,
                    confidence,
                    citations_json,
                    reply_text,
                    prev_hash,
                    entry_hash,
                    created_at,
                ),
            )
        return ledger_id, entry_hash, created_at

    # -- Mutation entry points that propagate the entity-memory adjudication ---------------

    def update_acl_rules(
        self, rules: list[AclPolicyRule], actor_id: str = "acl_admin"
    ) -> dict[str, Any]:
        """Upsert ACL rules, advance the epoch, then re-adjudicate all bound session entities."""
        result = self.acl_service.upsert_rules(rules, actor_id=actor_id)
        reports = self.entity_guard.adjudicate_tenant_sessions(result["tenant_id"])
        result["entity_memory_adjudication"] = [report.to_public_dict() for report in reports]
        result["entity_memory_adjudicated_sessions"] = len(reports)
        return result

    def revoke_document(self, request: RevisionRevokeRequest) -> dict[str, Any]:
        """Revoke a revision with optimistic lock, then adjudicate session entity memory."""
        result = self.evictor_service.revoke_revision(request)
        reports = self.entity_guard.adjudicate_tenant_sessions(request.tenant_id)
        result["entity_memory_adjudication"] = [report.to_public_dict() for report in reports]
        result["entity_memory_adjudicated_sessions"] = len(reports)
        return result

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
