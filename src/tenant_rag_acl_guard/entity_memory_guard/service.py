"""Service facade for session-bound entity memory adjudication and verified masking.

This is M8 in the DAG: it depends on M2 (coref facade), M3 (ACL), M4 (version eviction)
and the shared SQLite core; M7 orchestrates it at the conversation retrieval entry.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from dataclasses import replace
from typing import Any

from tenant_rag_acl_guard.core.rag_acl_db import (
    EntityMaskLeakError,
    IdempotencyConflictError,
    InvalidPayloadError,
    RagAclDatabase,
    SessionBindingViolationError,
    utc_now_iso,
)
from tenant_rag_acl_guard.coref_query_rewriter.contracts import DialogTurn
from tenant_rag_acl_guard.coref_query_rewriter.service import CorefQueryRewriterService
from tenant_rag_acl_guard.doc_clause_chunker.service import DocClauseChunkerService
from tenant_rag_acl_guard.doc_version_evictor.service import DocVersionEvictorService
from tenant_rag_acl_guard.tenant_acl_prefilter.contracts import UserPrincipal
from tenant_rag_acl_guard.tenant_acl_prefilter.service import TenantAclPrefilterService

from .adjudicator import (
    STRATEGY_HYBRID_MASK,
    STRATEGY_SCRUB_PROJECTION,
    EntityAccessFacts,
    adjudicate_entity,
    apply_entity_masks,
    entity_appears_in_text,
    scan_entity_leaks,
)
from .contracts import (
    DEFAULT_MASK_PREFIX,
    DEFAULT_MASK_SUFFIX,
    DISPOSITION_RETAIN_VISIBLE,
    DISPOSITION_SCRUB_ACTIVE_PROJECTION,
    GATE_REASON_ENTITY_ACCESS_REVOKED,
    AskGate,
    AdjudicationReport,
    EntityDispositionRecord,
    SessionBindingRecord,
    canonical_entity_key,
    mask_token_for_key,
)


class EntityMemoryGuardService:
    """Adjudicates remembered entities on revocation/withdrawal and gates the ask entry."""

    def __init__(
        self,
        db: RagAclDatabase,
        rewriter_service: CorefQueryRewriterService | None = None,
        acl_service: TenantAclPrefilterService | None = None,
        evictor_service: DocVersionEvictorService | None = None,
        config: dict[str, Any] | None = None,
    ) -> None:
        self.db = db
        cfg = config or {}
        self.strategy = str(cfg.get("strategy", STRATEGY_HYBRID_MASK))
        if self.strategy not in {STRATEGY_HYBRID_MASK, STRATEGY_SCRUB_PROJECTION}:
            self.strategy = STRATEGY_HYBRID_MASK
        self.verify_mask_coverage = bool(cfg.get("verify_mask_coverage", True))
        self.block_revoked_entity_followups = bool(cfg.get("block_revoked_entity_followups", True))
        self.mask_prefix = str(cfg.get("mask_token_prefix", DEFAULT_MASK_PREFIX))
        self.mask_suffix = str(cfg.get("mask_token_suffix", DEFAULT_MASK_SUFFIX))
        self.rewriter = rewriter_service or CorefQueryRewriterService(db)
        self.acl_service = acl_service or TenantAclPrefilterService(db)
        if evictor_service is not None:
            self.evictor = evictor_service
        else:
            self.evictor = DocVersionEvictorService(
                db=db,
                chunker_service=DocClauseChunkerService(db),
                acl_service=self.acl_service,
            )

    # ------------------------------------------------------------------ bindings

    def get_binding(self, tenant_id: str, session_id: str) -> SessionBindingRecord | None:
        with self.db.transaction() as conn:
            row = conn.execute(
                """
                SELECT tenant_id, session_id, user_id, principal_json,
                       first_seen_at, last_seen_at, turn_count
                FROM session_bindings
                WHERE tenant_id = ? AND session_id = ?
                """,
                (tenant_id, session_id),
            ).fetchone()
        if row is None:
            return None
        principal = self._principal_from_json(row["principal_json"], tenant_id, row["user_id"])
        return SessionBindingRecord(
            tenant_id=row["tenant_id"],
            session_id=row["session_id"],
            user_id=row["user_id"],
            principal=principal,
            first_seen_at=row["first_seen_at"],
            last_seen_at=row["last_seen_at"],
            turn_count=int(row["turn_count"]),
        )

    @staticmethod
    def _principal_from_json(raw: str, tenant_id: str, user_id: str) -> UserPrincipal | None:
        try:
            data = json.loads(raw or "{}")
        except (json.JSONDecodeError, TypeError):
            data = {}
        if not data:
            return None
        roles = data.get("roles", ())
        return UserPrincipal(
            tenant_id=str(data.get("tenant_id", tenant_id)),
            user_id=str(data.get("user_id", user_id)),
            roles=tuple(str(r) for r in roles),
            department=str(data.get("department", "")),
            clearance=str(data.get("clearance", "internal")),
        )

    def _write_binding_violation_audit(
        self,
        tenant_id: str,
        session_id: str,
        bound_user_id: str,
        attempted_user_id: str,
        actor_id: str,
    ) -> None:
        now_iso = utc_now_iso()
        with self.db.transaction() as conn:
            conn.execute(
                """
                INSERT INTO acl_audit_events (
                    tenant_id, event_type, target_doc_id, target_revision_id,
                    actor_id, detail_json, created_at
                ) VALUES (?, 'SESSION_BINDING_VIOLATION', ?, '*', ?, ?, ?)
                """,
                (
                    tenant_id,
                    session_id,
                    actor_id or attempted_user_id,
                    json.dumps(
                        {
                            "session_id": session_id,
                            "bound_user_id": bound_user_id,
                            "attempted_user_id": attempted_user_id,
                            "risk": "CROSS_ACCOUNT_SESSION_EAVESDROPPING_BLOCKED",
                        },
                        ensure_ascii=False,
                    ),
                    now_iso,
                ),
            )

    def ensure_session_binding(
        self, principal: UserPrincipal, session_id: str
    ) -> SessionBindingRecord:
        """Bind a session to its first asking account; any later account is rejected (403)."""
        tenant_id = (principal.tenant_id or "").strip()
        user_id = (principal.user_id or "").strip()
        session_id = (session_id or "").strip()
        if not tenant_id or not session_id or not user_id:
            raise InvalidPayloadError(
                "tenant_id, session_id and principal.user_id are required for session binding"
            )
        now_iso = utc_now_iso()
        principal_json = json.dumps(principal.to_dict(), ensure_ascii=False, sort_keys=True)

        existing = self.get_binding(tenant_id, session_id)
        if existing is None:
            with self.db.transaction() as conn:
                conn.execute(
                    """
                    INSERT INTO session_bindings (
                        tenant_id, session_id, user_id, principal_json,
                        first_seen_at, last_seen_at, turn_count
                    ) VALUES (?, ?, ?, ?, ?, ?, 0)
                    """,
                    (tenant_id, session_id, user_id, principal_json, now_iso, now_iso),
                )
            return SessionBindingRecord(
                tenant_id=tenant_id,
                session_id=session_id,
                user_id=user_id,
                principal=principal,
                first_seen_at=now_iso,
                last_seen_at=now_iso,
                turn_count=0,
            )

        if existing.user_id != user_id:
            self._write_binding_violation_audit(
                tenant_id, session_id, existing.user_id, user_id, user_id
            )
            raise SessionBindingViolationError(
                f"Session '{session_id}' is strictly bound to account '{existing.user_id}'; "
                f"account '{user_id}' is not allowed to read or continue it",
                detail={
                    "tenant_id": tenant_id,
                    "session_id": session_id,
                    "bound_user_id": existing.user_id,
                    "attempted_user_id": user_id,
                },
            )

        with self.db.transaction() as conn:
            turn_row = conn.execute(
                "SELECT COUNT(*) AS c FROM dialog_turns WHERE tenant_id = ? AND session_id = ?",
                (tenant_id, session_id),
            ).fetchone()
            turn_count = int(turn_row["c"]) if turn_row else 0
            conn.execute(
                """
                UPDATE session_bindings
                SET principal_json = ?, last_seen_at = ?, turn_count = ?
                WHERE tenant_id = ? AND session_id = ?
                """,
                (principal_json, now_iso, turn_count, tenant_id, session_id),
            )
        return SessionBindingRecord(
            tenant_id=tenant_id,
            session_id=session_id,
            user_id=user_id,
            principal=principal,
            first_seen_at=existing.first_seen_at,
            last_seen_at=now_iso,
            turn_count=turn_count,
        )

    # ------------------------------------------------------------- adjudication

    def _collect_session_entities(self, history: list[DialogTurn]) -> list[tuple[str, int]]:
        ordered: list[tuple[str, int]] = []
        seen: set[str] = set()
        for turn in history:
            entities = list(turn.resolved_entities) or self.rewriter.extract_entities(turn.rewritten_query)
            for entity in entities:
                entity = (entity or "").strip()
                if len(entity) < 2:
                    continue
                key = canonical_entity_key(entity)
                if key not in seen:
                    seen.add(key)
                    ordered.append((entity, turn.turn_index))
        return ordered

    def _find_entity_sources(self, tenant_id: str, entity_text: str) -> list[dict[str, Any]]:
        escaped = entity_text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        like = f"%{escaped}%"
        with self.db.transaction() as conn:
            rows = conn.execute(
                """
                SELECT doc_id, revision_id, title, classification, status
                FROM doc_revisions
                WHERE tenant_id = ?
                  AND (title LIKE ? ESCAPE '\\' OR raw_text LIKE ? ESCAPE '\\')
                ORDER BY doc_id ASC, revision_id ASC
                """,
                (tenant_id, like, like),
            ).fetchall()
        sources: list[dict[str, Any]] = []
        seen: set[tuple[str, str]] = set()
        for row in rows:
            key = (row["doc_id"], row["revision_id"])
            if key in seen:
                continue
            seen.add(key)
            sources.append(
                {
                    "doc_id": row["doc_id"],
                    "revision_id": row["revision_id"],
                    "title": row["title"],
                    "classification": row["classification"],
                    "status": row["status"],
                }
            )
        return sources

    def _evaluate_entity_facts(
        self,
        tenant_id: str,
        entity_text: str,
        sources: list[dict[str, Any]],
        principal: UserPrincipal,
        as_of: str,
        snapshot: Any,
    ) -> EntityAccessFacts:
        active_keys = {(r.doc_id, r.revision_id) for r in snapshot.active_revisions}
        accessible = 0
        denied_rules: list[str] = []
        revoked: list[str] = []
        clearance_blocked = False
        classification = ""
        for src in sources:
            doc_id = src["doc_id"]
            revision_id = src["revision_id"]
            classification = src.get("classification") or classification
            revision_active = (src["status"] == "ACTIVE") and (doc_id, revision_id) in active_keys
            evaluation = self.acl_service.evaluate_document(
                principal=principal,
                doc_tenant_id=tenant_id,
                doc_id=doc_id,
                doc_classification=src["classification"],
                chunk_id="*",
            )
            if evaluation.decision_reason == "INSUFFICIENT_CLEARANCE":
                clearance_blocked = True
            if evaluation.decision_reason == "EXPLICIT_DENY_OVERRIDE":
                for rule_id in evaluation.matched_deny_rules:
                    if rule_id not in denied_rules:
                        denied_rules.append(rule_id)
            if not revision_active:
                revoked.append(f"{doc_id}@{revision_id}:{src['status']}")
            if revision_active and evaluation.allowed:
                accessible += 1
        return EntityAccessFacts(
            entity_text=entity_text,
            source_doc_ids=[f"{s['doc_id']}@{s['revision_id']}" for s in sources],
            accessible_source_count=accessible,
            denied_by_rule_ids=denied_rules,
            revoked_source_ids=revoked,
            clearance_blocked=clearance_blocked,
            classification=classification,
        )

    def _adjudicate(
        self,
        tenant_id: str,
        session_id: str,
        principal: UserPrincipal,
        as_of: str,
        history: list[DialogTurn] | None = None,
    ) -> AdjudicationReport:
        if history is None:
            history = self.rewriter.get_session_history(tenant_id, session_id)
        snapshot = self.evictor.get_active_snapshot(tenant_id, as_of=as_of)
        now_iso = utc_now_iso()
        records: list[EntityDispositionRecord] = []
        protected_texts: list[str] = []

        for entity_text, turn_index in self._collect_session_entities(history):
            key = canonical_entity_key(entity_text)
            sources = self._find_entity_sources(tenant_id, entity_text)
            facts = self._evaluate_entity_facts(
                tenant_id, entity_text, sources, principal, as_of, snapshot
            )
            ruling = adjudicate_entity(facts, strategy=self.strategy)
            if ruling.disposition != DISPOSITION_RETAIN_VISIBLE:
                protected_texts.append(entity_text)
            disposition_id = f"disp-{uuid.uuid5(uuid.NAMESPACE_URL, f'{tenant_id}|{session_id}|{key}').hex[:20]}"
            entity_sha = hashlib.sha256(entity_text.encode("utf-8")).hexdigest()[:24]
            records.append(
                EntityDispositionRecord(
                    disposition_id=disposition_id,
                    tenant_id=tenant_id,
                    session_id=session_id,
                    entity_text=entity_text,
                    entity_key=key,
                    disposition=ruling.disposition,
                    reason_code=ruling.reason_code,
                    reason_detail=ruling.reason_detail,
                    trigger_type=ruling.trigger_type,
                    mask_token=ruling.mask_token or mask_token_for_key(key, self.mask_prefix, self.mask_suffix),
                    turn_index=turn_index,
                    source_doc_ids=[s["doc_id"] for s in sources],
                    classification=facts.classification,
                    acl_epoch_hash=snapshot.acl_epoch_hash,
                    corpus_state_hash=snapshot.corpus_state_hash,
                    entity_sha256=entity_sha,
                    created_at=now_iso,
                    updated_at=now_iso,
                )
            )

        # Mandatory coverage verification of the projected mask view (closes the side channel).
        mask_map = {r.entity_text: r.mask_token for r in records if r.disposition != DISPOSITION_RETAIN_VISIBLE}
        checked_fields = 0
        residual: list[str] = []
        for turn in history:
            for field_text in (turn.user_query, turn.rewritten_query, " ".join(turn.resolved_entities)):
                checked_fields += 1
                projected, _ = apply_entity_masks(field_text, mask_map)
                residual.extend(scan_entity_leaks([projected], protected_texts))
        residual = sorted(set(residual))
        verification = {
            "strategy": self.strategy,
            "checked_turns": len(history),
            "checked_text_fields": checked_fields,
            "protected_entity_count": len(protected_texts),
            "residual_leaks": residual,
            "verified": not residual,
        }
        rationale = next(
            (r.reason_detail for r in records if r.disposition != DISPOSITION_RETAIN_VISIBLE),
            "会话实体在最新权限下仍全部可访问，无需处置；继续使用原始实体记忆。",
        )
        return AdjudicationReport(
            tenant_id=tenant_id,
            session_id=session_id,
            principal_user_id=principal.user_id,
            strategy=self.strategy,
            acl_epoch_hash=snapshot.acl_epoch_hash,
            corpus_state_hash=snapshot.corpus_state_hash,
            immutable_turn_count=len(history),
            dispositions=records,
            mask_verification=verification,
            adjudicated_at=now_iso,
            policy_rationale=rationale,
        )

    def _persist_report(self, report: AdjudicationReport) -> None:
        now_iso = utc_now_iso()
        with self.db.transaction() as conn:
            for rec in report.dispositions:
                conn.execute(
                    """
                    INSERT INTO entity_dispositions (
                        disposition_id, tenant_id, session_id, turn_index, entity_text,
                        entity_key, mask_token, source_doc_ids_json, classification,
                        trigger_type, disposition, reason_code, reason_detail,
                        acl_epoch_hash, corpus_state_hash, entity_sha256, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(disposition_id) DO UPDATE SET
                        turn_index = excluded.turn_index,
                        mask_token = excluded.mask_token,
                        source_doc_ids_json = excluded.source_doc_ids_json,
                        classification = excluded.classification,
                        trigger_type = excluded.trigger_type,
                        disposition = excluded.disposition,
                        reason_code = excluded.reason_code,
                        reason_detail = excluded.reason_detail,
                        acl_epoch_hash = excluded.acl_epoch_hash,
                        corpus_state_hash = excluded.corpus_state_hash,
                        entity_sha256 = excluded.entity_sha256,
                        updated_at = excluded.updated_at
                    """,
                    (
                        rec.disposition_id,
                        rec.tenant_id,
                        rec.session_id,
                        rec.turn_index,
                        rec.entity_text,
                        rec.entity_key,
                        rec.mask_token,
                        json.dumps(rec.source_doc_ids, ensure_ascii=False),
                        rec.classification,
                        rec.trigger_type,
                        rec.disposition,
                        rec.reason_code,
                        rec.reason_detail,
                        rec.acl_epoch_hash,
                        rec.corpus_state_hash,
                        rec.entity_sha256,
                        rec.created_at,
                        now_iso,
                    ),
                )
            summary = report.summary()
            conn.execute(
                """
                INSERT INTO acl_audit_events (
                    tenant_id, event_type, target_doc_id, target_revision_id,
                    actor_id, detail_json, created_at
                ) VALUES (?, 'ENTITY_MEMORY_ADJUDICATED', ?, '*', ?, ?, ?)
                """,
                (
                    report.tenant_id,
                    ",".join(
                        sorted({doc for rec in report.dispositions for doc in rec.source_doc_ids})
                    )[:500],
                    report.principal_user_id,
                    json.dumps(
                        {
                            "session_id": report.session_id,
                            "strategy": report.strategy,
                            "summary": summary,
                            "mask_verification": report.mask_verification,
                            "acl_epoch_hash": report.acl_epoch_hash,
                            "corpus_state_hash": report.corpus_state_hash,
                        },
                        ensure_ascii=False,
                    ),
                    now_iso,
                ),
            )

    def adjudicate_session(
        self,
        tenant_id: str,
        session_id: str,
        principal: UserPrincipal,
        as_of: str | None = None,
        history: list[DialogTurn] | None = None,
        persist: bool = True,
    ) -> AdjudicationReport:
        """Adjudicate every remembered entity of one session against latest permissions."""
        query_time = as_of or utc_now_iso()
        report = self._adjudicate(
            tenant_id, session_id, principal, query_time, history=history
        )
        if persist:
            self._persist_report(report)
        return report

    def adjudicate_tenant_sessions(
        self, tenant_id: str, as_of: str | None = None
    ) -> list[AdjudicationReport]:
        """Re-adjudicate every bound session after a tenant-wide ACL or revision mutation."""
        query_time = as_of or utc_now_iso()
        with self.db.transaction() as conn:
            rows = conn.execute(
                """
                SELECT tenant_id, session_id, user_id, principal_json
                FROM session_bindings
                WHERE tenant_id = ?
                ORDER BY first_seen_at ASC, session_id ASC
                """,
                (tenant_id,),
            ).fetchall()
        reports: list[AdjudicationReport] = []
        for row in rows:
            principal = self._principal_from_json(
                row["principal_json"], row["tenant_id"], row["user_id"]
            ) or UserPrincipal(tenant_id=tenant_id, user_id=row["user_id"])
            report = self.adjudicate_session(
                tenant_id, row["session_id"], principal, as_of=query_time
            )
            reports.append(report)
        return reports

    def list_dispositions(
        self, tenant_id: str, session_id: str
    ) -> list[EntityDispositionRecord]:
        with self.db.transaction() as conn:
            rows = conn.execute(
                """
                SELECT disposition_id, tenant_id, session_id, turn_index, entity_text,
                       entity_key, mask_token, source_doc_ids_json, classification,
                       trigger_type, disposition, reason_code, reason_detail,
                       acl_epoch_hash, corpus_state_hash, entity_sha256, created_at, updated_at
                FROM entity_dispositions
                WHERE tenant_id = ? AND session_id = ?
                ORDER BY turn_index ASC, entity_key ASC
                """,
                (tenant_id, session_id),
            ).fetchall()
        records: list[EntityDispositionRecord] = []
        for row in rows:
            records.append(
                EntityDispositionRecord(
                    disposition_id=row["disposition_id"],
                    tenant_id=row["tenant_id"],
                    session_id=row["session_id"],
                    entity_text=row["entity_text"],
                    entity_key=row["entity_key"],
                    disposition=row["disposition"],
                    reason_code=row["reason_code"],
                    reason_detail=row["reason_detail"],
                    trigger_type=row["trigger_type"],
                    mask_token=row["mask_token"],
                    turn_index=int(row["turn_index"]),
                    source_doc_ids=json.loads(row["source_doc_ids_json"] or "[]"),
                    classification=row["classification"],
                    acl_epoch_hash=row["acl_epoch_hash"],
                    corpus_state_hash=row["corpus_state_hash"],
                    entity_sha256=row["entity_sha256"],
                    created_at=row["created_at"],
                    updated_at=row["updated_at"],
                )
            )
        return records

    def count_dialog_turns(self, tenant_id: str, session_id: str) -> int:
        with self.db.transaction() as conn:
            row = conn.execute(
                "SELECT COUNT(*) AS c FROM dialog_turns WHERE tenant_id = ? AND session_id = ?",
                (tenant_id, session_id),
            ).fetchone()
        return int(row["c"]) if row else 0

    # ------------------------------------------------------------- entry gate

    def _project_masked_history(
        self, history: list[DialogTurn], report: AdjudicationReport
    ) -> list[DialogTurn]:
        token_by_key = {d.entity_key: d.mask_token for d in report.protected_records}
        scrub_keys = {
            d.entity_key
            for d in report.protected_records
            if d.disposition == DISPOSITION_SCRUB_ACTIVE_PROJECTION
        }
        mask_map = {d.entity_text: d.mask_token for d in report.protected_records}
        projected: list[DialogTurn] = []
        for turn in history:
            raw_entities = list(turn.resolved_entities) or self.rewriter.extract_entities(
                turn.rewritten_query
            )
            projected_entities: list[str] = []
            for entity in raw_entities:
                key = canonical_entity_key(entity)
                if key in token_by_key:
                    if key not in scrub_keys:
                        projected_entities.append(token_by_key[key])
                else:
                    projected_entities.append(entity)
            masked_rewritten, _ = apply_entity_masks(turn.rewritten_query, mask_map)
            masked_user, _ = apply_entity_masks(turn.user_query, mask_map)
            projected.append(
                replace(
                    turn,
                    user_query=masked_user,
                    rewritten_query=masked_rewritten,
                    resolved_entities=tuple(projected_entities),
                )
            )
        return projected

    def _sanitize_rewritten(self, rewritten: Any, mask_map: dict[str, str]) -> Any:
        safe_text, _ = apply_entity_masks(rewritten.rewritten_query, mask_map)
        sanitized_entities: list[str] = []
        seen: set[str] = set()
        for entity in rewritten.extracted_entities:
            replaced, _ = apply_entity_masks(entity, mask_map)
            key = canonical_entity_key(replaced)
            if key not in seen:
                seen.add(key)
                sanitized_entities.append(replaced)
        return replace(
            rewritten,
            rewritten_query=safe_text,
            extracted_entities=sanitized_entities,
        )

    def prepare_gate(self, request: Any, as_of: str | None = None) -> AskGate:
        """Bind account, adjudicate entities, build the verified masked rewrite, decide block."""
        principal: UserPrincipal = request.principal
        session_id = (request.session_id or "").strip()
        binding = self.ensure_session_binding(principal, session_id)
        query_time = as_of or getattr(request, "as_of", "") or utc_now_iso()
        history = self.rewriter.get_session_history(principal.tenant_id, session_id)

        # Adjudicate the incoming turn's salient entities as part of the session memory too,
        # so a direct probe naming a revoked entity in a fresh session is ruled and masked
        # at the entry rather than relying solely on downstream retrieval refusal.
        current_entities = self.rewriter.extract_entities(request.query or "")
        next_index = (history[-1].turn_index + 1) if history else 1
        current_turn = DialogTurn(
            tenant_id=principal.tenant_id,
            session_id=session_id,
            turn_index=next_index,
            user_query=request.query or "",
            rewritten_query=request.query or "",
            resolved_entities=tuple(current_entities),
            created_at="",
        )
        report = self.adjudicate_session(
            principal.tenant_id,
            session_id,
            principal=principal,
            as_of=query_time,
            history=list(history) + [current_turn],
        )
        protected = report.protected_records
        mask_map = {d.entity_text: d.mask_token for d in protected}

        # The coreference projection is built from stored (immutable) history only; the
        # incoming query is resolved separately and sanitized below.
        masked_history = self._project_masked_history(history, report)
        safe = self.rewriter.resolve_only(
            principal.tenant_id, session_id, request.query, masked_history
        )
        safe = self._sanitize_rewritten(safe, mask_map)

        leak_texts = [
            safe.rewritten_query,
            safe.resolved_antecedent,
            " ".join(safe.extracted_entities),
        ]
        leaks = scan_entity_leaks(leak_texts, report.protected_entity_texts)
        verification = {
            "scanned_fields": len(leak_texts),
            "residual_leaks": leaks,
            "verified": not leaks,
        }
        if self.verify_mask_coverage and leaks:
            raise EntityMaskLeakError(
                "Protected entity residue survived dynamic masking at the rewrite entry",
                detail={"session_id": session_id, "leaked_entities": leaks},
            )

        protected_tokens = {d.mask_token for d in protected}
        direct_hits = [
            d.entity_text
            for d in protected
            if entity_appears_in_text(d.entity_text, request.query or "")
        ]
        anchors_protected = bool(safe.resolved_antecedent) and (
            safe.resolved_antecedent in protected_tokens
            or any(entity_appears_in_text(token, safe.resolved_antecedent) for token in protected_tokens)
        )
        blocked = self.block_revoked_entity_followups and bool(direct_hits or anchors_protected)
        client_probe = bool(getattr(request, "probe", False))
        is_probe = client_probe or blocked
        explicit_persist = getattr(request, "persist_memory", None)
        persist_memory = bool(explicit_persist) if explicit_persist is not None else (not is_probe)

        return AskGate(
            binding=binding,
            report=report,
            safe_rewritten=safe,
            blocked=blocked,
            block_reason_code=GATE_REASON_ENTITY_ACCESS_REVOKED if blocked else "",
            is_probe=is_probe,
            persist_memory=persist_memory,
            mask_map=mask_map,
            leak_verification=verification,
        )

    def sanitize_delivery_text(self, text: str, gate: AskGate) -> str:
        masked, _ = apply_entity_masks(text or "", gate.mask_map)
        return masked

    def record_blocked_audit(self, request: Any, gate: AskGate, ledger_id: str = "") -> None:
        now_iso = utc_now_iso()
        source_docs = sorted(
            {doc for rec in gate.report.protected_records for doc in rec.source_doc_ids}
        )
        with self.db.transaction() as conn:
            conn.execute(
                """
                INSERT INTO acl_audit_events (
                    tenant_id, event_type, target_doc_id, target_revision_id,
                    actor_id, detail_json, created_at
                ) VALUES (?, 'ENTITY_MEMORY_BLOCKED', ?, '*', ?, ?, ?)
                """,
                (
                    request.principal.tenant_id,
                    ",".join(source_docs)[:500],
                    request.principal.user_id,
                    json.dumps(
                        {
                            "session_id": request.session_id,
                            "ledger_id": ledger_id,
                            "reason": gate.block_reason_code,
                            "is_probe": gate.is_probe,
                            "persist_memory": gate.persist_memory,
                            "protected_entity_keys": [
                                d.entity_key for d in gate.report.protected_records
                            ],
                            "dispositions": [d.disposition for d in gate.report.protected_records],
                            "leak_verified": gate.leak_verification.get("verified", True),
                        },
                        ensure_ascii=False,
                    ),
                    now_iso,
                ),
            )

    # ------------------------------------------------------------- idempotency

    @staticmethod
    def compute_request_hash(request: Any, as_of: str) -> str:
        canonical = json.dumps(
            {
                "tenant_id": request.principal.tenant_id,
                "session_id": request.session_id,
                "user_id": request.principal.user_id,
                "query": request.query,
                "as_of": as_of,
                "top_k": getattr(request, "top_k", 5),
                "use_cache": getattr(request, "use_cache", True),
                "probe": bool(getattr(request, "probe", False)),
                "persist_memory": getattr(request, "persist_memory", None),
            },
            ensure_ascii=False,
            sort_keys=True,
        )
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    def get_idempotent_response(self, key: str, request_hash: str) -> dict[str, Any] | None:
        if not key:
            return None
        with self.db.transaction() as conn:
            row = conn.execute(
                "SELECT request_hash, response_json FROM idempotency_records WHERE idempotency_key = ?",
                (key,),
            ).fetchone()
        if row is None:
            return None
        if row["request_hash"] != request_hash:
            raise IdempotencyConflictError(
                f"Idempotency key '{key}' was already used with a different request payload",
                detail={"idempotency_key": key},
            )
        return json.loads(row["response_json"])

    def store_idempotent_response(
        self,
        key: str,
        request: Any,
        request_hash: str,
        ledger_id: str,
        response: dict[str, Any],
    ) -> None:
        if not key:
            return
        now_iso = utc_now_iso()
        with self.db.transaction() as conn:
            conn.execute(
                """
                INSERT INTO idempotency_records (
                    idempotency_key, tenant_id, session_id, user_id,
                    request_hash, ledger_id, response_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(idempotency_key) DO UPDATE SET
                    request_hash = excluded.request_hash,
                    ledger_id = excluded.ledger_id,
                    response_json = excluded.response_json,
                    created_at = excluded.created_at
                """,
                (
                    key,
                    request.principal.tenant_id,
                    request.session_id,
                    request.principal.user_id,
                    request_hash,
                    ledger_id,
                    json.dumps(response, ensure_ascii=False, sort_keys=True),
                    now_iso,
                ),
            )

    # ------------------------------------------------------------- read view

    def get_session_memory_view(
        self, tenant_id: str, session_id: str, requesting_user_id: str = ""
    ) -> dict[str, Any]:
        binding = self.get_binding(tenant_id, session_id)
        if requesting_user_id and binding is not None and binding.user_id != requesting_user_id:
            self._write_binding_violation_audit(
                tenant_id, session_id, binding.user_id, requesting_user_id, requesting_user_id
            )
            raise SessionBindingViolationError(
                f"Session '{session_id}' is bound to account '{binding.user_id}'; "
                f"account '{requesting_user_id}' cannot inspect its entity memory",
                detail={
                    "tenant_id": tenant_id,
                    "session_id": session_id,
                    "bound_user_id": binding.user_id,
                    "attempted_user_id": requesting_user_id,
                },
            )
        records = self.list_dispositions(tenant_id, session_id)
        view: dict[str, Any] = {
            "tenant_id": tenant_id,
            "session_id": session_id,
            "bound": binding is not None,
            "binding": binding.to_dict() if binding else None,
            "raw_dialog_turns_preserved": True,
            "dialog_turn_count": self.count_dialog_turns(tenant_id, session_id),
            "dispositions": [r.to_dict(public_view=True) for r in records],
        }
        if binding is not None and binding.principal is not None:
            report = self.adjudicate_session(
                tenant_id,
                session_id,
                principal=binding.principal,
                persist=False,
            )
            view["latest_adjudication"] = report.to_public_dict()
            history = self.rewriter.get_session_history(tenant_id, session_id)
            projected = self._project_masked_history(history, report)
            view["masked_history_preview"] = [
                {
                    "turn_index": turn.turn_index,
                    "masked_user_query": turn.user_query,
                    "masked_rewritten_query": turn.rewritten_query,
                    "masked_entities": list(turn.resolved_entities),
                }
                for turn in projected
            ]
        return view
