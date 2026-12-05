"""Service facade for ACL-prefiltered, revision-evicted hybrid BM25 + vector search."""

from __future__ import annotations

import hashlib
import json
from typing import Any

from tenant_rag_acl_guard.core.rag_acl_db import InvalidPayloadError, RagAclDatabase, utc_now_iso
from tenant_rag_acl_guard.doc_version_evictor.service import DocVersionEvictorService
from tenant_rag_acl_guard.tenant_acl_prefilter.service import TenantAclPrefilterService

from .contracts import (
    CandidateEvidence,
    HybridSearchRequest,
    HybridSearchResult,
    ScoreCalibrationStats,
)
from .hybrid_fusion_ranker import IndexedChunkRow, rank_hybrid_candidates


class HybridBm25VecSearchService:
    """Executes calibrated hybrid search strictly AFTER ACL pre-filtering and version eviction."""

    def __init__(
        self,
        db: RagAclDatabase,
        acl_service: TenantAclPrefilterService,
        evictor_service: DocVersionEvictorService,
        config: dict[str, Any] | None = None,
    ) -> None:
        self.db = db
        self.acl_service = acl_service
        self.evictor_service = evictor_service
        cfg = config or {}
        self.bm25_k1 = float(cfg.get("bm25_k1", 1.5))
        self.bm25_b = float(cfg.get("bm25_b", 0.75))
        self.vector_dim = int(cfg.get("vector_dim", 64))
        self.rrf_k = int(cfg.get("rrf_k", 30))
        self.bm25_weight = float(cfg.get("bm25_weight", 0.55))
        self.vector_weight = float(cfg.get("vector_weight", 0.45))

    @staticmethod
    def _build_cache_key(
        tenant_id: str,
        principal_fp: str,
        query_hash: str,
        corpus_state_hash: str,
        top_k: int,
    ) -> str:
        raw = f"{tenant_id}|{principal_fp}|{query_hash}|{corpus_state_hash}|k={top_k}"
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:40]

    def search(self, request: HybridSearchRequest) -> HybridSearchResult:
        if not request.query_text or not request.query_text.strip():
            raise InvalidPayloadError("query_text cannot be empty")
        tenant_id = request.principal.tenant_id
        if not tenant_id.strip():
            raise InvalidPayloadError("principal.tenant_id is required")

        # Stage 1: Evict revoked/superseded/expired revisions before retrieval.
        snapshot = self.evictor_service.get_active_snapshot(tenant_id, as_of=request.as_of)
        principal_fp = request.principal.fingerprint()
        query_hash = hashlib.sha256(request.query_text.strip().lower().encode("utf-8")).hexdigest()[:24]
        cache_key = self._build_cache_key(
            tenant_id=tenant_id,
            principal_fp=principal_fp,
            query_hash=query_hash,
            corpus_state_hash=snapshot.corpus_state_hash,
            top_k=request.top_k,
        )

        # Stage 2: Check retrieval cache keyed by composite ACL+revision corpus_state_hash (TRAP-54).
        if request.use_cache:
            cached = self._load_cache(cache_key, snapshot.corpus_state_hash)
            if cached is not None:
                return HybridSearchResult(
                    tenant_id=tenant_id,
                    query_text=request.query_text,
                    as_of=snapshot.as_of,
                    acl_epoch_hash=snapshot.acl_epoch_hash,
                    corpus_state_hash=snapshot.corpus_state_hash,
                    cache_hit=True,
                    authorized_doc_ids=list(cached["authorized_doc_ids"]),
                    blocked_doc_reasons=dict(cached["blocked_doc_reasons"]),
                    evicted_revisions=list(snapshot.evicted_revisions),
                    calibration=ScoreCalibrationStats(**cached["calibration"]),
                    candidates=[CandidateEvidence.from_dict(item) for item in cached["candidates"]],
                )

        # Stage 3: Build row-level & chunk-level ACL prefilter mask BEFORE scoring.
        chunk_ids_by_doc: dict[str, list[str]] = {}
        active_meta = {(r.doc_id, r.revision_id): r for r in snapshot.active_revisions}
        if active_meta:
            with self.db.transaction() as conn:
                for doc_id, revision_id in sorted(active_meta):
                    rows = conn.execute(
                        """
                        SELECT chunk_id FROM doc_chunks
                        WHERE tenant_id = ? AND doc_id = ? AND revision_id = ?
                        """,
                        (tenant_id, doc_id, revision_id),
                    ).fetchall()
                    chunk_ids_by_doc[doc_id] = [str(r["chunk_id"]) for r in rows]

        candidate_docs = [(r.tenant_id, r.doc_id, r.classification) for r in snapshot.active_revisions]
        mask = self.acl_service.build_prefilter_mask(
            principal=request.principal,
            candidate_docs=candidate_docs,
            chunk_ids_by_doc=chunk_ids_by_doc,
        )

        # Stage 4: Load ONLY authorized active chunks into BM25 + vector ranking pool.
        authorized_pool: list[IndexedChunkRow] = []
        if mask.allowed_doc_ids and active_meta:
            with self.db.transaction() as conn:
                for (doc_id, revision_id), rev in sorted(active_meta.items()):
                    if doc_id not in mask.allowed_doc_ids:
                        continue
                    rows = conn.execute(
                        """
                        SELECT chunk_id, tenant_id, doc_id, revision_id, section_path,
                               clause_number, char_start, char_end, raw_excerpt,
                               normalized_text, excerpt_sha256
                        FROM doc_chunks
                        WHERE tenant_id = ? AND doc_id = ? AND revision_id = ?
                        ORDER BY char_start ASC
                        """,
                        (tenant_id, doc_id, revision_id),
                    ).fetchall()
                    for row in rows:
                        cid = str(row["chunk_id"])
                        if not mask.is_chunk_authorized(doc_id, cid):
                            continue
                        authorized_pool.append(
                            IndexedChunkRow(
                                chunk_id=cid,
                                tenant_id=str(row["tenant_id"]),
                                doc_id=doc_id,
                                revision_id=revision_id,
                                title=rev.title,
                                classification=rev.classification,
                                section_path=str(row["section_path"]),
                                clause_number=str(row["clause_number"]),
                                char_start=int(row["char_start"]),
                                char_end=int(row["char_end"]),
                                raw_excerpt=str(row["raw_excerpt"]),
                                normalized_text=str(row["normalized_text"]),
                                excerpt_sha256=str(row["excerpt_sha256"]),
                            )
                        )

        candidates, calibration = rank_hybrid_candidates(
            query_text=request.query_text,
            pool=authorized_pool,
            top_k=request.top_k,
            bm25_k1=self.bm25_k1,
            bm25_b=self.bm25_b,
            vector_dim=self.vector_dim,
            rrf_k=self.rrf_k,
            bm25_weight=self.bm25_weight,
            vector_weight=self.vector_weight,
        )

        if request.use_cache:
            self._store_cache(
                cache_key=cache_key,
                tenant_id=tenant_id,
                principal_hash=principal_fp,
                query_hash=query_hash,
                corpus_state_hash=snapshot.corpus_state_hash,
                payload={
                    "authorized_doc_ids": sorted(mask.allowed_doc_ids),
                    "blocked_doc_reasons": mask.blocked_doc_reasons,
                    "calibration": calibration.to_dict(),
                    "candidates": [c.to_dict() for c in candidates],
                },
            )

        return HybridSearchResult(
            tenant_id=tenant_id,
            query_text=request.query_text,
            as_of=snapshot.as_of,
            acl_epoch_hash=snapshot.acl_epoch_hash,
            corpus_state_hash=snapshot.corpus_state_hash,
            cache_hit=False,
            authorized_doc_ids=sorted(mask.allowed_doc_ids),
            blocked_doc_reasons=mask.blocked_doc_reasons,
            evicted_revisions=list(snapshot.evicted_revisions),
            calibration=calibration,
            candidates=candidates,
        )

    def _load_cache(self, cache_key: str, expected_corpus_hash: str) -> dict[str, Any] | None:
        with self.db.transaction() as conn:
            row = conn.execute(
                """
                SELECT payload_json FROM retrieval_cache
                WHERE cache_key = ? AND corpus_state_hash = ?
                """,
                (cache_key, expected_corpus_hash),
            ).fetchone()
        if row is None:
            return None
        return json.loads(row["payload_json"])

    def _store_cache(
        self,
        cache_key: str,
        tenant_id: str,
        principal_hash: str,
        query_hash: str,
        corpus_state_hash: str,
        payload: dict[str, Any],
    ) -> None:
        with self.db.transaction() as conn:
            conn.execute(
                """
                INSERT INTO retrieval_cache (
                    cache_key, tenant_id, principal_hash, query_hash,
                    corpus_state_hash, payload_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(cache_key) DO UPDATE SET
                    corpus_state_hash = excluded.corpus_state_hash,
                    payload_json = excluded.payload_json,
                    created_at = excluded.created_at
                """,
                (
                    cache_key,
                    tenant_id,
                    principal_hash,
                    query_hash,
                    corpus_state_hash,
                    json.dumps(payload, ensure_ascii=False),
                    utc_now_iso(),
                ),
            )
