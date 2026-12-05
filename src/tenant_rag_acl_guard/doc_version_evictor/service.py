"""Service facade for SQLite WAL document revision lifecycle and cache eviction."""

from __future__ import annotations

import json
import sqlite3
from typing import Any

from tenant_rag_acl_guard.core.rag_acl_db import (
    InvalidPayloadError,
    OptimisticLockConflictError,
    RagAclDatabase,
    RevisionWindowOverlapError,
    utc_now_iso,
)
from tenant_rag_acl_guard.doc_clause_chunker.contracts import DocumentPayload
from tenant_rag_acl_guard.doc_clause_chunker.service import DocClauseChunkerService
from tenant_rag_acl_guard.tenant_acl_prefilter.service import TenantAclPrefilterService

from .contracts import (
    ActiveRevisionSnapshot,
    DocumentRevisionRecord,
    RevisionIngestRequest,
    RevisionRevokeRequest,
)
from .revision_registry import (
    compute_content_sha256,
    compute_corpus_state_hash,
    find_overlapping_revisions,
    parse_effective_window,
    partition_active_and_evicted,
    validate_lock_version,
)


class DocVersionEvictorService:
    """Manages versioned document ingestion, revocation, expiry eviction, and cache invalidation."""

    def __init__(
        self,
        db: RagAclDatabase,
        chunker_service: DocClauseChunkerService,
        acl_service: TenantAclPrefilterService,
    ) -> None:
        self.db = db
        self.chunker_service = chunker_service
        self.acl_service = acl_service

    @staticmethod
    def _row_to_record(row: sqlite3.Row) -> DocumentRevisionRecord:
        return DocumentRevisionRecord(
            tenant_id=row["tenant_id"],
            doc_id=row["doc_id"],
            revision_id=row["revision_id"],
            title=row["title"],
            classification=row["classification"],
            status=row["status"],
            effective_from=row["effective_from"],
            effective_until=row["effective_until"],
            lock_version=int(row["lock_version"]),
            content_sha256=row["content_sha256"],
            revoked_reason=row["revoked_reason"],
            created_at=row["created_at"],
            updated_at=row["updated_at"],
        )

    def _list_doc_revisions_in_tx(
        self,
        conn: sqlite3.Connection,
        tenant_id: str,
        doc_id: str,
    ) -> list[DocumentRevisionRecord]:
        rows = conn.execute(
            """
            SELECT tenant_id, doc_id, revision_id, title, classification, status,
                   effective_from, effective_until, lock_version, content_sha256,
                   revoked_reason, created_at, updated_at
            FROM doc_revisions
            WHERE tenant_id = ? AND doc_id = ?
            ORDER BY effective_from ASC, revision_id ASC
            """,
            (tenant_id, doc_id),
        ).fetchall()
        return [self._row_to_record(r) for r in rows]

    def ingest_revision(self, request: RevisionIngestRequest) -> dict[str, Any]:
        if not request.tenant_id.strip() or not request.doc_id.strip() or not request.revision_id.strip():
            raise InvalidPayloadError("tenant_id, doc_id, and revision_id are required")
        parse_effective_window(request.effective_from, request.effective_until)

        chunk_report = self.chunker_service.chunk_document(
            DocumentPayload(
                tenant_id=request.tenant_id,
                doc_id=request.doc_id,
                revision_id=request.revision_id,
                title=request.title or request.doc_id,
                raw_text=request.raw_text,
            )
        )
        content_hash = compute_content_sha256(request.raw_text)
        now_iso = utc_now_iso()
        superseded_ids: list[str] = []

        with self.db.transaction() as conn:
            existing = self._list_doc_revisions_in_tx(conn, request.tenant_id, request.doc_id)
            overlaps = find_overlapping_revisions(
                existing_revisions=existing,
                new_revision_id=request.revision_id,
                new_from=request.effective_from,
                new_until=request.effective_until,
            )
            if overlaps and not request.supersede_active:
                conflict_ids = [item.revision_id for item in overlaps]
                raise RevisionWindowOverlapError(
                    f"Revision {request.doc_id}@{request.revision_id} overlaps active revisions: {conflict_ids}",
                    detail={"doc_id": request.doc_id, "conflicting_revisions": conflict_ids},
                )

            for prior in overlaps:
                conn.execute(
                    """
                    UPDATE doc_revisions
                    SET status = 'SUPERSEDED',
                        effective_until = ?,
                        lock_version = lock_version + 1,
                        revoked_reason = ?,
                        updated_at = ?
                    WHERE tenant_id = ? AND doc_id = ? AND revision_id = ? AND lock_version = ?
                    """,
                    (
                        request.effective_from,
                        f"SUPERSEDED_BY:{request.revision_id}",
                        now_iso,
                        prior.tenant_id,
                        prior.doc_id,
                        prior.revision_id,
                        prior.lock_version,
                    ),
                )
                superseded_ids.append(prior.revision_id)

            conn.execute(
                """
                INSERT INTO doc_revisions (
                    tenant_id, doc_id, revision_id, title, classification, status,
                    effective_from, effective_until, lock_version, content_sha256,
                    raw_text, revoked_reason, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, 'ACTIVE', ?, ?, 1, ?, ?, '', ?, ?)
                """,
                (
                    request.tenant_id,
                    request.doc_id,
                    request.revision_id,
                    request.title or request.doc_id,
                    request.classification.strip().lower(),
                    request.effective_from,
                    request.effective_until,
                    content_hash,
                    request.raw_text,
                    now_iso,
                    now_iso,
                ),
            )
            stored_chunks = self.chunker_service.store_chunks_in_tx(conn, chunk_report.chunks)
            # TRAP-54: purge stale tenant retrieval cache entries on corpus mutation.
            purged_cache = conn.execute(
                "DELETE FROM retrieval_cache WHERE tenant_id = ?",
                (request.tenant_id,),
            ).rowcount
            conn.execute(
                """
                INSERT INTO acl_audit_events (
                    tenant_id, event_type, target_doc_id, target_revision_id,
                    actor_id, detail_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    request.tenant_id,
                    "REVISION_INGESTED",
                    request.doc_id,
                    request.revision_id,
                    request.actor_id,
                    json.dumps(
                        {
                            "chunk_count": stored_chunks,
                            "superseded_revisions": superseded_ids,
                            "purged_cache_entries": purged_cache,
                        },
                        ensure_ascii=False,
                    ),
                    now_iso,
                ),
            )

        snapshot = self.get_active_snapshot(request.tenant_id, as_of=request.effective_from)
        return {
            "tenant_id": request.tenant_id,
            "doc_id": request.doc_id,
            "revision_id": request.revision_id,
            "lock_version": 1,
            "chunk_count": stored_chunks,
            "offset_verified": chunk_report.offset_verified,
            "superseded_revisions": superseded_ids,
            "purged_cache_entries": purged_cache,
            "corpus_state_hash": snapshot.corpus_state_hash,
        }

    def revoke_revision(self, request: RevisionRevokeRequest) -> dict[str, Any]:
        """Revoke an active revision with optimistic concurrency locking (TRAP-26) and cache eviction (TRAP-54)."""
        validate_lock_version(request.expected_lock_version)
        now_iso = utc_now_iso()
        with self.db.transaction() as conn:
            current = conn.execute(
                """
                SELECT status, lock_version FROM doc_revisions
                WHERE tenant_id = ? AND doc_id = ? AND revision_id = ?
                """,
                (request.tenant_id, request.doc_id, request.revision_id),
            ).fetchone()
            if current is None:
                raise InvalidPayloadError(
                    f"Revision not found: {request.tenant_id}/{request.doc_id}@{request.revision_id}"
                )
            cur_lock = int(current["lock_version"])
            cur = conn.execute(
                """
                UPDATE doc_revisions
                SET status = 'REVOKED',
                    lock_version = lock_version + 1,
                    revoked_reason = ?,
                    updated_at = ?
                WHERE tenant_id = ? AND doc_id = ? AND revision_id = ? AND lock_version = ?
                """,
                (
                    request.reason,
                    now_iso,
                    request.tenant_id,
                    request.doc_id,
                    request.revision_id,
                    request.expected_lock_version,
                ),
            )
            if cur.rowcount == 0:
                raise OptimisticLockConflictError(
                    f"Stale lock_version={request.expected_lock_version} for {request.doc_id}@{request.revision_id}; "
                    f"current lock_version={cur_lock}",
                    detail={
                        "doc_id": request.doc_id,
                        "revision_id": request.revision_id,
                        "expected_lock_version": request.expected_lock_version,
                        "actual_lock_version": cur_lock,
                    },
                )
            purged_cache = conn.execute(
                "DELETE FROM retrieval_cache WHERE tenant_id = ?",
                (request.tenant_id,),
            ).rowcount
            conn.execute(
                """
                INSERT INTO acl_audit_events (
                    tenant_id, event_type, target_doc_id, target_revision_id,
                    actor_id, detail_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    request.tenant_id,
                    "REVISION_REVOKED",
                    request.doc_id,
                    request.revision_id,
                    request.actor_id,
                    json.dumps(
                        {
                            "reason": request.reason,
                            "new_lock_version": request.expected_lock_version + 1,
                            "purged_cache_entries": purged_cache,
                        },
                        ensure_ascii=False,
                    ),
                    now_iso,
                ),
            )

        snapshot = self.get_active_snapshot(request.tenant_id, as_of=now_iso)
        return {
            "tenant_id": request.tenant_id,
            "doc_id": request.doc_id,
            "revision_id": request.revision_id,
            "status": "REVOKED",
            "new_lock_version": request.expected_lock_version + 1,
            "purged_cache_entries": purged_cache,
            "corpus_state_hash": snapshot.corpus_state_hash,
        }

    def list_revisions(self, tenant_id: str, doc_id: str | None = None) -> list[DocumentRevisionRecord]:
        with self.db.transaction() as conn:
            if doc_id:
                return self._list_doc_revisions_in_tx(conn, tenant_id, doc_id)
            rows = conn.execute(
                """
                SELECT tenant_id, doc_id, revision_id, title, classification, status,
                       effective_from, effective_until, lock_version, content_sha256,
                       revoked_reason, created_at, updated_at
                FROM doc_revisions
                WHERE tenant_id = ?
                ORDER BY doc_id ASC, effective_from ASC, revision_id ASC
                """,
                (tenant_id,),
            ).fetchall()
        return [self._row_to_record(r) for r in rows]

    def get_active_snapshot(self, tenant_id: str, as_of: str | None = None) -> ActiveRevisionSnapshot:
        query_time = as_of or utc_now_iso()
        records = self.list_revisions(tenant_id)
        active, evicted = partition_active_and_evicted(records, query_time)
        acl_epoch_hash = self.acl_service.get_acl_epoch_hash(tenant_id)
        corpus_state_hash = compute_corpus_state_hash(tenant_id, active, acl_epoch_hash)
        return ActiveRevisionSnapshot(
            tenant_id=tenant_id,
            as_of=query_time,
            acl_epoch_hash=acl_epoch_hash,
            corpus_state_hash=corpus_state_hash,
            active_revisions=active,
            evicted_revisions=evicted,
        )
