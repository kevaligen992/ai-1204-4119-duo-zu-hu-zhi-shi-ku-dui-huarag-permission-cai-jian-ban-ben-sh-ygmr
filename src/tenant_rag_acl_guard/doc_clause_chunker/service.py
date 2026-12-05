"""Service facade for structured clause chunking and SQLite persistence."""

from __future__ import annotations

import sqlite3
from typing import Any

from tenant_rag_acl_guard.core.rag_acl_db import InvalidPayloadError, RagAclDatabase

from .contracts import ChunkingPolicy, ChunkingReport, ClauseChunk, DocumentPayload
from .unicode_clause_splitter import split_document_clauses, verify_chunk_offsets


class DocClauseChunkerService:
    """Splits enterprise documents into offset-verified clause chunks and persists them."""

    def __init__(self, db: RagAclDatabase, policy: ChunkingPolicy | None = None) -> None:
        self.db = db
        self.policy = policy or ChunkingPolicy()
        self.policy.validate()

    def chunk_document(self, payload: DocumentPayload) -> ChunkingReport:
        if not payload.tenant_id.strip() or not payload.doc_id.strip() or not payload.revision_id.strip():
            raise InvalidPayloadError("tenant_id, doc_id, and revision_id must be non-empty")
        if not payload.raw_text or not payload.raw_text.strip():
            raise InvalidPayloadError("Document raw_text cannot be empty")
        chunks = split_document_clauses(payload, self.policy)
        if not chunks:
            raise InvalidPayloadError("Document produced zero indexable clause chunks")
        verified = verify_chunk_offsets(payload.raw_text, chunks)
        if not verified:
            raise InvalidPayloadError("Unicode character offset invariant failed during chunking")
        return ChunkingReport(
            tenant_id=payload.tenant_id,
            doc_id=payload.doc_id,
            revision_id=payload.revision_id,
            source_char_len=len(payload.raw_text),
            chunk_count=len(chunks),
            offset_verified=verified,
            chunks=chunks,
        )

    def store_chunks_in_tx(self, conn: sqlite3.Connection, chunks: list[ClauseChunk]) -> int:
        if not chunks:
            return 0
        first = chunks[0]
        conn.execute(
            "DELETE FROM doc_chunks WHERE tenant_id = ? AND doc_id = ? AND revision_id = ?",
            (first.tenant_id, first.doc_id, first.revision_id),
        )
        conn.executemany(
            """
            INSERT INTO doc_chunks (
                chunk_id, tenant_id, doc_id, revision_id, section_path,
                clause_number, char_start, char_end, raw_excerpt,
                normalized_text, token_count, excerpt_sha256
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                (
                    c.chunk_id,
                    c.tenant_id,
                    c.doc_id,
                    c.revision_id,
                    c.section_path,
                    c.clause_number,
                    c.char_start,
                    c.char_end,
                    c.raw_excerpt,
                    c.normalized_text,
                    c.token_count,
                    c.excerpt_sha256,
                )
                for c in chunks
            ],
        )
        return len(chunks)

    def list_chunks(self, tenant_id: str, doc_id: str, revision_id: str) -> list[ClauseChunk]:
        with self.db.transaction() as conn:
            rows = conn.execute(
                """
                SELECT chunk_id, tenant_id, doc_id, revision_id, section_path,
                       clause_number, char_start, char_end, raw_excerpt,
                       normalized_text, token_count, excerpt_sha256
                FROM doc_chunks
                WHERE tenant_id = ? AND doc_id = ? AND revision_id = ?
                ORDER BY char_start ASC
                """,
                (tenant_id, doc_id, revision_id),
            ).fetchall()
        return [
            ClauseChunk(
                chunk_id=row["chunk_id"],
                tenant_id=row["tenant_id"],
                doc_id=row["doc_id"],
                revision_id=row["revision_id"],
                section_path=row["section_path"],
                clause_number=row["clause_number"],
                char_start=int(row["char_start"]),
                char_end=int(row["char_end"]),
                raw_excerpt=row["raw_excerpt"],
                normalized_text=row["normalized_text"],
                token_count=int(row["token_count"]),
                excerpt_sha256=row["excerpt_sha256"],
            )
            for row in rows
        ]

    def verify_stored_offsets(self, tenant_id: str, doc_id: str, revision_id: str) -> dict[str, Any]:
        with self.db.transaction() as conn:
            rev = conn.execute(
                """
                SELECT raw_text FROM doc_revisions
                WHERE tenant_id = ? AND doc_id = ? AND revision_id = ?
                """,
                (tenant_id, doc_id, revision_id),
            ).fetchone()
        if rev is None:
            raise InvalidPayloadError(f"Revision not found: {tenant_id}/{doc_id}/{revision_id}")
        chunks = self.list_chunks(tenant_id, doc_id, revision_id)
        ok = verify_chunk_offsets(rev["raw_text"], chunks)
        return {
            "tenant_id": tenant_id,
            "doc_id": doc_id,
            "revision_id": revision_id,
            "chunk_count": len(chunks),
            "offset_verified": ok,
        }
