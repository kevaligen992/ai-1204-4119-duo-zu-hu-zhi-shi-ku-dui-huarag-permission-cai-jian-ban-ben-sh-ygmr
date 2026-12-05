"""Public data contracts for structured document clause chunking."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class ChunkingPolicy:
    max_clause_chars: int = 260
    overlap_chars: int = 36
    min_clause_chars: int = 16

    def validate(self) -> None:
        if self.max_clause_chars < 32:
            raise ValueError("max_clause_chars must be >= 32")
        if self.overlap_chars < 0 or self.overlap_chars >= self.max_clause_chars:
            raise ValueError("overlap_chars must satisfy 0 <= overlap_chars < max_clause_chars")
        if self.min_clause_chars < 1:
            raise ValueError("min_clause_chars must be >= 1")


@dataclass(frozen=True)
class DocumentPayload:
    tenant_id: str
    doc_id: str
    revision_id: str
    title: str
    raw_text: str


@dataclass(frozen=True)
class ClauseChunk:
    chunk_id: str
    tenant_id: str
    doc_id: str
    revision_id: str
    section_path: str
    clause_number: str
    char_start: int
    char_end: int
    raw_excerpt: str
    normalized_text: str
    token_count: int
    excerpt_sha256: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "chunk_id": self.chunk_id,
            "tenant_id": self.tenant_id,
            "doc_id": self.doc_id,
            "revision_id": self.revision_id,
            "section_path": self.section_path,
            "clause_number": self.clause_number,
            "char_start": self.char_start,
            "char_end": self.char_end,
            "raw_excerpt": self.raw_excerpt,
            "normalized_text": self.normalized_text,
            "token_count": self.token_count,
            "excerpt_sha256": self.excerpt_sha256,
        }


@dataclass(frozen=True)
class ChunkingReport:
    tenant_id: str
    doc_id: str
    revision_id: str
    source_char_len: int
    chunk_count: int
    offset_verified: bool
    chunks: list[ClauseChunk] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "tenant_id": self.tenant_id,
            "doc_id": self.doc_id,
            "revision_id": self.revision_id,
            "source_char_len": self.source_char_len,
            "chunk_count": self.chunk_count,
            "offset_verified": self.offset_verified,
            "chunks": [c.to_dict() for c in self.chunks],
        }
