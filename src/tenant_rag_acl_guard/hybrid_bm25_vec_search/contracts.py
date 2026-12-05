"""Public contracts for pre-filtered hybrid BM25 + vector search and score calibration."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from tenant_rag_acl_guard.tenant_acl_prefilter.contracts import UserPrincipal


@dataclass(frozen=True)
class HybridSearchRequest:
    principal: UserPrincipal
    query_text: str
    as_of: str
    top_k: int = 5
    use_cache: bool = True


@dataclass(frozen=True)
class CandidateEvidence:
    chunk_id: str
    tenant_id: str
    doc_id: str
    revision_id: str
    title: str
    classification: str
    section_path: str
    clause_number: str
    char_start: int
    char_end: int
    raw_excerpt: str
    normalized_text: str
    excerpt_sha256: str
    bm25_raw: float
    cosine_raw: float
    bm25_calibrated: float
    cosine_calibrated: float
    rrf_score: float
    fused_score: float
    bm25_rank: int
    vector_rank: int
    matched_terms: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "chunk_id": self.chunk_id,
            "tenant_id": self.tenant_id,
            "doc_id": self.doc_id,
            "revision_id": self.revision_id,
            "title": self.title,
            "classification": self.classification,
            "section_path": self.section_path,
            "clause_number": self.clause_number,
            "char_start": self.char_start,
            "char_end": self.char_end,
            "raw_excerpt": self.raw_excerpt,
            "normalized_text": self.normalized_text,
            "excerpt_sha256": self.excerpt_sha256,
            "bm25_raw": self.bm25_raw,
            "cosine_raw": self.cosine_raw,
            "bm25_calibrated": self.bm25_calibrated,
            "cosine_calibrated": self.cosine_calibrated,
            "rrf_score": self.rrf_score,
            "fused_score": self.fused_score,
            "bm25_rank": self.bm25_rank,
            "vector_rank": self.vector_rank,
            "matched_terms": list(self.matched_terms),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "CandidateEvidence":
        return cls(
            chunk_id=str(data["chunk_id"]),
            tenant_id=str(data["tenant_id"]),
            doc_id=str(data["doc_id"]),
            revision_id=str(data["revision_id"]),
            title=str(data["title"]),
            classification=str(data["classification"]),
            section_path=str(data["section_path"]),
            clause_number=str(data["clause_number"]),
            char_start=int(data["char_start"]),
            char_end=int(data["char_end"]),
            raw_excerpt=str(data["raw_excerpt"]),
            normalized_text=str(data["normalized_text"]),
            excerpt_sha256=str(data["excerpt_sha256"]),
            bm25_raw=float(data["bm25_raw"]),
            cosine_raw=float(data["cosine_raw"]),
            bm25_calibrated=float(data["bm25_calibrated"]),
            cosine_calibrated=float(data["cosine_calibrated"]),
            rrf_score=float(data["rrf_score"]),
            fused_score=float(data["fused_score"]),
            bm25_rank=int(data["bm25_rank"]),
            vector_rank=int(data["vector_rank"]),
            matched_terms=list(data.get("matched_terms", [])),
        )


@dataclass(frozen=True)
class ScoreCalibrationStats:
    authorized_chunk_pool: int
    bm25_mean: float
    bm25_std: float
    cosine_mean: float
    cosine_std: float
    scale_ratio: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "authorized_chunk_pool": self.authorized_chunk_pool,
            "bm25_mean": self.bm25_mean,
            "bm25_std": self.bm25_std,
            "cosine_mean": self.cosine_mean,
            "cosine_std": self.cosine_std,
            "scale_ratio": self.scale_ratio,
        }


@dataclass(frozen=True)
class HybridSearchResult:
    tenant_id: str
    query_text: str
    as_of: str
    acl_epoch_hash: str
    corpus_state_hash: str
    cache_hit: bool
    authorized_doc_ids: list[str]
    blocked_doc_reasons: dict[str, str]
    evicted_revisions: list[str]
    calibration: ScoreCalibrationStats
    candidates: list[CandidateEvidence] = field(default_factory=list)
