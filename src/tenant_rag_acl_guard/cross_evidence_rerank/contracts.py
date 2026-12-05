"""Public contracts for cross-evidence reranking and calibrated refusal decisions."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from tenant_rag_acl_guard.hybrid_bm25_vec_search.contracts import CandidateEvidence


@dataclass(frozen=True)
class RerankPolicy:
    temperature: float = 0.85
    logit_bias: float = 0.42
    min_calibrated_confidence: float = 0.52
    min_grounding_coverage: float = 0.28
    max_citations: int = 3

    def validate(self) -> None:
        if self.temperature <= 0.0:
            raise ValueError("temperature must be > 0")
        if not (0.0 <= self.min_calibrated_confidence <= 1.0):
            raise ValueError("min_calibrated_confidence must be in [0, 1]")
        if not (0.0 <= self.min_grounding_coverage <= 1.0):
            raise ValueError("min_grounding_coverage must be in [0, 1]")
        if self.max_citations < 1:
            raise ValueError("max_citations must be >= 1")


@dataclass(frozen=True)
class EvidenceAssessment:
    candidate: CandidateEvidence
    grounding_coverage: float
    heading_alignment: float
    proximity_bonus: float
    raw_logit: float
    calibrated_confidence: float
    supported_tokens: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "chunk_id": self.candidate.chunk_id,
            "doc_id": self.candidate.doc_id,
            "revision_id": self.candidate.revision_id,
            "section_path": self.candidate.section_path,
            "clause_number": self.candidate.clause_number,
            "char_start": self.candidate.char_start,
            "char_end": self.candidate.char_end,
            "grounding_coverage": self.grounding_coverage,
            "heading_alignment": self.heading_alignment,
            "proximity_bonus": self.proximity_bonus,
            "raw_logit": self.raw_logit,
            "calibrated_confidence": self.calibrated_confidence,
            "supported_tokens": list(self.supported_tokens),
        }


@dataclass(frozen=True)
class RerankDecision:
    query_text: str
    refused: bool
    refusal_reason: str
    top_confidence: float
    top_grounding_coverage: float
    selected_evidence: list[EvidenceAssessment] = field(default_factory=list)
    rejected_evidence_count: int = 0
    calibration_temperature: float = 0.85

    def to_dict(self) -> dict[str, Any]:
        return {
            "query_text": self.query_text,
            "refused": self.refused,
            "refusal_reason": self.refusal_reason,
            "top_confidence": self.top_confidence,
            "top_grounding_coverage": self.top_grounding_coverage,
            "selected_evidence": [item.to_dict() for item in self.selected_evidence],
            "rejected_evidence_count": self.rejected_evidence_count,
            "calibration_temperature": self.calibration_temperature,
        }
