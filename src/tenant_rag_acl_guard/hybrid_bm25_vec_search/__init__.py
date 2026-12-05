"""Pre-filtered hybrid BM25 + dense cosine search with calibrated RRF fusion."""

from .contracts import (
    CandidateEvidence,
    HybridSearchRequest,
    HybridSearchResult,
    ScoreCalibrationStats,
)
from .service import HybridBm25VecSearchService

__all__ = [
    "CandidateEvidence",
    "HybridBm25VecSearchService",
    "HybridSearchRequest",
    "HybridSearchResult",
    "ScoreCalibrationStats",
]
