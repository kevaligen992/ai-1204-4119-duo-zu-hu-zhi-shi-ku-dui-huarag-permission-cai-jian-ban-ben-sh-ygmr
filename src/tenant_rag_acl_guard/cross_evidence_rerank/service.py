"""Service facade for cross-evidence reranking and calibrated refusal checks."""

from __future__ import annotations

from typing import Any

from tenant_rag_acl_guard.core.rag_acl_db import InvalidPayloadError
from tenant_rag_acl_guard.hybrid_bm25_vec_search.contracts import CandidateEvidence

from .calibrated_reranker import compute_expected_calibration_error, rerank_and_gate
from .contracts import RerankDecision, RerankPolicy


class CrossEvidenceRerankService:
    """Applies cross-evidence grounding verification and temperature-calibrated refusal gating."""

    def __init__(self, policy: RerankPolicy | None = None) -> None:
        self.policy = policy or RerankPolicy()
        self.policy.validate()

    @classmethod
    def from_config(cls, config: dict[str, Any] | None) -> "CrossEvidenceRerankService":
        cfg = config or {}
        policy = RerankPolicy(
            temperature=float(cfg.get("temperature", 0.85)),
            logit_bias=float(cfg.get("logit_bias", 0.42)),
            min_calibrated_confidence=float(cfg.get("min_calibrated_confidence", 0.52)),
            min_grounding_coverage=float(cfg.get("min_grounding_coverage", 0.28)),
            max_citations=int(cfg.get("max_citations", 3)),
        )
        return cls(policy=policy)

    def rerank(
        self,
        query_text: str,
        candidates: list[CandidateEvidence],
        override_policy: RerankPolicy | None = None,
    ) -> RerankDecision:
        if not query_text or not query_text.strip():
            raise InvalidPayloadError("query_text cannot be empty for reranking")
        active_policy = override_policy or self.policy
        return rerank_and_gate(query_text=query_text, candidates=candidates, policy=active_policy)

    def evaluate_calibration(
        self,
        confidences: list[float],
        correctness: list[int],
        num_bins: int = 5,
    ) -> dict[str, Any]:
        if len(confidences) != len(correctness):
            raise InvalidPayloadError("confidences and correctness lists must have equal length")
        ece = compute_expected_calibration_error(confidences, correctness, num_bins=num_bins)
        avg_conf = round(sum(confidences) / len(confidences), 6) if confidences else 0.0
        avg_acc = round(sum(correctness) / len(correctness), 6) if correctness else 0.0
        return {
            "sample_count": len(confidences),
            "num_bins": num_bins,
            "ece": ece,
            "avg_confidence": avg_conf,
            "avg_accuracy": avg_acc,
            "temperature": self.policy.temperature,
        }
