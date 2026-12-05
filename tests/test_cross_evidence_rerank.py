"""Unit tests for M6 cross_evidence_rerank (including TRAP-44 calibrated OOD refusal gate)."""

from __future__ import annotations

import unittest

from tenant_rag_acl_guard.core.rag_acl_db import InvalidPayloadError
from tenant_rag_acl_guard.cross_evidence_rerank.contracts import RerankPolicy
from tenant_rag_acl_guard.cross_evidence_rerank.service import CrossEvidenceRerankService
from tenant_rag_acl_guard.hybrid_bm25_vec_search.contracts import CandidateEvidence


def _make_candidate(
    chunk_id: str,
    title: str,
    text: str,
    bm25_raw: float,
    cosine_raw: float,
    fused_score: float,
) -> CandidateEvidence:
    return CandidateEvidence(
        chunk_id=chunk_id,
        tenant_id="tenant_fin",
        doc_id="FIN-TRV-001",
        revision_id="rev-2026",
        title=title,
        classification="internal",
        section_path=f"{title} > 住宿限额",
        clause_number="第1条",
        char_start=0,
        char_end=len(text),
        raw_excerpt=text,
        normalized_text=text,
        excerpt_sha256="0" * 24,
        bm25_raw=bm25_raw,
        cosine_raw=cosine_raw,
        bm25_calibrated=0.8 if bm25_raw > 0 else 0.0,
        cosine_calibrated=max(0.0, cosine_raw),
        rrf_score=0.9 if fused_score > 0.5 else 0.2,
        fused_score=fused_score,
        bm25_rank=1,
        vector_rank=1,
        matched_terms=[],
    )


class TestCrossEvidenceRerank(unittest.TestCase):
    def setUp(self) -> None:
        self.service = CrossEvidenceRerankService(
            RerankPolicy(
                temperature=0.85,
                logit_bias=0.42,
                min_calibrated_confidence=0.52,
                min_grounding_coverage=0.28,
                max_citations=3,
            )
        )

    def test_ood_ungrounded_query_refused_by_calibrated_gate_trap44(self) -> None:
        """TRAP-44: OOD question with weak grounding against irrelevant authorized chunks must be refused."""
        unrelated = _make_candidate(
            "c1",
            "差旅报销规范",
            "第1条 一线城市差旅住宿报销上限为每晚850元，需附电子专票。",
            bm25_raw=0.0,
            cosine_raw=0.08,
            fused_score=0.12,
        )
        decision = self.service.rerank("火星殖民基地液氧推进剂每吨采购价是多少？", [unrelated])
        self.assertTrue(decision.refused)
        self.assertEqual(decision.refusal_reason, "ENTITY_GROUNDING_MISS")
        self.assertEqual(decision.selected_evidence, [])

    def test_grounded_relevant_evidence_passes_and_reranks_top_match_first(self) -> None:
        weak = _make_candidate(
            "c-weak",
            "远程办公规范",
            "第1条 员工远程接入内网必须启用硬件密钥MFA。",
            bm25_raw=0.4,
            cosine_raw=0.22,
            fused_score=0.45,
        )
        strong = _make_candidate(
            "c-strong",
            "差旅报销规范",
            "第2条 海外出差住宿补贴上限调整为每晚240美元，由部门总监与财务复核双签审批。",
            bm25_raw=5.2,
            cosine_raw=0.76,
            fused_score=0.86,
        )
        decision = self.service.rerank("海外出差住宿补贴上限美元与审批要求", [weak, strong])
        self.assertFalse(decision.refused)
        self.assertEqual(decision.selected_evidence[0].candidate.chunk_id, "c-strong")
        self.assertGreaterEqual(decision.top_confidence, 0.70)

    def test_empty_candidate_list_returns_no_authorized_evidence_refusal(self) -> None:
        decision = self.service.rerank("Project-Orion收购报价是多少？", [])
        self.assertTrue(decision.refused)
        self.assertEqual(decision.refusal_reason, "NO_AUTHORIZED_EVIDENCE")
        self.assertEqual(decision.top_confidence, 0.0)

    def test_expected_calibration_error_and_temperature_validation(self) -> None:
        report = self.service.evaluate_calibration(
            confidences=[0.9, 0.85, 0.2, 0.15],
            correctness=[1, 1, 0, 0],
            num_bins=4,
        )
        self.assertEqual(report["sample_count"], 4)
        self.assertLess(report["ece"], 0.2)
        with self.assertRaises(ValueError):
            RerankPolicy(temperature=0.0).validate()

    def test_empty_query_rejected_and_low_confidence_threshold_refuses(self) -> None:
        with self.assertRaises(InvalidPayloadError):
            self.service.rerank("   ", [])
        borderline = _make_candidate(
            "c-border",
            "差旅报销规范",
            "第1条 报销单需附电子专票。",
            bm25_raw=0.2,
            cosine_raw=0.1,
            fused_score=0.2,
        )
        strict_policy = RerankPolicy(min_calibrated_confidence=0.95, min_grounding_coverage=0.10)
        decision = self.service.rerank("报销单电子专票", [borderline], override_policy=strict_policy)
        self.assertTrue(decision.refused)
        self.assertEqual(decision.refusal_reason, "LOW_CALIBRATED_CONFIDENCE")


if __name__ == "__main__":
    unittest.main()
