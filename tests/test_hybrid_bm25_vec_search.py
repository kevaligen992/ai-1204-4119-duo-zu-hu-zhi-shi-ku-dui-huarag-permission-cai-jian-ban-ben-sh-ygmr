"""Unit tests for M5 hybrid_bm25_vec_search (TRAP-50 score calibration + RRF, TRAP-54 cache invalidation)."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from tenant_rag_acl_guard.core.rag_acl_db import InvalidPayloadError, RagAclDatabase
from tenant_rag_acl_guard.doc_clause_chunker.service import DocClauseChunkerService
from tenant_rag_acl_guard.doc_version_evictor.contracts import (
    RevisionIngestRequest,
    RevisionRevokeRequest,
)
from tenant_rag_acl_guard.doc_version_evictor.service import DocVersionEvictorService
from tenant_rag_acl_guard.hybrid_bm25_vec_search.contracts import HybridSearchRequest
from tenant_rag_acl_guard.hybrid_bm25_vec_search.service import HybridBm25VecSearchService
from tenant_rag_acl_guard.tenant_acl_prefilter.contracts import AclPolicyRule, UserPrincipal
from tenant_rag_acl_guard.tenant_acl_prefilter.service import TenantAclPrefilterService


class TestHybridBm25VecSearch(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="test_hybrid_")
        self.db = RagAclDatabase(Path(self._tmp.name) / "hybrid.db")
        self.chunker = DocClauseChunkerService(self.db)
        self.acl = TenantAclPrefilterService(self.db)
        self.evictor = DocVersionEvictorService(self.db, self.chunker, self.acl)
        self.search = HybridBm25VecSearchService(self.db, self.acl, self.evictor)

        self.evictor.ingest_revision(
            RevisionIngestRequest(
                tenant_id="tenant_fin",
                doc_id="FIN-TRV-001",
                revision_id="rev-2026",
                title="差旅报销规范",
                classification="internal",
                effective_from="2026-01-01T00:00:00Z",
                raw_text=(
                    "# 差旅报销规范\n"
                    "第1条 一线城市差旅住宿报销上限为每晚850元，需提供增值税专用发票。\n"
                    "第2条 海外出差住宿补贴上限为每晚240美元，由总监与财务双签审批。"
                ),
            )
        )
        self.evictor.ingest_revision(
            RevisionIngestRequest(
                tenant_id="tenant_fin",
                doc_id="FIN-MNA-900",
                revision_id="rev-2026",
                title="保密并购估值备忘录",
                classification="confidential",
                effective_from="2026-01-01T00:00:00Z",
                raw_text="# Project-Orion\n1.1 Project-Orion 目标收购报价区间为4.2亿元至4.6亿元。",
            )
        )
        self.evictor.ingest_revision(
            RevisionIngestRequest(
                tenant_id="tenant_fin",
                doc_id="FIN-SEC-102",
                revision_id="rev-2026",
                title="远程办公终端安全规范",
                classification="public",
                effective_from="2026-01-01T00:00:00Z",
                raw_text="# 远程办公安全\n第1条 远程办公接入内网必须启用硬件密钥MFA验证。",
            )
        )
        self.acl.upsert_rules(
            [
                AclPolicyRule("r-trv", "tenant_fin", "FIN-TRV-001", "role", "employee", "ALLOW"),
                AclPolicyRule("r-mna", "tenant_fin", "FIN-MNA-900", "role", "mna_committee", "ALLOW"),
            ]
        )
        self.emp = UserPrincipal("tenant_fin", "u_lin", roles=("employee",), department="finance", clearance="internal")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_heterogeneous_bm25_vec_calibration_and_rrf_trap50(self) -> None:
        """TRAP-50: Calibrated BM25 & cosine probabilities stay in [0, 1] and RRF ranks relevant clause #1."""
        res = self.search.search(
            HybridSearchRequest(
                principal=self.emp,
                query_text="海外出差住宿补贴上限美元",
                as_of="2026-06-01T00:00:00Z",
                top_k=5,
            )
        )
        self.assertGreaterEqual(len(res.candidates), 2)
        top = res.candidates[0]
        self.assertEqual(top.doc_id, "FIN-TRV-001")
        self.assertIn("240美元", top.raw_excerpt)
        for cand in res.candidates:
            self.assertGreaterEqual(cand.bm25_calibrated, 0.0)
            self.assertLessEqual(cand.bm25_calibrated, 1.0)
            self.assertGreaterEqual(cand.cosine_calibrated, 0.0)
            self.assertLessEqual(cand.cosine_calibrated, 1.0)
            self.assertGreater(cand.rrf_score, 0.0)

    def test_acl_prefilter_excludes_restricted_doc_before_scoring(self) -> None:
        res = self.search.search(
            HybridSearchRequest(
                principal=self.emp,
                query_text="Project-Orion 收购报价区间 4.2亿元",
                as_of="2026-06-01T00:00:00Z",
                top_k=5,
            )
        )
        doc_ids = {c.doc_id for c in res.candidates}
        self.assertNotIn("FIN-MNA-900", doc_ids)
        self.assertEqual(res.blocked_doc_reasons.get("FIN-MNA-900"), "INSUFFICIENT_CLEARANCE")

    def test_cache_hit_and_invalidation_on_acl_or_revision_change_trap54(self) -> None:
        """TRAP-54: Identical query hits cache, then immediately invalidates on ACL or revision change."""
        req = HybridSearchRequest(
            principal=self.emp,
            query_text="一线城市差旅住宿报销上限",
            as_of="2026-06-01T00:00:00Z",
            top_k=3,
        )
        first = self.search.search(req)
        second = self.search.search(req)
        self.assertFalse(first.cache_hit)
        self.assertTrue(second.cache_hit)
        self.assertEqual(first.corpus_state_hash, second.corpus_state_hash)

        # Tighten ACL with explicit DENY -> cache invalidated & FIN-TRV-001 excluded.
        self.acl.upsert_rules(
            [AclPolicyRule("r-deny-lin", "tenant_fin", "FIN-TRV-001", "user", "u_lin", "DENY", priority=5)]
        )
        third = self.search.search(req)
        self.assertFalse(third.cache_hit)
        self.assertNotEqual(third.corpus_state_hash, first.corpus_state_hash)
        self.assertNotIn("FIN-TRV-001", {c.doc_id for c in third.candidates})

    def test_revoked_revision_immediately_excluded_from_search(self) -> None:
        self.evictor.revoke_revision(
            RevisionRevokeRequest("tenant_fin", "FIN-TRV-001", "rev-2026", expected_lock_version=1)
        )
        res = self.search.search(
            HybridSearchRequest(
                principal=self.emp,
                query_text="差旅住宿报销上限",
                as_of="2026-06-01T00:00:00Z",
            )
        )
        self.assertNotIn("FIN-TRV-001", {c.doc_id for c in res.candidates})
        self.assertTrue(any("FIN-TRV-001@rev-2026:REVOKED" in item for item in res.evicted_revisions))

    def test_empty_query_rejected(self) -> None:
        with self.assertRaises(InvalidPayloadError):
            self.search.search(HybridSearchRequest(self.emp, "   ", "2026-06-01T00:00:00Z"))

    def test_zero_authorized_docs_returns_empty_candidates_cleanly(self) -> None:
        outsider = UserPrincipal("tenant_other", "u_none", roles=(), department="none", clearance="public")
        res = self.search.search(
            HybridSearchRequest(outsider, "差旅住宿", "2026-06-01T00:00:00Z")
        )
        self.assertEqual(res.candidates, [])
        self.assertEqual(res.calibration.authorized_chunk_pool, 0)


if __name__ == "__main__":
    unittest.main()
