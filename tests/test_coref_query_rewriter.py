"""Unit tests for M2 coref_query_rewriter."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from tenant_rag_acl_guard.core.rag_acl_db import InvalidPayloadError, RagAclDatabase
from tenant_rag_acl_guard.coref_query_rewriter.contracts import QueryRewriteRequest
from tenant_rag_acl_guard.coref_query_rewriter.service import CorefQueryRewriterService


class TestCorefQueryRewriter(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="test_coref_")
        self.db = RagAclDatabase(Path(self._tmp.name) / "coref.db")
        self.service = CorefQueryRewriterService(self.db, max_history_turns=6, entity_decay=0.82)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_chinese_pronoun_resolved_against_prior_turn(self) -> None:
        t1 = self.service.rewrite_and_record(
            QueryRewriteRequest("tenant_fin", "s1", "请问财务部差旅报销规范的一线城市上限是多少？")
        )
        self.assertFalse(t1.was_rewritten)
        t2 = self.service.rewrite_and_record(
            QueryRewriteRequest("tenant_fin", "s1", "那它的海外出差住宿补贴上限呢？")
        )
        self.assertTrue(t2.was_rewritten)
        self.assertIn("差旅报销规范", t2.rewritten_query)
        self.assertIn("它的", t2.matched_pronouns)

    def test_short_elliptical_followup_expands_active_topic(self) -> None:
        self.service.rewrite_and_record(
            QueryRewriteRequest("tenant_fin", "s2", "查一下FIN-TRV-001的住宿限额")
        )
        t2 = self.service.rewrite_and_record(
            QueryRewriteRequest("tenant_fin", "s2", "审批时效要几天？")
        )
        self.assertTrue(t2.was_rewritten)
        self.assertTrue(t2.ellipsis_expanded)
        self.assertIn("FIN-TRV-001", t2.rewritten_query)

    def test_english_pronoun_resolution_with_policy_code(self) -> None:
        self.service.rewrite_and_record(
            QueryRewriteRequest("tenant_fin", "s3", "Summarize MED-CLN-701 de-identification policy.")
        )
        t2 = self.service.rewrite_and_record(
            QueryRewriteRequest("tenant_fin", "s3", "Who must approve exceptions to that policy?")
        )
        self.assertTrue(t2.was_rewritten)
        self.assertIn("MED-CLN-701", t2.rewritten_query)

    def test_session_isolation_across_tenants(self) -> None:
        self.service.rewrite_and_record(
            QueryRewriteRequest("tenant_med", "shared-sess", "查一下MED-CLN-701临床试验去标识化规程")
        )
        other_tenant = self.service.rewrite_and_record(
            QueryRewriteRequest("tenant_fin", "shared-sess", "该规范的审批人是谁？")
        )
        self.assertFalse(other_tenant.was_rewritten)
        self.assertIn("UNRESOLVED_COREF_NO_HISTORY", other_tenant.warnings)
        self.assertNotIn("MED-CLN-701", other_tenant.rewritten_query)

    def test_empty_query_rejected_and_session_clear_works(self) -> None:
        with self.assertRaises(InvalidPayloadError):
            self.service.rewrite_and_record(QueryRewriteRequest("tenant_fin", "s4", "   "))
        self.service.rewrite_and_record(
            QueryRewriteRequest("tenant_fin", "s4", "查一下《远程办公终端安全规范》的MFA要求")
        )
        state = self.service.inspect_session_state("tenant_fin", "s4")
        self.assertEqual(state.turn_count, 1)
        self.assertEqual(state.active_topic, "远程办公终端安全规范")
        deleted = self.service.clear_session("tenant_fin", "s4")
        self.assertEqual(deleted, 1)
        self.assertEqual(self.service.inspect_session_state("tenant_fin", "s4").turn_count, 0)


if __name__ == "__main__":
    unittest.main()
