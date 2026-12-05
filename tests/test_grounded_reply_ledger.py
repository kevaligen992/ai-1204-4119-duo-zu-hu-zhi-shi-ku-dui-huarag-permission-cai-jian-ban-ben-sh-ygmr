"""Unit tests for M7 grounded_reply_ledger (citation provenance, tamper-evident hash chain, export)."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from tenant_rag_acl_guard.doc_version_evictor.contracts import (
    RevisionIngestRequest,
    RevisionRevokeRequest,
)
from tenant_rag_acl_guard.grounded_reply_ledger.contracts import AskRequest
from tenant_rag_acl_guard.grounded_reply_ledger.service import GroundedReplyLedgerService
from tenant_rag_acl_guard.tenant_acl_prefilter.contracts import AclPolicyRule, UserPrincipal


class TestGroundedReplyLedger(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="test_ledger_")
        self.db_path = Path(self._tmp.name) / "ledger.db"
        self.service = GroundedReplyLedgerService.build_stack(self.db_path)
        self.service.evictor_service.ingest_revision(
            RevisionIngestRequest(
                tenant_id="tenant_fin",
                doc_id="FIN-TRV-001",
                revision_id="rev-2026-q1",
                title="财务部差旅报销规范",
                classification="internal",
                effective_from="2026-01-01T00:00:00Z",
                raw_text=(
                    "# 财务部差旅报销规范\n"
                    "第1条 一线城市差旅住宿报销上限为每晚850元，需附电子专票。\n"
                    "第2条 海外出差住宿补贴上限为每晚240美元，须经部门总监与财务双签审批。"
                ),
            )
        )
        self.service.acl_service.upsert_rules(
            [AclPolicyRule("r-allow-trv", "tenant_fin", "FIN-TRV-001", "role", "employee", "ALLOW")]
        )
        self.user = UserPrincipal("tenant_fin", "u_lin", roles=("employee",), department="finance", clearance="internal")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_grounded_reply_contains_verified_citations_and_offsets(self) -> None:
        slip = self.service.ask(
            AskRequest(
                principal=self.user,
                session_id="s-ledger-1",
                query="财务部差旅报销规范中一线城市住宿上限是多少？",
                as_of="2026-06-01T00:00:00Z",
            )
        )
        self.assertFalse(slip.refused)
        self.assertGreaterEqual(len(slip.citations), 1)
        self.assertIn("[C1]", slip.reply_text)
        self.assertEqual(slip.citations[0].doc_id, "FIN-TRV-001")
        self.assertEqual(slip.citations[0].revision_id, "rev-2026-q1")
        self.assertGreater(slip.citations[0].char_end, slip.citations[0].char_start)

    def test_multiturn_coref_resolves_and_answers_grounded_followup(self) -> None:
        self.service.ask(
            AskRequest(
                principal=self.user,
                session_id="s-ledger-2",
                query="财务部差旅报销规范的一线城市住宿上限是多少？",
                as_of="2026-06-01T00:00:00Z",
            )
        )
        followup = self.service.ask(
            AskRequest(
                principal=self.user,
                session_id="s-ledger-2",
                query="那它的海外出差住宿补贴上限呢？",
                as_of="2026-06-01T00:00:00Z",
            )
        )
        self.assertTrue(followup.was_rewritten)
        self.assertFalse(followup.refused)
        self.assertIn("240美元", followup.reply_text)

    def test_ledger_hash_chain_detects_tampering(self) -> None:
        self.service.ask(
            AskRequest(self.user, "s-chain", "一线城市住宿上限是多少？", "2026-06-01T00:00:00Z")
        )
        self.service.ask(
            AskRequest(self.user, "s-chain", "火星液氧推进剂采购价是多少？", "2026-06-01T00:00:00Z")
        )
        ok_check = self.service.verify_tenant_ledger("tenant_fin")
        self.assertTrue(ok_check["chain_valid"])
        self.assertEqual(ok_check["checked_entries"], 2)

        # Simulate out-of-band DB row tampering and verify chain verification catches it.
        with self.service.db.transaction() as conn:
            conn.execute(
                "UPDATE reply_ledger SET reply_text = 'TAMPERED' WHERE tenant_id = 'tenant_fin' AND rowid = 1"
            )
        tampered_check = self.service.verify_tenant_ledger("tenant_fin")
        self.assertFalse(tampered_check["chain_valid"])
        self.assertGreaterEqual(len(tampered_check["broken_ledger_ids"]), 1)

    def test_revocation_propagates_to_refusal_and_audit_log(self) -> None:
        self.service.evictor_service.revoke_revision(
            RevisionRevokeRequest("tenant_fin", "FIN-TRV-001", "rev-2026-q1", expected_lock_version=1, reason="EXPIRED")
        )
        slip = self.service.ask(
            AskRequest(self.user, "s-rev", "一线城市差旅住宿上限是多少？", "2026-06-01T00:00:00Z")
        )
        self.assertTrue(slip.refused)
        self.assertEqual(slip.refusal_reason, "NO_AUTHORIZED_EVIDENCE")
        events = self.service.list_audit_events("tenant_fin")
        event_types = [e["event_type"] for e in events]
        self.assertIn("REVISION_REVOKED", event_types)

    def test_atomic_ledger_manifest_export(self) -> None:
        self.service.ask(
            AskRequest(self.user, "s-exp", "海外出差住宿补贴上限是多少美元？", "2026-06-01T00:00:00Z")
        )
        out_file = Path(self._tmp.name) / "exports" / "tenant_fin_ledger.json"
        summary = self.service.export_ledger_manifest("tenant_fin", out_file)
        self.assertTrue(summary["chain_valid"])
        self.assertTrue(out_file.is_file())
        loaded = json.loads(out_file.read_text(encoding="utf-8"))
        self.assertEqual(loaded["tenant_id"], "tenant_fin")
        self.assertEqual(len(loaded["ledger_entries"]), 1)


if __name__ == "__main__":
    unittest.main()
