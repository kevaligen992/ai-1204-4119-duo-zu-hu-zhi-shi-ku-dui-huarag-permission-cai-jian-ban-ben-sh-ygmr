"""End-to-end integration tests across CLI, stdlib HTTP API router, and multi-module propagation."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from tenant_rag_acl_guard.api import dispatch_rag_api
from tenant_rag_acl_guard.cli import run_degraded, run_demo
from tenant_rag_acl_guard.grounded_reply_ledger.service import GroundedReplyLedgerService


class TestEndToEndRagAclGuard(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="test_e2e_")
        self.db_path = Path(self._tmp.name) / "e2e.db"
        self.service = GroundedReplyLedgerService.build_stack(self.db_path)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_api_health_routes_and_full_lifecycle_propagation(self) -> None:
        status, health = dispatch_rag_api("GET", "/healthz", None, self.service)
        self.assertEqual(status, 200)
        self.assertEqual(health["journal_mode"], "wal")

        status, routes = dispatch_rag_api("GET", "/routes", None, self.service)
        self.assertEqual(status, 200)
        paths = {r["path"] for r in routes["routes"]}
        self.assertTrue({"/healthz", "/routes", "/api/docs/ingest", "/api/docs/revoke", "/api/acl/update", "/api/ask", "/api/ledger"}.issubset(paths))

        # 1. Ingest doc via API
        st, ingest = dispatch_rag_api(
            "POST",
            "/api/docs/ingest",
            {
                "tenant_id": "tenant_fin",
                "doc_id": "FIN-API-01",
                "revision_id": "rev-1",
                "title": "采购审批手册",
                "classification": "confidential",
                "effective_from": "2026-01-01T00:00:00Z",
                "raw_text": "# 采购审批手册\n第1条 单笔超过50万元的软件采购须由CTO与CFO联签。",
            },
            self.service,
        )
        self.assertEqual(st, 200)
        self.assertTrue(ingest["offset_verified"])

        # 2. Grant role ALLOW via API
        st, acl_res = dispatch_rag_api(
            "POST",
            "/api/acl/update",
            {
                "actor_id": "sec_admin",
                "rules": [
                    {
                        "rule_id": "api-allow-proc",
                        "tenant_id": "tenant_fin",
                        "doc_id": "FIN-API-01",
                        "subject_type": "role",
                        "subject_value": "procurement_lead",
                        "effect": "ALLOW",
                        "priority": 200,
                    }
                ],
            },
            self.service,
        )
        self.assertEqual(st, 200)
        self.assertEqual(acl_res["updated_rules"], 1)

        # 3. Ask authorized -> grounded reply
        ask_body = {
            "principal": {
                "tenant_id": "tenant_fin",
                "user_id": "u_buyer",
                "roles": ["procurement_lead"],
                "department": "procurement",
                "clearance": "confidential",
            },
            "session_id": "api-sess-1",
            "query": "采购审批手册中超过50万元软件采购由谁联签？",
            "as_of": "2026-06-01T00:00:00Z",
        }
        st, slip1 = dispatch_rag_api("POST", "/api/ask", ask_body, self.service)
        self.assertEqual(st, 200)
        self.assertFalse(slip1["refused"])
        self.assertIn("CTO", slip1["reply_text"])

        # 4. Revoke doc via API -> subsequent ask flips to calibrated refusal + cache miss
        st, rev_res = dispatch_rag_api(
            "POST",
            "/api/docs/revoke",
            {
                "tenant_id": "tenant_fin",
                "doc_id": "FIN-API-01",
                "revision_id": "rev-1",
                "expected_lock_version": 1,
                "reason": "POLICY_WITHDRAWN",
            },
            self.service,
        )
        self.assertEqual(st, 200)
        self.assertEqual(rev_res["new_lock_version"], 2)

        st, slip2 = dispatch_rag_api("POST", "/api/ask", ask_body, self.service)
        self.assertEqual(st, 200)
        self.assertTrue(slip2["refused"])
        self.assertFalse(slip2["cache_hit"])

        # 5. Inspect ledger chain via API
        st, ledger = dispatch_rag_api("GET", "/api/ledger?tenant_id=tenant_fin&limit=20", None, self.service)
        self.assertEqual(st, 200)
        self.assertTrue(ledger["verification"]["chain_valid"])
        self.assertEqual(len(ledger["entries"]), 2)

    def test_api_returns_409_on_overlap_and_stale_lock(self) -> None:
        base_doc = {
            "tenant_id": "tenant_fin",
            "doc_id": "FIN-CONF-1",
            "revision_id": "rev-1",
            "title": "财务内控指引",
            "effective_from": "2026-01-01T00:00:00Z",
            "raw_text": "# 内控指引\n第1条 费用报销须双人复核。",
        }
        st1, _ = dispatch_rag_api("POST", "/api/docs/ingest", base_doc, self.service)
        self.assertEqual(st1, 200)

        conflict_doc = dict(base_doc, revision_id="rev-2", effective_from="2026-02-01T00:00:00Z")
        st2, err2 = dispatch_rag_api("POST", "/api/docs/ingest", conflict_doc, self.service)
        self.assertEqual(st2, 409)
        self.assertEqual(err2["error"], "REVISION_WINDOW_OVERLAP")

        st3, err3 = dispatch_rag_api(
            "POST",
            "/api/docs/revoke",
            {
                "tenant_id": "tenant_fin",
                "doc_id": "FIN-CONF-1",
                "revision_id": "rev-1",
                "expected_lock_version": 9,
            },
            self.service,
        )
        self.assertEqual(st3, 409)
        self.assertEqual(err3["error"], "OPTIMISTIC_LOCK_CONFLICT")

    def test_api_error_handling_for_400_and_404(self) -> None:
        st_404, body_404 = dispatch_rag_api("GET", "/api/unknown", None, self.service)
        self.assertEqual(st_404, 404)
        self.assertEqual(body_404["error"], "NOT_FOUND")

        st_400, body_400 = dispatch_rag_api("GET", "/api/ledger", None, self.service)
        self.assertEqual(st_400, 400)
        self.assertEqual(body_400["error"], "INVALID_PAYLOAD")

    def test_cli_demo_mode_end_to_end(self) -> None:
        report = run_demo()
        self.assertEqual(report["mode"], "demo")
        self.assertEqual(report["journal_mode"], "wal")
        self.assertTrue(report["revocation_propagation"]["post_revoke_refused"])
        self.assertFalse(report["revocation_propagation"]["post_revoke_cache_hit"])
        self.assertTrue(report["acl_tightening_propagation"]["post_deny_refused"])
        self.assertTrue(report["ledger_chain"]["chain_valid"])
        # Verify multi-turn pronoun & ellipsis resolution occurred in session turns
        self.assertTrue(report["turn_slips"][1]["was_rewritten"])
        self.assertFalse(report["turn_slips"][1]["refused"])
        self.assertTrue(report["turn_slips"][2]["was_rewritten"])
        self.assertFalse(report["turn_slips"][2]["refused"])

    def test_cli_degraded_mode_validates_all_safeguards(self) -> None:
        report = run_degraded()
        self.assertEqual(report["mode"], "degraded")
        self.assertTrue(report["unicode_offset_check"]["verify"]["offset_verified"])
        self.assertTrue(report["overlap_window_guard"]["blocked"])
        self.assertTrue(report["optimistic_lock_guard"]["blocked"])
        self.assertTrue(report["deny_override_guard"]["refused"])
        self.assertTrue(report["cross_tenant_guard"]["refused"])
        self.assertEqual(report["cross_tenant_guard"]["leaked_citations"], 0)
        self.assertTrue(report["ood_refusal_guard"]["refused"])
        self.assertTrue(report["ledger_chain"]["chain_valid"])


if __name__ == "__main__":
    unittest.main()
