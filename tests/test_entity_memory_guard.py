"""Tests for M8 entity_memory_guard: mid-session revocation/withdrawal entity adjudication.

Covers the scenario in the task spec:
* employee legally asks about a confidential project, then loses permission before the follow-up;
* the system adjudicates entity disposition with machine + human-readable reasons;
* immutable raw dialog/ledger is preserved while the rewrite/retrieval entry consumes a
  verified latest-permission masked projection (no Project-* leakage in delivered slips);
* sessions are strictly bound to the asking account (cross-account eavesdropping -> 403);
* refusal probes are not written into dialog entity memory; retries are idempotent.
"""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from tenant_rag_acl_guard.api import dispatch_rag_api
from tenant_rag_acl_guard.cli import run_entity_memory_scenario
from tenant_rag_acl_guard.core.rag_acl_db import (
    IdempotencyConflictError,
    SessionBindingViolationError,
)
from tenant_rag_acl_guard.doc_version_evictor.contracts import RevisionIngestRequest, RevisionRevokeRequest
from tenant_rag_acl_guard.entity_memory_guard.adjudicator import (
    STRATEGY_SCRUB_PROJECTION,
    apply_entity_masks,
    scan_entity_leaks,
)
from tenant_rag_acl_guard.entity_memory_guard.contracts import (
    DISPOSITION_DYNAMIC_MASK,
    DISPOSITION_SCRUB_ACTIVE_PROJECTION,
)
from tenant_rag_acl_guard.grounded_reply_ledger.contracts import AskRequest
from tenant_rag_acl_guard.grounded_reply_ledger.service import GroundedReplyLedgerService
from tenant_rag_acl_guard.tenant_acl_prefilter.contracts import AclPolicyRule, UserPrincipal

TENANT = "tenant_fin"
DOC_ID = "FIN-MNA-900"
REV_ID = "rev-2026-01"
PROJECT = "Project-Orion"
AS_OF = "2026-06-15T12:00:00Z"
DOC_TEXT = (
    "# Project-Orion 估值备忘录\n"
    "## 1. 交易对价\n"
    "1.1 Project-Orion 目标收购报价区间为4.2亿元至4.6亿元，仅限并购委员会核心成员查阅。\n"
    "1.2 交割对赌条款要求目标公司未来两年净利润复合增速不低于22%。"
)


class TestEntityDispositionPureLogic(unittest.TestCase):
    def test_mask_token_is_stable_opaque_and_reversible_through_map(self) -> None:
        from tenant_rag_acl_guard.entity_memory_guard.contracts import mask_token_for_key, canonical_entity_key

        key = canonical_entity_key(PROJECT)
        token_a = mask_token_for_key(key)
        token_b = mask_token_for_key(canonical_entity_key("project-orion"))
        self.assertEqual(token_a, token_b)
        self.assertNotIn(PROJECT, token_a)
        masked, applied = apply_entity_masks(f"关于{PROJECT}的预算", {PROJECT: token_a})
        self.assertIn(token_a, masked)
        self.assertNotIn(PROJECT, masked)
        self.assertEqual(applied, [PROJECT])

    def test_leak_scanner_detects_residual_and_clean_text_passes(self) -> None:
        leaks = scan_entity_leaks([f"追问仍包含 {PROJECT} 名称"], [PROJECT])
        self.assertEqual(leaks, [PROJECT])
        clean = scan_entity_leaks(["那[REDACTED_ENTITY_ABC]的预算"], [PROJECT])
        self.assertEqual(clean, [])

    def test_adjudicate_deny_and_scrub_strategy_rulings(self) -> None:
        from tenant_rag_acl_guard.entity_memory_guard.adjudicator import (
            EntityAccessFacts,
            adjudicate_entity,
        )

        facts = EntityAccessFacts(
            entity_text=PROJECT,
            source_doc_ids=[f"{DOC_ID}@{REV_ID}"],
            accessible_source_count=0,
            denied_by_rule_ids=["deny-rule-1"],
            revoked_source_ids=[],
            clearance_blocked=False,
            classification="confidential",
        )
        ruling = adjudicate_entity(facts)
        self.assertEqual(ruling.disposition, DISPOSITION_DYNAMIC_MASK)
        self.assertEqual(ruling.trigger_type, "ACL_PERMISSION_REVOKED")
        self.assertEqual(ruling.reason_code, "EXPLICIT_DENY_RULE_MATCHES_ACCOUNT")
        self.assertIn("取证", ruling.reason_detail)
        self.assertTrue(ruling.mask_token)

        scrub_ruling = adjudicate_entity(facts, strategy=STRATEGY_SCRUB_PROJECTION)
        self.assertEqual(scrub_ruling.disposition, DISPOSITION_SCRUB_ACTIVE_PROJECTION)

        accessible = EntityAccessFacts(
            entity_text=PROJECT,
            source_doc_ids=[f"{DOC_ID}@{REV_ID}"],
            accessible_source_count=1,
            denied_by_rule_ids=[],
            revoked_source_ids=[],
            clearance_blocked=False,
            classification="confidential",
        )
        self.assertEqual(adjudicate_entity(accessible).disposition, "RETAIN_VISIBLE")


class TestEntityMemoryRevocationFlow(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="test_entity_memory_")
        self.db_path = Path(self._tmp.name) / "entity_memory.db"
        self.service = GroundedReplyLedgerService.build_stack(self.db_path)
        self.service.evictor_service.ingest_revision(
            RevisionIngestRequest(
                tenant_id=TENANT,
                doc_id=DOC_ID,
                revision_id=REV_ID,
                title="并购项目Project-Orion保密估值备忘录",
                classification="confidential",
                effective_from="2026-01-15T00:00:00Z",
                raw_text=DOC_TEXT,
            )
        )
        self.emp = UserPrincipal(
            tenant_id=TENANT,
            user_id="u_emp_orion",
            roles=("employee",),
            department="finance",
            clearance="confidential",
        )
        self.vp = UserPrincipal(
            tenant_id=TENANT,
            user_id="u_chen_vp",
            roles=("employee", "mna_committee"),
            department="finance",
            clearance="confidential",
        )
        self.service.acl_service.upsert_rules(
            [
                AclPolicyRule(
                    rule_id="allow-orion-emp",
                    tenant_id=TENANT,
                    doc_id=DOC_ID,
                    subject_type="user",
                    subject_value="u_emp_orion",
                    effect="ALLOW",
                    priority=200,
                ),
                AclPolicyRule(
                    rule_id="allow-orion-committee",
                    tenant_id=TENANT,
                    doc_id=DOC_ID,
                    subject_type="role",
                    subject_value="mna_committee",
                    effect="ALLOW",
                    priority=200,
                ),
            ],
            actor_id="seed_loader",
        )

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _deny_employee(self) -> dict:
        return self.service.update_acl_rules(
            [
                AclPolicyRule(
                    rule_id="deny-orion-emp",
                    tenant_id=TENANT,
                    doc_id=DOC_ID,
                    subject_type="user",
                    subject_value="u_emp_orion",
                    effect="DENY",
                    priority=300,
                )
            ],
            actor_id="security_officer",
        )

    def test_legal_first_turn_grounded_with_project_name(self) -> None:
        slip = self.service.ask(
            AskRequest(self.emp, "sess-legal-1", "查一下机密项目Project-Orion的目标收购报价区间是多少？", AS_OF)
        )
        self.assertFalse(slip.refused)
        self.assertGreaterEqual(len(slip.citations), 1)
        self.assertIn(PROJECT, slip.reply_text)
        # First turn has no prior session memory yet; the gate report is attached and clean.
        self.assertEqual(slip.masked_entity_count, 0)
        self.assertIn("strategy", slip.entity_memory)
        self.assertEqual(slip.entity_memory["gate_blocked"], False)

    def test_revocation_adjudicates_disposition_and_writes_reason(self) -> None:
        sess = "sess-adjudicate-1"
        self.service.ask(
            AskRequest(self.emp, sess, "查一下机密项目Project-Orion的目标收购报价区间是多少？", AS_OF)
        )
        mutation = self._deny_employee()
        self.assertEqual(mutation["entity_memory_adjudicated_sessions"], 1)
        report = mutation["entity_memory_adjudication"][0]
        self.assertEqual(report["session_id"], sess)
        self.assertGreaterEqual(report["summary"]["protected_entity_count"], 1)
        self.assertTrue(report["mask_verification"]["verified"])
        # Public delivery view never echoes the raw protected entity.
        public_blob = json.dumps(report, ensure_ascii=False)
        self.assertNotIn(PROJECT, public_blob)

        rows = self.service.entity_guard.list_dispositions(TENANT, sess)
        project_row = next(row for row in rows if row.entity_text == PROJECT)
        self.assertEqual(project_row.disposition, DISPOSITION_DYNAMIC_MASK)
        self.assertEqual(project_row.reason_code, "EXPLICIT_DENY_RULE_MATCHES_ACCOUNT")
        self.assertEqual(project_row.trigger_type, "ACL_PERMISSION_REVOKED")
        self.assertTrue(project_row.reason_detail.strip())
        self.assertTrue(project_row.mask_token)

    def test_pronoun_followup_after_revocation_is_masked_refused_and_history_preserved(self) -> None:
        sess = "sess-followup-1"
        first = self.service.ask(
            AskRequest(self.emp, sess, "查一下机密项目Project-Orion的目标收购报价区间是多少？", AS_OF)
        )
        self.assertFalse(first.refused)
        self._deny_employee()

        followup = self.service.ask(AskRequest(self.emp, sess, "那它的预算和交割条件呢？", AS_OF))
        self.assertTrue(followup.refused)
        self.assertEqual(followup.refusal_reason, "ENTITY_ACCESS_REVOKED")
        self.assertEqual(followup.entity_disposition, DISPOSITION_DYNAMIC_MASK)
        self.assertEqual(followup.entity_disposition_reason, "EXPLICIT_DENY_RULE_MATCHES_ACCOUNT")
        self.assertIn("[REDACTED_ENTITY_", followup.rewritten_query)
        self.assertNotIn(PROJECT, followup.rewritten_query)
        # Every delivered field of the slip must be free of the raw project name.
        self.assertNotIn(PROJECT, json.dumps(followup.to_dict(), ensure_ascii=False))
        self.assertFalse(followup.memory_persisted)

        # The blocked follow-up probe did not enter dialog entity memory: only the legal turn remains.
        self.assertEqual(self.service.entity_guard.count_dialog_turns(TENANT, sess), 1)
        raw_history = self.service.rewriter_service.get_session_history(TENANT, sess)
        self.assertEqual(len(raw_history), 1)
        self.assertIn(PROJECT, raw_history[0].user_query)

        # Forensic ledger keeps both the legal answer and the refusal, chain intact.
        entries = self.service.list_ledger(TENANT)
        self.assertEqual(len(entries), 2)
        self.assertTrue(self.service.verify_tenant_ledger(TENANT)["chain_valid"])
        event_types = [e["event_type"] for e in self.service.list_audit_events(TENANT)]
        self.assertIn("ENTITY_MEMORY_ADJUDICATED", event_types)
        self.assertIn("ENTITY_MEMORY_BLOCKED", event_types)

    def test_document_withdrawal_adjudication_blocks_second_session(self) -> None:
        sess = "sess-withdraw-1"
        first = self.service.ask(
            AskRequest(self.vp, sess, "查一下Project-Orion保密估值备忘录里的目标收购报价区间", AS_OF)
        )
        self.assertFalse(first.refused)
        revoke = self.service.revoke_document(
            RevisionRevokeRequest(
                tenant_id=TENANT,
                doc_id=DOC_ID,
                revision_id=REV_ID,
                expected_lock_version=1,
                reason="DEAL_ARCHIVED_COMPLIANCE_HOLD",
                actor_id="compliance_admin",
            )
        )
        self.assertEqual(revoke["status"], "REVOKED")
        self.assertEqual(revoke["new_lock_version"], 2)
        rows = self.service.entity_guard.list_dispositions(TENANT, sess)
        project_row = next(row for row in rows if row.entity_text == PROJECT)
        self.assertEqual(project_row.trigger_type, "DOCUMENT_WITHDRAWN")
        self.assertEqual(project_row.reason_code, "SOURCE_REVISION_REVOKED_OR_EVICTED")
        self.assertEqual(project_row.disposition, DISPOSITION_DYNAMIC_MASK)

        followup = self.service.ask(AskRequest(self.vp, sess, "那它的交割对赌条款呢？", AS_OF))
        self.assertTrue(followup.refused)
        self.assertEqual(followup.refusal_reason, "ENTITY_ACCESS_REVOKED")
        self.assertNotIn(PROJECT, json.dumps(followup.to_dict(), ensure_ascii=False))
        self.assertIn("[REDACTED_ENTITY_", followup.rewritten_query)

    def test_session_is_strictly_bound_to_asking_account(self) -> None:
        sess = "sess-binding-1"
        self.service.ask(AskRequest(self.emp, sess, "查一下机密项目Project-Orion的报价区间", AS_OF))

        eavesdropper = UserPrincipal(
            tenant_id=TENANT,
            user_id="u_eavesdrop",
            roles=("employee",),
            department="finance",
            clearance="confidential",
        )
        with self.assertRaises(SessionBindingViolationError) as ctx:
            self.service.ask(AskRequest(eavesdropper, sess, "那它呢？", AS_OF))
        self.assertEqual(ctx.exception.error_code, "SESSION_ACCOUNT_BINDING_MISMATCH")
        self.assertEqual(ctx.exception.http_status, 403)

        # HTTP entry surfaces the same 403 contract.
        status, body = dispatch_rag_api(
            "POST",
            "/api/ask",
            {
                "principal": {
                    "tenant_id": TENANT,
                    "user_id": "u_eavesdrop",
                    "roles": ["employee"],
                    "department": "finance",
                    "clearance": "confidential",
                },
                "session_id": sess,
                "query": "那它呢？",
                "as_of": AS_OF,
            },
            self.service,
        )
        self.assertEqual(status, 403)
        self.assertEqual(body["error"], "SESSION_ACCOUNT_BINDING_MISMATCH")

        # The account-bound memory inspection route also rejects the other account.
        status_get, body_get = dispatch_rag_api(
            "GET",
            f"/api/entity-memory/session?tenant_id={TENANT}&session_id={sess}&user_id=u_eavesdrop",
            None,
            self.service,
        )
        self.assertEqual(status_get, 403)
        self.assertEqual(body_get["error"], "SESSION_ACCOUNT_BINDING_MISMATCH")

        # The bound owner can inspect the session memory; after the mid-session DENY the
        # owner-facing view is itself a masked delivery surface with no raw project name.
        self._deny_employee()
        status_ok, view = dispatch_rag_api(
            "GET",
            f"/api/entity-memory/session?tenant_id={TENANT}&session_id={sess}&user_id=u_emp_orion",
            None,
            self.service,
        )
        self.assertEqual(status_ok, 200)
        self.assertTrue(view["bound"])
        self.assertEqual(view["binding"]["bound_user_id"], "u_emp_orion")
        self.assertTrue(view["raw_dialog_turns_preserved"])
        self.assertNotIn(PROJECT, json.dumps(view, ensure_ascii=False))
        self.assertTrue(any(
            d["disposition"] == DISPOSITION_DYNAMIC_MASK for d in view["dispositions"]
        ))

        events = self.service.list_audit_events(TENANT)
        self.assertIn("SESSION_BINDING_VIOLATION", [e["event_type"] for e in events])

    def test_probe_not_memorized_and_retry_is_idempotent(self) -> None:
        sess = "sess-idem-1"
        self.service.ask(
            AskRequest(self.emp, sess, "查一下机密项目Project-Orion的目标收购报价区间", AS_OF)
        )
        self._deny_employee()

        key = "idem-followup-001"
        first = self.service.ask(
            AskRequest(self.emp, sess, "那它的预算呢？", AS_OF, idempotency_key=key)
        )
        self.assertTrue(first.refused)
        self.assertFalse(first.idempotent_replay)
        ledger_count_after_first = len(self.service.list_ledger(TENANT))

        retry = self.service.ask(
            AskRequest(self.emp, sess, "那它的预算呢？", AS_OF, idempotency_key=key)
        )
        self.assertTrue(retry.idempotent_replay)
        self.assertEqual(retry.ledger_id, first.ledger_id)
        self.assertEqual(len(self.service.list_ledger(TENANT)), ledger_count_after_first)

        # A declared refusal probe naming the entity is blocked and never memorized.
        probe_key = "idem-probe-001"
        probe = self.service.ask(
            AskRequest(
                self.emp,
                sess,
                "Project-Orion最新报价是多少？",
                AS_OF,
                probe=True,
                idempotency_key=probe_key,
            )
        )
        self.assertTrue(probe.refused)
        self.assertTrue(probe.probe)
        self.assertFalse(probe.memory_persisted)
        self.assertEqual(self.service.entity_guard.count_dialog_turns(TENANT, sess), 1)

        probe_retry = self.service.ask(
            AskRequest(
                self.emp,
                sess,
                "Project-Orion最新报价是多少？",
                AS_OF,
                probe=True,
                idempotency_key=probe_key,
            )
        )
        self.assertTrue(probe_retry.idempotent_replay)
        self.assertEqual(probe_retry.ledger_id, probe.ledger_id)

        # Same idempotency key with a different payload is a conflict, not a silent duplicate.
        with self.assertRaises(IdempotencyConflictError):
            self.service.ask(
                AskRequest(self.emp, sess, "不同的问题内容", AS_OF, idempotency_key=key)
            )
        status, body = dispatch_rag_api(
            "POST",
            "/api/ask",
            {
                "principal": self.emp.to_dict(),
                "session_id": sess,
                "query": "又一个不同的问题",
                "as_of": AS_OF,
                "idempotency_key": key,
            },
            self.service,
        )
        self.assertEqual(status, 409)
        self.assertEqual(body["error"], "IDEMPOTENCY_KEY_CONFLICT")

    def test_api_adjudicate_route_and_idempotent_ask_header(self) -> None:
        sess = "sess-api-1"
        ask_body = {
            "principal": self.emp.to_dict(),
            "session_id": sess,
            "query": "查一下机密项目Project-Orion的目标收购报价区间是多少？",
            "as_of": AS_OF,
        }
        status, slip = dispatch_rag_api("POST", "/api/ask", ask_body, self.service)
        self.assertEqual(status, 200)
        self.assertFalse(slip["refused"])

        self._deny_employee()
        follow_body = dict(ask_body, query="那它的预算呢？", idempotency_key="api-key-1")
        status, f1 = dispatch_rag_api("POST", "/api/ask", follow_body, self.service)
        self.assertEqual(status, 200)
        self.assertTrue(f1["refused"])
        self.assertEqual(f1["refusal_reason"], "ENTITY_ACCESS_REVOKED")
        self.assertNotIn(PROJECT, json.dumps(f1, ensure_ascii=False))

        status, f2 = dispatch_rag_api("POST", "/api/ask", follow_body, self.service, {"Idempotency-Key": "api-key-1"})
        # Body key wins; either way the retry replays.
        self.assertEqual(status, 200)
        self.assertTrue(f2["idempotent_replay"])
        self.assertEqual(f2["ledger_id"], f1["ledger_id"])

        status, adj = dispatch_rag_api(
            "POST",
            "/api/entity-memory/adjudicate",
            {"tenant_id": TENANT, "session_id": sess, "as_of": AS_OF, "principal": self.emp.to_dict()},
            self.service,
        )
        self.assertEqual(status, 200)
        self.assertEqual(adj["adjudicated_sessions"], 1)
        self.assertGreaterEqual(adj["reports"][0]["summary"]["protected_entity_count"], 1)

        status, routes = dispatch_rag_api("GET", "/routes", None, self.service)
        paths = {r["path"] for r in routes["routes"]}
        self.assertIn("/api/entity-memory/adjudicate", paths)
        self.assertIn("/api/entity-memory/session", paths)


class TestEntityMemoryCliScenario(unittest.TestCase):
    def test_cli_entity_memory_scenario_all_safeguards_pass(self) -> None:
        report = run_entity_memory_scenario()
        self.assertEqual(report["mode"], "entity_memory")
        failed = [name for name, ok in report["checks"].items() if not ok]
        self.assertEqual(failed, [], msg=f"Failed checks: {failed}")
        self.assertTrue(report["all_checks_passed"])
        self.assertTrue(report["ledger_chain"]["chain_valid"])


if __name__ == "__main__":
    unittest.main()
