"""Unit tests for M3 tenant_acl_prefilter (including TRAP-19 explicit deny-overrides-allow)."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from tenant_rag_acl_guard.core.rag_acl_db import InvalidPayloadError, RagAclDatabase
from tenant_rag_acl_guard.tenant_acl_prefilter.contracts import AclPolicyRule, UserPrincipal
from tenant_rag_acl_guard.tenant_acl_prefilter.service import TenantAclPrefilterService


class TestTenantAclPrefilter(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="test_acl_")
        self.db = RagAclDatabase(Path(self._tmp.name) / "acl.db")
        self.service = TenantAclPrefilterService(self.db)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_explicit_deny_overrides_higher_priority_allow_trap19(self) -> None:
        """TRAP-19: Explicit DENY must override ALLOW regardless of higher ALLOW priority or order."""
        self.service.upsert_rules(
            [
                AclPolicyRule("r-allow-dept", "tenant_fin", "DOC-1", "department", "finance", "ALLOW", priority=999),
                AclPolicyRule("r-allow-role", "tenant_fin", "DOC-1", "role", "employee", "ALLOW", priority=500),
                AclPolicyRule("r-deny-user", "tenant_fin", "DOC-1", "user", "u_blocked", "DENY", priority=1),
            ]
        )
        blocked_user = UserPrincipal("tenant_fin", "u_blocked", roles=("employee",), department="finance", clearance="restricted")
        allowed_user = UserPrincipal("tenant_fin", "u_ok", roles=("employee",), department="finance", clearance="internal")

        ev_blocked = self.service.evaluate_document(blocked_user, "tenant_fin", "DOC-1", "internal")
        ev_allowed = self.service.evaluate_document(allowed_user, "tenant_fin", "DOC-1", "internal")

        self.assertFalse(ev_blocked.allowed)
        self.assertEqual(ev_blocked.decision_reason, "EXPLICIT_DENY_OVERRIDE")
        self.assertEqual(ev_blocked.matched_deny_rules, ["r-deny-user"])
        self.assertTrue(ev_allowed.allowed)

    def test_hard_cross_tenant_isolation_blocks_even_with_matching_roles(self) -> None:
        self.service.upsert_rules(
            [AclPolicyRule("r-med-allow", "tenant_med", "MED-1", "wildcard", "*", "ALLOW", priority=100)]
        )
        fin_exec = UserPrincipal("tenant_fin", "u_vp", roles=("clinical_lead",), department="exec", clearance="restricted")
        ev = self.service.evaluate_document(fin_exec, "tenant_med", "MED-1", "public")
        self.assertFalse(ev.allowed)
        self.assertEqual(ev.decision_reason, "CROSS_TENANT_BLOCKED")

    def test_insufficient_clearance_blocks_confidential_doc(self) -> None:
        self.service.upsert_rules(
            [AclPolicyRule("r-conf-allow", "tenant_fin", "MNA-1", "role", "employee", "ALLOW", priority=100)]
        )
        junior = UserPrincipal("tenant_fin", "u_jr", roles=("employee",), department="finance", clearance="internal")
        ev = self.service.evaluate_document(junior, "tenant_fin", "MNA-1", "confidential")
        self.assertFalse(ev.allowed)
        self.assertEqual(ev.decision_reason, "INSUFFICIENT_CLEARANCE")

    def test_chunk_level_deny_masks_specific_clause_while_keeping_doc_allowed(self) -> None:
        self.service.upsert_rules(
            [
                AclPolicyRule("r-doc-allow", "tenant_fin", "DOC-2", "role", "employee", "ALLOW", chunk_id="*"),
                AclPolicyRule("r-chunk-deny", "tenant_fin", "DOC-2", "user", "u_lin", "DENY", chunk_id="c002"),
            ]
        )
        user = UserPrincipal("tenant_fin", "u_lin", roles=("employee",), department="finance", clearance="internal")
        mask = self.service.build_prefilter_mask(
            principal=user,
            candidate_docs=[("tenant_fin", "DOC-2", "internal")],
            chunk_ids_by_doc={"DOC-2": ["c001", "c002"]},
        )
        self.assertTrue(mask.is_chunk_authorized("DOC-2", "c001"))
        self.assertFalse(mask.is_chunk_authorized("DOC-2", "c002"))

    def test_default_deny_for_internal_and_default_allow_for_public(self) -> None:
        user = UserPrincipal("tenant_fin", "u_new", roles=(), department="hr", clearance="internal")
        ev_internal = self.service.evaluate_document(user, "tenant_fin", "DOC-INT", "internal")
        ev_public = self.service.evaluate_document(user, "tenant_fin", "DOC-PUB", "public")
        self.assertFalse(ev_internal.allowed)
        self.assertEqual(ev_internal.decision_reason, "DEFAULT_DENY_NO_ALLOW_RULE")
        self.assertTrue(ev_public.allowed)
        self.assertEqual(ev_public.decision_reason, "PUBLIC_TENANT_DEFAULT_ALLOW")

    def test_acl_epoch_hash_mutates_and_invalid_rules_rejected(self) -> None:
        epoch_0 = self.service.get_acl_epoch_hash("tenant_fin")
        res = self.service.upsert_rules(
            [AclPolicyRule("r1", "tenant_fin", "DOC-1", "role", "employee", "ALLOW")]
        )
        self.assertNotEqual(epoch_0, res["acl_epoch_hash"])
        with self.assertRaises(InvalidPayloadError):
            self.service.upsert_rules(
                [AclPolicyRule("r-bad", "tenant_fin", "DOC-1", "invalid_type", "x", "ALLOW")]
            )


if __name__ == "__main__":
    unittest.main()
