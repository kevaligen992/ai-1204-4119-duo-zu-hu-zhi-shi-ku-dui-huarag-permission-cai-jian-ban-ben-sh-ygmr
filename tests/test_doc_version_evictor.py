"""Unit tests for M4 doc_version_evictor (TRAP-25 overlap, TRAP-26 optimistic lock, TRAP-54 cache hash)."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from tenant_rag_acl_guard.core.rag_acl_db import (
    InvalidPayloadError,
    OptimisticLockConflictError,
    RagAclDatabase,
    RevisionWindowOverlapError,
)
from tenant_rag_acl_guard.doc_clause_chunker.service import DocClauseChunkerService
from tenant_rag_acl_guard.doc_version_evictor.contracts import (
    RevisionIngestRequest,
    RevisionRevokeRequest,
)
from tenant_rag_acl_guard.doc_version_evictor.service import DocVersionEvictorService
from tenant_rag_acl_guard.tenant_acl_prefilter.contracts import AclPolicyRule
from tenant_rag_acl_guard.tenant_acl_prefilter.service import TenantAclPrefilterService


class TestDocVersionEvictor(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="test_evictor_")
        self.db = RagAclDatabase(Path(self._tmp.name) / "evictor.db")
        self.chunker = DocClauseChunkerService(self.db)
        self.acl = TenantAclPrefilterService(self.db)
        self.service = DocVersionEvictorService(self.db, self.chunker, self.acl)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_overlapping_effective_window_rejected_trap25(self) -> None:
        """TRAP-25: Concurrent ACTIVE revisions with overlapping [effective_from, effective_until) must fail."""
        self.service.ingest_revision(
            RevisionIngestRequest(
                tenant_id="tenant_fin",
                doc_id="FIN-TRV-001",
                revision_id="rev-1",
                title="差旅规范",
                raw_text="# 差旅规范\n第1条 一线城市住宿上限600元。",
                effective_from="2026-01-01T00:00:00Z",
                effective_until="2026-06-01T00:00:00Z",
            )
        )
        with self.assertRaises(RevisionWindowOverlapError):
            self.service.ingest_revision(
                RevisionIngestRequest(
                    tenant_id="tenant_fin",
                    doc_id="FIN-TRV-001",
                    revision_id="rev-conflict",
                    title="差旅规范冲突版",
                    raw_text="# 冲突版\n第1条 一线城市住宿上限700元。",
                    effective_from="2026-03-01T00:00:00Z",
                    effective_until="2026-09-01T00:00:00Z",
                    supersede_active=False,
                )
            )

    def test_adjacent_half_open_windows_allowed_and_supersede_trims_prior(self) -> None:
        self.service.ingest_revision(
            RevisionIngestRequest(
                tenant_id="tenant_fin",
                doc_id="FIN-TRV-002",
                revision_id="rev-1",
                title="补贴规范v1",
                raw_text="# 补贴规范v1\n第1条 餐补每日50元。",
                effective_from="2026-01-01T00:00:00Z",
                effective_until="2026-03-01T00:00:00Z",
            )
        )
        # Adjacent half-open boundary [2026-03-01, None) does NOT overlap [2026-01-01, 2026-03-01)
        self.service.ingest_revision(
            RevisionIngestRequest(
                tenant_id="tenant_fin",
                doc_id="FIN-TRV-002",
                revision_id="rev-2",
                title="补贴规范v2",
                raw_text="# 补贴规范v2\n第1条 餐补每日80元。",
                effective_from="2026-03-01T00:00:00Z",
                effective_until=None,
            )
        )
        # Explicit supersede_active=True atomically supersedes rev-2
        res = self.service.ingest_revision(
            RevisionIngestRequest(
                tenant_id="tenant_fin",
                doc_id="FIN-TRV-002",
                revision_id="rev-3",
                title="补贴规范v3",
                raw_text="# 补贴规范v3\n第1条 餐补每日100元。",
                effective_from="2026-05-01T00:00:00Z",
                effective_until=None,
                supersede_active=True,
            )
        )
        self.assertEqual(res["superseded_revisions"], ["rev-2"])
        snap = self.service.get_active_snapshot("tenant_fin", as_of="2026-06-01T00:00:00Z")
        self.assertEqual(snap.active_key_set(), {("FIN-TRV-002", "rev-3")})

    def test_optimistic_lock_prevents_stale_revocation_trap26(self) -> None:
        """TRAP-26: Revocation with stale expected_lock_version raises OptimisticLockConflictError."""
        self.service.ingest_revision(
            RevisionIngestRequest(
                tenant_id="tenant_fin",
                doc_id="FIN-LOCK-1",
                revision_id="rev-1",
                title="风控备忘录",
                raw_text="# 风控备忘录\n第1条 限额500万元。",
                effective_from="2026-01-01T00:00:00Z",
            )
        )
        first = self.service.revoke_revision(
            RevisionRevokeRequest("tenant_fin", "FIN-LOCK-1", "rev-1", expected_lock_version=1, reason="COMPLIANCE_HOLD")
        )
        self.assertEqual(first["new_lock_version"], 2)
        with self.assertRaises(OptimisticLockConflictError):
            self.service.revoke_revision(
                RevisionRevokeRequest("tenant_fin", "FIN-LOCK-1", "rev-1", expected_lock_version=1, reason="STALE_CALL")
            )

    def test_corpus_state_hash_changes_on_acl_and_revision_mutations_trap54(self) -> None:
        """TRAP-54: Composite corpus_state_hash must change on both revision and ACL mutations."""
        self.service.ingest_revision(
            RevisionIngestRequest(
                tenant_id="tenant_fin",
                doc_id="FIN-CACHE-1",
                revision_id="rev-1",
                title="缓存测试规范",
                raw_text="# 缓存测试\n第1条 默认有效期30天。",
                effective_from="2026-01-01T00:00:00Z",
            )
        )
        h1 = self.service.get_active_snapshot("tenant_fin", as_of="2026-02-01T00:00:00Z").corpus_state_hash
        self.acl.upsert_rules([AclPolicyRule("r-c1", "tenant_fin", "FIN-CACHE-1", "role", "employee", "ALLOW")])
        h2 = self.service.get_active_snapshot("tenant_fin", as_of="2026-02-01T00:00:00Z").corpus_state_hash
        self.assertNotEqual(h1, h2)

        self.service.revoke_revision(
            RevisionRevokeRequest("tenant_fin", "FIN-CACHE-1", "rev-1", expected_lock_version=1)
        )
        h3 = self.service.get_active_snapshot("tenant_fin", as_of="2026-02-01T00:00:00Z").corpus_state_hash
        self.assertNotEqual(h2, h3)

    def test_inverted_effective_window_rejected(self) -> None:
        with self.assertRaises(InvalidPayloadError):
            self.service.ingest_revision(
                RevisionIngestRequest(
                    tenant_id="tenant_fin",
                    doc_id="FIN-BAD-WIN",
                    revision_id="rev-1",
                    title="无效窗口",
                    raw_text="# 无效\n第1条 测试。",
                    effective_from="2026-05-01T00:00:00Z",
                    effective_until="2026-05-01T00:00:00Z",
                )
            )

    def test_future_and_expired_revisions_evicted_at_query_time(self) -> None:
        self.service.ingest_revision(
            RevisionIngestRequest(
                tenant_id="tenant_fin",
                doc_id="FIN-TIME-1",
                revision_id="rev-old",
                title="旧版",
                raw_text="# 旧版\n第1条 2025年标准。",
                effective_from="2025-01-01T00:00:00Z",
                effective_until="2026-01-01T00:00:00Z",
            )
        )
        self.service.ingest_revision(
            RevisionIngestRequest(
                tenant_id="tenant_fin",
                doc_id="FIN-TIME-1",
                revision_id="rev-future",
                title="未来版",
                raw_text="# 未来版\n第1条 2027年标准。",
                effective_from="2027-01-01T00:00:00Z",
                effective_until=None,
            )
        )
        snap = self.service.get_active_snapshot("tenant_fin", as_of="2026-06-01T00:00:00Z")
        self.assertEqual(len(snap.active_revisions), 0)
        self.assertEqual(len(snap.evicted_revisions), 2)


if __name__ == "__main__":
    unittest.main()
