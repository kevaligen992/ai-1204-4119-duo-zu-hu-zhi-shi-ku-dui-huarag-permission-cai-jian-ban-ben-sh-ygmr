"""Unit tests for M1 doc_clause_chunker (including TRAP-45 Unicode offset round-trip)."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from tenant_rag_acl_guard.core.rag_acl_db import InvalidPayloadError, RagAclDatabase
from tenant_rag_acl_guard.doc_clause_chunker.contracts import ChunkingPolicy, DocumentPayload
from tenant_rag_acl_guard.doc_clause_chunker.service import DocClauseChunkerService


class TestDocClauseChunker(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="test_chunker_")
        self.db = RagAclDatabase(Path(self._tmp.name) / "chunker.db")
        self.service = DocClauseChunkerService(
            self.db,
            policy=ChunkingPolicy(max_clause_chars=120, overlap_chars=20, min_clause_chars=12),
        )

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_structured_heading_and_clause_hierarchy(self) -> None:
        raw = (
            "# 差旅规范\n\n"
            "## 第一章 住宿\n"
            "第1条 一线城市住宿上限850元。\n"
            "第2条 海外住宿上限240美元。\n"
            "## 第二章 审批\n"
            "2.1 普通申请3个工作日内审批完成。"
        )
        report = self.service.chunk_document(
            DocumentPayload("t1", "DOC-1", "r1", "差旅规范", raw)
        )
        self.assertTrue(report.offset_verified)
        self.assertEqual(report.chunk_count, 3)
        self.assertIn("第一章 住宿", report.chunks[0].section_path)
        self.assertEqual(report.chunks[0].clause_number, "第1条")
        self.assertIn("第二章 审批", report.chunks[2].section_path)
        self.assertEqual(report.chunks[2].clause_number, "2.1")

    def test_unicode_emoji_fullwidth_crlf_exact_offsets_trap45(self) -> None:
        """TRAP-45: NFKC/fullwidth/emoji/zero-width/CRLF normalization must never drift raw offsets."""
        raw = (
            "# 跨境补贴\uff08试行\uff09\r\n\r\n"
            "## １．驻外条款\r\n"
            "第1条\u200b 驻外补贴标准为 １２００ USD／月 🚀✨，按月核发。\r\n"
            "第2条\u200b 汇率波动超过５％时重新核定 📊。"
        )
        report = self.service.chunk_document(
            DocumentPayload("t1", "DOC-UNI", "r1", "跨境补贴", raw)
        )
        self.assertTrue(report.offset_verified)
        self.assertEqual(report.chunk_count, 2)
        for chunk in report.chunks:
            self.assertEqual(raw[chunk.char_start : chunk.char_end], chunk.raw_excerpt)
        self.assertIn("1200 USD/月", report.chunks[0].normalized_text)
        self.assertNotIn("\u200b", report.chunks[0].normalized_text)
        self.assertIn("🚀✨", raw[report.chunks[0].char_start : report.chunks[0].char_end])

    def test_long_clause_windowing_preserves_offsets_and_overlap(self) -> None:
        long_clause = (
            "第1条 "
            + "财务审核需核验电子增值税专用发票与行程单金额一致性，超标费用须附总监书面说明。" * 4
        )
        report = self.service.chunk_document(
            DocumentPayload("t1", "DOC-LONG", "r1", "长条款测试", long_clause)
        )
        self.assertGreaterEqual(report.chunk_count, 2)
        for chunk in report.chunks:
            self.assertEqual(long_clause[chunk.char_start : chunk.char_end], chunk.raw_excerpt)
        self.assertLess(report.chunks[1].char_start, report.chunks[0].char_end)

    def test_empty_document_rejected(self) -> None:
        with self.assertRaises(InvalidPayloadError):
            self.service.chunk_document(DocumentPayload("t1", "DOC-EMPTY", "r1", "空文档", "   \r\n\t "))

    def test_invalid_chunking_policy_rejected(self) -> None:
        with self.assertRaises(ValueError):
            ChunkingPolicy(max_clause_chars=50, overlap_chars=50).validate()

    def test_store_and_verify_chunks_in_sqlite_wal(self) -> None:
        raw = "# 安全制度\n第1条 远程办公必须启用硬件MFA认证。"
        report = self.service.chunk_document(DocumentPayload("t1", "DOC-SEC", "r1", "安全制度", raw))
        with self.db.transaction() as conn:
            conn.execute(
                """
                INSERT INTO doc_revisions (
                    tenant_id, doc_id, revision_id, title, classification, status,
                    effective_from, effective_until, lock_version, content_sha256,
                    raw_text, revoked_reason, created_at, updated_at
                ) VALUES ('t1', 'DOC-SEC', 'r1', '安全制度', 'public', 'ACTIVE',
                          '2026-01-01T00:00:00Z', NULL, 1, 'abc', ?, '', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')
                """,
                (raw,),
            )
            inserted = self.service.store_chunks_in_tx(conn, report.chunks)
        self.assertEqual(inserted, 1)
        stored = self.service.list_chunks("t1", "DOC-SEC", "r1")
        self.assertEqual(len(stored), 1)
        verify = self.service.verify_stored_offsets("t1", "DOC-SEC", "r1")
        self.assertTrue(verify["offset_verified"])


if __name__ == "__main__":
    unittest.main()
