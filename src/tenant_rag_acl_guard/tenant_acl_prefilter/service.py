"""Service facade for SQLite-backed row-level ACL pre-filtering and epoch tracking."""

from __future__ import annotations

import json
import sqlite3

from tenant_rag_acl_guard.core.rag_acl_db import InvalidPayloadError, RagAclDatabase, utc_now_iso

from .acl_policy_engine import (
    DEFAULT_CLASSIFICATION_RANKS,
    compute_acl_epoch_hash,
    evaluate_row_access,
    validate_acl_rule,
)
from .contracts import AclEvaluation, AclPolicyRule, PrefilterMask, UserPrincipal


class TenantAclPrefilterService:
    """Stores ACL rules in SQLite WAL and computes authorized doc/chunk pre-filter masks."""

    def __init__(
        self,
        db: RagAclDatabase,
        classification_ranks: dict[str, int] | None = None,
        default_deny_min_rank: int = 1,
    ) -> None:
        self.db = db
        self.classification_ranks = dict(classification_ranks or DEFAULT_CLASSIFICATION_RANKS)
        self.default_deny_min_rank = default_deny_min_rank

    def _refresh_epoch_in_tx(self, conn: sqlite3.Connection, tenant_id: str) -> tuple[int, str]:
        row = conn.execute(
            "SELECT acl_version FROM acl_epochs WHERE tenant_id = ?",
            (tenant_id,),
        ).fetchone()
        next_version = (int(row["acl_version"]) + 1) if row else 1
        rule_rows = conn.execute(
            """
            SELECT rule_id, tenant_id, doc_id, chunk_id, subject_type,
                   subject_value, effect, priority, updated_by, updated_at
            FROM acl_rules
            WHERE tenant_id = ?
            ORDER BY rule_id ASC
            """,
            (tenant_id,),
        ).fetchall()
        rules = [self._row_to_rule(r) for r in rule_rows]
        epoch_hash = compute_acl_epoch_hash(tenant_id, next_version, rules)
        now_iso = utc_now_iso()
        conn.execute(
            """
            INSERT INTO acl_epochs (tenant_id, acl_version, epoch_hash, updated_at)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(tenant_id) DO UPDATE SET
                acl_version = excluded.acl_version,
                epoch_hash = excluded.epoch_hash,
                updated_at = excluded.updated_at
            """,
            (tenant_id, next_version, epoch_hash, now_iso),
        )
        return next_version, epoch_hash

    @staticmethod
    def _row_to_rule(row: sqlite3.Row) -> AclPolicyRule:
        return AclPolicyRule(
            rule_id=row["rule_id"],
            tenant_id=row["tenant_id"],
            doc_id=row["doc_id"],
            chunk_id=row["chunk_id"],
            subject_type=row["subject_type"],
            subject_value=row["subject_value"],
            effect=row["effect"],
            priority=int(row["priority"]),
            updated_by=row["updated_by"],
            updated_at=row["updated_at"],
        )

    def upsert_rules(self, rules: list[AclPolicyRule], actor_id: str = "acl_admin") -> dict[str, object]:
        if not rules:
            raise InvalidPayloadError("At least one ACL rule is required")
        tenants = {r.tenant_id for r in rules}
        if len(tenants) != 1:
            raise InvalidPayloadError("Batch ACL update must target exactly one tenant_id")
        tenant_id = next(iter(tenants))
        now_iso = utc_now_iso()
        for rule in rules:
            try:
                validate_acl_rule(rule)
            except ValueError as exc:
                raise InvalidPayloadError(str(exc)) from exc

        with self.db.transaction() as conn:
            for rule in rules:
                conn.execute(
                    """
                    INSERT INTO acl_rules (
                        rule_id, tenant_id, doc_id, chunk_id, subject_type,
                        subject_value, effect, priority, updated_by, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(rule_id) DO UPDATE SET
                        tenant_id = excluded.tenant_id,
                        doc_id = excluded.doc_id,
                        chunk_id = excluded.chunk_id,
                        subject_type = excluded.subject_type,
                        subject_value = excluded.subject_value,
                        effect = excluded.effect,
                        priority = excluded.priority,
                        updated_by = excluded.updated_by,
                        updated_at = excluded.updated_at
                    """,
                    (
                        rule.rule_id,
                        rule.tenant_id,
                        rule.doc_id,
                        rule.chunk_id,
                        rule.subject_type.lower(),
                        rule.subject_value.strip(),
                        rule.effect.upper(),
                        rule.priority,
                        actor_id or rule.updated_by,
                        now_iso,
                    ),
                )
            acl_version, epoch_hash = self._refresh_epoch_in_tx(conn, tenant_id)
            conn.execute(
                """
                INSERT INTO acl_audit_events (
                    tenant_id, event_type, target_doc_id, target_revision_id,
                    actor_id, detail_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    tenant_id,
                    "ACL_UPDATED",
                    ",".join(sorted({r.doc_id for r in rules})),
                    "*",
                    actor_id,
                    json.dumps(
                        {
                            "rule_ids": [r.rule_id for r in rules],
                            "acl_version": acl_version,
                            "epoch_hash": epoch_hash,
                        },
                        ensure_ascii=False,
                    ),
                    now_iso,
                ),
            )
            conn.execute("DELETE FROM retrieval_cache WHERE tenant_id = ?", (tenant_id,))

        return {
            "tenant_id": tenant_id,
            "updated_rules": len(rules),
            "acl_version": acl_version,
            "acl_epoch_hash": epoch_hash,
        }

    def get_acl_epoch_hash(self, tenant_id: str) -> str:
        with self.db.transaction() as conn:
            row = conn.execute(
                "SELECT epoch_hash FROM acl_epochs WHERE tenant_id = ?",
                (tenant_id,),
            ).fetchone()
            if row:
                return str(row["epoch_hash"])
            _, epoch_hash = self._refresh_epoch_in_tx(conn, tenant_id)
            return epoch_hash

    def list_rules(self, tenant_id: str, doc_id: str | None = None) -> list[AclPolicyRule]:
        with self.db.transaction() as conn:
            if doc_id:
                rows = conn.execute(
                    """
                    SELECT rule_id, tenant_id, doc_id, chunk_id, subject_type,
                           subject_value, effect, priority, updated_by, updated_at
                    FROM acl_rules
                    WHERE tenant_id = ? AND doc_id = ?
                    ORDER BY priority DESC, rule_id ASC
                    """,
                    (tenant_id, doc_id),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT rule_id, tenant_id, doc_id, chunk_id, subject_type,
                           subject_value, effect, priority, updated_by, updated_at
                    FROM acl_rules
                    WHERE tenant_id = ?
                    ORDER BY doc_id ASC, priority DESC, rule_id ASC
                    """,
                    (tenant_id,),
                ).fetchall()
        return [self._row_to_rule(r) for r in rows]

    def evaluate_document(
        self,
        principal: UserPrincipal,
        doc_tenant_id: str,
        doc_id: str,
        doc_classification: str,
        chunk_id: str = "*",
    ) -> AclEvaluation:
        rules = self.list_rules(doc_tenant_id, doc_id=doc_id)
        return evaluate_row_access(
            principal=principal,
            doc_tenant_id=doc_tenant_id,
            doc_id=doc_id,
            doc_classification=doc_classification,
            rules=rules,
            chunk_id=chunk_id,
            rank_map=self.classification_ranks,
            default_deny_min_rank=self.default_deny_min_rank,
        )

    def build_prefilter_mask(
        self,
        principal: UserPrincipal,
        candidate_docs: list[tuple[str, str, str]],
        chunk_ids_by_doc: dict[str, list[str]] | None = None,
    ) -> PrefilterMask:
        """Build authorized doc/chunk whitelist strictly BEFORE lexical or vector retrieval."""
        all_rules = self.list_rules(principal.tenant_id)
        rules_by_doc: dict[str, list[AclPolicyRule]] = {}
        for rule in all_rules:
            rules_by_doc.setdefault(rule.doc_id, []).append(rule)

        allowed_docs: set[str] = set()
        denied_chunks: set[str] = set()
        blocked_reasons: dict[str, str] = {}

        for doc_tenant_id, doc_id, doc_cls in candidate_docs:
            doc_rules = rules_by_doc.get(doc_id, []) if doc_tenant_id == principal.tenant_id else []
            doc_eval = evaluate_row_access(
                principal=principal,
                doc_tenant_id=doc_tenant_id,
                doc_id=doc_id,
                doc_classification=doc_cls,
                rules=doc_rules,
                chunk_id="*",
                rank_map=self.classification_ranks,
                default_deny_min_rank=self.default_deny_min_rank,
            )
            if not doc_eval.allowed:
                blocked_reasons[doc_id] = doc_eval.decision_reason
                continue
            allowed_docs.add(doc_id)
            if chunk_ids_by_doc and doc_id in chunk_ids_by_doc:
                for cid in chunk_ids_by_doc[doc_id]:
                    chunk_eval = evaluate_row_access(
                        principal=principal,
                        doc_tenant_id=doc_tenant_id,
                        doc_id=doc_id,
                        doc_classification=doc_cls,
                        rules=doc_rules,
                        chunk_id=cid,
                        rank_map=self.classification_ranks,
                        default_deny_min_rank=self.default_deny_min_rank,
                    )
                    if not chunk_eval.allowed:
                        denied_chunks.add(cid)

        epoch_hash = self.get_acl_epoch_hash(principal.tenant_id)
        return PrefilterMask(
            tenant_id=principal.tenant_id,
            principal_fingerprint=principal.fingerprint(),
            acl_epoch_hash=epoch_hash,
            allowed_doc_ids=allowed_docs,
            denied_chunk_ids=denied_chunks,
            blocked_doc_reasons=blocked_reasons,
        )
