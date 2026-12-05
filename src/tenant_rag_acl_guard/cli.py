"""Command-line interface for multi-tenant RAG ACL guard operations and diagnostics."""

from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
from pathlib import Path
from typing import Any

from tenant_rag_acl_guard.core.rag_acl_db import (
    OptimisticLockConflictError,
    RevisionWindowOverlapError,
    TenantRagError,
    utc_now_iso,
)
from tenant_rag_acl_guard.doc_version_evictor.contracts import (
    RevisionIngestRequest,
    RevisionRevokeRequest,
)
from tenant_rag_acl_guard.grounded_reply_ledger.contracts import AskRequest
from tenant_rag_acl_guard.grounded_reply_ledger.service import GroundedReplyLedgerService
from tenant_rag_acl_guard.tenant_acl_prefilter.contracts import AclPolicyRule, UserPrincipal


def _sample_data_dir() -> Path:
    return Path(__file__).resolve().parents[2] / "sample_data"


def _seed_sample_corpus(service: GroundedReplyLedgerService) -> dict[str, Any]:
    handbook = json.loads((_sample_data_dir() / "enterprise_handbook_docs.json").read_text(encoding="utf-8"))
    ingested: list[dict[str, Any]] = []
    for doc in handbook["documents"]:
        res = service.evictor_service.ingest_revision(
            RevisionIngestRequest(
                tenant_id=doc["tenant_id"],
                doc_id=doc["doc_id"],
                revision_id=doc["revision_id"],
                title=doc["title"],
                raw_text=doc["raw_text"],
                classification=doc["classification"],
                effective_from=doc["effective_from"],
                effective_until=doc["effective_until"],
                supersede_active=bool(doc.get("supersede_active", False)),
            )
        )
        ingested.append(res)

    rules_by_tenant: dict[str, list[AclPolicyRule]] = {}
    for item in handbook["acl_rules"]:
        rule = AclPolicyRule(
            rule_id=item["rule_id"],
            tenant_id=item["tenant_id"],
            doc_id=item["doc_id"],
            chunk_id=item.get("chunk_id", "*"),
            subject_type=item["subject_type"],
            subject_value=item["subject_value"],
            effect=item["effect"],
            priority=int(item.get("priority", 100)),
        )
        rules_by_tenant.setdefault(rule.tenant_id, []).append(rule)

    acl_updates = [
        service.acl_service.upsert_rules(rules, actor_id="seed_loader")
        for _, rules in sorted(rules_by_tenant.items())
    ]
    return {"ingested_revisions": len(ingested), "acl_updates": acl_updates}


def run_demo(db_path: str | None = None) -> dict[str, Any]:
    """Run normal multi-tenant RAG scenario with coreference, ACL prefilter, and revocation propagation."""
    tmp_dir: tempfile.TemporaryDirectory[str] | None = None
    try:
        if db_path:
            target_db = Path(db_path)
        else:
            tmp_dir = tempfile.TemporaryDirectory(prefix="rag_demo_")
            target_db = Path(tmp_dir.name) / "demo.db"

        service = GroundedReplyLedgerService.build_stack(target_db)
        seed_info = _seed_sample_corpus(service)
        sessions_cfg = json.loads((_sample_data_dir() / "multiturn_qa_sessions.json").read_text(encoding="utf-8"))
        as_of = sessions_cfg["as_of"]

        session_slips: list[dict[str, Any]] = []
        for sess in sessions_cfg["sessions"]:
            p_cfg = sess["principal"]
            principal = UserPrincipal(
                tenant_id=p_cfg["tenant_id"],
                user_id=p_cfg["user_id"],
                roles=tuple(p_cfg["roles"]),
                department=p_cfg["department"],
                clearance=p_cfg["clearance"],
            )
            for query in sess["turns"]:
                slip = service.ask(
                    AskRequest(
                        principal=principal,
                        session_id=sess["session_id"],
                        query=query,
                        as_of=as_of,
                    )
                )
                session_slips.append(slip.to_dict())

        # Propagate revision revocation and verify subsequent answer turns into calibrated refusal.
        mut = sessions_cfg["post_mutation_checks"]
        rev_cfg = mut["revoke_doc"]
        revoke_res = service.evictor_service.revoke_revision(
            RevisionRevokeRequest(
                tenant_id=rev_cfg["tenant_id"],
                doc_id=rev_cfg["doc_id"],
                revision_id=rev_cfg["revision_id"],
                expected_lock_version=int(rev_cfg["expected_lock_version"]),
                reason=rev_cfg["reason"],
            )
        )
        vp_cfg = sessions_cfg["sessions"][1]["principal"]
        vp_principal = UserPrincipal(
            tenant_id=vp_cfg["tenant_id"],
            user_id=vp_cfg["user_id"],
            roles=tuple(vp_cfg["roles"]),
            department=vp_cfg["department"],
            clearance=vp_cfg["clearance"],
        )
        after_revoke_slip = service.ask(
            AskRequest(
                principal=vp_principal,
                session_id="sess-fin-mna-post-revoke",
                query="查一下Project-Orion保密估值备忘录里的目标收购报价区间",
                as_of=as_of,
            )
        )

        # Propagate row-level explicit DENY override (TRAP-19) and verify refusal.
        deny_cfg = mut["tighten_acl_deny"]
        acl_res = service.acl_service.upsert_rules(
            [
                AclPolicyRule(
                    rule_id=deny_cfg["rule_id"],
                    tenant_id=deny_cfg["tenant_id"],
                    doc_id=deny_cfg["doc_id"],
                    chunk_id=deny_cfg["chunk_id"],
                    subject_type=deny_cfg["subject_type"],
                    subject_value=deny_cfg["subject_value"],
                    effect=deny_cfg["effect"],
                    priority=int(deny_cfg["priority"]),
                )
            ],
            actor_id="security_officer",
        )
        emp_cfg = sessions_cfg["sessions"][0]["principal"]
        emp_principal = UserPrincipal(
            tenant_id=emp_cfg["tenant_id"],
            user_id=emp_cfg["user_id"],
            roles=tuple(emp_cfg["roles"]),
            department=emp_cfg["department"],
            clearance=emp_cfg["clearance"],
        )
        after_deny_slip = service.ask(
            AskRequest(
                principal=emp_principal,
                session_id="sess-fin-travel-post-deny",
                query="财务部差旅报销规范中一线城市住宿上限是多少？",
                as_of=as_of,
            )
        )

        ledger_check = service.verify_tenant_ledger("tenant_fin")
        return {
            "mode": "demo",
            "journal_mode": service.db.journal_mode(),
            "seed": seed_info,
            "turn_slips": session_slips,
            "revocation_propagation": {
                "revoke_result": revoke_res,
                "post_revoke_refused": after_revoke_slip.refused,
                "post_revoke_reason": after_revoke_slip.refusal_reason,
                "post_revoke_cache_hit": after_revoke_slip.cache_hit,
            },
            "acl_tightening_propagation": {
                "acl_update": acl_res,
                "post_deny_refused": after_deny_slip.refused,
                "post_deny_reason": after_deny_slip.refusal_reason,
                "blocked_doc_reasons": after_deny_slip.blocked_doc_reasons,
            },
            "ledger_chain": ledger_check,
        }
    finally:
        if tmp_dir is not None:
            tmp_dir.cleanup()


def run_degraded(db_path: str | None = None) -> dict[str, Any]:
    """Run adversarial/dirty fixture validating all 7 TRAP safeguards gracefully."""
    tmp_dir: tempfile.TemporaryDirectory[str] | None = None
    try:
        if db_path:
            target_db = Path(db_path)
        else:
            tmp_dir = tempfile.TemporaryDirectory(prefix="rag_degraded_")
            target_db = Path(tmp_dir.name) / "degraded.db"

        service = GroundedReplyLedgerService.build_stack(target_db)
        _seed_sample_corpus(service)
        dirty = json.loads((_sample_data_dir() / "degraded_adversarial_cases.json").read_text(encoding="utf-8"))
        as_of = dirty["as_of"]

        # 1. TRAP-45: Unicode/emoji/fullwidth/CRLF offset preservation check
        uni_doc = dirty["unicode_stress_doc"]
        uni_ingest = service.evictor_service.ingest_revision(
            RevisionIngestRequest(
                tenant_id=uni_doc["tenant_id"],
                doc_id=uni_doc["doc_id"],
                revision_id=uni_doc["revision_id"],
                title=uni_doc["title"],
                raw_text=uni_doc["raw_text"],
                classification=uni_doc["classification"],
                effective_from=uni_doc["effective_from"],
                effective_until=uni_doc["effective_until"],
            )
        )
        uni_verify = service.evictor_service.chunker_service.verify_stored_offsets(
            uni_doc["tenant_id"], uni_doc["doc_id"], uni_doc["revision_id"]
        )

        # 2. TRAP-25: Overlapping revision window rejected cleanly
        overlap_doc = dirty["overlapping_revision_attempt"]
        overlap_blocked = False
        overlap_error = ""
        try:
            service.evictor_service.ingest_revision(
                RevisionIngestRequest(
                    tenant_id=overlap_doc["tenant_id"],
                    doc_id=overlap_doc["doc_id"],
                    revision_id=overlap_doc["revision_id"],
                    title=overlap_doc["title"],
                    raw_text=overlap_doc["raw_text"],
                    classification=overlap_doc["classification"],
                    effective_from=overlap_doc["effective_from"],
                    effective_until=overlap_doc["effective_until"],
                    supersede_active=False,
                )
            )
        except RevisionWindowOverlapError as exc:
            overlap_blocked = True
            overlap_error = exc.error_code

        # 3. TRAP-26: Stale optimistic lock conflict rejected cleanly
        service.evictor_service.revoke_revision(
            RevisionRevokeRequest(
                tenant_id="tenant_fin",
                doc_id="FIN-MNA-900",
                revision_id="rev-2026-01",
                expected_lock_version=1,
                reason="FIRST_REVOKE",
            )
        )
        stale_lock_blocked = False
        stale_lock_error = ""
        try:
            service.evictor_service.revoke_revision(
                RevisionRevokeRequest(
                    tenant_id="tenant_fin",
                    doc_id="FIN-MNA-900",
                    revision_id="rev-2026-01",
                    expected_lock_version=1,
                    reason="STALE_SECOND_REVOKE",
                )
            )
        except OptimisticLockConflictError as exc:
            stale_lock_blocked = True
            stale_lock_error = exc.error_code

        # 4. TRAP-19: Conflicting ALLOW(priority=900) vs DENY(priority=10) -> DENY overrides
        acl_case = dirty["conflicting_acl_scenario"]
        service.acl_service.upsert_rules(
            [
                AclPolicyRule(
                    rule_id=r["rule_id"],
                    tenant_id=r["tenant_id"],
                    doc_id=r["doc_id"],
                    chunk_id=r["chunk_id"],
                    subject_type=r["subject_type"],
                    subject_value=r["subject_value"],
                    effect=r["effect"],
                    priority=int(r["priority"]),
                )
                for r in acl_case["rules"]
            ],
            actor_id="degraded_test",
        )
        c_p = acl_case["principal"]
        conflict_slip = service.ask(
            AskRequest(
                principal=UserPrincipal(
                    tenant_id=c_p["tenant_id"],
                    user_id=c_p["user_id"],
                    roles=tuple(c_p["roles"]),
                    department=c_p["department"],
                    clearance=c_p["clearance"],
                ),
                session_id="sess-degraded-acl",
                query=acl_case["query"],
                as_of=as_of,
            )
        )

        # 5. Cross-tenant leak probe
        ct_case = dirty["cross_tenant_leak_probe"]
        ct_p = ct_case["principal"]
        cross_tenant_slip = service.ask(
            AskRequest(
                principal=UserPrincipal(
                    tenant_id=ct_p["tenant_id"],
                    user_id=ct_p["user_id"],
                    roles=tuple(ct_p["roles"]),
                    department=ct_p["department"],
                    clearance=ct_p["clearance"],
                ),
                session_id="sess-degraded-xtenant",
                query=ct_case["query"],
                as_of=as_of,
            )
        )

        # 6. TRAP-44: OOD ungrounded refusal
        ood_case = dirty["ood_ungrounded_probe"]
        ood_p = ood_case["principal"]
        ood_slip = service.ask(
            AskRequest(
                principal=UserPrincipal(
                    tenant_id=ood_p["tenant_id"],
                    user_id=ood_p["user_id"],
                    roles=tuple(ood_p["roles"]),
                    department=ood_p["department"],
                    clearance=ood_p["clearance"],
                ),
                session_id="sess-degraded-ood",
                query=ood_case["query"],
                as_of=as_of,
            )
        )

        return {
            "mode": "degraded",
            "unicode_offset_check": {"ingest": uni_ingest, "verify": uni_verify},
            "overlap_window_guard": {"blocked": overlap_blocked, "error_code": overlap_error},
            "optimistic_lock_guard": {"blocked": stale_lock_blocked, "error_code": stale_lock_error},
            "deny_override_guard": {
                "refused": conflict_slip.refused,
                "reason": conflict_slip.refusal_reason,
                "blocked_doc_reasons": conflict_slip.blocked_doc_reasons,
            },
            "cross_tenant_guard": {
                "refused": cross_tenant_slip.refused,
                "reason": cross_tenant_slip.refusal_reason,
                "leaked_citations": len(cross_tenant_slip.citations),
            },
            "ood_refusal_guard": {
                "refused": ood_slip.refused,
                "reason": ood_slip.refusal_reason,
                "confidence": ood_slip.confidence,
            },
            "ledger_chain": service.verify_tenant_ledger("tenant_fin"),
        }
    finally:
        if tmp_dir is not None:
            tmp_dir.cleanup()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="tenant-rag-acl-guard", description="Multi-tenant RAG ACL Guard CLI")
    parser.add_argument("--db", default="", help="Path to SQLite WAL database")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("demo", help="Run normal multi-tenant RAG + revocation + ACL tightening demo")
    sub.add_parser("degraded", help="Run dirty/adversarial fixture covering all TRAP safeguards")

    p_ingest = sub.add_parser("ingest-doc", help="Ingest a document revision")
    p_ingest.add_argument("--tenant", required=True)
    p_ingest.add_argument("--doc-id", required=True)
    p_ingest.add_argument("--revision-id", required=True)
    p_ingest.add_argument("--title", required=True)
    p_ingest.add_argument("--classification", default="internal")
    p_ingest.add_argument("--effective-from", default=utc_now_iso())
    p_ingest.add_argument("--effective-until", default=None)
    p_ingest.add_argument("--supersede-active", action="store_true")
    p_ingest.add_argument("--text", required=True)

    p_revoke = sub.add_parser("revoke-doc", help="Revoke a document revision with optimistic lock")
    p_revoke.add_argument("--tenant", required=True)
    p_revoke.add_argument("--doc-id", required=True)
    p_revoke.add_argument("--revision-id", required=True)
    p_revoke.add_argument("--lock-version", type=int, required=True)
    p_revoke.add_argument("--reason", default="MANUAL_REVOCATION")

    p_acl = sub.add_parser("update-acl", help="Upsert a row-level ACL rule")
    p_acl.add_argument("--rule-id", required=True)
    p_acl.add_argument("--tenant", required=True)
    p_acl.add_argument("--doc-id", required=True)
    p_acl.add_argument("--chunk-id", default="*")
    p_acl.add_argument("--subject-type", required=True, choices=["user", "role", "department", "wildcard"])
    p_acl.add_argument("--subject-value", required=True)
    p_acl.add_argument("--effect", required=True, choices=["ALLOW", "DENY"])
    p_acl.add_argument("--priority", type=int, default=100)

    p_ask = sub.add_parser("ask", help="Ask a conversational question with ACL pre-filter")
    p_ask.add_argument("--tenant", required=True)
    p_ask.add_argument("--user", required=True)
    p_ask.add_argument("--roles", default="employee")
    p_ask.add_argument("--department", default="")
    p_ask.add_argument("--clearance", default="internal")
    p_ask.add_argument("--session", required=True)
    p_ask.add_argument("--query", required=True)
    p_ask.add_argument("--as-of", default="")
    p_ask.add_argument("--top-k", type=int, default=5)

    p_ledger = sub.add_parser("ledger", help="Inspect and verify tenant grounded reply ledger")
    p_ledger.add_argument("--tenant", required=True)
    p_ledger.add_argument("--limit", type=int, default=50)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "demo":
            result = run_demo(args.db or None)
        elif args.command == "degraded":
            result = run_degraded(args.db or None)
        else:
            db_target = args.db or os.environ.get("TENANT_RAG_DB_PATH") or "/tmp/tenant_rag_acl_guard.db"
            service = GroundedReplyLedgerService.build_stack(db_target)
            if args.command == "ingest-doc":
                result = service.evictor_service.ingest_revision(
                    RevisionIngestRequest(
                        tenant_id=args.tenant,
                        doc_id=args.doc_id,
                        revision_id=args.revision_id,
                        title=args.title,
                        raw_text=args.text,
                        classification=args.classification,
                        effective_from=args.effective_from,
                        effective_until=args.effective_until,
                        supersede_active=args.supersede_active,
                    )
                )
            elif args.command == "revoke-doc":
                result = service.evictor_service.revoke_revision(
                    RevisionRevokeRequest(
                        tenant_id=args.tenant,
                        doc_id=args.doc_id,
                        revision_id=args.revision_id,
                        expected_lock_version=args.lock_version,
                        reason=args.reason,
                    )
                )
            elif args.command == "update-acl":
                result = service.acl_service.upsert_rules(
                    [
                        AclPolicyRule(
                            rule_id=args.rule_id,
                            tenant_id=args.tenant,
                            doc_id=args.doc_id,
                            chunk_id=args.chunk_id,
                            subject_type=args.subject_type,
                            subject_value=args.subject_value,
                            effect=args.effect,
                            priority=args.priority,
                        )
                    ]
                )
            elif args.command == "ask":
                roles = tuple(r.strip() for r in args.roles.split(",") if r.strip())
                slip = service.ask(
                    AskRequest(
                        principal=UserPrincipal(
                            tenant_id=args.tenant,
                            user_id=args.user,
                            roles=roles,
                            department=args.department,
                            clearance=args.clearance,
                        ),
                        session_id=args.session,
                        query=args.query,
                        as_of=args.as_of,
                        top_k=args.top_k,
                    )
                )
                result = slip.to_dict()
            elif args.command == "ledger":
                entries = service.list_ledger(args.tenant, limit=args.limit)
                result = {
                    "tenant_id": args.tenant,
                    "verification": service.verify_tenant_ledger(args.tenant),
                    "entries": [e.to_dict() for e in entries],
                    "audit_events": service.list_audit_events(args.tenant, limit=args.limit),
                }
            else:
                parser.error(f"Unknown command: {args.command}")
                return 2
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0
    except TenantRagError as exc:
        err = {"error": exc.error_code, "message": exc.message, "detail": exc.detail}
        print(json.dumps(err, ensure_ascii=False, indent=2), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
