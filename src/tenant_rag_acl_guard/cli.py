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
        revoke_res = service.revoke_document(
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
        acl_res = service.update_acl_rules(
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


def run_entity_memory_scenario(db_path: str | None = None) -> dict[str, Any]:
    """Exercise the M8 entity-memory ruling: mid-session 撤权/撤稿, masking, binding, probes, idempotency."""
    from tenant_rag_acl_guard.api import dispatch_rag_api

    tmp_dir: tempfile.TemporaryDirectory[str] | None = None
    try:
        if db_path:
            target_db = Path(db_path)
        else:
            tmp_dir = tempfile.TemporaryDirectory(prefix="rag_entity_memory_")
            target_db = Path(tmp_dir.name) / "entity_memory.db"

        service = GroundedReplyLedgerService.build_stack(target_db)
        _seed_sample_corpus(service)
        cfg = json.loads(
            (_sample_data_dir() / "entity_memory_revocation.json").read_text(encoding="utf-8")
        )
        as_of = cfg["as_of"]
        checks: dict[str, bool] = {}
        report: dict[str, Any] = {"mode": "entity_memory", "journal_mode": service.db.journal_mode()}

        # ---- Scenario A: employee legally asks about Project-Orion, then permission is revoked ----
        rev_perm = cfg["revoke_permission"]
        tenant_id = rev_perm["tenant_id"]
        sess_a = rev_perm["session_id"]
        emp = UserPrincipal(**rev_perm["employee"])

        service.acl_service.upsert_rules(
            [AclPolicyRule(**rev_perm["initial_allow_rule"])], actor_id="seed_loader"
        )
        turn1 = service.ask(
            AskRequest(principal=emp, session_id=sess_a, query=rev_perm["turn1"], as_of=as_of)
        )
        checks["legal_turn1_grounded"] = (
            not turn1.refused and len(turn1.citations) >= 1 and "Project-Orion" in turn1.reply_text
        )
        scenario_a: dict[str, Any] = {
            "legal_turn1": {
                "refused": turn1.refused,
                "citation_count": len(turn1.citations),
                "project_name_in_reply": "Project-Orion" in turn1.reply_text,
                "ledger_id": turn1.ledger_id,
            }
        }

        # 撤权 instant: explicit user DENY -> system adjudicates entity disposition with reasons.
        deny_result = service.update_acl_rules(
            [AclPolicyRule(**rev_perm["revoke_deny_rule"])], actor_id=rev_perm["deny_actor"]
        )
        adj_a = next(
            (r for r in deny_result["entity_memory_adjudication"] if r["session_id"] == sess_a),
            None,
        )
        # The public report masks entity text; the server-side forensic rows retain the raw entity.
        raw_dispositions_a = service.entity_guard.list_dispositions(tenant_id, sess_a)
        raw_project_a = next(
            (d for d in raw_dispositions_a if d.entity_text == "Project-Orion"), None
        )
        checks["adjudication_written_with_reason"] = bool(
            raw_project_a is not None
            and raw_project_a.reason_code == "EXPLICIT_DENY_RULE_MATCHES_ACCOUNT"
            and raw_project_a.trigger_type == "ACL_PERMISSION_REVOKED"
            and raw_project_a.disposition == "DYNAMIC_MASK"
            and bool(raw_project_a.reason_detail)
        )
        checks["mask_coverage_verified"] = bool((adj_a or {}).get("mask_verification", {}).get("verified"))
        scenario_a["revoke_adjudication"] = {
            "adjudicated_sessions": deny_result["entity_memory_adjudicated_sessions"],
            "public_report": adj_a,
            "forensic_project_disposition": raw_project_a.to_dict(public_view=False)
            if raw_project_a
            else None,
        }

        # Follow-up pronoun question (the leak vector via coreference) with idempotency key.
        followup = service.ask(
            AskRequest(
                principal=emp,
                session_id=sess_a,
                query=rev_perm["followup_turn"],
                as_of=as_of,
                idempotency_key=rev_perm["followup_idempotency_key"],
            )
        )
        followup_blob = json.dumps(followup.to_dict(), ensure_ascii=False)
        checks["followup_refused_entity_access_revoked"] = (
            followup.refused and followup.refusal_reason == "ENTITY_ACCESS_REVOKED"
        )
        checks["followup_slip_has_no_raw_project_name"] = "Project-Orion" not in followup_blob
        checks["followup_rewrite_uses_mask_token"] = "[REDACTED_ENTITY_" in followup.rewritten_query
        checks["followup_not_persisted_to_memory"] = followup.memory_persisted is False
        scenario_a["followup"] = {
            "refused": followup.refused,
            "refusal_reason": followup.refusal_reason,
            "rewritten_query": followup.rewritten_query,
            "reply_text": followup.reply_text,
            "raw_project_in_slip_json": "Project-Orion" in followup_blob,
            "memory_persisted": followup.memory_persisted,
            "ledger_id": followup.ledger_id,
            "entity_disposition_reason": followup.entity_disposition_reason,
        }

        # Retry the same idempotent request -> replay, no duplicate ledger/dialog effects.
        retry = service.ask(
            AskRequest(
                principal=emp,
                session_id=sess_a,
                query=rev_perm["followup_turn"],
                as_of=as_of,
                idempotency_key=rev_perm["followup_idempotency_key"],
            )
        )
        checks["idempotent_retry_replays_same_ledger"] = (
            retry.idempotent_replay is True and retry.ledger_id == followup.ledger_id
        )
        scenario_a["idempotent_retry"] = {
            "idempotent_replay": retry.idempotent_replay,
            "same_ledger_id": retry.ledger_id == followup.ledger_id,
            "ledger_id": retry.ledger_id,
        }

        # Refusal probe that explicitly names the revoked entity: must not enter entity memory.
        probe = service.ask(
            AskRequest(
                principal=emp,
                session_id=sess_a,
                query=rev_perm["probe_turn"],
                as_of=as_of,
                probe=True,
                idempotency_key=rev_perm["probe_idempotency_key"],
            )
        )
        probe_blob = json.dumps(probe.to_dict(), ensure_ascii=False)
        turns_after_probe = service.entity_guard.count_dialog_turns(tenant_id, sess_a)
        checks["probe_refused_and_not_memorized"] = (
            probe.refused
            and probe.refusal_reason == "ENTITY_ACCESS_REVOKED"
            and turns_after_probe == 1
            and "Project-Orion" not in probe_blob
        )
        scenario_a["refusal_probe"] = {
            "refused": probe.refused,
            "refusal_reason": probe.refusal_reason,
            "raw_project_in_slip_json": "Project-Orion" in probe_blob,
            "dialog_turn_count_after_probe": turns_after_probe,
            "memory_persisted": probe.memory_persisted,
        }

        # Session strictly bound to the asking account: a different account is rejected.
        eaves = UserPrincipal(**rev_perm["eavesdropper"])
        cross_blocked = False
        cross_error = ""
        cross_status = 0
        try:
            service.ask(
                AskRequest(principal=eaves, session_id=sess_a, query=rev_perm["eavesdrop_turn"], as_of=as_of)
            )
        except Exception as exc:  # TenantRagError subclasses carry error_code/http_status
            cross_blocked = True
            cross_error = getattr(exc, "error_code", type(exc).__name__)
            cross_status = int(getattr(exc, "http_status", 403))
        checks["cross_account_session_blocked_403"] = (
            cross_blocked and cross_error == "SESSION_ACCOUNT_BINDING_MISMATCH" and cross_status == 403
        )
        scenario_a["cross_account_eavesdrop"] = {
            "blocked": cross_blocked,
            "error_code": cross_error,
            "http_status": cross_status,
        }

        # Forensic integrity: the immutable original turn still contains the raw project name;
        # the disposition ledger keeps the raw entity with its ruling reason.
        raw_history = service.rewriter_service.get_session_history(tenant_id, sess_a)
        raw_preserved = any("Project-Orion" in turn.user_query for turn in raw_history)
        checks["raw_original_dialog_preserved_for_forensics"] = (
            raw_preserved and len(raw_history) == 1 and raw_project_a is not None
        )
        scenario_a["forensic_record"] = {
            "raw_turn_count": len(raw_history),
            "raw_project_name_in_original_turn": raw_preserved,
            "raw_disposition_rows": len(raw_dispositions_a),
            "disposition_reason_codes": [d.reason_code for d in raw_dispositions_a],
        }
        report["revoke_permission_scenario"] = scenario_a

        # ---- Scenario B: document withdrawal (撤稿) on a second bound session ----
        wd = cfg["withdraw_document"]
        sess_b = wd["session_id"]
        vp = UserPrincipal(**wd["principal"])
        turn1_b = service.ask(
            AskRequest(principal=vp, session_id=sess_b, query=wd["turn1"], as_of=as_of)
        )
        checks["withdraw_legal_turn1_grounded"] = (
            not turn1_b.refused and len(turn1_b.citations) >= 1 and "Project-Orion" in turn1_b.reply_text
        )
        revoke_res = service.revoke_document(RevisionRevokeRequest(**wd["revoke"]))
        adj_b = next(
            (r for r in revoke_res["entity_memory_adjudication"] if r["session_id"] == sess_b),
            None,
        )
        raw_b = next(
            (d for d in service.entity_guard.list_dispositions(tenant_id, sess_b) if d.entity_text == "Project-Orion"),
            None,
        )
        checks["withdraw_adjudication_reason"] = bool(
            raw_b is not None
            and raw_b.trigger_type == "DOCUMENT_WITHDRAWN"
            and raw_b.reason_code == "SOURCE_REVISION_REVOKED_OR_EVICTED"
            and raw_b.disposition == "DYNAMIC_MASK"
        )
        followup_b = service.ask(
            AskRequest(
                principal=vp,
                session_id=sess_b,
                query=wd["followup_turn"],
                as_of=as_of,
                idempotency_key=wd["followup_idempotency_key"],
            )
        )
        blob_b = json.dumps(followup_b.to_dict(), ensure_ascii=False)
        checks["withdraw_followup_blocked_no_leak"] = (
            followup_b.refused
            and followup_b.refusal_reason == "ENTITY_ACCESS_REVOKED"
            and "Project-Orion" not in blob_b
            and "[REDACTED_ENTITY_" in followup_b.rewritten_query
        )
        report["withdraw_document_scenario"] = {
            "legal_turn1": {
                "refused": turn1_b.refused,
                "citation_count": len(turn1_b.citations),
                "project_name_in_reply": "Project-Orion" in turn1_b.reply_text,
            },
            "revoke_result": {
                "status": revoke_res["status"],
                "new_lock_version": revoke_res["new_lock_version"],
                "adjudicated_sessions": revoke_res["entity_memory_adjudicated_sessions"],
            },
            "adjudication": adj_b,
            "forensic_project_disposition": raw_b.to_dict() if raw_b else None,
            "followup": {
                "refused": followup_b.refused,
                "refusal_reason": followup_b.refusal_reason,
                "rewritten_query": followup_b.rewritten_query,
                "raw_project_in_slip_json": "Project-Orion" in blob_b,
                "ledger_id": followup_b.ledger_id,
            },
        }

        # ---- HTTP entry checks: new adjudication route + account-bound read route ----
        api_status, api_view = dispatch_rag_api(
            "GET",
            f"/api/entity-memory/session?tenant_id={tenant_id}&session_id={sess_a}&user_id={rev_perm['eavesdropper']['user_id']}",
            None,
            service,
        )
        api_cross_blocked = api_status == 403 and api_view.get("error") == "SESSION_ACCOUNT_BINDING_MISMATCH"
        checks["api_cross_account_read_403"] = api_cross_blocked

        api_status2, api_adj = dispatch_rag_api(
            "POST",
            "/api/entity-memory/adjudicate",
            {
                "tenant_id": tenant_id,
                "session_id": sess_a,
                "as_of": as_of,
                "principal": rev_perm["employee"],
            },
            service,
        )
        api_adjudicate_ok = (
            api_status2 == 200
            and api_adj.get("adjudicated_sessions") == 1
            and api_adj["reports"][0]["summary"]["protected_entity_count"] >= 1
        )
        checks["api_adjudicate_route_ok"] = api_adjudicate_ok
        report["api_entry"] = {
            "cross_account_read_status": api_status,
            "cross_account_read_error": api_view.get("error"),
            "adjudicate_status": api_status2,
            "adjudicate_protected_count": (api_adj.get("reports") or [{}])[0]
            .get("summary", {})
            .get("protected_entity_count"),
        }

        chain = service.verify_tenant_ledger(tenant_id)
        checks["ledger_hash_chain_valid"] = bool(chain["chain_valid"])
        report["ledger_chain"] = chain
        report["checks"] = checks
        report["all_checks_passed"] = all(checks.values())
        return report
    finally:
        if tmp_dir is not None:
            tmp_dir.cleanup()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="tenant-rag-acl-guard", description="Multi-tenant RAG ACL Guard CLI")
    parser.add_argument("--db", default="", help="Path to SQLite WAL database")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("demo", help="Run normal multi-tenant RAG + revocation + ACL tightening demo")
    sub.add_parser("degraded", help="Run dirty/adversarial fixture covering all TRAP safeguards")
    sub.add_parser(
        "entity-memory",
        help="Run mid-session revoke-permission/withdraw entity-memory adjudication scenario",
    )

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
        elif args.command == "entity-memory":
            result = run_entity_memory_scenario(args.db or None)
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
