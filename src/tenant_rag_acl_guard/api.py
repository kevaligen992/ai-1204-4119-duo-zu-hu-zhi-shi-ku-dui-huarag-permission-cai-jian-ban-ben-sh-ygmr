"""Pure Python 3.11 stdlib ThreadingHTTPServer REST API for tenant_rag_acl_guard."""

from __future__ import annotations

import argparse
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, urlparse

from tenant_rag_acl_guard.core.rag_acl_db import InvalidPayloadError, TenantRagError, utc_now_iso
from tenant_rag_acl_guard.doc_version_evictor.contracts import (
    RevisionIngestRequest,
    RevisionRevokeRequest,
)
from tenant_rag_acl_guard.grounded_reply_ledger.contracts import AskRequest
from tenant_rag_acl_guard.grounded_reply_ledger.service import GroundedReplyLedgerService
from tenant_rag_acl_guard.tenant_acl_prefilter.contracts import AclPolicyRule, UserPrincipal

ROUTE_TABLE: list[dict[str, str]] = [
    {"method": "GET", "path": "/healthz", "summary": "Liveness and SQLite WAL status"},
    {"method": "GET", "path": "/routes", "summary": "List available API endpoints"},
    {"method": "POST", "path": "/api/docs/ingest", "summary": "Ingest versioned document with offset-verified chunks"},
    {"method": "POST", "path": "/api/docs/revoke", "summary": "Revoke document revision with optimistic lock + adjudicate entity memory"},
    {"method": "POST", "path": "/api/acl/update", "summary": "Upsert row/chunk ACL rules, bump epoch, adjudicate session entity memory"},
    {"method": "POST", "path": "/api/ask", "summary": "Session-bound coref + entity-memory masking + ACL prefilter + hybrid RAG + refusal gate (idempotent)"},
    {"method": "GET", "path": "/api/ledger", "summary": "Fetch and verify tenant grounded reply ledger & audit log"},
    {"method": "POST", "path": "/api/entity-memory/adjudicate", "summary": "Adjudicate session/tenant entity dispositions with reasons under latest permissions"},
    {"method": "GET", "path": "/api/entity-memory/session", "summary": "Inspect account-bound session entity dispositions and masked projection"},
]


def _require_str(payload: dict[str, Any], field: str) -> str:
    val = payload.get(field)
    if not isinstance(val, str) or not val.strip():
        raise InvalidPayloadError(f"Field '{field}' must be a non-empty string")
    return val.strip()


def _parse_principal(p_raw: Any) -> UserPrincipal:
    if not isinstance(p_raw, dict):
        raise InvalidPayloadError("Field 'principal' must be an object")
    roles_raw = p_raw.get("roles", [])
    if not isinstance(roles_raw, list):
        raise InvalidPayloadError("principal.roles must be a list of strings")
    return UserPrincipal(
        tenant_id=_require_str(p_raw, "tenant_id"),
        user_id=_require_str(p_raw, "user_id"),
        roles=tuple(str(r) for r in roles_raw),
        department=str(p_raw.get("department", "")),
        clearance=str(p_raw.get("clearance", "internal")),
    )


def _header(headers: dict[str, Any] | None, name: str) -> str:
    if not headers:
        return ""
    for key, value in headers.items():
        if str(key).lower() == name.lower():
            return str(value or "")
    return ""


def dispatch_rag_api(
    method: str,
    raw_path: str,
    body: dict[str, Any] | None,
    service: GroundedReplyLedgerService,
    headers: dict[str, Any] | None = None,
) -> tuple[int, dict[str, Any]]:
    """Pure HTTP router returning (status_code, json_dict) for unit testing and server execution."""
    parsed = urlparse(raw_path)
    path = parsed.path.rstrip("/") or "/"
    query_params = parse_qs(parsed.query)
    verb = method.upper()
    payload = body if isinstance(body, dict) else {}

    try:
        if verb == "GET" and path == "/healthz":
            return 200, {
                "status": "ok",
                "service": "tenant_rag_acl_guard",
                "journal_mode": service.db.journal_mode(),
                "timestamp": utc_now_iso(),
            }

        if verb == "GET" and path == "/routes":
            return 200, {"service": "tenant_rag_acl_guard", "routes": ROUTE_TABLE}

        if verb == "POST" and path == "/api/docs/ingest":
            req = RevisionIngestRequest(
                tenant_id=_require_str(payload, "tenant_id"),
                doc_id=_require_str(payload, "doc_id"),
                revision_id=_require_str(payload, "revision_id"),
                title=_require_str(payload, "title"),
                raw_text=str(payload.get("raw_text", "")),
                classification=str(payload.get("classification", "internal")),
                effective_from=str(payload.get("effective_from") or utc_now_iso()),
                effective_until=payload.get("effective_until"),
                supersede_active=bool(payload.get("supersede_active", False)),
                actor_id=str(payload.get("actor_id", "api_publisher")),
            )
            return 200, service.evictor_service.ingest_revision(req)

        if verb == "POST" and path == "/api/docs/revoke":
            lock_ver = payload.get("expected_lock_version")
            if not isinstance(lock_ver, int):
                raise InvalidPayloadError("Field 'expected_lock_version' must be an integer")
            req = RevisionRevokeRequest(
                tenant_id=_require_str(payload, "tenant_id"),
                doc_id=_require_str(payload, "doc_id"),
                revision_id=_require_str(payload, "revision_id"),
                expected_lock_version=lock_ver,
                reason=str(payload.get("reason", "API_REVOCATION")),
                actor_id=str(payload.get("actor_id", "api_admin")),
            )
            return 200, service.revoke_document(req)

        if verb == "POST" and path == "/api/acl/update":
            raw_rules = payload.get("rules")
            if not isinstance(raw_rules, list) or not raw_rules:
                raise InvalidPayloadError("Field 'rules' must be a non-empty list of ACL rule objects")
            rules: list[AclPolicyRule] = []
            for idx, item in enumerate(raw_rules):
                if not isinstance(item, dict):
                    raise InvalidPayloadError(f"Rule at index {idx} must be an object")
                rules.append(
                    AclPolicyRule(
                        rule_id=_require_str(item, "rule_id"),
                        tenant_id=_require_str(item, "tenant_id"),
                        doc_id=_require_str(item, "doc_id"),
                        chunk_id=str(item.get("chunk_id", "*")),
                        subject_type=_require_str(item, "subject_type"),
                        subject_value=_require_str(item, "subject_value"),
                        effect=_require_str(item, "effect"),
                        priority=int(item.get("priority", 100)),
                    )
                )
            actor_id = str(payload.get("actor_id", "api_acl_admin"))
            return 200, service.update_acl_rules(rules, actor_id=actor_id)

        if verb == "POST" and path == "/api/ask":
            principal = _parse_principal(payload.get("principal"))
            idem_key = str(payload.get("idempotency_key") or _header(headers, "Idempotency-Key") or "").strip()
            persist_raw = payload.get("persist_memory", None)
            ask_req = AskRequest(
                principal=principal,
                session_id=_require_str(payload, "session_id"),
                query=_require_str(payload, "query"),
                as_of=str(payload.get("as_of", "")),
                top_k=int(payload.get("top_k", 5)),
                use_cache=bool(payload.get("use_cache", True)),
                idempotency_key=idem_key,
                request_id=str(payload.get("request_id", "")),
                probe=bool(payload.get("probe", False)),
                persist_memory=bool(persist_raw) if persist_raw is not None else None,
            )
            slip = service.ask(ask_req)
            return 200, slip.to_dict()

        if verb == "POST" and path == "/api/entity-memory/adjudicate":
            tenant_id = _require_str(payload, "tenant_id")
            session_id = str(payload.get("session_id", "") or "").strip()
            as_of = str(payload.get("as_of", "") or "")
            p_raw = payload.get("principal")
            principal = _parse_principal(p_raw) if isinstance(p_raw, dict) else None
            guard = service.entity_guard
            if session_id:
                if principal is None:
                    binding = guard.get_binding(tenant_id, session_id)
                    if binding is None or binding.principal is None:
                        raise InvalidPayloadError(
                            "principal is required when adjudicating an unbound/unknown session"
                        )
                    principal = binding.principal
                report = guard.adjudicate_session(
                    tenant_id, session_id, principal=principal, as_of=as_of or None
                )
                return 200, {
                    "tenant_id": tenant_id,
                    "adjudicated_sessions": 1,
                    "reports": [report.to_public_dict()],
                }
            reports = guard.adjudicate_tenant_sessions(tenant_id, as_of=as_of or None)
            return 200, {
                "tenant_id": tenant_id,
                "adjudicated_sessions": len(reports),
                "reports": [report.to_public_dict() for report in reports],
            }

        if verb == "GET" and path == "/api/entity-memory/session":
            tenant_vals = query_params.get("tenant_id", [])
            session_vals = query_params.get("session_id", [])
            if not tenant_vals or not tenant_vals[0].strip():
                raise InvalidPayloadError("Query parameter 'tenant_id' is required")
            if not session_vals or not session_vals[0].strip():
                raise InvalidPayloadError("Query parameter 'session_id' is required")
            tenant_id = tenant_vals[0].strip()
            session_id = session_vals[0].strip()
            user_id = (query_params.get("user_id", [""])[0] or "").strip()
            view = service.entity_guard.get_session_memory_view(tenant_id, session_id, user_id)
            return 200, view

        if verb == "GET" and path == "/api/ledger":
            tenant_vals = query_params.get("tenant_id", [])
            if not tenant_vals or not tenant_vals[0].strip():
                raise InvalidPayloadError("Query parameter 'tenant_id' is required")
            tenant_id = tenant_vals[0].strip()
            limit = int(query_params.get("limit", ["50"])[0])
            entries = service.list_ledger(tenant_id, limit=limit)
            return 200, {
                "tenant_id": tenant_id,
                "verification": service.verify_tenant_ledger(tenant_id),
                "entries": [e.to_dict() for e in entries],
                "audit_events": service.list_audit_events(tenant_id, limit=limit),
            }

        return 404, {"error": "NOT_FOUND", "message": f"Unsupported route: {verb} {path}"}
    except TenantRagError as exc:
        return exc.http_status, {
            "error": exc.error_code,
            "message": exc.message,
            "detail": exc.detail,
        }
    except ValueError as exc:
        return 400, {"error": "INVALID_VALUE", "message": str(exc)}


def make_handler(service: GroundedReplyLedgerService) -> type[BaseHTTPRequestHandler]:
    class RagAclHttpHandler(BaseHTTPRequestHandler):
        def _send_json(self, status_code: int, payload: dict[str, Any]) -> None:
            encoded = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(status_code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)

        def do_GET(self) -> None:
            status, payload = dispatch_rag_api("GET", self.path, None, service)
            self._send_json(status, payload)

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            raw_body = self.rfile.read(length) if length > 0 else b"{}"
            try:
                parsed = json.loads(raw_body.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                self._send_json(400, {"error": "INVALID_JSON", "message": str(exc)})
                return
            headers = {key: value for key, value in self.headers.items()}
            status, payload = dispatch_rag_api("POST", self.path, parsed, service, headers)
            self._send_json(status, payload)

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

    return RagAclHttpHandler


def create_server(host: str, port: int, db_path: str) -> ThreadingHTTPServer:
    service = GroundedReplyLedgerService.build_stack(db_path)
    return ThreadingHTTPServer((host, port), make_handler(service))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Tenant RAG ACL Guard HTTP API server")
    parser.add_argument("--host", default=os.environ.get("TENANT_RAG_HOST", "0.0.0.0"))
    parser.add_argument("--port", type=int, default=int(os.environ.get("TENANT_RAG_PORT", "8000")))
    parser.add_argument("--db", default=os.environ.get("TENANT_RAG_DB_PATH", "/tmp/tenant_rag_acl_guard.db"))
    args = parser.parse_args(argv)
    server = create_server(args.host, args.port, args.db)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
