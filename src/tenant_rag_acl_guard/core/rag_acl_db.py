"""SQLite WAL storage, atomic manifest writer, and shared domain errors."""

from __future__ import annotations

import json
import os
import sqlite3
import tempfile
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator


class TenantRagError(Exception):
    """Base error for tenant RAG ACL guard operations."""

    error_code = "TENANT_RAG_ERROR"
    http_status = 400

    def __init__(self, message: str, detail: dict[str, Any] | None = None) -> None:
        super().__init__(message)
        self.message = message
        self.detail = detail or {}


class InvalidPayloadError(TenantRagError):
    error_code = "INVALID_PAYLOAD"
    http_status = 400


class AclViolationError(TenantRagError):
    error_code = "ACL_VIOLATION"
    http_status = 403


class RevisionWindowOverlapError(TenantRagError):
    error_code = "REVISION_WINDOW_OVERLAP"
    http_status = 409


class OptimisticLockConflictError(TenantRagError):
    error_code = "OPTIMISTIC_LOCK_CONFLICT"
    http_status = 409


class SessionBindingViolationError(AclViolationError):
    """A session_id is presented by an account other than its bound owner (anti-eavesdropping)."""

    error_code = "SESSION_ACCOUNT_BINDING_MISMATCH"
    http_status = 403


class EntityMaskLeakError(AclViolationError):
    """Fail-closed guard: a protected raw entity survived dynamic masking in an outward field."""

    error_code = "ENTITY_MASK_LEAK_DETECTED"
    http_status = 403


class IdempotencyConflictError(TenantRagError):
    error_code = "IDEMPOTENCY_KEY_CONFLICT"
    http_status = 409


class StorageConstraintError(TenantRagError):
    error_code = "STORAGE_CONSTRAINT"
    http_status = 409


DEFAULT_CONFIG: dict[str, Any] = {
    "service_name": "tenant_rag_acl_guard",
    "chunking": {
        "max_clause_chars": 260,
        "overlap_chars": 36,
        "min_clause_chars": 16,
    },
    "coref": {
        "max_history_turns": 6,
        "entity_decay": 0.82,
    },
    "entity_memory": {
        # HYBRID_IMMUTABLE_MASK: keep raw dialog/ledger forensics immutable and project a
        # latest-permission masked view into the rewrite/retrieval entry (system adjudicated).
        "strategy": "HYBRID_IMMUTABLE_MASK",
        "mask_token_prefix": "[REDACTED_ENTITY_",
        "mask_token_suffix": "]",
        "verify_mask_coverage": True,
        "block_revoked_entity_followups": True,
    },
    "acl": {
        "classification_ranks": {
            "public": 0,
            "internal": 1,
            "confidential": 2,
            "restricted": 3,
        },
        "default_deny_min_rank": 1,
    },
    "hybrid_search": {
        "bm25_k1": 1.5,
        "bm25_b": 0.75,
        "vector_dim": 64,
        "rrf_k": 30,
        "bm25_weight": 0.55,
        "vector_weight": 0.45,
        "top_k": 5,
    },
    "rerank": {
        "temperature": 0.85,
        "logit_bias": 0.42,
        "min_calibrated_confidence": 0.52,
        "min_grounding_coverage": 0.28,
        "max_citations": 3,
    },
}


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def parse_iso_utc(raw_value: str | None) -> datetime | None:
    if raw_value is None:
        return None
    text = raw_value.strip()
    if not text:
        return None
    normalized = text[:-1] + "+00:00" if text.endswith("Z") else text
    try:
        parsed = datetime.fromisoformat(normalized)
    except ValueError as exc:
        raise InvalidPayloadError(f"Invalid ISO-8601 timestamp: {raw_value}") from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def load_runtime_config(config_path: str | Path | None = None) -> dict[str, Any]:
    merged: dict[str, Any] = json.loads(json.dumps(DEFAULT_CONFIG))
    candidate = config_path or os.environ.get("TENANT_RAG_CONFIG_PATH")
    if candidate is None:
        default_file = Path(__file__).resolve().parents[3] / "configs" / "tenant_rag.json"
        if default_file.is_file():
            candidate = default_file
    if candidate is None:
        return merged
    path = Path(candidate)
    if not path.is_file():
        return merged
    raw_data = json.loads(path.read_text(encoding="utf-8"))
    for key, val in raw_data.items():
        if isinstance(val, dict) and isinstance(merged.get(key), dict):
            merged[key].update(val)
        else:
            merged[key] = val
    return merged


def write_json_atomic(target_path: str | Path, payload: Any) -> Path:
    dest = Path(target_path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    serialized = json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".rag_manifest_", suffix=".tmp", dir=str(dest.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(serialized)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, dest)
    except Exception:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
        raise
    return dest


SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS doc_revisions (
    tenant_id TEXT NOT NULL,
    doc_id TEXT NOT NULL,
    revision_id TEXT NOT NULL,
    title TEXT NOT NULL,
    classification TEXT NOT NULL,
    status TEXT NOT NULL,
    effective_from TEXT NOT NULL,
    effective_until TEXT,
    lock_version INTEGER NOT NULL DEFAULT 1,
    content_sha256 TEXT NOT NULL,
    raw_text TEXT NOT NULL,
    revoked_reason TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, doc_id, revision_id)
);

CREATE INDEX IF NOT EXISTS idx_doc_revisions_active
    ON doc_revisions (tenant_id, doc_id, status);

CREATE TABLE IF NOT EXISTS doc_chunks (
    chunk_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    doc_id TEXT NOT NULL,
    revision_id TEXT NOT NULL,
    section_path TEXT NOT NULL,
    clause_number TEXT NOT NULL,
    char_start INTEGER NOT NULL,
    char_end INTEGER NOT NULL,
    raw_excerpt TEXT NOT NULL,
    normalized_text TEXT NOT NULL,
    token_count INTEGER NOT NULL,
    excerpt_sha256 TEXT NOT NULL,
    FOREIGN KEY (tenant_id, doc_id, revision_id)
        REFERENCES doc_revisions (tenant_id, doc_id, revision_id)
        ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_doc_chunks_lookup
    ON doc_chunks (tenant_id, doc_id, revision_id);

CREATE TABLE IF NOT EXISTS acl_rules (
    rule_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    doc_id TEXT NOT NULL,
    chunk_id TEXT NOT NULL DEFAULT '*',
    subject_type TEXT NOT NULL,
    subject_value TEXT NOT NULL,
    effect TEXT NOT NULL,
    priority INTEGER NOT NULL DEFAULT 100,
    updated_by TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_acl_rules_tenant_doc
    ON acl_rules (tenant_id, doc_id);

CREATE TABLE IF NOT EXISTS acl_epochs (
    tenant_id TEXT PRIMARY KEY,
    acl_version INTEGER NOT NULL DEFAULT 1,
    epoch_hash TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS dialog_turns (
    turn_id INTEGER PRIMARY KEY AUTOINCREMENT,
    tenant_id TEXT NOT NULL,
    session_id TEXT NOT NULL,
    user_id TEXT NOT NULL DEFAULT '',
    turn_index INTEGER NOT NULL,
    user_query TEXT NOT NULL,
    rewritten_query TEXT NOT NULL,
    resolved_entities_json TEXT NOT NULL,
    memory_persisted INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_dialog_turns_session
    ON dialog_turns (tenant_id, session_id, turn_index);

CREATE TABLE IF NOT EXISTS session_bindings (
    tenant_id TEXT NOT NULL,
    session_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    principal_json TEXT NOT NULL DEFAULT '{}',
    first_seen_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    turn_count INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, session_id)
);

CREATE TABLE IF NOT EXISTS entity_dispositions (
    disposition_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    session_id TEXT NOT NULL,
    turn_index INTEGER NOT NULL DEFAULT 0,
    entity_text TEXT NOT NULL,
    entity_key TEXT NOT NULL,
    mask_token TEXT NOT NULL DEFAULT '',
    source_doc_ids_json TEXT NOT NULL DEFAULT '[]',
    classification TEXT NOT NULL DEFAULT '',
    trigger_type TEXT NOT NULL,
    disposition TEXT NOT NULL,
    reason_code TEXT NOT NULL,
    reason_detail TEXT NOT NULL DEFAULT '',
    acl_epoch_hash TEXT NOT NULL DEFAULT '',
    corpus_state_hash TEXT NOT NULL DEFAULT '',
    entity_sha256 TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_entity_dispositions_session
    ON entity_dispositions (tenant_id, session_id);

CREATE INDEX IF NOT EXISTS idx_entity_dispositions_entity
    ON entity_dispositions (tenant_id, entity_key);

CREATE TABLE IF NOT EXISTS idempotency_records (
    idempotency_key TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    session_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    request_hash TEXT NOT NULL,
    ledger_id TEXT NOT NULL DEFAULT '',
    response_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_idempotency_records_session
    ON idempotency_records (tenant_id, session_id);

CREATE TABLE IF NOT EXISTS retrieval_cache (
    cache_key TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    principal_hash TEXT NOT NULL,
    query_hash TEXT NOT NULL,
    corpus_state_hash TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_retrieval_cache_tenant
    ON retrieval_cache (tenant_id, corpus_state_hash);

CREATE TABLE IF NOT EXISTS reply_ledger (
    ledger_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    session_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    as_of TEXT NOT NULL,
    original_query TEXT NOT NULL,
    rewritten_query TEXT NOT NULL,
    corpus_state_hash TEXT NOT NULL,
    acl_epoch_hash TEXT NOT NULL,
    refused INTEGER NOT NULL,
    refusal_reason TEXT NOT NULL,
    confidence REAL NOT NULL,
    citations_json TEXT NOT NULL,
    reply_text TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_reply_ledger_tenant
    ON reply_ledger (tenant_id, created_at);

CREATE TABLE IF NOT EXISTS acl_audit_events (
    event_id INTEGER PRIMARY KEY AUTOINCREMENT,
    tenant_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    target_doc_id TEXT NOT NULL,
    target_revision_id TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    detail_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);
"""


class RagAclDatabase:
    """Thread-safe SQLite WAL database wrapper for multi-tenant RAG state."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        if str(self.db_path) != ":memory:":
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=10.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        conn.execute("PRAGMA busy_timeout=5000;")
        return conn

    def _init_schema(self) -> None:
        with self.transaction() as conn:
            conn.executescript(SCHEMA_SQL)
            self._migrate_legacy_columns(conn)

    @staticmethod
    def _migrate_legacy_columns(conn: sqlite3.Connection) -> None:
        """Add columns introduced after the initial snapshot to pre-existing SQLite files."""
        columns = {row["name"] for row in conn.execute("PRAGMA table_info(dialog_turns)").fetchall()}
        if "user_id" not in columns:
            conn.execute("ALTER TABLE dialog_turns ADD COLUMN user_id TEXT NOT NULL DEFAULT ''")
        if "memory_persisted" not in columns:
            conn.execute(
                "ALTER TABLE dialog_turns ADD COLUMN memory_persisted INTEGER NOT NULL DEFAULT 1"
            )

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        conn = self.connect()
        try:
            yield conn
            conn.commit()
        except sqlite3.IntegrityError as exc:
            conn.rollback()
            raise StorageConstraintError(f"Database constraint violation: {exc}") from exc
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def journal_mode(self) -> str:
        with self.transaction() as conn:
            row = conn.execute("PRAGMA journal_mode;").fetchone()
            return str(row[0]).lower() if row else "unknown"
