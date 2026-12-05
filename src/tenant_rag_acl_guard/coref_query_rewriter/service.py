"""Service facade for tenant-scoped conversational coreference rewriting."""

from __future__ import annotations

import json

from tenant_rag_acl_guard.core.rag_acl_db import InvalidPayloadError, RagAclDatabase, utc_now_iso

from .contracts import DialogTurn, QueryRewriteRequest, RewrittenQuery, SessionEntityState
from .coref_resolver import build_session_entity_state, extract_salient_entities, resolve_query_coreference


class CorefQueryRewriterService:
    """Manages session dialog turns in SQLite WAL and rewrites conversational queries."""

    def __init__(self, db: RagAclDatabase, max_history_turns: int = 6, entity_decay: float = 0.82) -> None:
        self.db = db
        self.max_history_turns = max_history_turns
        self.entity_decay = entity_decay

    def get_session_history(
        self,
        tenant_id: str,
        session_id: str,
        limit: int | None = None,
    ) -> list[DialogTurn]:
        cap = limit or self.max_history_turns
        with self.db.transaction() as conn:
            rows = conn.execute(
                """
                SELECT tenant_id, session_id, turn_index, user_query,
                       rewritten_query, resolved_entities_json, created_at
                FROM dialog_turns
                WHERE tenant_id = ? AND session_id = ?
                ORDER BY turn_index DESC
                LIMIT ?
                """,
                (tenant_id, session_id, cap),
            ).fetchall()
        ordered = list(reversed(rows))
        return [
            DialogTurn(
                tenant_id=row["tenant_id"],
                session_id=row["session_id"],
                turn_index=int(row["turn_index"]),
                user_query=row["user_query"],
                rewritten_query=row["rewritten_query"],
                resolved_entities=tuple(json.loads(row["resolved_entities_json"])),
                created_at=row["created_at"],
            )
            for row in ordered
        ]

    def inspect_session_state(self, tenant_id: str, session_id: str) -> SessionEntityState:
        history = self.get_session_history(tenant_id, session_id)
        return build_session_entity_state(tenant_id, session_id, history, decay=self.entity_decay)

    def extract_entities(self, text: str) -> list[str]:
        """Public facade for salient entity extraction used by the entity-memory guard."""
        return extract_salient_entities(text)

    def resolve_only(
        self,
        tenant_id: str,
        session_id: str,
        user_query: str,
        history: list[DialogTurn],
        decay: float | None = None,
    ) -> RewrittenQuery:
        """Run coreference resolution against a caller-supplied history projection.

        The entity-memory guard supplies a latest-permission masked projection here; the
        immutable raw ``dialog_turns`` rows are never rewritten by the masking layer.
        """
        return resolve_query_coreference(
            tenant_id=tenant_id,
            session_id=session_id,
            user_query=user_query,
            history=history,
            decay=self.entity_decay if decay is None else decay,
        )

    def append_turn(
        self,
        tenant_id: str,
        session_id: str,
        user_query: str,
        rewritten_query: str,
        resolved_entities: list[str] | tuple[str, ...],
        user_id: str = "",
        created_at: str | None = None,
    ) -> DialogTurn:
        """Append one immutable dialog turn and return its stored record."""
        history = self.get_session_history(tenant_id, session_id, limit=self.max_history_turns)
        next_index = (history[-1].turn_index + 1) if history else 1
        now_iso = created_at or utc_now_iso()
        entities_json = json.dumps(list(resolved_entities), ensure_ascii=False)
        with self.db.transaction() as conn:
            conn.execute(
                """
                INSERT INTO dialog_turns (
                    tenant_id, session_id, user_id, turn_index, user_query,
                    rewritten_query, resolved_entities_json, memory_persisted, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?)
                """,
                (
                    tenant_id,
                    session_id,
                    user_id.strip(),
                    next_index,
                    user_query,
                    rewritten_query,
                    entities_json,
                    now_iso,
                ),
            )
        return DialogTurn(
            tenant_id=tenant_id,
            session_id=session_id,
            turn_index=next_index,
            user_query=user_query,
            rewritten_query=rewritten_query,
            resolved_entities=tuple(resolved_entities),
            created_at=now_iso,
        )

    def rewrite_and_record(
        self,
        request: QueryRewriteRequest,
        persist_turn: bool = True,
    ) -> RewrittenQuery:
        if not request.tenant_id.strip() or not request.session_id.strip():
            raise InvalidPayloadError("tenant_id and session_id are required for query rewriting")
        if not request.user_query or not request.user_query.strip():
            raise InvalidPayloadError("user_query cannot be empty")

        history = self.get_session_history(
            request.tenant_id,
            request.session_id,
            limit=request.max_history_turns or self.max_history_turns,
        )
        result = resolve_query_coreference(
            tenant_id=request.tenant_id,
            session_id=request.session_id,
            user_query=request.user_query,
            history=history,
            decay=self.entity_decay,
        )
        if persist_turn:
            self.append_turn(
                tenant_id=request.tenant_id,
                session_id=request.session_id,
                user_query=result.original_query,
                rewritten_query=result.rewritten_query,
                resolved_entities=result.extracted_entities,
                user_id=request.user_id,
                created_at=utc_now_iso(),
            )
        return result

    def clear_session(self, tenant_id: str, session_id: str) -> int:
        with self.db.transaction() as conn:
            cur = conn.execute(
                "DELETE FROM dialog_turns WHERE tenant_id = ? AND session_id = ?",
                (tenant_id, session_id),
            )
            return cur.rowcount
