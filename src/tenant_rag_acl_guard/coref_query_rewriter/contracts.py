"""Public contracts for multi-turn coreference and ellipsis query rewriting."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class DialogTurn:
    tenant_id: str
    session_id: str
    turn_index: int
    user_query: str
    rewritten_query: str
    resolved_entities: tuple[str, ...] = ()
    created_at: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "tenant_id": self.tenant_id,
            "session_id": self.session_id,
            "turn_index": self.turn_index,
            "user_query": self.user_query,
            "rewritten_query": self.rewritten_query,
            "resolved_entities": list(self.resolved_entities),
            "created_at": self.created_at,
        }


@dataclass(frozen=True)
class SessionEntityState:
    tenant_id: str
    session_id: str
    ranked_entities: list[tuple[str, float]] = field(default_factory=list)
    active_topic: str = ""
    turn_count: int = 0


@dataclass(frozen=True)
class QueryRewriteRequest:
    tenant_id: str
    session_id: str
    user_query: str
    max_history_turns: int = 6
    user_id: str = ""


@dataclass(frozen=True)
class RewrittenQuery:
    tenant_id: str
    session_id: str
    original_query: str
    rewritten_query: str
    was_rewritten: bool
    resolved_antecedent: str
    matched_pronouns: list[str] = field(default_factory=list)
    extracted_entities: list[str] = field(default_factory=list)
    ellipsis_expanded: bool = False
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "tenant_id": self.tenant_id,
            "session_id": self.session_id,
            "original_query": self.original_query,
            "rewritten_query": self.rewritten_query,
            "was_rewritten": self.was_rewritten,
            "resolved_antecedent": self.resolved_antecedent,
            "matched_pronouns": list(self.matched_pronouns),
            "extracted_entities": list(self.extracted_entities),
            "ellipsis_expanded": self.ellipsis_expanded,
            "warnings": list(self.warnings),
        }
