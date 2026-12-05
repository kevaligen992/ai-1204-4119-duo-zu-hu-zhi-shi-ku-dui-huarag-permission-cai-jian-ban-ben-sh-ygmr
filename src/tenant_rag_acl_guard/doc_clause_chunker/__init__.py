"""Structured clause chunking preserving exact Unicode character offsets."""

from .contracts import ChunkingPolicy, ChunkingReport, ClauseChunk, DocumentPayload
from .service import DocClauseChunkerService

__all__ = [
    "ChunkingPolicy",
    "ChunkingReport",
    "ClauseChunk",
    "DocClauseChunkerService",
    "DocumentPayload",
]
