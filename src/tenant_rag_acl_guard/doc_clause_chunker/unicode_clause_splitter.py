"""Unicode-exact structured clause splitter (TRAP-45 offset preservation)."""

from __future__ import annotations

import hashlib
import re
import unicodedata
from dataclasses import dataclass

from .contracts import ChunkingPolicy, ClauseChunk, DocumentPayload

HEADING_RE = re.compile(r"^(#{1,4})\s+(.+?)\s*$")
CLAUSE_RE = re.compile(
    r"^(?:(第[零一二三四五六七八九十百千0-9]+[条款章])|([（(][一二三四五六七八九十0-9]+[）)])|"
    r"(\d+(?:\.\d+){0,3})[\.、\s])"
)
ZERO_WIDTH_RE = re.compile(r"[\u200b\u200c\u200d\ufeff]")
TOKEN_SPLIT_RE = re.compile(r"[a-z0-9_]+|[\u4e00-\u9fff]")
SENTENCE_BREAK_CHARS = frozenset("。！？；.!?\n")


@dataclass(frozen=True)
class RawLineSpan:
    text: str
    start: int
    end: int


def iter_raw_line_spans(raw_text: str) -> list[RawLineSpan]:
    """Scan lines directly over raw_text so CRLF/LF offsets stay exact (TRAP-45)."""
    spans: list[RawLineSpan] = []
    pos = 0
    total = len(raw_text)
    while pos < total:
        nl_idx = raw_text.find("\n", pos)
        if nl_idx == -1:
            line_end = total
            next_pos = total
        else:
            line_end = nl_idx
            next_pos = nl_idx + 1
        content_end = line_end - 1 if (line_end > pos and raw_text[line_end - 1] == "\r") else line_end
        spans.append(RawLineSpan(text=raw_text[pos:content_end], start=pos, end=content_end))
        pos = next_pos
    return spans


def normalize_for_index(raw_excerpt: str) -> str:
    """Normalize text for search indexing without mutating original character offsets."""
    without_zw = ZERO_WIDTH_RE.sub("", raw_excerpt)
    nfkc = unicodedata.normalize("NFKC", without_zw)
    collapsed = re.sub(r"\s+", " ", nfkc).strip()
    return collapsed


def count_index_tokens(normalized_text: str) -> int:
    lowered = normalized_text.lower()
    return len(TOKEN_SPLIT_RE.findall(lowered))


def trim_raw_span(raw_text: str, start: int, end: int) -> tuple[int, int]:
    """Trim leading/trailing ASCII whitespace & newlines while keeping exact slice indices."""
    while start < end and raw_text[start] in " \t\r\n":
        start += 1
    while end > start and raw_text[end - 1] in " \t\r\n":
        end -= 1
    return start, end


def split_long_raw_span(
    raw_text: str,
    start: int,
    end: int,
    policy: ChunkingPolicy,
) -> list[tuple[int, int]]:
    """Window a long raw span strictly in original Unicode code-point coordinates."""
    s, e = trim_raw_span(raw_text, start, end)
    if s >= e:
        return []
    if (e - s) <= policy.max_clause_chars:
        return [(s, e)]

    windows: list[tuple[int, int]] = []
    cursor = s
    while cursor < e:
        hard_end = min(cursor + policy.max_clause_chars, e)
        cut = hard_end
        if hard_end < e:
            min_cut = cursor + max(policy.min_clause_chars, policy.max_clause_chars // 2)
            for idx in range(hard_end, min_cut - 1, -1):
                if raw_text[idx - 1] in SENTENCE_BREAK_CHARS:
                    cut = idx
                    break
        w_start, w_end = trim_raw_span(raw_text, cursor, cut)
        if w_start < w_end:
            windows.append((w_start, w_end))
        if cut >= e:
            break
        next_cursor = max(cursor + 1, cut - policy.overlap_chars)
        while next_cursor < e and raw_text[next_cursor] in " \t\r\n":
            next_cursor += 1
        if next_cursor <= cursor:
            next_cursor = cut
        cursor = next_cursor
    return windows


def extract_clause_label(stripped_line: str, fallback_idx: int) -> str:
    nfkc_head = unicodedata.normalize("NFKC", ZERO_WIDTH_RE.sub("", stripped_line))
    match = CLAUSE_RE.match(nfkc_head)
    if match:
        for group in match.groups():
            if group:
                return group
    return f"P{fallback_idx}"


def split_document_clauses(
    payload: DocumentPayload,
    policy: ChunkingPolicy,
) -> list[ClauseChunk]:
    """Split a document into section-aware chunks with exact [char_start, char_end) slices."""
    policy.validate()
    raw_text = payload.raw_text
    if not raw_text or not raw_text.strip():
        return []

    line_spans = iter_raw_line_spans(raw_text)
    heading_stack: list[tuple[int, str]] = []
    blocks: list[tuple[str, str, int, int]] = []

    block_start: int | None = None
    block_end: int | None = None
    block_section = payload.title
    block_clause = "P1"
    clause_seq = 0

    def flush_block() -> None:
        nonlocal block_start, block_end
        if block_start is not None and block_end is not None and block_end > block_start:
            blocks.append((block_section, block_clause, block_start, block_end))
        block_start = None
        block_end = None

    for line in line_spans:
        cleaned_view = ZERO_WIDTH_RE.sub("", line.text).strip()
        if not cleaned_view:
            flush_block()
            continue

        nfkc_view = unicodedata.normalize("NFKC", cleaned_view)
        heading_match = HEADING_RE.match(nfkc_view)
        if heading_match:
            flush_block()
            level = len(heading_match.group(1))
            heading_title = heading_match.group(2).strip()
            while heading_stack and heading_stack[-1][0] >= level:
                heading_stack.pop()
            heading_stack.append((level, heading_title))
            block_section = " > ".join([payload.title] + [item[1] for item in heading_stack])
            continue

        is_new_clause = bool(CLAUSE_RE.match(nfkc_view)) or nfkc_view.startswith(("- ", "* "))
        if is_new_clause:
            flush_block()
            clause_seq += 1
            block_clause = extract_clause_label(cleaned_view, clause_seq)
            block_start = line.start
            block_end = line.end
        else:
            if block_start is None:
                clause_seq += 1
                block_clause = extract_clause_label(cleaned_view, clause_seq)
                block_start = line.start
                block_end = line.end
            else:
                block_end = line.end

    flush_block()

    chunks: list[ClauseChunk] = []
    chunk_idx = 0
    for section_path, clause_label, b_start, b_end in blocks:
        sub_spans = split_long_raw_span(raw_text, b_start, b_end, policy)
        for sub_idx, (c_start, c_end) in enumerate(sub_spans, 1):
            raw_excerpt = raw_text[c_start:c_end]
            if not raw_excerpt:
                continue
            normalized = normalize_for_index(raw_excerpt)
            if not normalized:
                continue
            chunk_idx += 1
            clause_num = clause_label if len(sub_spans) == 1 else f"{clause_label}#{sub_idx}"
            excerpt_hash = hashlib.sha256(raw_excerpt.encode("utf-8")).hexdigest()[:24]
            chunk_id = f"{payload.tenant_id}:{payload.doc_id}:{payload.revision_id}:c{chunk_idx:03d}"
            chunks.append(
                ClauseChunk(
                    chunk_id=chunk_id,
                    tenant_id=payload.tenant_id,
                    doc_id=payload.doc_id,
                    revision_id=payload.revision_id,
                    section_path=section_path,
                    clause_number=clause_num,
                    char_start=c_start,
                    char_end=c_end,
                    raw_excerpt=raw_excerpt,
                    normalized_text=normalized,
                    token_count=count_index_tokens(normalized),
                    excerpt_sha256=excerpt_hash,
                )
            )
    return chunks


def verify_chunk_offsets(raw_text: str, chunks: list[ClauseChunk]) -> bool:
    """Verify TRAP-45 invariant: every chunk's [char_start, char_end) slices raw_text identically."""
    total_len = len(raw_text)
    for chunk in chunks:
        if chunk.char_start < 0 or chunk.char_end > total_len or chunk.char_start >= chunk.char_end:
            return False
        if raw_text[chunk.char_start : chunk.char_end] != chunk.raw_excerpt:
            return False
    return True
