"""Effective-window interval overlap (TRAP-25), optimistic lock (TRAP-26), and cache digest (TRAP-54)."""

from __future__ import annotations

import hashlib
from datetime import datetime
from typing import Iterable

from tenant_rag_acl_guard.core.rag_acl_db import InvalidPayloadError, parse_iso_utc

from .contracts import DocumentRevisionRecord

VALID_STATUSES = frozenset({"ACTIVE", "SUPERSEDED", "REVOKED", "EXPIRED"})


def parse_effective_window(
    effective_from: str,
    effective_until: str | None,
) -> tuple[datetime, datetime | None]:
    """Validate half-open effective interval [effective_from, effective_until) (TRAP-25)."""
    start_dt = parse_iso_utc(effective_from)
    if start_dt is None:
        raise InvalidPayloadError("effective_from timestamp is required")
    end_dt = parse_iso_utc(effective_until)
    if end_dt is not None and end_dt <= start_dt:
        raise InvalidPayloadError(
            f"effective_until ({effective_until}) must be strictly later than effective_from ({effective_from})"
        )
    return start_dt, end_dt


def windows_overlap(
    start_a: datetime,
    end_a: datetime | None,
    start_b: datetime,
    end_b: datetime | None,
) -> bool:
    """Return True iff half-open intervals [start_a, end_a) and [start_b, end_b) intersect (TRAP-25)."""
    a_before_b = end_a is not None and end_a <= start_b
    b_before_a = end_b is not None and end_b <= start_a
    return not (a_before_b or b_before_a)


def find_overlapping_revisions(
    existing_revisions: Iterable[DocumentRevisionRecord],
    new_revision_id: str,
    new_from: str,
    new_until: str | None,
) -> list[DocumentRevisionRecord]:
    """Detect all ACTIVE revisions whose effective windows collide with the candidate window."""
    cand_start, cand_end = parse_effective_window(new_from, new_until)
    conflicts: list[DocumentRevisionRecord] = []
    for rec in existing_revisions:
        if rec.status != "ACTIVE" or rec.revision_id == new_revision_id:
            continue
        rec_start, rec_end = parse_effective_window(rec.effective_from, rec.effective_until)
        if windows_overlap(cand_start, cand_end, rec_start, rec_end):
            conflicts.append(rec)
    return conflicts


def is_revision_effective_at(record: DocumentRevisionRecord, as_of_dt: datetime) -> bool:
    """Evaluate whether a revision is ACTIVE and valid at timestamp as_of_dt."""
    if record.status != "ACTIVE":
        return False
    start_dt, end_dt = parse_effective_window(record.effective_from, record.effective_until)
    if as_of_dt < start_dt:
        return False
    if end_dt is not None and as_of_dt >= end_dt:
        return False
    return True


def partition_active_and_evicted(
    records: Iterable[DocumentRevisionRecord],
    as_of_iso: str,
) -> tuple[list[DocumentRevisionRecord], list[str]]:
    """Separate effective active revisions from revoked, superseded, future, or expired ones."""
    as_of_dt = parse_iso_utc(as_of_iso)
    if as_of_dt is None:
        raise InvalidPayloadError("as_of timestamp cannot be empty")
    active: list[DocumentRevisionRecord] = []
    evicted: list[str] = []
    for rec in sorted(records, key=lambda r: (r.doc_id, r.revision_id)):
        if is_revision_effective_at(rec, as_of_dt):
            active.append(rec)
        else:
            evicted.append(f"{rec.doc_id}@{rec.revision_id}:{rec.status}")
    return active, evicted


def validate_lock_version(expected_lock_version: int) -> None:
    """Guard optimistic lock version parameter before mutation (TRAP-26)."""
    if not isinstance(expected_lock_version, int) or expected_lock_version < 1:
        raise InvalidPayloadError("expected_lock_version must be an integer >= 1")


def compute_corpus_state_hash(
    tenant_id: str,
    active_revisions: Iterable[DocumentRevisionRecord],
    acl_epoch_hash: str,
) -> str:
    """Compute composite cache-invalidation hash over active revisions + ACL epoch (TRAP-54)."""
    revision_lines = sorted(
        f"{r.doc_id}|{r.revision_id}|v{r.lock_version}|{r.content_sha256}|{r.effective_from}|{r.effective_until or 'OPEN'}"
        for r in active_revisions
    )
    material = f"tenant={tenant_id}\nacl={acl_epoch_hash}\n" + "\n".join(revision_lines)
    return hashlib.sha256(material.encode("utf-8")).hexdigest()[:32]


def compute_content_sha256(raw_text: str) -> str:
    return hashlib.sha256(raw_text.encode("utf-8")).hexdigest()[:32]
