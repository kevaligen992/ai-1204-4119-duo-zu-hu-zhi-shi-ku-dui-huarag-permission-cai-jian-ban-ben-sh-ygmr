"""Document revision lifecycle, effective-window overlap checks, and cache invalidation."""

from .contracts import (
    ActiveRevisionSnapshot,
    DocumentRevisionRecord,
    RevisionIngestRequest,
    RevisionRevokeRequest,
)
from .service import DocVersionEvictorService

__all__ = [
    "ActiveRevisionSnapshot",
    "DocVersionEvictorService",
    "DocumentRevisionRecord",
    "RevisionIngestRequest",
    "RevisionRevokeRequest",
]
