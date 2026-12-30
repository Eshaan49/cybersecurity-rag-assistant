"""Keep the CISA catalogue and its BM25 index in memory, and refresh them."""

import logging
import threading
import time

from .bm25 import BM25Retriever
from .cisa import CISADataError

logger = logging.getLogger(__name__)
RETRY_SECONDS = 60


class CatalogStore:
    """Reload after ``ttl_seconds``; serve the last good copy if a refresh fails."""

    def __init__(self, load, ttl_seconds, clock=time.monotonic):
        self._load = load
        self._ttl = ttl_seconds
        self._clock = clock
        self._lock = threading.Lock()
        self._snapshot = None
        self._next_refresh = 0.0

    def get(self):
        """Return ``(records, bm25_index)`` as one consistent pair."""
        snapshot = self._snapshot
        if snapshot is not None and self._clock() < self._next_refresh:
            return snapshot
        with self._lock:
            if self._snapshot is not None and self._clock() < self._next_refresh:
                return self._snapshot
            try:
                records = self._load()
                self._snapshot = (records, BM25Retriever(records))
                self._next_refresh = self._clock() + self._ttl
            except CISADataError as exc:
                if self._snapshot is None:
                    raise
                logger.warning("CISA refresh failed, serving the previous catalogue: %s", exc)
                self._next_refresh = self._clock() + min(RETRY_SECONDS, self._ttl)
            return self._snapshot
