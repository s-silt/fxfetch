"""Thread-local SQLite connections shared by read and write transactions."""

from __future__ import annotations

import sqlite3
import threading
import weakref
from collections.abc import Iterator
from contextlib import AbstractContextManager, contextmanager
from pathlib import Path


class _Handle:
    def __init__(self, path: Path) -> None:
        # SQL runs on the owning thread. The last reference can be released by
        # another thread during shutdown, which must also be allowed to close it.
        self.db = sqlite3.connect(path, timeout=10, isolation_level=None, check_same_thread=False)
        weakref.finalize(self, self.db.close).atexit = False
        self.db.row_factory = sqlite3.Row


class SQLiteConnections:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.write_lock = threading.RLock()
        self._cache_lock = threading.Lock()
        self._cache = threading.local()
        self._active = threading.local()

    def close(self) -> None:
        """Release idle handles. An in-flight transaction releases its handle on exit."""
        with self._cache_lock:
            self._cache = threading.local()

    @contextmanager
    def _transaction(self, begin: str) -> Iterator[sqlite3.Connection]:
        active: _Handle | None = getattr(self._active, "handle", None)
        if active is not None:
            yield active.db
            return

        with self._cache_lock:
            handle: _Handle | None = getattr(self._cache, "handle", None)
            if handle is None:
                handle = self._cache.handle = _Handle(self.path)
        # Keep nested work on this transaction even if another thread closes
        # the cache while the caller holds a read snapshot or write transaction.
        self._active.handle = handle
        try:
            handle.db.execute(begin)
            with handle.db:
                yield handle.db
        finally:
            del self._active.handle

    def read(self) -> AbstractContextManager[sqlite3.Connection]:
        return self._transaction("BEGIN")

    @contextmanager
    def write(self) -> Iterator[sqlite3.Connection]:
        with self.write_lock, self._transaction("BEGIN IMMEDIATE") as db:
            yield db
