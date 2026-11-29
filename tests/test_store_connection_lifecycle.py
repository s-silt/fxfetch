"""Connection ownership, migration atomicity, and single-instance shutdown."""

from __future__ import annotations

import gc
import sqlite3
import threading
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path

import pytest
from filelock import FileLock, Timeout

from fxfetch.config import Settings
from fxfetch.service import JobService
from fxfetch.store import Store


def test_idle_worker_handles_close_and_reopen_on_the_same_thread(tmp_path: Path):
    store = Store(tmp_path)

    def fetch_connection() -> sqlite3.Connection:
        with store.read_connect() as db:
            assert db.execute("SELECT 1").fetchone()[0] == 1
            return db

    with ThreadPoolExecutor(max_workers=1) as pool:
        original = pool.submit(fetch_connection).result(timeout=5)
        assert pool.submit(fetch_connection).result(timeout=5) is original
        store.close()
        with pytest.raises(sqlite3.ProgrammingError, match="closed database"):
            original.execute("SELECT 1")
        reopened = pool.submit(fetch_connection).result(timeout=5)
        assert reopened is not original

    # The worker exited, even though the Store and this raw test reference live on.
    with pytest.raises(sqlite3.ProgrammingError, match="closed database"):
        reopened.execute("SELECT 1")


def test_close_during_write_preserves_transaction_and_nested_reads(tmp_path: Path):
    store = Store(tmp_path)
    with store.connect() as db:
        db.execute("CREATE TABLE observations(id INTEGER)")
    ready, finish = threading.Event(), threading.Event()

    def write() -> sqlite3.Connection:
        with store.connect() as db:
            db.execute("INSERT INTO observations VALUES (1)")
            ready.set()
            assert finish.wait(5)
            with store.read_connect() as nested:
                assert nested is db
                assert nested.execute("SELECT count(*) FROM observations").fetchone()[0] == 1
            db.execute("INSERT INTO observations VALUES (2)")
            return db

    with ThreadPoolExecutor(max_workers=1) as pool:
        task = pool.submit(write)
        try:
            assert ready.wait(5)
            store.close()
            with store.read_connect() as reader:
                assert reader.execute("SELECT count(*) FROM observations").fetchone()[0] == 0
                finish.set()
                writer = task.result(timeout=5)
                # Both statements belong to the same read snapshot across the commit.
                assert reader.execute("SELECT count(*) FROM observations").fetchone()[0] == 0
            with store.read_connect() as new_snapshot:
                assert new_snapshot.execute("SELECT count(*) FROM observations").fetchone()[0] == 2
            with pytest.raises(sqlite3.ProgrammingError, match="closed database"):
                writer.execute("SELECT 1")
        finally:
            finish.set()
            store.close()


def test_store_collection_closes_idle_handles(tmp_path: Path):
    store = Store(tmp_path)
    with store.connect() as db:
        assert db.execute("SELECT 1").fetchone()[0] == 1
    del store
    gc.collect()
    with pytest.raises(sqlite3.ProgrammingError, match="closed database"):
        db.execute("SELECT 1")


def test_failed_migration_preserves_legacy_rows_until_retry(tmp_path: Path, monkeypatch):
    path = tmp_path / "service.sqlite3"
    with closing(sqlite3.connect(path)) as db, db:
        db.execute(
            "CREATE TABLE continuations (parent_id TEXT PRIMARY KEY, child_id TEXT UNIQUE NOT NULL, "
            "candidate_id TEXT NOT NULL)"
        )
        db.execute("INSERT INTO continuations VALUES ('parent', 'child', 'candidate')")

    def fail_migration(db):
        raise sqlite3.OperationalError("simulated migration failure")

    with monkeypatch.context() as patch:
        patch.setattr(Store, "_apply_migrations", staticmethod(fail_migration))
        with pytest.raises(sqlite3.OperationalError, match="simulated migration failure"):
            Store(tmp_path)
    with closing(sqlite3.connect(path)) as db:
        assert sum(bool(row[5]) for row in db.execute("PRAGMA table_info(continuations)")) == 1
        assert db.execute("SELECT * FROM continuations").fetchall() == [("parent", "child", "candidate")]

    store = Store(tmp_path)
    with store.read_connect() as db:
        assert sum(bool(row[5]) for row in db.execute("PRAGMA table_info(continuations)")) == 2
        assert tuple(db.execute("SELECT * FROM continuations").fetchone()) == ("parent", "child", "candidate")
    store.close()


def test_close_holds_service_lock_while_worker_is_alive(tmp_path: Path, monkeypatch):
    service = JobService(Settings(tmp_path, "unused"))
    service._instance_lock.acquire(timeout=0)
    finish = threading.Event()
    worker = threading.Thread(target=finish.wait)
    worker.start()
    service._threads.append(worker)
    real_join = worker.join
    monkeypatch.setattr(worker, "join", lambda timeout: real_join(timeout=0))
    second_lock = FileLock(tmp_path / "service.lock", thread_local=False)
    try:
        service.close()
        with pytest.raises(Timeout):
            second_lock.acquire(timeout=0)
        finish.set()
        real_join(timeout=5)
        assert not worker.is_alive()
        service.close()
        with second_lock.acquire(timeout=0):
            assert second_lock.is_locked
    finally:
        finish.set()
        real_join(timeout=5)
        service.close()
