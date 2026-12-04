"""C217: a failed transaction entry must not leave the catalog lock held."""

import sqlite3
import threading

import pytest

from custodium.catalog import Catalog


class _FailingBegin:
    """The real connection, except that BEGIN IMMEDIATE fails as it does when another writer holds the database."""

    def __init__(self, db):
        self.db = db

    def __getattr__(self, name):
        return getattr(self.db, name)

    def execute(self, sql, *a):
        if sql == "BEGIN IMMEDIATE":
            raise sqlite3.OperationalError("database is locked")
        return self.db.execute(sql, *a)


def _other_thread_acquires(lock):
    got = []

    def run():
        ok = lock.acquire(timeout=1.0)
        got.append(ok)
        if ok:
            lock.release()
    t = threading.Thread(target=run)
    t.start()
    t.join(5)
    return got == [True]


def test_failed_begin_releases_the_lock_and_keeps_the_error(tmp_path):
    c = Catalog(tmp_path / "c.db")
    real, revision = c.db, c.catalog_revision()
    c.db = _FailingBegin(real)
    with pytest.raises(sqlite3.OperationalError, match="database is locked"):
        with c._tx():
            raise AssertionError("the body must not run")
    c.db = real
    assert _other_thread_acquires(c._lock)
    assert not real.in_transaction and c.catalog_revision() == revision
    with c._tx() as db:  # the next transaction enters normally
        assert db.in_transaction


def test_normal_transaction_control(tmp_path):
    c = Catalog(tmp_path / "c.db")
    with c._tx() as db:
        assert db.in_transaction
    assert not c.db.in_transaction and _other_thread_acquires(c._lock)
