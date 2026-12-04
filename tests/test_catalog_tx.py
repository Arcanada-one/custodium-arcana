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


# ---------------------------------------------------------------- C85: a failed COMMIT or a failed cleanup
class _Faulty:
    """The real connection with chosen statements failing. `before` runs on the real connection first, which is how
    a COMMIT that SQLite already resolved (either way) before reporting an error is produced."""

    def __init__(self, db, fail, before=None):
        self.db, self.fail, self.before, self.armed = db, fail, before, True

    def __getattr__(self, name):
        return getattr(self.db, name)

    def execute(self, sql, *a):
        if self.armed and sql in self.fail:
            if self.before and sql == "COMMIT":
                self.db.execute(self.before)
            raise sqlite3.OperationalError(f"injected {sql} failure")
        return self.db.execute(sql, *a)


def _inv(inv_id):
    return {"invocation_id": inv_id, "actor": "alice", "idempotency_key": None, "request_digest": "sha256:x",
            "request": {"kind": "program"}, "state": "running", "steps": []}


def _notes(exc):
    return " ".join(getattr(exc, "__notes__", []))


def test_commit_refused_as_busy_is_rolled_back_before_the_connection_is_reused(tmp_path):
    """Real SQLite, rollback-journal mode, a second connection holding a read transaction: COMMIT answers
    "database is locked" and leaves the transaction open. Unresolved, reads on the shared connection return the
    uncommitted row and the next BEGIN fails for good."""
    c = Catalog(tmp_path / "c.db")
    assert c.journal_mode == "wal"
    assert c.db.execute("PRAGMA journal_mode=DELETE").fetchone()[0] == "delete"
    c.db.execute("PRAGMA busy_timeout=0")
    c.ledger_create(_inv("inv-0"))
    before = c.observations_since(0)
    reader = sqlite3.connect(tmp_path / "c.db", isolation_level=None)
    reader.execute("BEGIN")
    assert reader.execute("SELECT count(*) FROM invocations").fetchone()[0] == 1
    with pytest.raises(sqlite3.OperationalError, match="database is locked") as ei:
        c.ledger_create(_inv("inv-1"))
    assert "after failed COMMIT: rolled_back" in _notes(ei.value)
    # while the reader is still there: no open transaction, no uncommitted row in a read, nothing observed
    assert not c.db.in_transaction and c.ledger_get("inv-1") is None and c.observations_since(0) == before
    assert _other_thread_acquires(c._lock) and c._quarantined is None
    reader.execute("COMMIT")
    reader.close()
    c.ledger_create(_inv("inv-1"))  # the next transaction works and the earlier row and its observation are intact
    assert c.ledger_get("inv-0")["state"] == "running" and c.ledger_get("inv-1") is not None
    assert [o["invocation_id"] for o in c.observations_since(0)] == ["inv-0", "inv-1"]


def test_wal_commit_with_a_reader_is_the_control(tmp_path):
    c = Catalog(tmp_path / "c.db")
    reader = sqlite3.connect(tmp_path / "c.db", isolation_level=None)
    c.ledger_create(_inv("inv-0"))
    reader.execute("BEGIN")
    reader.execute("SELECT count(*) FROM invocations").fetchone()
    c.ledger_create(_inv("inv-1"))
    assert c.ledger_get("inv-1") is not None and not c.db.in_transaction
    reader.close()


def test_in_memory_catalog_reports_its_mode_and_works():
    c = Catalog(":memory:")
    assert c.journal_mode == "memory"
    c.ledger_create(_inv("inv-0"))
    assert c.ledger_get("inv-0") is not None


@pytest.mark.parametrize("before,present", [("ROLLBACK", False), ("COMMIT", True)])
def test_commit_error_with_no_transaction_left_is_ambiguous_and_settled_by_the_next_read(tmp_path, before, present):
    """SQLite ended the transaction itself before reporting the error. Which way is not claimed: the note says
    none_active, nothing is rolled back twice, and the next read states what is durable."""
    c = Catalog(tmp_path / "c.db")
    real = c.db
    c.db = _Faulty(real, {"COMMIT"}, before=before)
    with pytest.raises(sqlite3.OperationalError, match="injected COMMIT failure") as ei:
        c.ledger_create(_inv("inv-1"))
    assert "after failed COMMIT: none_active" in _notes(ei.value)
    c.db.armed = False
    assert c._quarantined is None and not real.in_transaction and _other_thread_acquires(c._lock)
    assert (c.ledger_get("inv-1") is not None) is present
    assert len(c.observations_since(0)) == (1 if present else 0)  # the observation shares the outcome
    c.ledger_create(_inv("inv-2"))
    assert c.ledger_get("inv-2") is not None


def test_failed_cleanup_after_a_failed_commit_quarantines_and_keeps_the_commit_error(tmp_path):
    c = Catalog(tmp_path / "c.db")
    c.ledger_create(_inv("inv-0"))
    real = c.db
    c.db = _Faulty(real, {"COMMIT", "ROLLBACK"})
    with pytest.raises(sqlite3.OperationalError, match="injected COMMIT failure") as ei:
        c.ledger_create(_inv("inv-1"))
    assert "after failed COMMIT: quarantined" in _notes(ei.value)
    c.db.armed = False
    assert real.in_transaction and _other_thread_acquires(c._lock)
    # neither a read (it would return the uncommitted row) nor a write is served from this connection any more
    for use in (lambda: c.ledger_get("inv-1"), lambda: c.ledger_create(_inv("inv-2")), lambda: c.catalog_revision()):
        with pytest.raises(Exception) as refused:
            use()
        assert getattr(refused.value, "code", None) == "UNAVAILABLE" and "quarantined" in refused.value.message
    assert _other_thread_acquires(c._lock)
    real.execute("ROLLBACK")
    fresh = Catalog(tmp_path / "c.db")  # reopening is the recovery; the earlier row is intact, the failed one absent
    assert fresh.ledger_get("inv-0") is not None and fresh.ledger_get("inv-1") is None


def test_body_error_is_kept_when_sqlite_already_ended_the_transaction(tmp_path):
    """Before C85 the unconditional ROLLBACK raised "no transaction is active" and replaced the body's error."""
    c = Catalog(tmp_path / "c.db")
    with pytest.raises(ValueError, match="the body's own error"):
        with c._tx() as db:
            db.execute("ROLLBACK")
            raise ValueError("the body's own error")
    assert c._quarantined is None and _other_thread_acquires(c._lock)
    c.ledger_create(_inv("inv-1"))


def test_body_error_is_kept_when_the_rollback_fails(tmp_path):
    c = Catalog(tmp_path / "c.db")
    real = c.db
    c.db = _Faulty(real, {"ROLLBACK"})
    with pytest.raises(ValueError, match="the body's own error"):
        with c._tx():
            raise ValueError("the body's own error")
    assert c._quarantined is not None and _other_thread_acquires(c._lock)
    c.db.armed = False
    real.execute("ROLLBACK")
