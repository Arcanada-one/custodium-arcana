"""C117 (C219/C225 fixed H): one page is read from one snapshot.

A second connection writes between the reader's statements. The reader's first statement fixes H inside one read
transaction, so a late append is neither returned nor reported by the existence-only sentinel, and a row removed by a
writer during the read is still returned as it was at H. The C93 sentinel stays existence-only. Synthetic rows only;
observations are append-only in the product, so the deletion is a synthetic control, not a retention claim."""

import re
import sqlite3

import pytest

from test_observation_budgets import _catalog, _fact, _put


class _Interleave(sqlite3.Connection):
    """A reader connection that lets a writer commit once, just before the first statement matching `when`."""
    when, write = None, None

    def execute(self, sql, *args):
        if type(self).write and type(self).when in sql:
            write, type(self).write = type(self).write, None
            write()
        return super().execute(sql, *args)


def _reader(monkeypatch, module, when, write):
    real = sqlite3.connect
    _Interleave.when, _Interleave.write = when, write
    monkeypatch.setattr(module.sqlite3, "connect", lambda *a, **k: real(*a, factory=_Interleave, **k))


def _writer(path, sql):
    def write():
        w = sqlite3.connect(path, isolation_level=None)
        try:
            w.execute("BEGIN IMMEDIATE")
            w.execute(sql)
            w.execute("COMMIT")
        finally:
            w.close()
    return write


def _old_catalog_module(tmp_path):
    """Negative control: catalog.py as it was at fb559a56, before the fixed H."""
    import importlib.util
    import pathlib
    import subprocess
    root = pathlib.Path(__file__).resolve().parent.parent
    src = subprocess.run(["git", "-C", str(root), "show", "fb559a56:custodium/catalog.py"], check=True,
                         capture_output=True, text=True).stdout
    path = tmp_path / "old_catalog.py"
    path.write_text(src.replace("from .adapters", "from custodium.adapters").replace("from .", "from custodium."))
    spec = importlib.util.spec_from_file_location("old_catalog", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


SCENARIOS = {
    # name: (rows, page limit, statement the writer precedes, writer SQL, fixed-H result, result before the fix)
    "late_append_sentinel": (2, 2, "LIMIT 1", "INSERT INTO invocation_observations (invocation_id, generation, kind,"
                             " fact, created_at) VALUES ('late', 1, 'ledger_update', '{}', 'x')",
                             ([1, 2], False), ([1, 2], True)),
    "late_append_zero_limit": (2, 0, "LIMIT 1", "INSERT INTO invocation_observations (invocation_id, generation, kind,"
                               " fact, created_at) VALUES ('late', 1, 'ledger_update', '{}', 'x')",
                               ([], True), ([], True)),
    "delete_between_sizes_and_payload": (3, 3, "seq, fact, created_at",
                                         "DELETE FROM invocation_observations WHERE seq=2",
                                         ([1, 2, 3], False), ([1, 3], False)),
}


@pytest.mark.parametrize("name", sorted(SCENARIOS))
@pytest.mark.parametrize("version", ["fixed_h", "before_fix"])
def test_one_page_is_one_snapshot(tmp_path, monkeypatch, name, version):
    from custodium import catalog as current
    rows, limit, when, sql, want_new, want_old = SCENARIOS[name]
    c = _catalog(tmp_path)
    assert c.journal_mode == "wal"
    _put(c, _fact(64), rows)
    module = current if version == "fixed_h" else _old_catalog_module(tmp_path)
    _reader(monkeypatch, module, when, _writer(c.path, sql))
    page, more = module.read_observations_page(c.path, 0, limit)
    assert _Interleave.write is None                                # the writer did commit during the read
    assert ([o["seq"] for o in page], more) == (want_new if version == "fixed_h" else want_old)


def test_the_late_row_is_read_by_the_next_page(tmp_path, monkeypatch):
    from custodium import catalog as cat
    c = _catalog(tmp_path)
    _put(c, _fact(64), 2)
    _reader(monkeypatch, cat, "LIMIT 1", _writer(c.path, SCENARIOS["late_append_sentinel"][3]))
    page, more = cat.read_observations_page(c.path, 0, 2)
    assert (len(page), more) == (2, False)
    monkeypatch.undo()
    assert [o["seq"] for o in cat.read_observations_page(c.path, 2, 2)[0]] == [3]   # nothing is lost, only deferred


def test_h_is_the_first_read_of_the_transaction(tmp_path):
    from custodium.catalog import read_observations_page
    import custodium.catalog as cat
    c = _catalog(tmp_path)
    _put(c, _fact(64), 2)
    statements = []
    real = sqlite3.connect

    def connect(*a, **k):
        con = real(*a, **k)
        con.set_trace_callback(statements.append)
        return con
    cat.sqlite3.connect = connect
    try:
        read_observations_page(c.path, 0, 2)
    finally:
        cat.sqlite3.connect = real
    assert statements[0] == "BEGIN" and "max(seq)" in statements[1] and statements[-1] == "ROLLBACK", statements
    sentinel = [s for s in statements if "LIMIT 1" in s]
    assert len(sentinel) == 1 and re.search(r"seq<=\d+ ", sentinel[0]) and "fact" not in sentinel[0].split("WHERE")[0]


@pytest.mark.parametrize("abort", ["deadline", "input_bytes"])
def test_the_shared_connection_leaves_no_read_transaction(tmp_path, monkeypatch, abort):
    from custodium import catalog as cat
    c = _catalog(tmp_path)
    _put(c, _fact(64), 3)
    assert len(c.observations_since()) == 3 and not c.db.in_transaction
    if abort == "deadline":
        monkeypatch.setattr(cat, "OBSERVATION_READ_SECONDS", 0.0)
    else:
        monkeypatch.setattr(cat, "OBSERVATION_INPUT_BYTES_MAX", 10)
    with pytest.raises(cat.ObservationReadAborted) as stop:
        c.observations_since()
    assert stop.value.reason == abort and not c.db.in_transaction
    monkeypatch.undo()
    _put(c, _fact(64))                                              # a write transaction can still begin
    assert len(c.observations_since()) == 4 and c._quarantined is None


@pytest.mark.parametrize("version", ["fixed_h", "before_fix"])
def test_a_writer_lock_after_the_first_read_cannot_make_the_page_wait(tmp_path, monkeypatch, version):
    """C118, on the product reader: a rollback-journal catalog; just after the reader's first statement a writer asks
    for an exclusive lock. With one read transaction the reader holds its shared lock, so the writer is refused at once
    and the page completes without a busy wait. Before the fix the writer got the lock and the next statement waited
    out the budget. Elapsed time is measured from outside the reader; the abort is typed, not matched on wording."""
    import time
    from custodium import catalog as current
    module = current if version == "fixed_h" else _old_catalog_module(tmp_path)
    path = tmp_path / "journal.db"
    w = sqlite3.connect(path, isolation_level=None, timeout=0)
    assert w.execute("PRAGMA journal_mode").fetchone()[0] == "delete"
    w.execute("CREATE TABLE invocation_observations (seq INTEGER PRIMARY KEY AUTOINCREMENT, invocation_id TEXT NOT NULL,"
              " generation INTEGER NOT NULL, kind TEXT NOT NULL, fact TEXT NOT NULL, created_at TEXT NOT NULL)")
    for _ in range(3):
        w.execute("INSERT INTO invocation_observations (invocation_id, generation, kind, fact, created_at)"
                  " VALUES ('inv', 1, 'k', '{}', 't')")
    writer = []

    def lock():
        try:
            w.execute("BEGIN EXCLUSIVE")
            writer.append("locked")
        except sqlite3.OperationalError:
            writer.append("refused")
    _reader(monkeypatch, module, "seq, fact, created_at", lock)       # after the sizes, before the payloads
    started = time.monotonic()
    try:
        if version == "fixed_h":
            page, more = module.read_observations_page(path, 0, 3)
            outcome = ([o["seq"] for o in page], more)
        else:
            with pytest.raises(module.ObservationReadAborted) as stop:
                module.read_observations_page(path, 0, 3)
            outcome = stop.value.reason
        elapsed = time.monotonic() - started
    finally:
        if w.in_transaction:
            w.execute("ROLLBACK")
        w.close()
    if version == "fixed_h":
        assert (writer, outcome) == (["refused"], ([1, 2, 3], False)) and elapsed < 0.5, elapsed
    else:
        assert writer == ["locked"] and outcome in ("locked", "deadline")
        assert 0.5 * module.OBSERVATION_READ_SECONDS <= elapsed <= module.OBSERVATION_READ_SECONDS + 0.5, elapsed
