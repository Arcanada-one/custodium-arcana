"""C91: local fixture reader budgets for invocation observations.

Product decision (Custodium-Brain C91, 2026-12-04): at most 500 returned facts per page (one sentinel row, so at most
501 fetched), 8 MiB of cumulative UTF-8 fact input before JSON decode, independently 8 MiB of serialized projected
output, and 2 seconds end to end. Exhaustion aborts explicitly; a partial page is never returned as a success. These
are conservative safety defaults for the local fixture, not measured performance targets or a production SLA."""

import hashlib
import json
import sqlite3
import time

import pytest

MIB = 1024 * 1024


def _catalog(tmp_path):
    from custodium.catalog import Catalog
    return Catalog(tmp_path / "c.db")


def _put(c, fact_text, n=1):
    """Raw rows: the budgets are about stored bytes, whatever wrote them."""
    with c._tx() as db:
        for _ in range(n):
            db.execute("INSERT INTO invocation_observations (invocation_id, generation, kind, fact, created_at)"
                       " VALUES ('inv', 1, 'ledger_update', ?, '2026-12-04T00:00:00Z')", (fact_text,))


SHELL = json.dumps({"schema": "custodium.invocation-observation/2", "pad": ""}, separators=(",", ":"))


def _fact(size, char="a"):
    """A JSON object of exactly `size` UTF-8 bytes. char=" " pads with insignificant whitespace instead of a value:
    stored bytes that the projection drops, so the input budget can be reached without the output budget."""
    unit = len(char.encode())
    count, rest = divmod(size - len(SHELL), unit)
    assert rest == 0 and count >= 0
    text = SHELL[:-1] + " " * count + "}" if char == " " else SHELL[:-2] + char * count + '"}'
    assert len(text.encode()) == size and json.loads(text)["schema"]
    return text


def _file_state(path):
    return hashlib.sha256(open(path, "rb").read()).hexdigest()


def _readers(c):
    from custodium.catalog import read_observations
    return {"file": lambda seq=0, limit=500: read_observations(c.path, seq, limit),
            "catalog": lambda seq=0, limit=500: c.observations_since(seq, limit)}


# ---------------------------------------------------------------- rows
@pytest.mark.parametrize("which", ["file", "catalog"])
def test_page_boundary_and_the_sentinel_row(tmp_path, which):
    c = _catalog(tmp_path)
    _put(c, _fact(64), 502)
    read = _readers(c)[which]
    assert len(read(0, 500)) == 500 and len(read(0, 501)) == 501   # 501 is the sentinel fetch, nothing more
    assert read(0, 0) == []                                         # zero keeps its meaning
    assert [o["seq"] for o in read(500, 501)] == [501, 502]         # known complete tail


@pytest.mark.parametrize("which", ["file", "catalog"])
@pytest.mark.parametrize("limit", [502, 1000, 2**63 - 1])
def test_a_request_over_the_row_cap_is_refused_before_the_database(tmp_path, which, limit, monkeypatch):
    c = _catalog(tmp_path)
    _put(c, _fact(64), 3)
    seen = []
    c.db.set_trace_callback(seen.append)
    real = sqlite3.connect
    monkeypatch.setattr("custodium.catalog.sqlite3.connect", lambda *a, **k: seen.append("connect") or real(*a, **k))
    with pytest.raises(ValueError, match="observation read bound limit"):
        _readers(c)[which](0, limit)
    assert seen == []


@pytest.mark.parametrize("value,ok", [(500, True), (501, False), (2**63 - 2, False)])
def test_cli_limit_ends_at_the_page_cap(tmp_path, capsys, value, ok):
    from custodium import cli
    c = _catalog(tmp_path)
    _put(c, _fact(64), 2)
    argv = ["observations", "--catalog", c.path, "--summary", "--limit", str(value)]
    if ok:
        assert cli.main(argv) == 0
        assert json.loads(capsys.readouterr().out)["count"] == 2
    else:
        with pytest.raises(SystemExit) as stop:
            cli.main(argv)
        assert stop.value.code == 2 and "must be at most 500" in capsys.readouterr().err


# ---------------------------------------------------------------- input bytes
@pytest.mark.parametrize("which", ["file", "catalog"])
def test_cumulative_input_at_the_cap_passes_and_one_byte_over_aborts(tmp_path, which):
    from custodium.catalog import ObservationReadAborted
    c = _catalog(tmp_path)
    _put(c, _fact(MIB, " "), 7)
    _put(c, _fact(MIB - len(SHELL), " "))
    _put(c, SHELL)                                                  # exactly 8 MiB in nine facts
    read = _readers(c)[which]
    assert len(read()) == 9
    _put(c, SHELL)                                                  # the tenth passes the budget
    before = _file_state(c.path)
    with pytest.raises(ObservationReadAborted) as stop:
        read()
    assert stop.value.reason == "input_bytes"
    assert len(read(0, 9)) == 9                                     # the smaller page is still complete
    assert _file_state(c.path) == before


@pytest.mark.parametrize("which", ["file", "catalog"])
def test_one_oversized_fact_aborts_before_its_text_is_fetched(tmp_path, which, monkeypatch):
    from custodium import catalog as cat
    c = _catalog(tmp_path)
    _put(c, _fact(64))
    _put(c, _fact(8 * MIB + 1))
    statements = []
    c.db.set_trace_callback(statements.append)
    real = sqlite3.connect

    def connect(*a, **k):
        con = real(*a, **k)
        con.set_trace_callback(statements.append)
        return con
    monkeypatch.setattr("custodium.catalog.sqlite3.connect", connect)
    with pytest.raises(cat.ObservationReadAborted) as stop:
        _readers(c)[which]()
    assert stop.value.reason == "input_bytes"
    selects = [s for s in statements if s.lstrip().upper().startswith("SELECT")]
    assert selects and all("length(" in s or "max(seq)" in s for s in selects), selects  # sizes and H only; never the fact
    assert len(_readers(c)[which](0, 1)) == 1                          # the row before it is still readable


# ---------------------------------------------------------------- output bytes
@pytest.mark.parametrize("which", ["file", "catalog"])
def test_output_budget_is_independent_of_the_input_budget(tmp_path, which):
    """Two-byte characters are six bytes each in the serialized projection: 3 MiB in, about 9 MiB out."""
    from custodium.catalog import ObservationReadAborted
    c = _catalog(tmp_path)
    _put(c, _fact(len(SHELL) + MIB, "é"), 3)
    read = _readers(c)[which]
    with pytest.raises(ObservationReadAborted) as stop:
        read()
    assert stop.value.reason == "output_bytes"
    assert len(read(0, 2)) == 2                                     # about 6 MiB out: inside the budget


# ---------------------------------------------------------------- time
def test_a_locked_catalog_aborts_inside_the_deadline_measured_by_elapsed_time(tmp_path):
    """A writer holds an exclusive lock on a rollback-journal catalog. The read-only reader must give up by its
    deadline and say so; measured from outside the reader."""
    from custodium.catalog import OBSERVATION_READ_SECONDS, ObservationReadAborted, read_observations
    path = tmp_path / "locked.db"
    w = sqlite3.connect(path, isolation_level=None)
    w.execute("CREATE TABLE invocation_observations (seq INTEGER PRIMARY KEY AUTOINCREMENT, invocation_id TEXT NOT NULL,"
              " generation INTEGER NOT NULL, kind TEXT NOT NULL, fact TEXT NOT NULL, created_at TEXT NOT NULL)")
    w.execute("INSERT INTO invocation_observations (invocation_id, generation, kind, fact, created_at)"
              " VALUES ('inv', 1, 'k', '{}', 't')")
    assert len(read_observations(path)) == 1                        # control: readable while unlocked
    w.execute("BEGIN EXCLUSIVE")
    try:
        started = time.monotonic()
        with pytest.raises(ObservationReadAborted) as stop:
            read_observations(path)
        elapsed = time.monotonic() - started
    finally:
        w.execute("ROLLBACK")
        w.close()
    assert stop.value.reason in ("locked", "deadline")
    assert 0.5 * OBSERVATION_READ_SECONDS <= elapsed <= OBSERVATION_READ_SECONDS + 0.5, elapsed
    assert len(read_observations(path)) == 1                        # control: readable again


def test_a_writer_in_this_process_cannot_stretch_the_shared_reader_past_its_deadline(tmp_path):
    """Another thread holds the catalog lock, as a long write transaction does. The shared reader gives up by its
    deadline; measured from outside the reader. The connection's own busy wait is unchanged afterwards."""
    import threading

    from custodium.catalog import OBSERVATION_READ_SECONDS, ObservationReadAborted
    c = _catalog(tmp_path)
    _put(c, _fact(64), 2)
    wait_before = c.db.execute("PRAGMA busy_timeout").fetchone()[0]
    held, release = threading.Event(), threading.Event()

    def hold():
        with c._lock:
            held.set()
            release.wait(OBSERVATION_READ_SECONDS + 3)
    t = threading.Thread(target=hold)
    t.start()
    try:
        assert held.wait(2)
        started = time.monotonic()
        with pytest.raises(ObservationReadAborted) as stop:
            c.observations_since()
        elapsed = time.monotonic() - started
    finally:
        release.set()
        t.join()
    assert stop.value.reason == "locked"
    assert 0.9 * OBSERVATION_READ_SECONDS <= elapsed <= OBSERVATION_READ_SECONDS + 0.5, elapsed
    assert len(c.observations_since()) == 2                         # control: readable once the writer is gone
    assert c.db.execute("PRAGMA busy_timeout").fetchone()[0] == wait_before


@pytest.mark.parametrize("which", ["file", "catalog"])
def test_an_exhausted_deadline_returns_no_partial_page(tmp_path, which, monkeypatch):
    """Not an elapsed-time measurement: the budget is set to zero to show that exhaustion aborts and returns nothing."""
    from custodium import catalog as cat
    c = _catalog(tmp_path)
    _put(c, _fact(64), 5)
    read = _readers(c)[which]
    assert len(read()) == 5
    monkeypatch.setattr(cat, "OBSERVATION_READ_SECONDS", 0.0)
    before = _file_state(c.path)
    with pytest.raises(cat.ObservationReadAborted) as stop:
        read()
    assert stop.value.reason == "deadline"
    assert _file_state(c.path) == before
    monkeypatch.undo()
    assert len(read()) == 5 and c.catalog_revision() == "0"        # the connection is usable; nothing moved


# ---------------------------------------------------------------- CLI
def test_cli_reports_an_abort_and_prints_no_partial_output(tmp_path, capsys):
    from custodium import cli
    c = _catalog(tmp_path)
    _put(c, _fact(64))
    _put(c, _fact(8 * MIB + 1))
    assert cli.main(["observations", "--catalog", c.path]) == 2
    out = capsys.readouterr()
    assert out.out == ""
    assert json.loads(out.err) == {"error": "OBSERVATION_READ_ABORTED", "reason": "input_bytes",
                                   "message": json.loads(out.err)["message"]}
    # the page before the oversized fact stays readable: the sentinel row is looked at for existence only
    assert cli.main(["observations", "--catalog", c.path, "--summary", "--limit", "1"]) == 0
    summary = json.loads(capsys.readouterr().out)
    assert (summary["count"], summary["truncated"]) == (1, True)


# ---------------------------------------------------------------- C93 sentinel: existence only, payload never evaluated
def _limited_connect(monkeypatch, length):
    """Every read-only connection the reader opens gets SQLITE_LIMIT_LENGTH lowered: any statement that evaluates a
    payload longer than `length` fails with SQLITE_TOOBIG, so a passing read proves the payload was not evaluated."""
    import custodium.catalog as cat
    real = sqlite3.connect

    def connect(*a, **k):
        con = real(*a, **k)
        con.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, length)
        return con
    monkeypatch.setattr(cat.sqlite3, "connect", connect)


def test_the_sentinel_never_evaluates_the_next_payload(tmp_path, monkeypatch):
    from custodium.catalog import read_observations_page
    c = _catalog(tmp_path)
    _put(c, "{}")
    _put(c, _fact(1_000_000))                                       # seq 2: over the lowered length limit
    _put(c, "{}")
    _limited_connect(monkeypatch, 10_000)
    page, more = read_observations_page(c.path, 0, 1)               # one-page plus sentinel on seq 2
    assert ([o["seq"] for o in page], more) == ([1], True)
    assert read_observations_page(c.path, 2, 0) == ([], True)       # zero limit: sentinel only, on seq 3
    assert read_observations_page(c.path, 1, 0) == ([], True)       # zero limit: sentinel only, on seq 2 itself
    assert read_observations_page(c.path, 2, 1) == ([{"seq": 3, "observed_at": "2026-12-04T00:00:00Z"}], False)
    with pytest.raises(sqlite3.DataError):                          # control: the page itself still measures seq 2
        read_observations_page(c.path, 1, 1)


@pytest.mark.parametrize("seq,limit,want", [(0, 3, ([1, 2, 3], False)), (0, 2, ([1, 2], True)), (3, 0, ([], False)),
                                            (2, 0, ([], True)), (0, 0, ([], True)), (9, 5, ([], False))])
def test_the_sentinel_flag_at_the_edges(tmp_path, seq, limit, want):
    from custodium.catalog import read_observations_page
    c = _catalog(tmp_path)
    _put(c, _fact(64), 3)
    page, more = read_observations_page(c.path, seq, limit)
    assert ([o["seq"] for o in page], more) == want


def test_the_sentinel_statement_reads_the_rowid_only(tmp_path):
    c = _catalog(tmp_path)
    ops = [r[1] for r in c.db.execute("EXPLAIN SELECT seq FROM invocation_observations WHERE seq>? ORDER BY seq LIMIT 1",
                                      (0,))]
    assert "Rowid" in ops and "Column" not in ops and "Function" not in ops
