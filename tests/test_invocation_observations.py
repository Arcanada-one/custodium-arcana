"""OBS-01 increment 1: one value-free observation per committed ledger transition, in the same transaction, outside
the catalog outbox (C79, C214, C217)."""

import copy
import json
import sqlite3

import pytest

from custodium.adapters import FixtureAdapter
from custodium.bootstrap import fixtures_dir
from custodium.errors import CustodiumError
from custodium.gateway import Gateway
from custodium.library_import import import_package
from custodium.ports import FilePolicy, MemorySecrets
from conftest import ALICE, POLICY  # noqa: F401 - gateway fixtures come from conftest
from test_library_import import OWNER, PKG, Library, iso, lib  # noqa: F401 - fixtures
from test_schema_policy import CountingAdapter


def _ledger(c):
    return [dict(r) for r in c._q("SELECT invocation_id, state, generation, steps FROM invocations ORDER BY invocation_id")]


def _inv(state="running"):
    return {"invocation_id": "inv-1", "actor": "alice", "idempotency_key": None, "request_digest": "sha256:x",
            "request": {"kind": "program"}, "state": state, "steps": []}


def test_reference_workload_is_captured_without_moving_the_catalog(iso, lib):
    """The existing two-invocation workload (C79 reference): two succeeded invocations with 2 + 1 child calls and two
    argument refusals. Every invocation's first and last transition are observed; the catalog revision and event
    stream do not move; refusals before the ledger leave no ledger row and no observation."""
    import_package(iso, str(lib.root), lib.write(), PKG, OWNER)
    revision, events, snapshot = iso.catalog_revision(), iso.events_since(0), iso.snapshot_digest()
    counter = CountingAdapter(FixtureAdapter.from_dir(fixtures_dir() / "datasets"))
    gw = Gateway(iso, FilePolicy(copy.deepcopy(POLICY)), MemorySecrets({}), {"fixture": counter})
    a = gw.execute(ALICE, {"program_id": "items.titles",
                           "arguments": {"project_id": "demo-work", "state": "open", "limit": 2, "page_size": 1}})
    b = gw.execute(ALICE, {"program_id": "items.titles",
                           "arguments": {"project_id": "demo-notes", "state": "closed", "limit": 1}})
    for bad in ({"project_id": "demo-work", "state": "open", "limit": 2, "extra": 1},
                {"project_id": "demo-work", "state": "open", "limit": 201}):
        with pytest.raises(CustodiumError) as ei:
            gw.execute(ALICE, {"program_id": "items.titles", "arguments": bad})
        assert ei.value.code == "INVALID_ARGUMENTS"
    assert (iso.catalog_revision(), iso.events_since(0), iso.snapshot_digest()) == (revision, events, snapshot)

    obs = iso.observations_since(0)
    ledger = {r["invocation_id"]: r for r in _ledger(iso)}
    assert set(ledger) == {a["invocation_id"], b["invocation_id"]} == {o["invocation_id"] for o in obs}
    assert [o["seq"] for o in obs] == sorted(o["seq"] for o in obs) and len({o["seq"] for o in obs}) == len(obs)
    for inv, ops in ((a, {"demo-work/tasks.list": 2}), (b, {"demo-notes/notes.list": 1})):
        mine = [o for o in obs if o["invocation_id"] == inv["invocation_id"]]
        assert mine[0]["kind"] == "ledger_create" and mine[0]["state"] == "running"
        assert "request_digest" not in mine[0] and iso.ledger_get(inv["invocation_id"])["request_digest"]
        last = mine[-1]
        assert last["kind"] == "ledger_update" and last["state"] == "succeeded" and last["result_present"] is True
        assert last["logical_steps"]["by_operation"] == ops
        assert last["generation"] == ledger[inv["invocation_id"]]["generation"]
        assert all(o["schema"] == "custodium.invocation-observation/2" for o in mine)
        # the admitted contract and each child's concrete contract, by identity and digest only
        program = iso.program("items.titles")
        assert mine[0]["request"] == {"kind": "program", "program_id": "items.titles", "revision": program["revision"],
                                      "contract_digest": program["contract_digest"]}
        for item in last["logical_steps"]["items"]:
            op = iso.operation(item["project_id"], item["operation_id"])
            assert item["contract_digest"] == op["contract_digest"] and item["state"] == "succeeded"
            assert item["risk_class"] == "read" and item["personal_binding"] is False and item["reconciled"] is False
        assert [i["call"] for i in last["logical_steps"]["items"]] == [f"{n}:0" for n in range(sum(ops.values()))]
        # a succeeded run is not a complete episode: both results declare complete=false (a continuation follows)
        assert inv["result"]["complete"] is False and last["result_declares_complete"] is False
        assert all("usage" in o["not_observed"] and "adapter_dispatch_attempts" in o["not_observed"] for o in mine)
    # On this workload nothing was retried, so the final logical steps happen to equal the adapter's own count.
    final_logical = sum(o["logical_steps"]["count"] for o in obs
                        if o["kind"] == "ledger_update" and o["state"] == "succeeded")
    assert final_logical == counter.calls == 3
    # value-free: no arguments, results or titles in any fact
    allowed = {"seq", "observed_at", "schema", "kind", "invocation_id", "generation", "state", "request", "logical_steps", "from_states", "error_code", "result_present", "result_declares_complete",
               "not_observed"}
    assert all(set(o) <= allowed for o in obs) and "Synthetic" not in repr(obs)


def test_stale_update_rolls_back_and_is_not_observed(tmp_path):
    from custodium.catalog import Catalog
    c = Catalog(tmp_path / "c.db")
    c.ledger_create(_inv())
    before = (_ledger(c), c.observations_since(0))
    with pytest.raises(CustodiumError) as ei:
        c.ledger_update("inv-1", 7, state="succeeded", steps=[], result={"ok": 1})
    assert ei.value.code == "INVOCATION_CLAIMED"
    assert (_ledger(c), c.observations_since(0)) == before


def test_only_the_winning_claim_is_observed(tmp_path):
    from custodium.catalog import Catalog
    c = Catalog(tmp_path / "c.db")
    c.ledger_create(_inv())
    assert c.ledger_claim("inv-1", 1, ("running",), "cancelled", error={"code": "CANCELLED", "message": "m"}) == 2
    assert c.ledger_claim("inv-1", 1, ("running",), "outcome_unknown") is None  # stale
    kinds = [(o["kind"], o["state"], o["generation"]) for o in c.observations_since(0)]
    assert kinds == [("ledger_create", "running", 1), ("ledger_claim", "cancelled", 2)]
    claim = c.observations_since(0)[-1]
    assert claim["from_states"] == ["running"] and claim["error_code"] == "CANCELLED"
    assert c.catalog_revision() == "0" and c.events_since(0) == []


@pytest.mark.parametrize("step", ["create", "claim", "update"])
def test_a_failed_observation_rolls_the_transition_back(tmp_path, monkeypatch, step):
    """Atomicity both ways: no committed transition without its observation."""
    from custodium.catalog import Catalog
    c = Catalog(tmp_path / "c.db")
    if step != "create":
        c.ledger_create(_inv())
    before = (_ledger(c), c.observations_since(0))

    def broken(*a, **k):
        raise sqlite3.OperationalError("injected observation failure")
    monkeypatch.setattr(c, "_observe", broken)
    with pytest.raises(sqlite3.OperationalError, match="injected observation failure"):
        if step == "create":
            c.ledger_create(_inv())
        elif step == "claim":
            c.ledger_claim("inv-1", 1, ("running",), "cancelled")
        else:
            c.ledger_update("inv-1", 1, state="succeeded", steps=[], result={"ok": 1})
    monkeypatch.undo()
    assert (_ledger(c), c.observations_since(0)) == before
    assert not c.db.in_transaction


def test_existing_catalog_gains_the_table_without_changing_its_revision(tmp_path):
    from custodium.catalog import Catalog
    path = tmp_path / "old.db"
    db = sqlite3.connect(path)
    from custodium import catalog as cat
    db.executescript(cat.SCHEMA.split("CREATE TABLE IF NOT EXISTS invocation_observations")[0])
    db.execute("INSERT INTO outbox(event, created_at) VALUES ('{}', 'x')")
    db.commit()
    db.close()
    c = Catalog(path)
    assert c.catalog_revision() == "1" and c.observations_since(0) == []


# ---------------------------------------------------------------- /2: logical steps, negative fixtures (C201, C85)
def _obs(c, inv_id):
    return [o for o in c.observations_since(0) if o["invocation_id"] == inv_id]


def test_schema_1_fact_is_read_under_the_current_name(tmp_path):
    """Facts written by 1d5d880b carry the summary as "steps". They keep their schema id and read as logical_steps."""
    import json

    from custodium.catalog import Catalog
    c = Catalog(tmp_path / "c.db")
    old = {"schema": "custodium.invocation-observation/1", "kind": "ledger_update", "invocation_id": "inv-old",
           "generation": 1, "state": "succeeded", "result_present": True, "error_code": None,
           "steps": {"count": 2, "by_state": {"succeeded": 2}, "by_operation": {"demo-work/tasks.list": 2}}}
    with c._tx() as db:
        db.execute("INSERT INTO invocation_observations (invocation_id, generation, kind, fact, created_at) "
                   "VALUES ('inv-old', 1, 'ledger_update', ?, '2026-12-04T13:00:00Z')", (json.dumps(old),))
    (got,) = c.observations_since(0)
    assert got["schema"] == "custodium.invocation-observation/1" and "steps" not in got
    assert got["logical_steps"] == old["steps"] and "not_observed" not in got  # nothing is invented for an old fact


def test_refusal_before_dispatch_is_observed_as_a_failed_invocation_with_no_step(gateway, catalog):
    """Negative fixture 1 (C201): the invocation is admitted to the ledger and the child call is refused before any
    dispatch. One failed transition, zero logical steps, zero adapter calls. An invalid input of a direct call no
    longer reaches the ledger, so the refused child call here is one of a program that allows more than the operation."""
    counter = CountingAdapter(gateway.adapters["fixture"])
    gateway.adapters["fixture"] = counter
    p = catalog.program("items.add")
    manifest = json.loads(json.dumps(p["manifest"]))
    manifest["revision"], manifest["input_schema"]["properties"]["title"]["maxLength"] = "2", 300
    catalog.register_program(manifest, p["source"])
    with pytest.raises(CustodiumError) as ei:
        gateway.execute(ALICE, {"program_id": "items.add", "arguments": {"project_id": "demo-work", "title": "x" * 201}})
    assert ei.value.code == "INVALID_ARGUMENTS" and counter.calls == 0
    mine = _obs(catalog, ei.value.details["invocation_id"])
    assert [(o["kind"], o["state"]) for o in mine] == [("ledger_create", "running"), ("ledger_update", "failed")]
    assert mine[-1]["error_code"] == "INVALID_ARGUMENTS" and mine[-1]["logical_steps"]["count"] == 0
    assert mine[-1]["result_present"] is False and mine[-1]["result_declares_complete"] is None
    assert mine[0]["request"]["kind"] == "program"
    assert mine[0]["request"]["contract_digest"] == catalog.program("items.add")["contract_digest"]
    assert "x" * 201 not in repr(mine)


def test_unknown_outcome_then_resume_and_replay_keep_one_logical_step(gateway, catalog, fixture_adapter):
    """Negative fixture 2 (C201): the first reply is lost, the invocation is resumed, then replayed by its key.
    The adapter is reached twice for one logical step, so a logical step count is not a dispatch count, and the
    snapshots of one invocation are cumulative: adding them counts the same step several times."""
    counter = CountingAdapter(gateway.adapters["fixture"])
    gateway.adapters["fixture"] = counter
    req = {"program_id": "items.add", "arguments": {"project_id": "demo-work", "title": "one"}, "idempotency_key": "k-1"}
    records = len(fixture_adapter._data["demo-work"])
    with pytest.raises(CustodiumError) as ei:
        gateway.execute(ALICE, req)
    assert ei.value.code == "OUTCOME_UNKNOWN"
    inv_id = ei.value.details["invocation_id"]
    assert gateway.execute(ALICE, {"mode": "resume", "invocation_id": inv_id})["state"] == "succeeded"
    mine = _obs(catalog, inv_id)
    assert [(o["kind"], o["state"]) for o in mine] == [
        ("ledger_create", "running"), ("ledger_update", "running"), ("ledger_update", "outcome_unknown"),
        ("ledger_claim", "running"), ("ledger_update", "running"), ("ledger_update", "succeeded")]
    assert [o["logical_steps"]["count"] for o in mine] == [0, 1, 1, 1, 1, 1]
    assert [o["logical_steps"]["items"][0]["state"] for o in mine[1:]] == [
        "dispatched", "outcome_unknown", "outcome_unknown", "dispatched", "succeeded"]
    assert mine[2]["error_code"] == "OUTCOME_UNKNOWN" and mine[3]["generation"] == 2
    final = mine[-1]["logical_steps"]
    assert final["count"] == 1 and counter.calls == 2 and len(fixture_adapter._data["demo-work"]) == records + 1
    assert sum(o["logical_steps"]["count"] for o in mine) == 5  # the additive reading, shown to be wrong
    # replay by the same key: the stored answer, no adapter call, no new transition and so no new observation
    assert gateway.execute(ALICE, req)["replayed"] is True
    assert counter.calls == 2 and _obs(catalog, inv_id) == mine


class _BusyCommit:
    """COMMIT number `nth` fails as busy and leaves the transaction open, as a rollback-journal catalog does."""

    def __init__(self, db, nth):
        self.db, self.nth, self.commits = db, nth, 0

    def __getattr__(self, name):
        return getattr(self.db, name)

    def execute(self, sql, *a):
        if sql == "COMMIT":
            self.commits += 1
            if self.commits == self.nth:
                raise sqlite3.OperationalError("database is locked")
        return self.db.execute(sql, *a)


@pytest.mark.parametrize("fault", ["commit_busy", "observation"])
def test_failed_record_after_dispatch_never_repeats_an_unrepeatable_write(gateway, catalog, fixture_adapter,
                                                                         monkeypatch, fault):
    """C85/C217: the write is applied once, then recording its success fails (the COMMIT, or the observation insert
    inside the same transaction). The original error is reported, the pre-dispatch step survives, no success is
    observed or readable, and the later takeover refuses to send the write again."""
    import custodium.gateway as gw_mod
    from test_effects import direct_write_project
    from test_gateway import v1_request

    direct_write_project(catalog, idempotency="unsupported", fault=False)
    counter = CountingAdapter(gateway.adapters["fixture"])
    gateway.adapters["fixture"] = counter
    stored = lambda: len(fixture_adapter._data.get("demo-raw", []))  # noqa: E731
    records = stored()
    req = v1_request(catalog.operation("demo-raw", "tasks.create"), input={"title": "once"})
    real_db, real_observe = catalog.db, catalog._observe
    if fault == "commit_busy":
        catalog.db = _BusyCommit(real_db, 3)  # 1 create, 2 the pre-dispatch fence, 3 the terminal record
        expected = "database is locked"
    else:
        def observe(db, kind, invocation_id, generation, **fact):
            if fact.get("state") == "succeeded":
                raise sqlite3.OperationalError("observation insert failed")
            return real_observe(db, kind, invocation_id, generation, **fact)
        monkeypatch.setattr(catalog, "_observe", observe)
        expected = "observation insert failed"
    with pytest.raises(sqlite3.OperationalError, match=expected):
        gateway.execute(ALICE, {"capability_request": req})
    catalog.db = real_db
    monkeypatch.setattr(catalog, "_observe", real_observe)
    assert counter.calls == 1 and stored() == records + 1
    assert not real_db.in_transaction and catalog._quarantined is None
    (row,) = _ledger(catalog)
    inv_id = row["invocation_id"]
    inv = catalog.ledger_get(inv_id)
    # the fence write is still there; the success that was not committed is neither readable nor observed
    assert inv["state"] == "running" and [s["state"] for s in inv["steps"]] == ["dispatched"] and inv["result"] is None
    assert [(o["kind"], o["state"]) for o in _obs(catalog, inv_id)] == [
        ("ledger_create", "running"), ("ledger_update", "running")]
    assert gateway.execute(ALICE, {"mode": "status", "invocation_id": inv_id})["state"] == "running"
    monkeypatch.setattr(gw_mod, "STALE_RUNNING_S", 0)
    with pytest.raises(CustodiumError) as ei:
        gateway.execute(ALICE, {"mode": "resume", "invocation_id": inv_id})
    assert ei.value.code == "OUTCOME_UNKNOWN" and "not retried" in ei.value.message
    assert counter.calls == 1 and stored() == records + 1
    after = catalog.ledger_get(inv_id)  # the takeover and its refusal are ordinary committed transactions
    assert after["state"] == "outcome_unknown" and [s["state"] for s in after["steps"]] == ["outcome_unknown"]
    assert _obs(catalog, inv_id)[-1]["state"] == "outcome_unknown"


def test_read_only_reader_and_summary_beside_a_serving_catalog(gateway, catalog, capsys):
    """The CLI reader opens the file read-only while the gateway's own connection is open, changes nothing, and its
    summary adds the last snapshot of each invocation, not every snapshot."""
    import json

    from custodium import cli
    from test_gateway import TITLES, run

    run(gateway, ALICE, TITLES, project_id="demo-work", state="open", limit=2)
    with pytest.raises(CustodiumError):
        gateway.execute(ALICE, {"program_id": "items.add", "arguments": {"project_id": "demo-work", "title": "lost"}})
    before = (catalog.catalog_revision(), catalog.snapshot_digest(), catalog.observations_since(0))
    assert cli.main(["observations", "--catalog", catalog.path]) == 0
    facts = [json.loads(line) for line in capsys.readouterr().out.splitlines()]
    assert facts == before[2]
    assert cli.main(["observations", "--catalog", catalog.path, "--summary"]) == 0
    s = json.loads(capsys.readouterr().out)
    assert s["readable"] is True and s["count"] == len(facts) and s["max_seq"] == facts[-1]["seq"]
    assert s["invocations"] == 2 and s["final_states"] == {"outcome_unknown": 1, "succeeded": 1}
    assert s["by_schema"] == {"custodium.invocation-observation/2": len(facts)}
    final = {o["invocation_id"]: o["logical_steps"]["count"] for o in facts}
    assert s["final_logical_steps"] == sum(final.values()) < sum(o["logical_steps"]["count"] for o in facts)
    assert cli.main(["observations", "--catalog", catalog.path, "--since", str(facts[1]["seq"]), "--limit", "1"]) == 0
    assert [json.loads(line) for line in capsys.readouterr().out.splitlines()] == facts[2:3]
    assert (catalog.catalog_revision(), catalog.snapshot_digest(), catalog.observations_since(0)) == before
    with catalog._tx() as db:  # a writer still enters after the read-only reader
        assert db.in_transaction


@pytest.mark.parametrize("name", ["c%41.db", "c?x=1.db", "c#frag.db", "c d.db", "c%2541.db", "ц.db"])
def test_reader_opens_the_literal_path_and_never_creates_a_file(tmp_path, name):
    """C87: a literal %, ? or # in the catalog path must name that file. Before the fix "c%41.db" read "cA.db",
    "c?x=1.db" and "c#frag.db" read "c", and a missing "c#frag.db" created an empty file "c"."""
    from custodium.catalog import Catalog, read_observations

    decoys = {"cA.db": "decoy-a", "c": "decoy-c", "c%41.db": "decoy-p"} if name != "c%41.db" else {"cA.db": "decoy-a", "c": "decoy-c"}
    kept = []  # held to the end: a decoy collected mid-test closes its connection and removes its -wal and -shm files
    for decoy, inv_id in decoys.items():
        kept.append(Catalog(tmp_path / decoy))
        kept[-1].ledger_create({**_inv(), "invocation_id": inv_id})
    real = Catalog(tmp_path / name)
    real.ledger_create({**_inv(), "invocation_id": "the-real-one"})
    assert [o["invocation_id"] for o in read_observations(tmp_path / name)] == ["the-real-one"]
    assert read_observations(tmp_path / name) == real.observations_since(0)  # the ordinary serving-catalog control
    # a missing path is an error and leaves the directory as it was
    before = sorted(p.name for p in tmp_path.iterdir())
    for missing in ("absent#frag.db", "absent?mode=rwc", "absent%41.db"):
        with pytest.raises(sqlite3.OperationalError):
            read_observations(tmp_path / missing)
    assert sorted(p.name for p in tmp_path.iterdir()) == before
    assert len(kept) == len(decoys)


def test_summary_says_when_it_did_not_see_every_fact(tmp_path, capsys):
    """C86: a capped summary must not pass for a total."""
    import json

    from custodium import cli
    from custodium.catalog import Catalog
    c = Catalog(tmp_path / "c.db")
    for n in range(3):
        c.ledger_create({**_inv(), "invocation_id": f"inv-{n}"})
    out = {}
    for limit in (2, 3, 4):
        assert cli.main(["observations", "--catalog", c.path, "--summary", "--limit", str(limit)]) == 0
        out[limit] = json.loads(capsys.readouterr().out)
    assert [(out[k]["count"], out[k]["truncated"], out[k]["max_seq"]) for k in (2, 3, 4)] == [
        (2, True, 2), (3, False, 3), (3, False, 3)]
    assert cli.main(["observations", "--catalog", c.path, "--limit", "2"]) == 0
    assert len(capsys.readouterr().out.splitlines()) == 2


@pytest.mark.parametrize("flag", ["--limit", "--since"])
def test_negative_bounds_are_refused_before_the_reader(tmp_path, capsys, flag):
    """C219: --limit -1 read LIMIT 0 and called an empty catalog truncated."""
    from custodium import cli
    from custodium.catalog import Catalog
    c = Catalog(tmp_path / "c.db")
    with pytest.raises(SystemExit) as stop:
        cli.main(["observations", "--catalog", c.path, "--summary", flag, "-1"])
    assert stop.value.code == 2 and "must be 0 or more" in capsys.readouterr().err
    import json
    assert cli.main(["observations", "--catalog", c.path, "--summary", "--limit", "0"]) == 0
    empty = json.loads(capsys.readouterr().out)
    assert (empty["count"], empty["truncated"]) == (0, False)
    c.ledger_create({**_inv(), "invocation_id": "one"})
    assert cli.main(["observations", "--catalog", c.path, "--summary", "--limit", "0"]) == 0
    assert json.loads(capsys.readouterr().out)["truncated"] is True


# ---------------------------------------------------------------- C89, C584, C548: bounds, digest, real insert refusal
INT64_MAX = 2**63 - 1


@pytest.mark.parametrize("flag,value,ok", [
    ("--since", INT64_MAX, True), ("--since", INT64_MAX + 1, False),
    ("--limit", 500, True), ("--limit", INT64_MAX, False), ("--limit", 2**64, False)])
def test_unrepresentable_bounds_are_refused_before_the_database(tmp_path, capsys, flag, value, ok):
    """C89: since=2^63 and limit=2^63-1 (whose sentinel row is limit+1) overflowed the SQLite binding."""
    import json

    from custodium import cli
    from custodium.catalog import Catalog
    c = Catalog(tmp_path / "c.db")
    c.ledger_create({**_inv(), "invocation_id": "one"})
    argv = ["observations", "--catalog", c.path, "--summary", flag, str(value)]
    if ok:
        assert cli.main(argv) == 0
        s = json.loads(capsys.readouterr().out)
        assert (s["count"], s["truncated"]) == ((0, False) if flag == "--since" else (1, False))
    else:
        with pytest.raises(SystemExit) as stop:
            cli.main(argv)
        assert stop.value.code == 2 and "must be at most" in capsys.readouterr().err


@pytest.mark.parametrize("seq,limit", [(INT64_MAX + 1, 1), (0, INT64_MAX + 1), (-1, 1), (0, -1), (True, 1), (0, 1.0)])
def test_both_readers_refuse_a_bound_sqlite_cannot_hold(tmp_path, seq, limit):
    """The shared reader boundary, not only the CLI: no clamp, no OverflowError from the binding."""
    from custodium.catalog import Catalog, read_observations
    c = Catalog(tmp_path / "c.db")
    c.ledger_create({**_inv(), "invocation_id": "one"})
    for read in (lambda: read_observations(c.path, seq, limit), lambda: c.observations_since(seq, limit)):
        with pytest.raises(ValueError, match="observation read bound"):
            read()
    assert len(read_observations(c.path, INT64_MAX, 501)) == 0 and len(c.observations_since(0, 501)) == 1


def test_no_argument_derived_digest_leaves_through_either_reader(gateway, catalog, capsys):
    """C584/C548: digest(request) covers the arguments, and the fact showed every other hashed field, so a reader
    could test a small candidate domain. The ledger keeps the digest; no returned observation carries it, for new
    facts and for facts already stored with it. Stored history is not rewritten."""
    import json

    from custodium import cli
    from custodium.catalog import read_observations
    from custodium.digest import digest
    from test_gateway import TITLES

    body = {"program_id": TITLES, "arguments": {"project_id": "demo-work", "state": "open", "limit": 2},
            "idempotency_key": "k-1"}
    first = gateway.execute(ALICE, body)
    (row,) = _ledger(catalog)
    ledger_digest = catalog.ledger_get(row["invocation_id"])["request_digest"]
    program = catalog.program(TITLES)
    assert ledger_digest == digest({"kind": "program", "program_id": TITLES, "revision": program["revision"],
                                    "contract_digest": program["contract_digest"], "arguments": body["arguments"]})
    # facts as 1d5d880b (/1) and 305b2c6a (/2) stored them on ledger_create
    old1 = {"schema": "custodium.invocation-observation/1", "kind": "ledger_create", "invocation_id": "inv-old1",
            "generation": 1, "state": "running", "request_digest": "sha256:" + "1" * 64,
            "steps": {"count": 0, "by_state": {}, "by_operation": {}}}
    old2 = {"schema": "custodium.invocation-observation/2", "kind": "ledger_create", "invocation_id": "inv-old2",
            "generation": 1, "state": "running", "request_digest": "sha256:" + "2" * 64,
            "request": {"kind": "program", "program_id": TITLES, "revision": 1, "contract_digest": "sha256:c"},
            "logical_steps": {"count": 0, "by_state": {}, "by_operation": {}, "items": []}, "not_observed": []}
    with catalog._tx() as db:
        for f in (old1, old2):
            db.execute("INSERT INTO invocation_observations (invocation_id, generation, kind, fact, created_at) "
                       "VALUES (?, 1, 'ledger_create', ?, '2026-12-04T13:00:00Z')",
                       (f["invocation_id"], json.dumps(f, sort_keys=True)))
    stored = lambda: catalog._q("SELECT seq, fact FROM invocation_observations ORDER BY seq").fetchall()  # noqa: E731
    before = [tuple(r) for r in stored()]

    via_catalog, via_file = catalog.observations_since(0), read_observations(catalog.path)
    assert cli.main(["observations", "--catalog", catalog.path]) == 0
    via_cli = [json.loads(line) for line in capsys.readouterr().out.splitlines()]
    assert via_catalog == via_file == via_cli and len(via_catalog) == len(before)
    for out in (via_catalog, via_file, via_cli):
        text = json.dumps(out)
        assert "request_digest" not in text and ledger_digest not in text
        assert "1" * 64 not in text and "2" * 64 not in text
    by_id = {o["invocation_id"]: o for o in via_catalog if o["kind"] == "ledger_create"}
    # what a fact did say stays: schema id, state, the /1 summary under its /2 name, the /2 request binding
    assert by_id["inv-old1"]["schema"].endswith("/1") and by_id["inv-old1"]["logical_steps"] == old1["steps"]
    assert "request" not in by_id["inv-old1"]  # nothing is invented for an old fact
    assert by_id["inv-old2"]["request"] == old2["request"] and by_id["inv-old2"]["schema"].endswith("/2")
    new = by_id[row["invocation_id"]]
    assert new["request"] == {"kind": "program", "program_id": TITLES, "revision": program["revision"],
                              "contract_digest": program["contract_digest"]}
    assert [tuple(r) for r in stored()] == before  # reading rewrote nothing
    assert json.loads(before[-2][1])["request_digest"] == old1["request_digest"]  # history still holds it
    assert "request_digest" not in json.loads(before[0][1])  # a fact created now is stored without it

    # idempotency still rests on the ledger digest: same key replays, a changed request conflicts
    again = gateway.execute(ALICE, body)
    assert again["invocation_id"] == first["invocation_id"] and len(_ledger(catalog)) == 1
    with pytest.raises(CustodiumError) as ei:
        gateway.execute(ALICE, {**body, "arguments": {**body["arguments"], "limit": 1}})
    assert ei.value.code == "IDEMPOTENCY_CONFLICT"


def test_a_real_insert_refusal_after_the_effect_is_recovered_like_the_injected_one(gateway, catalog, fixture_adapter,
                                                                                  monkeypatch):
    """KC C582 / Agent-Brain C545: the injected fault above raises before the INSERT statement runs. Here SQLite
    itself refuses the actual observation INSERT of the success, after the unrepeatable write was applied."""
    import custodium.gateway as gw_mod
    from test_effects import direct_write_project
    from test_gateway import v1_request

    direct_write_project(catalog, idempotency="unsupported", fault=False)
    counter = CountingAdapter(gateway.adapters["fixture"])
    gateway.adapters["fixture"] = counter
    stored = lambda: len(fixture_adapter._data.get("demo-raw", []))  # noqa: E731
    records = stored()
    op = catalog.operation("demo-raw", "tasks.create")
    catalog.db.execute(
        "CREATE TEMP TRIGGER refuse_success BEFORE INSERT ON main.invocation_observations "
        "WHEN json_extract(NEW.fact, '$.state') = 'succeeded' "
        "BEGIN SELECT RAISE(ABORT, 'observation insert refused by trigger'); END")
    attempts, real_observe = [], catalog._observe

    def spy(db, kind, invocation_id, generation, **fact):
        changes = db.total_changes
        try:
            return real_observe(db, kind, invocation_id, generation, **fact)
        except sqlite3.Error as exc:
            attempts.append((fact.get("state"), type(exc).__name__, db.total_changes - changes))
            raise
    monkeypatch.setattr(catalog, "_observe", spy)
    with pytest.raises(sqlite3.IntegrityError, match="observation insert refused by trigger"):
        gateway.execute(ALICE, {"capability_request": v1_request(op, input={"title": "once"})})
    # the INSERT statement itself ran and was refused by the database, once, for the success fact
    assert attempts == [("succeeded", "IntegrityError", 0)]
    assert counter.calls == 1 and stored() == records + 1
    assert not catalog.db.in_transaction and catalog._quarantined is None
    (row,) = _ledger(catalog)
    inv_id = row["invocation_id"]
    inv = catalog.ledger_get(inv_id)
    assert inv["state"] == "running" and [s["state"] for s in inv["steps"]] == ["dispatched"] and inv["result"] is None
    assert [(o["kind"], o["state"]) for o in _obs(catalog, inv_id)] == [
        ("ledger_create", "running"), ("ledger_update", "running")]
    monkeypatch.setattr(gw_mod, "STALE_RUNNING_S", 0)
    with pytest.raises(CustodiumError) as ei:
        gateway.execute(ALICE, {"mode": "resume", "invocation_id": inv_id})
    assert ei.value.code == "OUTCOME_UNKNOWN" and counter.calls == 1 and stored() == records + 1
    assert _obs(catalog, inv_id)[-1]["state"] == "outcome_unknown"
    # control: without the trigger the same kind of write is recorded and observed as succeeded
    catalog.db.execute("DROP TRIGGER refuse_success")
    done = gateway.execute(ALICE, {"capability_request": v1_request(op, input={"title": "control"},
                                                                    request_id="r-2", trace_id="t-2")})
    assert done["state"] == "succeeded" and counter.calls == 2 and stored() == records + 2
    assert _obs(catalog, done["invocation_id"])[-1]["state"] == "succeeded" and attempts == attempts[:1]
