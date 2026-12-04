"""OBS-01 increment 1: one value-free observation per committed ledger transition, in the same transaction, outside
the catalog outbox (C79, C214, C217)."""

import copy
import sqlite3

import pytest

from custodium.adapters import FixtureAdapter
from custodium.bootstrap import fixtures_dir
from custodium.errors import CustodiumError
from custodium.gateway import Gateway
from custodium.library_import import import_package
from custodium.ports import FilePolicy, MemorySecrets
from conftest import ALICE, POLICY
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
        assert mine[0]["request_digest"] == iso.ledger_get(inv["invocation_id"])["request_digest"]
        last = mine[-1]
        assert last["kind"] == "ledger_update" and last["state"] == "succeeded" and last["result_present"] is True
        assert last["steps"]["by_operation"] == ops and last["generation"] == ledger[inv["invocation_id"]]["generation"]
        assert all(o["schema"] == "custodium.invocation-observation/1" for o in mine)
    final_children = sum(o["steps"]["count"] for o in obs if o["kind"] == "ledger_update" and o["state"] == "succeeded")
    assert final_children == counter.calls == 3
    # value-free: no arguments, results or titles in any fact
    allowed = {"seq", "observed_at", "schema", "kind", "invocation_id", "generation", "state", "request_digest",
               "steps", "from_states", "error_code", "result_present"}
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
