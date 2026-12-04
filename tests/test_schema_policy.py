"""LIB-02 C69/C205: one closed, Draft 2020-12-only schema policy at catalog admission and at runtime.

Vectors come from tests/schema_vectors.json, byte-identical with custodium-programs tests/schema_vectors.json."""
import copy
import json
import urllib.request
from pathlib import Path

import pytest

import custodium.catalog as catalog_mod
from custodium import schemas
from custodium.errors import CustodiumError
from conftest import ALICE, project_card
from test_gateway import v1_request

VECTORS = json.loads((Path(__file__).parent / "schema_vectors.json").read_text())["vectors"]
REFUSE = [v for v in VECTORS if v["verdict"] == "refuse"]
ADMIT = [v for v in VECTORS if v["verdict"] == "admit"]
SEEDED_TITLES_CONTRACT = "sha256:6d5cbe21712d58cdbcb5270e9d36647b5ce80b0163c8e69faa8896d538720e0a"


@pytest.fixture(autouse=True)
def no_retrieval(monkeypatch):
    """Sentinel: any attempt to fetch a referenced schema from a file or URL is recorded and fails."""
    calls = []

    def refuse(*a, **k):
        calls.append(a)
        raise AssertionError("schema retrieval attempted")

    monkeypatch.setattr(urllib.request, "urlopen", refuse)
    yield calls
    assert calls == []


def code_of(fn):
    with pytest.raises(CustodiumError) as ei:
        fn()
    return ei.value


def _op_card(where, schema):
    card = project_card("demo-work")
    op = card["operations"][0]  # tasks.list, a read
    op["version"] = "2"
    op["exec"][where] = copy.deepcopy(schema)
    return card


class CountingAdapter:
    def __init__(self, inner):
        self.inner, self.calls = inner, 0

    def invoke(self, op, args, ctx):
        self.calls += 1
        return self.inner.invoke(op, args, ctx)

    def reconcile(self, op, args, ctx):
        self.calls += 1
        return self.inner.reconcile(op, args, ctx)


@pytest.fixture
def counted(gateway):
    gateway.adapters["fixture"] = CountingAdapter(gateway.adapters["fixture"])
    return gateway.adapters["fixture"]


# ---------------------------------------------------------------- the policy itself
@pytest.mark.parametrize("v", VECTORS, ids=[v["name"] for v in VECTORS])
def test_policy_vectors(v):
    problem = schemas.schema_problem(v["schema"])
    assert (problem is None) == (v["verdict"] == "admit"), problem
    if problem is None:
        val = schemas.closed_validator(v["schema"])
        assert all(val.is_valid(x) for x in v["valid"])
        assert not any(val.is_valid(x) for x in v["invalid"])


# ---------------------------------------------------------------- catalog admission
@pytest.mark.parametrize("where", ["input_schema", "output_schema"])
@pytest.mark.parametrize("v", REFUSE, ids=[v["name"] for v in REFUSE])
def test_operation_registration_refuses_and_keeps_the_catalog(catalog, v, where):
    before = catalog.operation("demo-work", "tasks.list")["contract_digest"]
    err = code_of(lambda: catalog.register_project(_op_card(where, v["schema"])))
    assert err.code == "INVALID_REQUEST"
    assert catalog.operation("demo-work", "tasks.list")["contract_digest"] == before


@pytest.mark.parametrize("v", ADMIT, ids=[v["name"] for v in ADMIT])
def test_operation_registration_admits_supported_schemas_unchanged(catalog, v):
    catalog.register_project(_op_card("output_schema", v["schema"]))
    assert catalog.operation("demo-work", "tasks.list")["exec"]["output_schema"] == v["schema"]


@pytest.mark.parametrize("where", ["input_schema", "output_schema"])
@pytest.mark.parametrize("v", REFUSE, ids=[v["name"] for v in REFUSE])
def test_interface_registration_refuses(catalog, v, where):
    body = json.loads(json.dumps(catalog.interface("items.list/1")))
    body.update({"interface_id": "items.list-probe/1", where: v["schema"]})
    assert code_of(lambda: catalog.register_interface(body)).code == "INVALID_REQUEST"
    assert catalog.interface("items.list-probe/1") is None


@pytest.mark.parametrize("where", ["input_schema", "output_schema"])
@pytest.mark.parametrize("v", REFUSE, ids=[v["name"] for v in REFUSE])
def test_program_registration_refuses(catalog, v, where):
    p = catalog.program("items.titles")
    manifest = {**copy.deepcopy(p["manifest"]), "revision": "probe", where: v["schema"]}
    assert code_of(lambda: catalog.register_program(manifest, p["source"])).code == "INVALID_REQUEST"
    assert catalog.program("items.titles")["revision"] == p["revision"]


def test_seeded_program_contract_is_unchanged(catalog):
    assert catalog.program("items.titles")["contract_digest"] == SEEDED_TITLES_CONTRACT


# ---------------------------------------------------------------- runtime: a legacy row admitted before the policy
def _legacy(monkeypatch, catalog, where, schema):
    """Register a schema as an older revision would have, bypassing only the admission check."""
    monkeypatch.setattr(catalog_mod, "admit_schema", lambda s, *a, **k: s)
    catalog.register_project(_op_card(where, schema))
    monkeypatch.undo()


@pytest.mark.parametrize("where", ["input_schema", "output_schema"])
@pytest.mark.parametrize("name", ["outside-https-ref", "embedded-resource-draft-07", "root-draft-07",
                                  "ref-to-annotation-string", "ref-to-annotation-invalid-schema"])
def test_legacy_operation_schema_is_refused_before_dispatch(monkeypatch, gateway, catalog, counted, where, name):
    v = next(x for x in REFUSE if x["name"] == name)
    _legacy(monkeypatch, catalog, where, v["schema"])
    op = catalog.operation("demo-work", "tasks.list")
    err = code_of(lambda: gateway.execute(ALICE, {"capability_request": v1_request(op)}))
    assert err.code == "UNAVAILABLE" and "schema" in err.message
    assert counted.calls == 0


def test_legacy_program_output_schema_is_refused_before_any_call(monkeypatch, gateway, catalog, counted):
    v = next(x for x in REFUSE if x["name"] == "embedded-resource-draft-07")
    p = catalog.program("items.titles")
    monkeypatch.setattr(catalog_mod, "admit_schema", lambda s, *a, **k: s)
    catalog.register_program({**copy.deepcopy(p["manifest"]), "revision": "9", "output_schema": v["schema"]},
                             p["source"])
    monkeypatch.undo()
    assert catalog.program("items.titles")["revision"] == "9"
    err = code_of(lambda: gateway.execute(ALICE, {"program_id": "items.titles",
                                                  "arguments": {"project_id": "demo-work", "state": "open", "limit": 2}}))
    assert err.code == "UNAVAILABLE"
    assert counted.calls == 0


# ---------------------------------------------------------------- the back layer, reached directly (canon 6a)
@pytest.mark.parametrize("risk,state,code", [("read", "failed", "UPSTREAM_ERROR"),
                                             ("write_reversible", "outcome_unknown", "OUTCOME_UNKNOWN")])
def test_record_after_dispatch_keeps_effect_uncertainty(gateway, catalog, risk, state, code):
    op = copy.deepcopy(catalog.operation("demo-work", "tasks.list"))
    op["exec"]["risk_class"] = risk
    op["exec"]["output_schema"] = next(x for x in REFUSE if x["name"] == "outside-https-ref")["schema"]
    step = {"state": "dispatched"}
    err = code_of(lambda: gateway._record(step, op, {"value": 1}, "inv-direct"))
    assert err.code == code and step["state"] == state
    assert "_result" not in step


def test_runtime_validation_uses_the_explicit_dialect(gateway, catalog):
    """The old operation-output path picked the validator from $schema; a 2020-12 keyword must hold there."""
    op = copy.deepcopy(catalog.operation("demo-work", "tasks.list"))
    op["exec"]["output_schema"] = {"type": "object", "dependentRequired": {"a": ["b"]}}
    step = {"state": "dispatched"}
    assert code_of(lambda: gateway._record(step, op, {"a": 1}, "inv-direct")).code == "UPSTREAM_ERROR"
    assert gateway._record({"state": "dispatched"}, op, {"a": 1, "b": 2}, "inv-direct") == {"a": 1, "b": 2}


@pytest.mark.parametrize("name", ["outside-https-ref", "outside-file-ref"])
def test_closed_validator_never_fetches_even_without_admission(name):
    """Direct test of the registry layer: an outside reference fails inside the validator, with zero retrievals
    (the autouse sentinel), even when nothing admitted the schema first."""
    v = next(x for x in REFUSE if x["name"] == name)
    with pytest.raises(Exception) as ei:
        schemas.closed_validator(v["schema"]).is_valid({"value": 1})
    assert "Unresolvable" in type(ei.value).__name__ + repr(ei.value)
