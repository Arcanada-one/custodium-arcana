import copy

import pytest

from custodium.catalog import Catalog
from custodium.errors import CustodiumError
from conftest import ALICE, BOB, project_card

TITLES = "items.titles"


def run(gw, actor, program, **args):
    return gw.execute(actor, {"program_id": program, "arguments": args})


def code_of(fn):
    with pytest.raises(CustodiumError) as ei:
        fn()
    return ei.value


# ---------------------------------------------------------------- reuse with parameters
def test_one_program_revision_serves_different_projects_and_parameters(gateway, catalog):
    a = run(gateway, ALICE, TITLES, project_id="demo-work", state="open", limit=5, page_size=2)
    b = run(gateway, ALICE, TITLES, project_id="demo-notes", state="closed", limit=50)
    assert a["state"] == b["state"] == "succeeded"
    assert a["result"]["titles"] == ["Synthetic task 1", "Synthetic task 2", "Synthetic task 4",
                                     "Synthetic task 5", "Synthetic task 7"]
    assert a["result"]["complete"] is False and a["result"]["continuation"] == "5"
    assert b["result"] == {"project_id": "demo-notes", "titles": ["Synthetic note 2", "Synthetic note 4",
                                                                  "Synthetic note 6"],
                           "complete": True, "continuation": None}
    # same family, same revision, same source digest; three pages were fetched for the first run
    assert a["request"]["contract_digest"] == b["request"]["contract_digest"]
    assert [p["revision"] for p in catalog.programs() if p["program_id"] == TITLES] == ["1"]
    assert len(a["evidence"]) == 3 and {s["operation_id"] for s in a["evidence"]} == {"tasks.list"}
    assert {s["operation_id"] for s in b["evidence"]} == {"notes.list"}


def test_evidence_is_redacted(gateway):
    r = run(gateway, ALICE, TITLES, project_id="demo-work", state="open", limit=2)
    text = repr(r["evidence"])
    assert "Synthetic task" not in text and "_result" not in text
    assert all(s["result_digest"].startswith("sha256:") and s["args_digest"].startswith("sha256:") for s in r["evidence"])


# ---------------------------------------------------------------- search and describe
def test_search_returns_valid_v1_discovery_inside_v2_envelope(gateway):
    out = gateway.search(ALICE, "list open task titles")
    assert out["profile"] == "custodium.mcp/2"
    d = out["discovery"]
    assert d["schema_version"] == "1" and d["status"] == "program_match" and d["route"] == "retrieval"
    assert d["candidates"][0]["id"] == TITLES
    assert set(d["candidates"][0]) == {"id", "kind", "revision", "contract_digest"}
    assert gateway.search(ALICE, TITLES)["discovery"]["route"] == "exact"
    assert gateway.search(ALICE, "zebra quantum")["discovery"]["status"] == "no_match"


def test_operation_only_match_says_program_required(gateway):
    d = gateway.search(ALICE, "create task", kinds=["operation"])["discovery"]
    assert d["status"] == "method_only" and "PROGRAM_REQUIRED" in d["reason_codes"]


def test_visible_but_denied_operation_is_denied_not_program_required(gateway, catalog):
    # Bob may read demo-work but not write it: the write method is a denial, not a missing program
    d = gateway.search(BOB, "demo-work:tasks.create", kinds=["operation"])
    assert d["discovery"]["status"] == "denied" and d["discovery"]["reason_codes"] == ["AUTHZ_DENIED"]
    assert d["items"][0]["allowed_for_caller"] is False
    create = catalog.operation("demo-work", "tasks.create")
    err = code_of(lambda: gateway.execute(BOB, {"capability_request": v1_request(create, input={"title": "x"})}))
    assert err.code == "AUTHZ_DENIED" and err.details["needed"] == "write_reversible"
    # Alice may write: the same method still reports the missing program
    a = gateway.search(ALICE, "demo-work:tasks.create", kinds=["operation"])
    assert a["discovery"]["status"] == "method_only" and a["discovery"]["reason_codes"] == ["PROGRAM_REQUIRED"]
    assert a["items"][0]["allowed_for_caller"] is True
    assert code_of(lambda: gateway.execute(ALICE, {"capability_request": v1_request(create, input={"title": "x"})})).code == "PROGRAM_REQUIRED"
    # Bob's permitted direct read still runs
    out = gateway.execute(BOB, {"capability_request": v1_request(catalog.operation("demo-work", "tasks.list"))})
    assert out["state"] == "succeeded"


def test_hidden_and_nonexistent_stay_equivalent_for_a_denied_caller(gateway, catalog):
    hidden = gateway.search(BOB, "demo-notes:notes.list", kinds=["operation"])["discovery"]
    missing = gateway.search(BOB, "demo-nothing:notes.list", kinds=["operation"])["discovery"]
    assert hidden["status"] == missing["status"] and hidden["reason_codes"] == missing["reason_codes"]
    assert hidden["candidates"] == missing["candidates"] and all("demo-notes" not in c["id"] for c in hidden["candidates"])
    op = catalog.operation("demo-notes", catalog.operations(["demo-notes"])[0]["operation_id"])
    req = v1_request(op)
    gone = {**req, "context": {**req["context"], "project_id": "demo-nothing"}}
    assert code_of(lambda: gateway.execute(BOB, {"capability_request": req})).code == "NOT_FOUND"
    assert code_of(lambda: gateway.execute(BOB, {"capability_request": gone})).code == "NOT_FOUND"


# ---------------------------------------------------------------- C51: ready program means a permitted binding
def test_program_grant_with_a_compatible_but_denied_project_is_not_a_match(gateway):
    # Bob may use items.add and sees demo-work, but may only read there: no binding is ready
    for filt in (None, ["demo-work"]):
        found = gateway.search(BOB, "items.add", kinds=["program"], project_ids=filt)
        d, item = found["discovery"], found["items"][0]
        assert d["status"] == "denied" and d["reason_codes"] == ["AUTHZ_DENIED"]
        assert item["id"] == "items.add" and item["projects"] == [] and item["allowed_for_caller"] is False
    assert gateway.describe(BOB, "items.add", ["summary"])["object"]["summary"]["projects"] == []


def test_permitted_program_lists_every_permitted_project_for_reuse(gateway):
    item = gateway.search(ALICE, TITLES, kinds=["program"])["items"][0]
    assert item["projects"] == ["demo-notes", "demo-work"] and item["allowed_for_caller"] is True
    assert gateway.search(ALICE, "items.add", kinds=["program"])["discovery"]["status"] == "program_match"


def test_mixed_candidates_match_only_the_permitted_program(gateway):
    found = gateway.search(BOB, "items", kinds=["program"])
    d = found["discovery"]
    assert d["status"] == "program_match" and d["reason_codes"] == ["AUTHZ_DENIED"]
    by_id = {i["id"]: i for i in found["items"]}
    assert by_id[TITLES]["allowed_for_caller"] and by_id[TITLES]["projects"] == ["demo-work"]
    assert not by_id["items.add"]["allowed_for_caller"]


def test_program_search_on_a_hidden_project_equals_a_missing_one(gateway):
    hidden = gateway.search(BOB, "items.add", kinds=["program"], project_ids=["demo-notes"])
    missing = gateway.search(BOB, "items.add", kinds=["program"], project_ids=["demo-nothing"])
    strip = lambda r: ({k: v for k, v in r["discovery"].items() if k not in ("request_id", "freshness")}, r["items"])
    assert strip(hidden) == strip(missing)
    assert hidden["discovery"]["status"] == "no_match"


def test_hidden_object_behaves_like_a_nonexistent_one(gateway):
    assert all(i.get("project_id") != "demo-notes" for i in gateway.search(BOB, "notes list")["items"])
    hidden = code_of(lambda: gateway.describe(BOB, "demo-notes:notes.list"))
    missing = code_of(lambda: gateway.describe(BOB, "demo-nothing:notes.list"))
    assert (hidden.code, hidden.message) == (missing.code, missing.message) == ("NOT_FOUND", "no visible object has this id")
    hidden = code_of(lambda: run(gateway, BOB, TITLES, project_id="demo-notes", state="open", limit=3))
    missing = code_of(lambda: run(gateway, BOB, TITLES, project_id="demo-nothing", state="open", limit=3))
    assert hidden.code == missing.code == "NOT_FOUND"
    assert code_of(lambda: gateway.describe(BOB, "no.such.program")).code == "NOT_FOUND"


def test_describe_returns_only_requested_sections(gateway):
    o = gateway.describe(ALICE, "demo-work:tasks.create", ["effects"])["object"]
    assert set(o) == {"id", "kind", "revision", "contract_digest", "doc_digest", "effects"}
    assert o["effects"] == {"risk_class": "write_reversible", "idempotency": "target_key", "data_class": "internal",
                            "allowed_for_caller": True}


# ---------------------------------------------------------------- denial and input validation
def test_visible_but_not_granted_effect_is_authz_denied(gateway, fixture_adapter):
    err = code_of(lambda: run(gateway, BOB, "items.add", project_id="demo-work", title="x"))
    assert err.code == "AUTHZ_DENIED" and err.details["needed"] == "write_reversible"
    assert err.details["curator_route"] == "synthetic-owner-queue"
    assert len(fixture_adapter._data["demo-work"]) == 12  # nothing was written


def test_missing_and_invalid_arguments(gateway):
    err = code_of(lambda: run(gateway, ALICE, TITLES, project_id="demo-work"))
    assert err.code == "ARGUMENTS_REQUIRED" and err.details["missing"] == ["limit", "state"]
    err = code_of(lambda: run(gateway, ALICE, TITLES, project_id="demo-work", state="open", limit=0))
    assert err.code == "INVALID_ARGUMENTS"
    err = code_of(lambda: run(gateway, ALICE, TITLES, project_id="demo-work", state="open", limit=3,
                              url="https://example.invalid"))
    assert err.code == "INVALID_ARGUMENTS"  # no arbitrary endpoint argument


def v1_request(op, **over):
    req = {"schema_version": "1", "request_id": "r-1", "operation_id": op["operation_id"],
           "operation_version": op["version"], "contract_digest": op["contract_digest"],
           "context": {"project_id": op["project_id"], "environment": "test", "purpose": "fixture check"},
           "input": {"state": "open", "limit": 2}, "mandate_ref": None, "trace_id": "t-1"}
    req.update(over)
    return req


def test_direct_v1_call_and_program_required(gateway, catalog):
    op = catalog.operation("demo-work", "tasks.list")
    out = gateway.execute(ALICE, {"capability_request": v1_request(op)})
    assert out["state"] == "succeeded" and len(out["result"]["items"]) == 2
    create = catalog.operation("demo-work", "tasks.create")
    err = code_of(lambda: gateway.execute(ALICE, {"capability_request": v1_request(create, input={"title": "x"})}))
    assert err.code == "PROGRAM_REQUIRED"
    err = code_of(lambda: gateway.execute(ALICE, {"capability_request": {**v1_request(op), "extra": 1}}))
    assert err.code == "INVALID_REQUEST"


# ---------------------------------------------------------------- stale contracts and registration
def test_stale_contract_is_refused_before_dispatch(gateway, catalog):
    op = catalog.operation("demo-work", "tasks.list")
    prog = catalog.program(TITLES)
    card = project_card("demo-work")
    card["operations"][0]["version"] = "2"
    card["operations"][0]["exec"]["output_schema"]["properties"]["total"] = {"type": "integer"}
    res = catalog.register_project(card)
    assert [c["kind"] for c in res["changes"]] == ["contract_changed"]
    # a direct caller holding the old digest
    err = code_of(lambda: gateway.execute(ALICE, {"capability_request": v1_request(op)}))
    assert err.code == "STALE_CONTRACT" and err.details["current_revision"] == "2"
    # the program's interface no longer matches in demo-work, but still does in demo-notes
    err = code_of(lambda: run(gateway, ALICE, TITLES, project_id="demo-work", state="open", limit=2))
    assert err.code == "INCOMPATIBLE_OPERATION"
    assert run(gateway, ALICE, TITLES, project_id="demo-notes", state="open", limit=2)["state"] == "succeeded"
    # a program caller holding a wrong digest
    err = code_of(lambda: gateway.execute(ALICE, {"mode": "reuse", "program_id": TITLES, "expected_contract_digest": "sha256:" + "0" * 64,
                                                  "arguments": {"project_id": "demo-notes", "state": "open", "limit": 1}}))
    assert err.code == "STALE_CONTRACT" and err.details["current_contract_digest"] == prog["contract_digest"]
    warm = gateway.execute(ALICE, {"mode": "reuse", "program_id": TITLES, "expected_contract_digest": prog["contract_digest"],
                                   "arguments": {"project_id": "demo-notes", "state": "open", "limit": 1}})
    assert warm["state"] == "succeeded"


def test_documentation_change_keeps_programs_and_contract_digest(gateway, catalog):
    before = catalog.operation("demo-work", "tasks.list")
    card = project_card("demo-work")
    card["operations"][0]["doc"]["description"] = "Reworded documentation only."
    res = catalog.register_project(card)
    assert [c["kind"] for c in res["changes"]] == ["documentation_changed"]
    after = catalog.operation("demo-work", "tasks.list")
    assert after["contract_digest"] == before["contract_digest"] and after["doc_digest"] != before["doc_digest"]
    assert run(gateway, ALICE, TITLES, project_id="demo-work", state="open", limit=1)["state"] == "succeeded"


def test_same_version_with_new_executable_contract_is_refused(catalog):
    card = project_card("demo-work")
    card["operations"][0]["exec"]["input_schema"]["properties"]["limit"]["maximum"] = 10
    assert code_of(lambda: catalog.register_project(card)).code == "INVALID_REQUEST"


def test_reregistering_unchanged_card_is_a_noop_and_events_are_ordered(catalog):
    seq = int(catalog.catalog_revision())
    assert catalog.register_project(project_card("demo-work"))["changed"] is False
    assert catalog.catalog_revision() == str(seq)
    seqs = [e["seq"] for e in catalog.events_since(0)]
    assert seqs == sorted(seqs) and len(set(seqs)) == len(seqs)


def test_tombstone_and_dropped_operation(gateway, catalog):
    card = project_card("demo-work")
    card["operations"] = card["operations"][:1]
    res = catalog.register_project(card)
    assert {"kind": "revoked", "project_id": "demo-work", "operation_id": "tasks.create"}.items() <= res["changes"][0].items()
    assert catalog.operation("demo-work", "tasks.create") is None
    snap = catalog.snapshot_digest()
    catalog.tombstone_project("demo-notes")
    assert catalog.snapshot_digest() != snap
    assert catalog.events_since(0)[-1]["kind"] == "revoked"
    err = code_of(lambda: run(gateway, ALICE, TITLES, project_id="demo-notes", state="open", limit=1))
    assert err.code == "INCOMPATIBLE_OPERATION"


def _catalog_state(catalog):
    return (catalog.snapshot_digest(), catalog.catalog_revision(), catalog.project("demo-work"), catalog.project("demo-notes"))


def _bump(card, version, maximum):
    card["operations"][0]["version"] = version
    card["operations"][0]["exec"]["input_schema"]["properties"]["limit"]["maximum"] = maximum
    return card


@pytest.mark.parametrize("tombstoned", [False, True])
def test_project_id_stays_bound_to_its_namespace(catalog, tombstoned):
    if tombstoned:
        catalog.tombstone_project("demo-work")
    before = _catalog_state(catalog)
    card = project_card("demo-work")
    card["namespace"] = "someone-else"
    err = code_of(lambda: catalog.register_project(card))
    assert err.code == "INVALID_REQUEST" and err.details["bound_namespace"] != "someone-else"
    assert _catalog_state(catalog) == before


def test_version_is_bound_to_one_contract_across_history(catalog):
    a = project_card("demo-work")
    catalog.register_project(_bump(project_card("demo-work"), "2", 7))           # v1(A) -> v2(B)
    before = _catalog_state(catalog)
    c = _bump(project_card("demo-work"), a["operations"][0]["version"], 5)       # v1(C)
    assert code_of(lambda: catalog.register_project(c)).code == "INVALID_REQUEST"
    # the earlier version with its own recorded contract is a delayed publication while v2 is active
    err = code_of(lambda: catalog.register_project(project_card("demo-work")))
    assert err.code == "INVALID_REQUEST" and err.details["active_version"] == "2"
    assert _catalog_state(catalog) == before


def test_tombstone_does_not_free_a_version_but_allows_same_digest_reactivation(gateway, catalog):
    catalog.tombstone_project("demo-work")
    before = _catalog_state(catalog)
    c = _bump(project_card("demo-work"), project_card("demo-work")["operations"][0]["version"], 5)
    assert code_of(lambda: catalog.register_project(c)).code == "INVALID_REQUEST"
    assert _catalog_state(catalog) == before
    res = catalog.register_project(project_card("demo-work"))                   # v1(A) again: reactivation
    assert res["changed"] is True and catalog.project("demo-work")["state"] == "active"
    assert run(gateway, ALICE, TITLES, project_id="demo-work", state="open", limit=1)["state"] == "succeeded"


def test_card_only_change_is_observable_and_leaves_other_projects(catalog):
    notes_ops = catalog.operations(["demo-notes"])
    program = catalog.program(TITLES)
    card = project_card("demo-work")
    card["title"] = card.get("title", "") + " (renamed)"
    res = catalog.register_project(card)
    assert [c["kind"] for c in res["changes"]] == ["project_changed"]
    assert catalog.events_since(0)[-1]["kind"] == "project_changed"
    assert catalog.project("demo-work")["title"].endswith("(renamed)")
    assert catalog.operations(["demo-notes"]) == notes_ops and catalog.program(TITLES) == program


def test_card_and_operation_change_together_emit_both(catalog):
    program = catalog.program(TITLES)
    card = project_card("demo-work")
    card["title"] = card.get("title", "") + " (renamed)"
    card["operations"][0]["doc"]["description"] = "Reworded documentation only."
    kinds = [c["kind"] for c in catalog.register_project(card)["changes"]]
    assert sorted(kinds) == ["documentation_changed", "project_changed"]
    assert catalog.project("demo-work")["title"].endswith("(renamed)")
    op = next(o for o in catalog.operations(["demo-work"]) if o["operation_id"] == card["operations"][0]["operation_id"])
    assert op["doc"]["description"] == "Reworded documentation only."
    assert catalog.program(TITLES) == program


def test_program_revision_is_immutable(catalog):
    p = catalog.program(TITLES)
    m = copy.deepcopy(p["manifest"])
    for k in ("code_digest", "interface_signatures"):
        m.pop(k)
    assert catalog.register_program(m, p["source"])["changed"] is False
    assert code_of(lambda: catalog.register_program(m, p["source"] + "\n// edit")).code == "INVALID_REQUEST"


def test_catalog_survives_reopen(tmp_path, catalog):
    again = Catalog(catalog.path)
    assert again.snapshot_digest() == catalog.snapshot_digest()


# ---------------------------------------------------------------- unknown outcome and safe retry
def test_lost_reply_is_outcome_unknown_and_resume_does_not_duplicate(gateway, fixture_adapter):
    req = {"program_id": "items.add", "arguments": {"project_id": "demo-work", "title": "Synthetic new task"},
           "idempotency_key": "add-1"}
    err = code_of(lambda: gateway.execute(ALICE, req))
    assert err.code == "OUTCOME_UNKNOWN"
    inv_id = err.details["invocation_id"]
    assert gateway.execute(ALICE, {"mode": "status", "invocation_id": inv_id})["state"] == "outcome_unknown"
    assert len(fixture_adapter._data["demo-work"]) == 13  # the write did happen
    out = gateway.execute(ALICE, {"mode": "resume", "invocation_id": inv_id})
    assert out["state"] == "succeeded" and out["result"]["title"] == "Synthetic new task"
    assert len(fixture_adapter._data["demo-work"]) == 13  # resume did not write twice
    assert [s["state"] for s in out["evidence"]] == ["succeeded"]
    # the same key and request replays; the same key with other arguments is refused
    again = gateway.execute(ALICE, req)
    assert again["replayed"] is True and again["invocation_id"] == inv_id
    err = code_of(lambda: gateway.execute(ALICE, {**req, "arguments": {"project_id": "demo-work", "title": "other"}}))
    assert err.code == "IDEMPOTENCY_CONFLICT"
    # another actor cannot see this invocation
    assert code_of(lambda: gateway.execute(BOB, {"mode": "status", "invocation_id": inv_id})).code == "NOT_FOUND"


def test_cancel_records_state_without_claiming_rollback(gateway):
    err = code_of(lambda: gateway.execute(ALICE, {"program_id": "items.add",
                                                  "arguments": {"project_id": "demo-work", "title": "t"}}))
    out = gateway.execute(ALICE, {"mode": "cancel", "invocation_id": err.details["invocation_id"]})
    assert out["state"] == "cancelled" and "not rolled back" in out["error"]["message"]


def test_write_without_idempotency_is_never_retried_on_resume(gateway, catalog, fixture_adapter):
    card = project_card("demo-work")
    card["project_id"] = "demo-raw"
    op = card["operations"][1]
    op["exec"].update({"idempotency": "unsupported", "direct_call": True, "implements": "raw.create/1"})
    op["exec"]["adapter"]["config"]["dataset"] = "demo-raw"
    card["operations"] = [op]
    catalog.register_project(card)
    cur = catalog.operation("demo-raw", "tasks.create")
    req = v1_request(cur, input={"title": "raw"})
    err = code_of(lambda: gateway.execute(ALICE, {"capability_request": req}))
    assert err.code == "OUTCOME_UNKNOWN"
    assert len(fixture_adapter._data["demo-raw"]) == 1
    inv_id = err.details["invocation_id"]
    err = code_of(lambda: gateway.execute(ALICE, {"mode": "resume", "invocation_id": inv_id}))
    assert err.code == "OUTCOME_UNKNOWN" and "not retried" in err.message
    assert gateway.execute(ALICE, {"mode": "status", "invocation_id": inv_id})["state"] == "outcome_unknown"
    assert len(fixture_adapter._data["demo-raw"]) == 1


def test_invocation_left_running_by_a_crash_resumes_as_unknown(gateway, catalog, fixture_adapter, monkeypatch):
    import custodium.gateway as gw_mod

    err = code_of(lambda: gateway.execute(ALICE, {"program_id": "items.add",
                                                  "arguments": {"project_id": "demo-work", "title": "crash"}}))
    inv = catalog.ledger_get(err.details["invocation_id"])
    # simulate a gateway that died after dispatch: the step stays dispatched, the invocation running
    steps = [dict(s, state="dispatched") for s in inv["steps"]]
    g = catalog.ledger_claim(inv["invocation_id"], inv["generation"], ("outcome_unknown",), "running")
    catalog.ledger_update(inv["invocation_id"], g, state="running", steps=steps)
    assert gateway.execute(ALICE, {"mode": "resume", "invocation_id": inv["invocation_id"]})["state"] == "running"
    monkeypatch.setattr(gw_mod, "STALE_RUNNING_S", 0)
    out = gateway.execute(ALICE, {"mode": "resume", "invocation_id": inv["invocation_id"]})
    assert out["state"] == "succeeded" and len(fixture_adapter._data["demo-work"]) == 13


def test_concurrent_execute_and_registration(gateway, catalog):
    import threading

    errors, results = [], []

    def reader():
        for _ in range(15):
            try:
                results.append(run(gateway, ALICE, TITLES, project_id="demo-notes", state="open", limit=3)["state"])
            except Exception as exc:  # noqa: BLE001
                errors.append(repr(exc))

    def writer():
        for i in range(15):
            card = project_card("demo-work")
            card["operations"][0]["doc"]["description"] = f"edit {i}"
            catalog.register_project(card)

    ts = [threading.Thread(target=reader) for _ in range(3)] + [threading.Thread(target=writer)]
    for t in ts:
        t.start()
    for t in ts:
        t.join(60)
    assert errors == [] and results == ["succeeded"] * 45
    kinds = [e["kind"] for e in catalog.events_since(0)]
    assert kinds.count("documentation_changed") == 15


def test_shipped_v1_schemas_equal_the_specification():
    from pathlib import Path

    import custodium

    pkg = Path(custodium.__file__).parent / "v1"
    spec = Path(__file__).resolve().parents[1] / "specifications" / "schemas"
    for f in pkg.glob("*.json"):
        assert f.read_bytes() == (spec / f.name).read_bytes(), f.name


def test_generic_query_limit_does_not_hide_eligible_reuse_behind_a_denied_top_hit(gateway):
    # C56: "add items" scores the denied items.add above the permitted titles program. Eligibility must be ranked
    # before the limit cuts, or limit=1 turns permitted reuse into a denial.
    full = gateway.search(BOB, "add items", kinds=["program"], limit=10)
    scores = [i["id"] for i in full["items"]]
    assert scores.index(TITLES) < scores.index("items.add")
    one = gateway.search(BOB, "add items", kinds=["program"], limit=1)
    assert one["discovery"]["status"] == "program_match"
    assert [c["id"] for c in one["discovery"]["candidates"]] == [TITLES]
    # an exact id is never substituted by another target
    exact = gateway.search(BOB, "items.add", kinds=["program"], limit=1)
    assert [c["id"] for c in exact["discovery"]["candidates"]] == ["items.add"]
    assert exact["discovery"]["status"] == "denied"


def test_search_limit_does_not_hide_a_permitted_program_tie(gateway, catalog):
    """Talomnia-Brain C354 / Bot-Brain C184: ties are decided over the full authorized set, then the limit applies."""
    original = catalog.program(TITLES)
    alternative = copy.deepcopy(original["manifest"])
    alternative["program_id"] = "items.titles.alternative"
    catalog.register_program(alternative, original["source"])

    for limit in (1, 2):
        out = gateway.search(ALICE, "titles", kinds=["program"], limit=limit)
        assert out["discovery"]["route"] == "retrieval"
        assert out["discovery"]["status"] == "ambiguous"
        assert len(out["discovery"]["candidates"]) == len(out["items"]) == limit
        assert all(item["allowed_for_caller"] for item in out["items"])

    exact = gateway.search(ALICE, TITLES, kinds=["program"], limit=1)
    assert exact["discovery"]["route"] == "exact"
    assert exact["discovery"]["status"] == "program_match"
    assert [item["id"] for item in exact["items"]] == [TITLES]
    assert len(exact["discovery"]["candidates"]) == 1


def test_search_limit_preserves_method_only_when_an_operation_ranks_first(gateway):
    out = gateway.search(ALICE, "work tasks", project_ids=["demo-work"], limit=1)
    assert out["discovery"]["route"] == "retrieval"
    assert out["discovery"]["status"] == "method_only"
    assert [(item["kind"], item["id"]) for item in out["items"]] == [("operation", "demo-work:tasks.list")]
    assert len(out["discovery"]["candidates"]) == 1
