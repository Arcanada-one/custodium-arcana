"""Current result-release rights, namespace-qualified principals and the invocation claim fence."""

import threading

import pytest

from custodium.errors import CustodiumError
from custodium.ports import Actor
from conftest import ALICE

TITLES = "items.titles"
ADD = "items.add"


def code_of(fn):
    with pytest.raises(CustodiumError) as ei:
        fn()
    return ei.value


def unknown_add(gateway, title="fenced"):
    """An items.add invocation whose write landed but whose reply was lost."""
    err = code_of(lambda: gateway.execute(ALICE, {"program_id": ADD, "idempotency_key": "k-" + title,
                                                  "arguments": {"project_id": "demo-work", "title": title}}))
    assert err.code == "OUTCOME_UNKNOWN"
    return err.details["invocation_id"]


def test_status_and_replay_release_results_only_under_current_rights(gateway, catalog):
    req = {"program_id": TITLES, "idempotency_key": "k1",
           "arguments": {"project_id": "demo-notes", "state": "open", "limit": 3}}
    first = gateway.execute(ALICE, req)
    inv_id = first["invocation_id"]
    assert gateway.execute(ALICE, req)["replayed"] is True
    grant = gateway.policy.actors["demo/alice"]

    # visible project, effect withdrawn: denied, not hidden
    grant["projects"].pop("demo-notes")
    grant["visible"] = ["demo-notes"]
    for call in ({"mode": "status", "invocation_id": inv_id}, req):
        assert code_of(lambda: gateway.execute(ALICE, call)).code == "AUTHZ_DENIED"
    # project no longer visible: the invocation looks nonexistent
    grant["visible"] = []
    for call in ({"mode": "status", "invocation_id": inv_id}, req, {"mode": "cancel", "invocation_id": inv_id}):
        e = code_of(lambda: gateway.execute(ALICE, call))
        assert (e.code, e.message) == ("NOT_FOUND", "no visible invocation has this id")
    # rights back, program grant withdrawn: hidden again
    grant["projects"]["demo-notes"] = ["read"]
    grant["programs"] = []
    assert code_of(lambda: gateway.execute(ALICE, {"mode": "status", "invocation_id": inv_id})).code == "NOT_FOUND"
    # history is kept, and full rights release it again unchanged
    grant["programs"] = ["*"]
    assert gateway.execute(ALICE, {"mode": "status", "invocation_id": inv_id})["result"] == first["result"]


def test_principal_is_namespace_qualified(gateway):
    inv_id = gateway.execute(ALICE, {"program_id": TITLES, "arguments": {"project_id": "demo-work", "state": "open", "limit": 1}})[
        "invocation_id"]
    stranger = Actor("alice", "other")  # same actor_id, other namespace
    e = code_of(lambda: gateway.execute(stranger, {"mode": "status", "invocation_id": inv_id}))
    assert e.code == "NOT_FOUND"
    e = code_of(lambda: gateway.execute(stranger, {"program_id": TITLES, "arguments": {"project_id": "demo-work", "state": "open"}}))
    assert e.code == "NOT_FOUND"  # the demo/alice grant does not apply to other/alice


def test_resume_needs_a_current_program_grant(gateway, fixture_adapter):
    inv_id = unknown_add(gateway)
    gateway.policy.actors["demo/alice"]["programs"] = [TITLES]
    e = code_of(lambda: gateway.execute(ALICE, {"mode": "resume", "invocation_id": inv_id}))
    assert e.code == "NOT_FOUND"
    gateway.policy.actors["demo/alice"]["programs"] = ["*"]
    gateway.policy.actors["demo/alice"]["projects"]["demo-work"] = ["read"]
    e = code_of(lambda: gateway.execute(ALICE, {"mode": "resume", "invocation_id": inv_id}))
    assert e.code == "AUTHZ_DENIED"
    assert len(fixture_adapter._data["demo-work"]) == 13  # the landed write, never repeated


def test_competing_resumes_dispatch_once(gateway, catalog, fixture_adapter):
    inv_id = unknown_add(gateway, "race")
    real = gateway.adapters["fixture"]
    entered, release, calls = threading.Event(), threading.Event(), []

    class Slow:
        def invoke(self, op, args, ctx):
            calls.append(ctx.call_key)
            entered.set()
            release.wait(5)
            return real.invoke(op, args, ctx)

        def reconcile(self, op, args, ctx):
            return real.reconcile(op, args, ctx)

    gateway.adapters["fixture"] = Slow()
    seen_by_both = catalog.ledger_get(inv_id)  # both resumes read outcome_unknown at the same generation
    out = {}
    t = threading.Thread(target=lambda: out.update(a=gateway.execute(ALICE, {"mode": "resume", "invocation_id": inv_id})))
    t.start()
    assert entered.wait(5)
    second = code_of(lambda: gateway._resume(ALICE, seen_by_both))
    # a later resume sees a live holder and only reports state
    assert gateway.execute(ALICE, {"mode": "resume", "invocation_id": inv_id})["state"] == "running"
    release.set()
    t.join(5)
    assert second.code == "INVOCATION_CLAIMED"
    assert out["a"]["state"] == "succeeded"
    assert len(calls) == 1 and len(set(calls)) == 1
    assert len(fixture_adapter._data["demo-work"]) == 13  # same call key: the provider deduplicated it


def test_cancel_fences_a_live_holder_and_its_terminal_write(gateway, catalog, fixture_adapter):
    real = gateway.adapters["fixture"]
    box = {}

    class CancelMidCall:
        def invoke(self, op, args, ctx):
            box["cancel"] = gateway.execute(ALICE, {"mode": "cancel", "invocation_id": ctx.invocation_id})
            return real.invoke(op, args, ctx)

        def reconcile(self, op, args, ctx):
            return real.reconcile(op, args, ctx)

    gateway.adapters["fixture"] = CancelMidCall()
    e = code_of(lambda: gateway.execute(ALICE, {"program_id": TITLES, "arguments": {"project_id": "demo-work", "state": "open",
                                                                                    "limit": 5, "page_size": 2}}))
    assert e.code == "INVOCATION_CLAIMED"
    inv = catalog.ledger_get(e.details["invocation_id"])
    # the cancel stands: the old holder could neither finish the record nor dispatch the next page
    assert inv["state"] == "cancelled" and inv["result"] is None
    assert [s["state"] for s in inv["steps"]] == ["outcome_unknown"]
    assert box["cancel"]["state"] == "cancelled"


def test_generation_not_state_decides_who_holds_an_invocation(catalog):
    inv = {"invocation_id": "inv-gen", "actor": "demo/alice", "idempotency_key": None, "request_digest": "d",
           "request": {"kind": "program"}, "state": "running", "steps": []}
    catalog.ledger_create(inv)
    old_holder = inv["generation"]
    # a takeover moves it to unknown, a resume makes it running again: same state, newer generation
    g2 = catalog.ledger_claim("inv-gen", old_holder, ("running",), "outcome_unknown")
    stale_reader = catalog.ledger_get("inv-gen")
    g3 = catalog.ledger_claim("inv-gen", g2, ("outcome_unknown",), "running")
    assert (g2, g3) == (old_holder + 1, old_holder + 2)
    e = code_of(lambda: catalog.ledger_update("inv-gen", old_holder, state="succeeded", steps=[], result={"x": 1}))
    assert e.code == "INVOCATION_CLAIMED"
    catalog.ledger_update("inv-gen", g3, state="outcome_unknown", steps=[])
    # a resume that read the earlier unknown state cannot claim the later one
    assert catalog.ledger_claim("inv-gen", stale_reader["generation"], ("outcome_unknown",), "running") is None
    assert catalog.ledger_get("inv-gen")["state"] == "outcome_unknown"
