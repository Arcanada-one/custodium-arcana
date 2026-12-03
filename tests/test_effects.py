"""Effect boundaries: result release after a blocked call, rebinding of an unknown call, malformed answers to
writes, invalid program output after a write, and the window between the dispatch intent and the adapter call."""

import copy
import json
import threading

import pytest

from custodium.bootstrap import fixtures_dir
from custodium.errors import CustodiumError
from conftest import ALICE, project_card

ADD = "items.add"
TITLES = "items.titles"


def code_of(fn):
    with pytest.raises(CustodiumError) as ei:
        fn()
    return ei.value


def add(gateway, title, key=None):
    return gateway.execute(ALICE, {"program_id": ADD, "idempotency_key": key or "k-" + title,
                                   "arguments": {"project_id": "demo-work", "title": title}})


def unknown_add(gateway, title):
    """The demo-work create applies the first write and drops its reply (fixture fault, once per dataset)."""
    err = code_of(lambda: add(gateway, title))
    assert err.code == "OUTCOME_UNKNOWN"
    return err.details["invocation_id"]


def warm(gateway):
    """Use up the fixture's lost-reply fault so the next write answers normally."""
    inv_id = unknown_add(gateway, "warm")
    assert gateway.execute(ALICE, {"mode": "resume", "invocation_id": inv_id})["state"] == "succeeded"


class Wrap:
    """Delegates to the real fixture adapter, with hooks around invoke."""

    def __init__(self, real, before=None, answer=None):
        self.real, self.before, self.answer, self.calls = real, before, answer, []

    def invoke(self, op, args, ctx):
        self.calls.append(ctx.call_key)
        if self.before:
            self.before(ctx)
        out = self.real.invoke(op, args, ctx)
        return self.answer(out) if self.answer else out

    def reconcile(self, op, args, ctx):
        return self.real.reconcile(op, args, ctx)


def records(fixture_adapter, ds="demo-work"):
    return len(fixture_adapter._data[ds])


# ---------------------------------------------------------------- release after a blocked call


def test_rights_withdrawn_during_a_blocked_write_keep_the_receipt_and_release_nothing(gateway, catalog, fixture_adapter):
    warm(gateway)
    before = records(fixture_adapter)
    entered, release = threading.Event(), threading.Event()
    wrap = Wrap(gateway.adapters["fixture"], before=lambda ctx: (entered.set(), release.wait(5)))
    gateway.adapters["fixture"] = wrap
    box = {}
    t = threading.Thread(target=lambda: box.update(e=code_of(lambda: add(gateway, "blocked"))))
    t.start()
    assert entered.wait(5)
    gateway.policy.actors["demo/alice"]["projects"]["demo-work"] = ["read"]  # the write right is withdrawn
    release.set()
    t.join(5)
    assert box["e"].code == "AUTHZ_DENIED" and "result" not in box["e"].details
    inv = catalog.ledger_by_key("demo/alice", "k-blocked")
    assert inv["state"] == "succeeded" and [s["state"] for s in inv["steps"]] == ["succeeded"]  # receipt kept
    assert records(fixture_adapter) == before + 1
    # neither a replay nor status releases it, and neither touches the target again
    assert code_of(lambda: add(gateway, "blocked")).code == "AUTHZ_DENIED"
    assert code_of(lambda: gateway.execute(ALICE, {"mode": "status", "invocation_id": inv["invocation_id"]})).code == "AUTHZ_DENIED"
    assert len(wrap.calls) == 1 and records(fixture_adapter) == before + 1
    gateway.policy.actors["demo/alice"]["projects"]["demo-work"] = ["read", "write_reversible"]
    assert gateway.execute(ALICE, {"mode": "status", "invocation_id": inv["invocation_id"]})["result"]["title"] == "blocked"


# ---------------------------------------------------------------- an unknown call keeps its binding


def rebind_demo_work(catalog, dataset="demo-work-v2"):
    """Publish a compatible implementation of items.create/1 with another adapter binding."""
    card = project_card("demo-work")
    op = card["operations"][1]
    op["version"] = "2"
    op["exec"]["adapter"]["config"]["dataset"] = dataset
    catalog.register_project(card)


def test_an_unknown_write_is_not_redispatched_through_a_rebinding(gateway, catalog, fixture_adapter):
    inv_id = unknown_add(gateway, "bound")
    original = copy.deepcopy(catalog.ledger_get(inv_id)["steps"])
    rebind_demo_work(catalog)
    wrap = Wrap(gateway.adapters["fixture"])
    gateway.adapters["fixture"] = wrap
    e = code_of(lambda: gateway.execute(ALICE, {"mode": "resume", "invocation_id": inv_id}))
    assert e.code == "OUTCOME_UNKNOWN" and "nothing was dispatched" in e.message
    assert wrap.calls == []
    inv = catalog.ledger_get(inv_id)
    assert inv["state"] == "outcome_unknown"
    kept = [{k: v for k, v in s.items() if k != "at"} for s in inv["steps"]]
    assert kept == [{k: v for k, v in s.items() if k != "at"} for s in original]  # original evidence intact
    assert "demo-work-v2" not in fixture_adapter._data


def test_changed_arguments_under_one_call_key_are_not_dispatched(gateway, catalog):
    inv_id = unknown_add(gateway, "args")
    inv = catalog.ledger_get(inv_id)
    steps = inv["steps"]
    steps[0]["args_digest"] = "sha256:" + "0" * 64  # as if the program planned other arguments for this key
    g = catalog.ledger_claim(inv_id, inv["generation"], ("outcome_unknown",), "running")
    catalog.ledger_update(inv_id, g, state="outcome_unknown", steps=steps)
    wrap = Wrap(gateway.adapters["fixture"])
    gateway.adapters["fixture"] = wrap
    assert code_of(lambda: gateway.execute(ALICE, {"mode": "resume", "invocation_id": inv_id})).code == "OUTCOME_UNKNOWN"
    assert wrap.calls == []


def direct_write_project(catalog, idempotency="target_key", fault=True, dataset="demo-raw"):
    card = project_card("demo-work")
    card["project_id"] = "demo-raw"
    op = card["operations"][1]
    op["exec"].update({"idempotency": idempotency, "direct_call": True, "implements": "raw.create/1"})
    op["exec"]["adapter"]["config"]["dataset"] = dataset
    if not fault:
        op["exec"]["adapter"]["config"].pop("fault")
    card["operations"] = [op]
    catalog.register_project(card)
    return card


def test_a_direct_unknown_write_stays_resumable_when_its_contract_changes(gateway, catalog):
    from test_gateway import v1_request

    card = direct_write_project(catalog)
    req = v1_request(catalog.operation("demo-raw", "tasks.create"), input={"title": "direct"})
    e = code_of(lambda: gateway.execute(ALICE, {"capability_request": req}))
    assert e.code == "OUTCOME_UNKNOWN"
    inv_id = e.details["invocation_id"]
    card["operations"][0]["version"] = "2"
    card["operations"][0]["exec"]["adapter"]["config"]["dataset"] = "demo-raw-v2"
    catalog.register_project(card)
    e = code_of(lambda: gateway.execute(ALICE, {"mode": "resume", "invocation_id": inv_id}))
    # the outer code states the invocation; the attempt's own error is a diagnostic
    assert e.code == "OUTCOME_UNKNOWN" and e.details["attempt_error"]["code"] == "STALE_CONTRACT"
    status = gateway.execute(ALICE, {"mode": "status", "invocation_id": inv_id})
    # the stale contract ended this attempt, not the unknown write: it stays visible and resumable
    assert status["state"] == "outcome_unknown"
    assert status["effects"]["possible"] == [f"{inv_id}:0:0"]


# ---------------------------------------------------------------- a malformed answer to a write


def test_a_write_that_applies_then_answers_outside_its_schema_is_an_unknown_effect(gateway, catalog, fixture_adapter):
    warm(gateway)
    before = records(fixture_adapter)
    bad = Wrap(gateway.adapters["fixture"], answer=lambda out: {"unexpected": "raw-target-payload"})
    gateway.adapters["fixture"] = bad
    e = code_of(lambda: add(gateway, "malformed"))
    assert e.code == "OUTCOME_UNKNOWN" and "may have applied" in e.message
    inv_id = e.details["invocation_id"]
    assert e.details["effects"]["possible"] == [f"{inv_id}:0:0"]
    inv = catalog.ledger_get(inv_id)
    assert inv["state"] == "outcome_unknown"
    assert inv["steps"][0]["response_valid"] is False and "_result" not in inv["steps"][0]
    assert "raw-target-payload" not in json.dumps(inv)  # the raw answer is neither stored nor released
    assert records(fixture_adapter) == before + 1
    # the original invocation is reconciled under the target's semantics: same call key, no second record
    good = Wrap(bad.real)
    gateway.adapters["fixture"] = good
    out = gateway.execute(ALICE, {"mode": "resume", "invocation_id": inv_id})
    assert out["state"] == "succeeded" and out["effects"]["applied"] == [f"{inv_id}:0:0"]
    assert good.calls == [f"{inv_id}:0:0"] and records(fixture_adapter) == before + 1


def test_a_malformed_answer_to_an_unsupported_write_is_never_repeated(gateway, catalog, fixture_adapter):
    from test_gateway import v1_request

    direct_write_project(catalog, idempotency="unsupported", fault=False)
    bad = Wrap(gateway.adapters["fixture"], answer=lambda out: {"unexpected": 1})
    gateway.adapters["fixture"] = bad
    req = v1_request(catalog.operation("demo-raw", "tasks.create"), input={"title": "once"})
    e = code_of(lambda: gateway.execute(ALICE, {"capability_request": req}))
    assert e.code == "OUTCOME_UNKNOWN"
    gateway.adapters["fixture"] = Wrap(bad.real)
    e2 = code_of(lambda: gateway.execute(ALICE, {"mode": "resume", "invocation_id": e.details["invocation_id"]}))
    assert e2.code == "OUTCOME_UNKNOWN" and "not retried" in e2.message
    assert records(fixture_adapter, "demo-raw") == 1


def test_a_malformed_answer_to_a_read_fails_and_a_rejected_argument_calls_nothing(gateway, catalog):
    wrap = Wrap(gateway.adapters["fixture"], answer=lambda out: {"unexpected": 1})
    gateway.adapters["fixture"] = wrap
    e = code_of(lambda: gateway.execute(ALICE, {"program_id": TITLES, "arguments": {"project_id": "demo-work", "state": "open", "limit": 1}}))
    assert e.code == "UPSTREAM_ERROR"
    assert catalog.ledger_get(e.details["invocation_id"])["state"] == "failed"
    assert e.details["effects"]["possible"] == [] and e.details["effects"]["applied"] == []
    wrap.calls.clear()
    e = code_of(lambda: gateway.execute(ALICE, {"program_id": ADD, "arguments": {"project_id": "demo-work", "title": ""}}))
    assert e.code == "INVALID_ARGUMENTS" and wrap.calls == []  # rejected before any intent: zero target calls


# ---------------------------------------------------------------- invalid program output after a write


def test_invalid_program_output_after_a_write_names_the_applied_effect(gateway, catalog, fixture_adapter):
    warm(gateway)
    before = records(fixture_adapter)
    manifest = json.loads((fixtures_dir() / "programs" / "items.add.json").read_text())
    manifest.update({"program_id": "items.add-loose", "title": "Add one item, then answer outside the schema"})
    manifest.pop("source_file")
    source = ("function step(input, state) {\n"
              "  if (state.round === 0) return { calls: [{ interface: 'items.create/1', project_id: input.project_id,"
              " args: { title: input.title } }] };\n"
              "  return { result: { id: state.results[0].id, extra: true } };\n}\n")
    catalog.register_program(manifest, source)
    e = code_of(lambda: gateway.execute(ALICE, {"program_id": "items.add-loose", "idempotency_key": "loose",
                                                "arguments": {"project_id": "demo-work", "title": "loose"}}))
    assert e.code == "INVALID_ARGUMENTS"
    inv_id = e.details["invocation_id"]
    # the invocation failed, but it is not a zero-effect receipt: the write it made is named
    assert e.details["effects"]["applied"] == [f"{inv_id}:0:0"]
    status = gateway.execute(ALICE, {"mode": "status", "invocation_id": inv_id})
    assert status["state"] == "failed" and status["effects"]["applied"] == [f"{inv_id}:0:0"]
    assert records(fixture_adapter) == before + 1
    # a replay under the same key reports the same failure and dispatches nothing
    wrap = Wrap(gateway.adapters["fixture"])
    gateway.adapters["fixture"] = wrap
    again = gateway.execute(ALICE, {"program_id": "items.add-loose", "idempotency_key": "loose",
                                    "arguments": {"project_id": "demo-work", "title": "loose"}})
    assert again["replayed"] is True and again["state"] == "failed" and wrap.calls == []


# ---------------------------------------------------------------- the dispatch-intent window


def barrier_after_intent(catalog, action, before_write=False):
    """Run `action` once, right after (or right before) the first ledger write that records a dispatched step."""
    real = catalog.ledger_update
    fired = []

    def update(inv_id, gen, **kw):
        intent = any(s["state"] == "dispatched" for s in kw.get("steps") or [])
        if intent and not fired and before_write:
            fired.append(action(inv_id))
        out = real(inv_id, gen, **kw)
        if intent and not fired:
            fired.append(action(inv_id))
        return out

    catalog.ledger_update = update
    return fired


def test_cancel_after_intent_reports_the_possible_effect_and_stops_later_steps(gateway, catalog):
    wrap = Wrap(gateway.adapters["fixture"])
    gateway.adapters["fixture"] = wrap
    fired = barrier_after_intent(catalog, lambda inv_id: gateway.execute(ALICE, {"mode": "cancel", "invocation_id": inv_id}))
    e = code_of(lambda: gateway.execute(ALICE, {"program_id": TITLES, "arguments": {
        "project_id": "demo-work", "state": "open", "limit": 5, "page_size": 2}}))
    assert e.code == "INVOCATION_CLAIMED"  # the old holder's terminal write fails
    inv_id = e.details["invocation_id"]
    cancel = fired[0]
    assert cancel["state"] == "cancelled" and cancel["effects"]["none"] == [f"{inv_id}:0:0"]
    # the old holder had passed its fence and entered the adapter once; it planned no further page
    assert wrap.calls == [f"{inv_id}:0:0"]
    inv = catalog.ledger_get(inv_id)
    assert inv["state"] == "cancelled" and [s["call_key"] for s in inv["steps"]] == [f"{inv_id}:0:0"]


def test_cancel_after_a_write_intent_leaves_durable_unknown_evidence(gateway, catalog, fixture_adapter):
    warm(gateway)
    before = records(fixture_adapter)
    fired = barrier_after_intent(catalog, lambda inv_id: gateway.execute(ALICE, {"mode": "cancel", "invocation_id": inv_id}))
    e = code_of(lambda: add(gateway, "cancel-window"))
    assert e.code == "INVOCATION_CLAIMED"
    inv_id = e.details["invocation_id"]
    # the cancel does not claim the write did not happen: it reports it as possibly applied
    assert fired[0]["effects"]["possible"] == [f"{inv_id}:0:0"]
    status = gateway.execute(ALICE, {"mode": "status", "invocation_id": inv_id})
    assert status["state"] == "cancelled" and status["effects"]["possible"] == [f"{inv_id}:0:0"]
    assert records(fixture_adapter) == before + 1  # it did apply, once


def test_cancel_before_intent_makes_zero_target_calls(gateway, catalog):
    wrap = Wrap(gateway.adapters["fixture"])
    gateway.adapters["fixture"] = wrap
    fired = barrier_after_intent(catalog, lambda inv_id: gateway.execute(ALICE, {"mode": "cancel", "invocation_id": inv_id}),
                                 before_write=True)
    e = code_of(lambda: add(gateway, "early-cancel"))
    assert e.code == "INVOCATION_CLAIMED"
    assert wrap.calls == []
    assert fired[0]["state"] == "cancelled" and fired[0]["effects"] == {"applied": [], "possible": [], "none": []}


def take_over(catalog):
    def action(inv_id):
        inv = catalog.ledger_get(inv_id)
        return catalog.ledger_claim(inv_id, inv["generation"], ("running",), "outcome_unknown", unknown_dispatched=True)
    return action


def test_takeover_after_intent_resumes_with_the_same_target_key(gateway, catalog, fixture_adapter):
    warm(gateway)
    before = records(fixture_adapter)
    wrap = Wrap(gateway.adapters["fixture"])
    gateway.adapters["fixture"] = wrap
    real_update = catalog.ledger_update
    barrier_after_intent(catalog, take_over(catalog))
    e = code_of(lambda: add(gateway, "takeover"))
    assert e.code == "INVOCATION_CLAIMED"
    inv_id = e.details["invocation_id"]
    catalog.ledger_update = real_update
    out = gateway.execute(ALICE, {"mode": "resume", "invocation_id": inv_id})
    assert out["state"] == "succeeded"
    assert wrap.calls == [f"{inv_id}:0:0"] * 2  # the new holder re-sent the same key ...
    assert records(fixture_adapter) == before + 1  # ... and the target deduplicated it


def test_takeover_after_intent_never_retries_an_unsupported_write(gateway, catalog, fixture_adapter):
    from test_gateway import v1_request

    direct_write_project(catalog, idempotency="unsupported", fault=False)
    wrap = Wrap(gateway.adapters["fixture"])
    gateway.adapters["fixture"] = wrap
    real_update = catalog.ledger_update
    barrier_after_intent(catalog, take_over(catalog))
    req = v1_request(catalog.operation("demo-raw", "tasks.create"), input={"title": "raw-window"})
    e = code_of(lambda: gateway.execute(ALICE, {"capability_request": req}))
    assert e.code == "INVOCATION_CLAIMED"
    catalog.ledger_update = real_update
    e2 = code_of(lambda: gateway.execute(ALICE, {"mode": "resume", "invocation_id": e.details["invocation_id"]}))
    assert e2.code == "OUTCOME_UNKNOWN" and "not retried" in e2.message
    assert len(wrap.calls) == 1 and records(fixture_adapter, "demo-raw") == 1


def test_a_write_the_target_refused_is_reported_as_no_effect(gateway, catalog):
    from custodium.errors import CustodiumError as CE

    class Refuse:
        def invoke(self, op, args, ctx):
            raise CE("UPSTREAM_ERROR", "the target refused the write")

        def reconcile(self, op, args, ctx):
            return (False, None)

    gateway.adapters["fixture"] = Refuse()
    e = code_of(lambda: add(gateway, "refused"))
    assert e.code == "UPSTREAM_ERROR"
    key = f"{e.details['invocation_id']}:0:0"
    assert e.details["effects"] == {"applied": [], "possible": [], "none": [key]}
    assert catalog.ledger_get(e.details["invocation_id"])["state"] == "failed"


def test_a_recorded_answer_is_not_reused_for_other_arguments(gateway, catalog):
    inv_id = unknown_add(gateway, "reuse")
    inv = catalog.ledger_get(inv_id)
    steps = inv["steps"]
    # as if this call key had answered for other arguments
    steps[0].update({"state": "succeeded", "args_digest": "sha256:" + "1" * 64, "_result": {"id": "x", "title": "x", "state": "open"}})
    g = catalog.ledger_claim(inv_id, inv["generation"], ("outcome_unknown",), "running")
    catalog.ledger_update(inv_id, g, state="outcome_unknown", steps=steps)
    wrap = Wrap(gateway.adapters["fixture"])
    gateway.adapters["fixture"] = wrap
    e = code_of(lambda: gateway.execute(ALICE, {"mode": "resume", "invocation_id": inv_id}))
    assert e.code == "STALE_CONTRACT" and wrap.calls == []


# ---------------------------------------------------------------- certainty across attempts


class Refusing:
    def invoke(self, op, args, ctx):
        raise CustodiumError("UPSTREAM_ERROR", "the target refused this attempt")

    def reconcile(self, op, args, ctx):
        raise CustodiumError("UPSTREAM_ERROR", "the target refused the lookup")


def test_a_refused_retry_keeps_the_first_attempt_possible(gateway, catalog, fixture_adapter):
    before = records(fixture_adapter)
    inv_id = unknown_add(gateway, "refused-retry")  # the first attempt applied and lost its reply
    real = gateway.adapters["fixture"]
    gateway.adapters["fixture"] = Refusing()
    e = code_of(lambda: gateway.execute(ALICE, {"mode": "resume", "invocation_id": inv_id}))
    assert e.code == "OUTCOME_UNKNOWN" and e.details["attempt_error"]["code"] == "UPSTREAM_ERROR"
    assert e.details["invocation_id"] == inv_id
    key = f"{inv_id}:0:0"
    assert e.details["effects"]["possible"] == [key] and e.details["effects"]["none"] == []
    status = gateway.execute(ALICE, {"mode": "status", "invocation_id": inv_id})
    assert status["state"] == "outcome_unknown" and status["effects"]["possible"] == [key]
    wrap = Wrap(real)
    gateway.adapters["fixture"] = wrap
    out = gateway.execute(ALICE, {"mode": "resume", "invocation_id": inv_id})  # the target settles the original key
    assert out["state"] == "succeeded" and out["effects"]["applied"] == [key]
    assert wrap.calls == [key] and records(fixture_adapter) == before + 1


def test_an_ambiguous_adapter_failure_after_dispatch_is_possible_and_not_retried(gateway, catalog, fixture_adapter):
    from test_gateway import v1_request

    direct_write_project(catalog, idempotency="unsupported", fault=False)
    real = gateway.adapters["fixture"]

    def lost(out):
        raise ConnectionResetError("connection reset after the request was sent")

    gateway.adapters["fixture"] = Wrap(real, answer=lost)
    req = v1_request(catalog.operation("demo-raw", "tasks.create"), input={"title": "reset"})
    e = code_of(lambda: gateway.execute(ALICE, {"capability_request": req}))
    inv_id = e.details["invocation_id"]
    assert e.code == "OUTCOME_UNKNOWN" and e.details["effects"]["possible"] == [f"{inv_id}:0:0"]
    wrap = Wrap(real)
    gateway.adapters["fixture"] = wrap
    e2 = code_of(lambda: gateway.execute(ALICE, {"mode": "resume", "invocation_id": inv_id}))
    assert e2.code == "OUTCOME_UNKNOWN" and "not retried" in e2.message
    assert wrap.calls == [] and records(fixture_adapter, "demo-raw") == 1


def test_a_failed_reconciliation_keeps_the_write_possible(gateway, catalog, fixture_adapter):
    from test_gateway import v1_request

    direct_write_project(catalog, idempotency="reconcile_only")
    req = v1_request(catalog.operation("demo-raw", "tasks.create"), input={"title": "lookup"})
    e = code_of(lambda: gateway.execute(ALICE, {"capability_request": req}))
    inv_id = e.details["invocation_id"]
    real = gateway.adapters["fixture"]
    gateway.adapters["fixture"] = Refusing()
    e2 = code_of(lambda: gateway.execute(ALICE, {"mode": "resume", "invocation_id": inv_id}))
    assert e2.code == "OUTCOME_UNKNOWN" and e2.details["attempt_error"]["code"] == "UPSTREAM_ERROR"
    assert e2.details["effects"]["possible"] == [f"{inv_id}:0:0"]
    gateway.adapters["fixture"] = real
    out = gateway.execute(ALICE, {"mode": "resume", "invocation_id": inv_id})
    assert out["state"] == "succeeded" and records(fixture_adapter, "demo-raw") == 1



def test_a_refused_read_retry_ends_the_invocation(gateway, catalog):
    real_update = catalog.ledger_update
    barrier_after_intent(catalog, take_over(catalog))
    e = code_of(lambda: gateway.execute(ALICE, {"program_id": TITLES, "arguments": {
        "project_id": "demo-work", "state": "open", "limit": 1}}))
    assert e.code == "INVOCATION_CLAIMED"
    inv_id = e.details["invocation_id"]
    catalog.ledger_update = real_update
    gateway.adapters["fixture"] = Refusing()
    e2 = code_of(lambda: gateway.execute(ALICE, {"mode": "resume", "invocation_id": inv_id}))
    assert e2.code == "UPSTREAM_ERROR"
    assert catalog.ledger_get(inv_id)["state"] == "failed"  # a read has no effect to keep open


def test_a_denial_during_resume_stops_without_disclosing_effects(gateway, catalog, fixture_adapter):
    before = records(fixture_adapter)
    inv_id = unknown_add(gateway, "denied-resume")
    gateway.policy.actors["demo/alice"]["projects"]["demo-work"] = ["read"]
    wrap = Wrap(gateway.adapters["fixture"])
    gateway.adapters["fixture"] = wrap
    e = code_of(lambda: gateway.execute(ALICE, {"mode": "resume", "invocation_id": inv_id}))
    assert e.code == "AUTHZ_DENIED" and "effects" not in e.details and "attempt_error" not in e.details
    assert wrap.calls == [] and records(fixture_adapter) == before + 1
    assert catalog.ledger_get(inv_id)["state"] == "outcome_unknown"  # the possible write is still on record
    gateway.policy.actors["demo/alice"]["projects"]["demo-work"] = ["read", "write_reversible"]
    assert gateway.execute(ALICE, {"mode": "status", "invocation_id": inv_id})["effects"]["possible"] == [f"{inv_id}:0:0"]


def test_wire_codes_tell_a_client_when_not_to_start_again(gateway, catalog):
    """Code-only client rule: OUTCOME_UNKNOWN means check or resume this invocation; any other code after a
    first attempt means nothing of this invocation may have applied (effects.possible is empty)."""
    class Refuse:
        def invoke(self, op, args, ctx):
            raise CustodiumError("UPSTREAM_ERROR", "refused")

        def reconcile(self, op, args, ctx):
            return (False, None)

    real = gateway.adapters["fixture"]
    gateway.adapters["fixture"] = Refuse()
    first = code_of(lambda: add(gateway, "wire-first"))  # first-attempt refusal
    read = code_of(lambda: gateway.execute(ALICE, {"program_id": TITLES, "arguments": {
        "project_id": "demo-work", "state": "open", "limit": 1}}))
    for e in (first, read):
        assert e.code == "UPSTREAM_ERROR" and e.details["effects"]["possible"] == []
    gateway.adapters["fixture"] = real
    inv_id = unknown_add(gateway, "wire-retry")
    gateway.adapters["fixture"] = Refuse()
    retry = code_of(lambda: gateway.execute(ALICE, {"mode": "resume", "invocation_id": inv_id}))
    assert retry.code == "OUTCOME_UNKNOWN" and retry.details["invocation_id"] == inv_id
    assert retry.details["effects"]["possible"] == [f"{inv_id}:0:0"]


def test_a_denied_call_inside_a_run_discloses_no_effects(gateway, fixture_adapter):
    gateway.policy.actors["demo/alice"]["projects"]["demo-work"] = ["read"]
    e = code_of(lambda: add(gateway, "denied-inside"))
    assert e.code == "AUTHZ_DENIED" and "effects" not in e.details and "invocation_id" in e.details


def test_a_lost_resume_claim_is_pending_on_the_same_invocation(gateway, catalog, fixture_adapter):
    """INVOCATION_CLAIMED is not a terminal code: the client reads status on the same id and starts nothing new."""
    before = records(fixture_adapter)
    inv_id = unknown_add(gateway, "claim-lost")
    assert records(fixture_adapter) == before + 1  # the first write applied; its reply was lost
    gateway.policy.actors["demo/alice"]["projects"]["demo-work"] = ["read"]
    assert code_of(lambda: gateway.execute(ALICE, {"mode": "resume", "invocation_id": inv_id})).code == "AUTHZ_DENIED"
    gateway.policy.actors["demo/alice"]["projects"]["demo-work"] = ["read", "write_reversible"]
    wrap = Wrap(gateway.adapters["fixture"])
    gateway.adapters["fixture"] = wrap
    real_claim = catalog.ledger_claim

    def concurrent_claim(inv, gen, from_states, to_state, **kw):
        # another resume claims the invocation between this call's read and its own claim
        catalog.ledger_claim = real_claim
        assert real_claim(inv, gen, from_states, to_state, **kw) is not None
        return real_claim(inv, gen, from_states, to_state, **kw)

    catalog.ledger_claim = concurrent_claim
    e = code_of(lambda: gateway.execute(ALICE, {"mode": "resume", "invocation_id": inv_id}))
    assert e.code == "INVOCATION_CLAIMED" and e.details["invocation_id"] == inv_id
    status = gateway.execute(ALICE, {"mode": "status", "invocation_id": inv_id})
    assert status["invocation_id"] == inv_id and status["state"] == "running"
    assert status["effects"]["possible"] == [f"{inv_id}:0:0"]  # still in doubt, not a zero-effect receipt
    assert wrap.calls == [] and records(fixture_adapter) == before + 1  # no second write, no new invocation
    assert len(catalog.ledger_get(inv_id)["steps"]) == 1


def test_a_right_withdrawn_after_the_resume_fence_keeps_the_unknown_write(gateway, catalog, fixture_adapter, monkeypatch):
    """C58-1 on resume: the re-read after the fence refuses, nothing is sent, and the earlier possible effect
    stays outcome_unknown rather than being recorded as a failure (C59: retain unknown-effect evidence)."""
    inv_id = unknown_add(gateway, "fenced")
    before = records(fixture_adapter)
    wrap = Wrap(gateway.adapters["fixture"])
    gateway.adapters["fixture"] = wrap
    real = catalog.ledger_update
    fired = []

    def update(i, gen, **kw):
        out = real(i, gen, **kw)
        if not fired and kw.get("state") == "running":
            fired.append(1)
            gateway.policy.actors["demo/alice"]["projects"]["demo-work"] = ["read"]  # after the fence
        return out

    monkeypatch.setattr(catalog, "ledger_update", update)
    e = code_of(lambda: gateway.execute(ALICE, {"mode": "resume", "invocation_id": inv_id}))
    assert fired and e.code == "AUTHZ_DENIED" and "nothing was sent" in e.message
    inv = real.__self__.ledger_get(inv_id)
    assert [s["state"] for s in inv["steps"]] == ["outcome_unknown"] and inv["state"] == "outcome_unknown"
    assert wrap.calls == [] and records(fixture_adapter) == before
