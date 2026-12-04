"""Personal credential bindings (C52, synthetic-first): each verified caller reaches the target with its own
credential, the target must answer as the identity bound to that caller, and a revoked or remapped binding never
releases or continues invocations made under the earlier one. Everything here is synthetic: three fixture
principals in two namespaces and a local target; no real provider or credential is involved."""

import copy
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import pytest

from custodium.adapters import HttpReadAdapter
from custodium.errors import CustodiumError
from custodium.gateway import Gateway
from custodium.ports import Actor, FilePolicy
from conftest import ALICE, BOB, POLICY, project_card
from custodium.bootstrap import fixtures_dir

OTHER_ALICE = Actor("alice", "other")  # same actor_id, another namespace: a different principal

# what the synthetic target knows: key -> the name it reports (None: the member is missing)
KEYS = {"alice-key-1": "svc-alice", "alice-key-2": "svc-alice", "bob-key-1": "svc-bob",
        "other-key-1": "svc-other-alice", "noname-key": None, "long-key": "x" * 300}
SEEN = []
PAGED = {"on": False}  # when on, a first page names a next cursor, so items.titles plans a second round


class Target(BaseHTTPRequestHandler):
    def do_GET(self):
        u = urlsplit(self.path)
        q = {k: v[0] for k, v in parse_qs(u.query).items()}
        key = self.headers.get("X-Api-Key")
        SEEN.append({"key": key, "query": q})
        if key not in KEYS:
            self.send_response(401)
            self.end_headers()
            return
        who = KEYS[key]
        items = [{"id": f"{who}-{i}", "title": f"{who} item {i}", "state": "open"} for i in range(int(q["limit"]))]
        nxt = "c1" if PAGED["on"] and "cursor" not in q else None
        body = {"data": {"items": items, "next_cursor": nxt}, "profile": {"email": "private@example.invalid"}}
        if who is not None:
            body["name"] = who
        raw = json.dumps(body).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, *a):
        pass


@pytest.fixture
def target():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Target)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    SEEN.clear()
    PAGED["on"] = False
    yield srv.server_address[1]
    srv.shutdown()


class LiveSecrets:
    """Reads the dict on every call, so a test can rotate a credential under a running gateway."""

    def __init__(self, values):
        self.values = values

    def resolve(self, ref):
        if ref not in self.values:
            raise KeyError(ref)
        return self.values[ref]


@pytest.fixture
def secrets():
    return {"ref-alice": "alice-key-1", "ref-bob": "bob-key-1", "ref-other": "other-key-1"}


@pytest.fixture
def gw(catalog, fixture_adapter, secrets):
    policy = copy.deepcopy(POLICY)
    policy["demo/bob"]["projects"]["demo-http"] = ["read"]
    policy["other/alice"] = {"projects": {"demo-http": ["read"]}, "programs": ["items.titles"]}
    return Gateway(catalog, FilePolicy(policy), LiveSecrets(secrets),
                   {"fixture": fixture_adapter, "http": HttpReadAdapter()})


CALLERS = {"demo/alice": {"secret_ref": "ref-alice", "identity": "svc-alice", "epoch": 1},
           "demo/bob": {"secret_ref": "ref-bob", "identity": "svc-bob", "epoch": 1},
           "other/alice": {"secret_ref": "ref-other", "identity": "svc-other-alice", "epoch": 1}}


def card(port, callers=None, version="1", host="127.0.0.1", shared_ref=None, direct=False):
    c = project_card("demo-notes")
    c["project_id"] = "demo-http"
    op = c["operations"][0]
    op["operation_id"] = "remote.items.list"
    op["version"] = version
    if shared_ref:  # a service-scoped operation with one shared credential, no callers map
        auth = {"header": "X-Api-Key", "secret_ref": shared_ref}
    else:
        auth = {"header": "X-Api-Key", "identity_field": "name",
                "callers": copy.deepcopy(CALLERS) if callers is None else callers}
    op["exec"]["direct_call"] = direct
    op["exec"]["adapter"] = {"kind": "http", "config": {
        "base_url": f"http://{host}:{port}", "path": "/v1/items",
        "query": {"state": "state", "limit": "limit", "cursor": "cursor"}, "result": "data", "auth": auth}}
    return c


def run(gw, actor, key=None, **extra):
    req = {"program_id": "items.titles", "arguments": {"project_id": "demo-http", "state": "open", "limit": 2, **extra}}
    if key:
        req["idempotency_key"] = key
    return gw.execute(actor, req)


def status(gw, actor, inv_id):
    return gw.execute(actor, {"mode": "status", "invocation_id": inv_id})


def code_of(fn):
    with pytest.raises(CustodiumError) as ei:
        fn()
    return ei.value


def test_each_principal_uses_its_own_credential_and_identity(gw, catalog, target):
    catalog.register_project(card(target))
    outs = [run(gw, a) for a in (ALICE, BOB, OTHER_ALICE)]
    assert [o["result"]["titles"][0] for o in outs] == ["svc-alice item 0", "svc-bob item 0", "svc-other-alice item 0"]
    assert [s["key"] for s in SEEN] == ["alice-key-1", "bob-key-1", "other-key-1"]
    assert len({o["invocation_id"] for o in outs}) == 3
    # separate ownership: one principal cannot read another's invocation, even with the same actor_id
    assert code_of(lambda: status(gw, OTHER_ALICE, outs[0]["invocation_id"])).code == "NOT_FOUND"
    for out in outs:
        public = json.dumps(out)
        stored = json.dumps(catalog.ledger_get(out["invocation_id"]))
        assert not any(k in public or k in stored for k in KEYS)
        assert "_binding" not in public and "private@example.invalid" not in public + stored


def test_a_caller_without_its_own_binding_is_refused_before_any_request(gw, catalog, target):
    callers = copy.deepcopy(CALLERS)
    del callers["demo/bob"]
    catalog.register_project(card(target, callers))
    assert code_of(lambda: run(gw, BOB)).code == "AUTHZ_DENIED"
    assert SEEN == []  # no shared fallback credential is ever used


@pytest.mark.parametrize("held", ["bob-key-1", "noname-key", "long-key"])
def test_an_answer_not_under_the_bound_identity_is_discarded(gw, catalog, target, secrets, held):
    catalog.register_project(card(target))
    secrets["ref-alice"] = held  # operator error: the reference holds another principal's or a nameless credential
    e = code_of(lambda: run(gw, ALICE, key="wrong-" + held))
    assert e.code == "UPSTREAM_ERROR" and "different identity" in e.message
    leaked = json.dumps(e.to_dict())
    assert "svc-bob" not in leaked and "private@example.invalid" not in leaked
    inv = catalog.ledger_get(e.details["invocation_id"])
    assert inv["state"] == "failed" and inv.get("result") is None
    assert "svc-bob" not in json.dumps(inv) and "private@example.invalid" not in json.dumps(inv)


def test_rotation_of_the_same_principal_keeps_earlier_results(gw, catalog, target, secrets):
    catalog.register_project(card(target))
    first = run(gw, ALICE, key="rot-1")
    secrets["ref-alice"] = "alice-key-2"  # same reference, new value
    assert run(gw, ALICE, key="rot-1")["result"] == first["result"]
    callers = copy.deepcopy(CALLERS)
    callers["demo/alice"]["secret_ref"] = "ref-alice-2"  # renamed reference: a contract change, same principal
    secrets["ref-alice-2"] = "alice-key-2"
    catalog.register_project(card(target, callers, version="2"))
    replay = run(gw, ALICE, key="rot-1")
    assert replay["invocation_id"] == first["invocation_id"] and replay["result"] == first["result"]
    assert status(gw, ALICE, first["invocation_id"])["state"] == "succeeded"
    n = len(SEEN)
    assert run(gw, ALICE)["state"] == "succeeded" and len(SEEN) == n + 1 and SEEN[-1]["key"] == "alice-key-2"


@pytest.mark.parametrize("change", ["epoch", "identity", "revoke", "target"])
def test_a_remap_or_revoke_never_releases_results_of_the_earlier_binding(gw, catalog, target, change):
    catalog.register_project(card(target))
    first = run(gw, ALICE, key="remap-1")
    b = run(gw, BOB, key="remap-b")
    callers, host = copy.deepcopy(CALLERS), "127.0.0.1"
    if change == "epoch":
        callers["demo/alice"]["epoch"] = 2
    elif change == "identity":
        callers["demo/alice"]["identity"] = "svc-alice-2"
    elif change == "revoke":
        del callers["demo/alice"]
    else:
        host = "localhost"  # the same process reached as another target authority
    catalog.register_project(card(target, callers, version="2", host=host))
    n = len(SEEN)
    assert code_of(lambda: run(gw, ALICE, key="remap-1")).code == "AUTHZ_DENIED"
    assert code_of(lambda: status(gw, ALICE, first["invocation_id"])).code == "AUTHZ_DENIED"
    assert len(SEEN) == n  # refusing the release dispatched nothing
    if change != "target":  # bob's binding did not change: his earlier results stay released
        assert status(gw, BOB, b["invocation_id"])["state"] == "succeeded"
    assert catalog.ledger_get(first["invocation_id"])["state"] == "succeeded"  # the receipt itself is retained


def test_an_unknown_call_is_not_resumed_under_a_remapped_binding(gw, catalog, target):
    catalog.register_project(card(target))
    first = run(gw, ALICE, key="resume-1")
    inv = catalog.ledger_get(first["invocation_id"])
    steps = [{k: v for k, v in s.items() if k != "_result"} | {"state": "outcome_unknown"} for s in inv["steps"]]
    g = catalog.ledger_claim(inv["invocation_id"], inv["generation"], ("succeeded",), "running")
    catalog.ledger_update(inv["invocation_id"], g, state="outcome_unknown", steps=steps)
    callers = copy.deepcopy(CALLERS)
    callers["demo/alice"]["epoch"] = 2
    catalog.register_project(card(target, callers, version="2"))
    n = len(SEEN)
    e = code_of(lambda: gw.execute(ALICE, {"mode": "resume", "invocation_id": inv["invocation_id"]}))
    assert e.code == "AUTHZ_DENIED" and len(SEEN) == n
    assert catalog.ledger_get(inv["invocation_id"])["state"] == "outcome_unknown"


@pytest.mark.parametrize("mutate", [
    lambda a: a.update(secret_ref="ref-alice"),                           # personal and shared at once
    lambda a: a.update(callers=[]),                                       # not a map
    lambda a: a["callers"]["demo/alice"].update(epoch="1"),               # epoch not an integer
    lambda a: a["callers"]["demo/alice"].update(identity=""),             # empty identity
    lambda a: a["callers"]["demo/alice"].update(identity="x" * 257),      # overlong identity
    lambda a: a["callers"]["demo/alice"].update(token="raw"),             # unexpected member
    lambda a: a["callers"].update({"alice": CALLERS["demo/alice"]}),      # principal without a namespace
])
def test_a_malformed_personal_binding_is_refused_at_registration(catalog, target, mutate):
    c = card(target)
    mutate(c["operations"][0]["exec"]["adapter"]["config"]["auth"])
    assert code_of(lambda: catalog.register_project(c)).code == "INVALID_REQUEST"


OP_ID = "demo-http:remote.items.list"


def unmapped_bob(target, catalog, direct=False):
    callers = copy.deepcopy(CALLERS)
    del callers["demo/bob"]
    catalog.register_project(card(target, callers, direct=direct))


def test_a_caller_without_its_binding_is_not_discovered_as_eligible(gw, catalog, target):
    unmapped_bob(target, catalog)
    out = gw.search(BOB, OP_ID)
    assert [(c["id"], c["allowed_for_caller"]) for c in out["items"]] == [(OP_ID, False)]
    assert out["discovery"]["status"] == "denied"
    assert gw.describe(BOB, OP_ID, ["effects"])["object"]["effects"]["allowed_for_caller"] is False
    assert "demo-http" not in gw.describe(BOB, "items.titles")["object"]["summary"]["projects"]
    # the policy grant alone is unchanged, and mapped callers stay eligible
    assert gw.describe(ALICE, OP_ID, ["effects"])["object"]["effects"]["allowed_for_caller"] is True
    assert "demo-http" in gw.describe(ALICE, "items.titles")["object"]["summary"]["projects"]
    assert SEEN == []  # discovery made no upstream request and resolved no credential


@pytest.mark.parametrize("direct", [True, False])
def test_a_direct_call_without_a_binding_is_denied_not_routed(gw, catalog, target, direct):
    from test_gateway import v1_request

    unmapped_bob(target, catalog, direct=direct)
    req = v1_request(catalog.operation("demo-http", "remote.items.list"))
    assert code_of(lambda: gw.execute(BOB, {"capability_request": req})).code == "AUTHZ_DENIED"
    assert SEEN == []


def test_shared_results_are_not_released_once_the_operation_becomes_personal(gw, catalog, target, secrets):
    secrets["ref-service"] = "alice-key-1"
    catalog.register_project(card(target, shared_ref="ref-service"))
    first = run(gw, ALICE, key="shared-1")
    assert first["state"] == "succeeded" and status(gw, ALICE, first["invocation_id"])["state"] == "succeeded"
    catalog.register_project(card(target, version="2"))  # the same operation now binds credentials per caller
    n = len(SEEN)
    assert code_of(lambda: status(gw, ALICE, first["invocation_id"])).code == "AUTHZ_DENIED"
    assert code_of(lambda: run(gw, ALICE, key="shared-1")).code == "AUTHZ_DENIED"  # no silent replay
    assert len(SEEN) == n
    assert catalog.ledger_get(first["invocation_id"])["state"] == "succeeded"  # the receipt is kept
    fresh = run(gw, ALICE)  # a new invocation runs under the caller's own binding
    assert fresh["state"] == "succeeded" and SEEN[-1]["key"] == "alice-key-1"


def other_op_card(target, version):
    """The same project card with the remote operation dropped and an unrelated read operation kept."""
    c = card(target, version=version)
    keep = copy.deepcopy(c["operations"][0])
    keep["operation_id"] = "remote.items.count"
    keep["doc"]["title"] = "Count remote items"
    keep["exec"]["implements"] = "items.count"
    c["operations"] = [keep]
    return c


@pytest.mark.parametrize("retire", ["project", "operation"])
def test_retirement_does_not_reopen_a_withheld_shared_result(gw, catalog, target, secrets, retire):
    secrets["ref-service"] = "alice-key-1"
    catalog.register_project(card(target, shared_ref="ref-service"))
    first = run(gw, ALICE, key="shared-1")
    assert first["state"] == "succeeded"
    catalog.register_project(card(target, version="2"))
    assert code_of(lambda: status(gw, ALICE, first["invocation_id"])).code == "AUTHZ_DENIED"
    if retire == "project":
        catalog.tombstone_project("demo-http")
    else:
        catalog.register_project(other_op_card(target, "3"))
        assert catalog.operation("demo-http", "remote.items.count") is not None
    assert catalog.operation("demo-http", "remote.items.list") is None
    n = len(SEEN)
    assert code_of(lambda: status(gw, ALICE, first["invocation_id"])).code in ("AUTHZ_DENIED", "NOT_FOUND")
    assert code_of(lambda: run(gw, ALICE, key="shared-1")).code in ("AUTHZ_DENIED", "NOT_FOUND")
    assert len(SEEN) == n
    assert catalog.ledger_get(first["invocation_id"])["state"] == "succeeded"


def test_retirement_does_not_release_a_result_that_was_never_withheld(gw, catalog, target, secrets):
    secrets["ref-service"] = "alice-key-1"
    catalog.register_project(card(target, shared_ref="ref-service"))
    first = run(gw, ALICE, key="shared-2")
    catalog.register_project(other_op_card(target, "2"))
    n = len(SEEN)
    assert code_of(lambda: status(gw, ALICE, first["invocation_id"])).code == "AUTHZ_DENIED"
    assert code_of(lambda: run(gw, ALICE, key="shared-2")).code == "AUTHZ_DENIED"
    assert len(SEEN) == n and catalog.ledger_get(first["invocation_id"])["state"] == "succeeded"


def rebind_alice(catalog, target, how, gw=None):
    if how == "withdraw":  # the effect right is withdrawn; the card and the binding are unchanged
        gw.policy.actors["demo/alice"]["projects"]["demo-http"] = []
        return
    callers = copy.deepcopy(CALLERS)
    if how == "contract":  # an executable change that leaves every binding as it was
        c = card(target, callers, version="2")
        c["operations"][0]["exec"]["input_schema"]["properties"]["limit"]["maximum"] = 99
        catalog.register_project(c)
        return
    if how == "revoke":
        del callers["demo/alice"]
    elif how == "rename":  # the same key under a new reference name: alice's identity and epoch are unchanged
        callers["demo/alice"]["secret_ref"] = "ref-alice-2"
        gw.secrets.values["ref-alice-2"] = gw.secrets.values["ref-alice"]
    elif how == "other-caller":  # another principal is added; alice's own entry is untouched
        callers["demo/carol"] = {"secret_ref": "ref-bob", "identity": "svc-bob", "epoch": 1}
    else:
        callers["demo/alice"]["epoch"] = 2
    catalog.register_project(card(target, callers, version="2"))


@pytest.mark.parametrize("how", ["revoke", "remap", "withdraw", "contract", "rename"])
def test_a_rebinding_after_the_fence_sends_nothing(gw, catalog, target, monkeypatch, how):
    """C58-1: the binding snapshot is read before the durable fence; a revoke or remap published between the
    fence and the request is seen by the re-read after the fence and nothing reaches the target."""
    catalog.register_project(card(target))
    real = catalog.ledger_update
    fired = []

    def update(inv_id, gen, **kw):
        out = real(inv_id, gen, **kw)
        if not fired and kw.get("state") == "running" and any(s["state"] == "dispatched" for s in kw["steps"]):
            fired.append(1)
            rebind_alice(catalog, target, how, gw)  # deterministic: right after the fence, before the request
        return out

    monkeypatch.setattr(catalog, "ledger_update", update)
    e = code_of(lambda: run(gw, ALICE, key="fence-1"))
    # a binding or right change is a denial; a contract change that leaves both (incl. a rename) is stale
    want = "STALE_CONTRACT" if how in ("contract", "rename") else "AUTHZ_DENIED"
    assert e.code == want and fired and SEEN == []
    inv = catalog.ledger_by_key("demo/alice", "fence-1")
    assert [s["state"] for s in inv["steps"]] == ["failed"] and inv["state"] == "failed"


@pytest.mark.parametrize("how", ["revoke", "remap", "withdraw", "contract"])
def test_an_answer_that_arrives_after_a_rebinding_feeds_no_later_call(gw, catalog, target, monkeypatch, how):
    """C515-2: the answer to call A arrives after a revoke or remap. It stays a private receipt; the program
    dispatches nothing more, so call B never carries it, and nothing is released."""
    catalog.register_project(card(target))
    PAGED["on"] = True
    http = gw.adapters["http"]
    real = http.invoke

    def invoke(op, args, ctx):
        out = real(op, args, ctx)
        if len(SEEN) == 1:
            rebind_alice(catalog, target, how, gw)  # deterministic: the answer is in hand, not yet recorded
        return out

    monkeypatch.setattr(http, "invoke", invoke)
    e = code_of(lambda: run(gw, ALICE, key="late-1", limit=4, page_size=2))
    # a pure contract change leaves A's answer usable; B then has no compatible operation and is not dispatched
    want = "INCOMPATIBLE_OPERATION" if how == "contract" else "AUTHZ_DENIED"
    assert e.code == want and "result" not in e.details
    assert len(SEEN) == 1  # zero B dispatch
    inv = catalog.ledger_by_key("demo/alice", "late-1")
    assert [s["state"] for s in inv["steps"]] == ["succeeded"] and inv["result"] is None
    try:  # status either refuses or reports the stopped invocation; it never carries A's answer
        st = status(gw, ALICE, inv["invocation_id"])
        assert st["state"] == "failed" and st.get("result") is None and how == "contract"
    except CustodiumError as err:
        assert err.code in ("AUTHZ_DENIED", "NOT_FOUND")
    assert len(SEEN) == 1


def test_paging_control_without_a_rebinding_runs_both_calls(gw, catalog, target):
    catalog.register_project(card(target))
    PAGED["on"] = True
    req = {"program_id": "items.titles", "arguments": {"project_id": "demo-http", "state": "open", "limit": 4,
                                                       "page_size": 2}}
    out = gw.execute(ALICE, req)
    assert out["state"] == "succeeded" and len(SEEN) == 2 and SEEN[1]["query"].get("cursor") == "c1"



@pytest.mark.parametrize("how", ["rename", "other-caller"])
def test_a_change_that_leaves_the_callers_binding_lets_the_program_finish(gw, catalog, target, monkeypatch, how):
    """Between rounds, a reference rename or another caller's entry changes the contract digest but not alice's
    binding or rights: the program finishes and its result is released (C58-2 keeps the key)."""
    catalog.register_project(card(target))
    PAGED["on"] = True
    http = gw.adapters["http"]
    real = http.invoke

    def invoke(op, args, ctx):
        out = real(op, args, ctx)
        if len(SEEN) == 1:
            rebind_alice(catalog, target, how, gw)
        return out

    monkeypatch.setattr(http, "invoke", invoke)
    out = run(gw, ALICE, key="keep-1", limit=4, page_size=2)
    assert out["state"] == "succeeded" and len(out["result"]["titles"]) == 4 and len(SEEN) == 2
    assert [s["key"] for s in SEEN] == ["alice-key-1", "alice-key-1"]
    assert status(gw, ALICE, out["invocation_id"])["result"] == out["result"]


PAIR_SOURCE = """
function step(input, state) {
  if (state.round === 0) return { calls: [{ interface: "items.list/1", project_id: input.first, args: { state: "open", limit: 1 } }], memo: {} };
  if (state.round === 1) return { calls: [{ interface: "items.list/1", project_id: input.second, args: { state: "open", limit: 1 } }], memo: {} };
  return { result: { titles: [] } };
}
"""


def register_pair(catalog):
    m = json.loads((fixtures_dir() / "programs" / "items.titles.json").read_text())
    m.update(program_id="items.pair", revision="1", title="Two reads in two projects")
    m["input_schema"] = {"type": "object", "additionalProperties": False, "required": ["first", "second"],
                         "properties": {"first": {"type": "string"}, "second": {"type": "string"}}}
    m["output_schema"] = {"type": "object"}
    catalog.register_program(m, PAIR_SOURCE)


@pytest.mark.parametrize("how", ["revoke", "remap", "withdraw"])
def test_an_earlier_step_lost_during_the_next_fence_stops_that_dispatch(gw, catalog, target, fixture_adapter,
                                                                         monkeypatch, how):
    """C199/C62: A (personal, demo-http) has answered; B (demo-notes, still permitted) passes its pre-fence checks.
    A loses its binding or right while B's fence is written. B is not dispatched; A stays a succeeded receipt."""
    catalog.register_project(card(target))
    register_pair(catalog)
    calls = []
    real_invoke = fixture_adapter.invoke
    monkeypatch.setattr(fixture_adapter, "invoke", lambda op, args, ctx: calls.append(op["project_id"]) or real_invoke(op, args, ctx))
    real = catalog.ledger_update
    fired = []

    def update(i, gen, **kw):
        out = real(i, gen, **kw)
        if not fired and kw.get("state") == "running" and any(
                s["state"] == "dispatched" and s["project_id"] == "demo-notes" for s in kw["steps"]):
            fired.append(1)
            rebind_alice(catalog, target, how, gw)  # after B's fence, before B's request
        return out

    monkeypatch.setattr(catalog, "ledger_update", update)
    e = code_of(lambda: gw.execute(ALICE, {"program_id": "items.pair", "idempotency_key": "pair-1",
                                           "arguments": {"first": "demo-http", "second": "demo-notes"}}))
    assert fired and e.code == "AUTHZ_DENIED" and "result" not in e.details
    assert len(SEEN) == 1 and calls == []  # A answered once; B never reached its target
    inv = catalog.ledger_by_key("demo/alice", "pair-1")
    assert [(s["project_id"], s["state"]) for s in inv["steps"]] == [("demo-http", "succeeded"), ("demo-notes", "failed")]
    assert inv["result"] is None


def test_a_pair_without_a_rebinding_reaches_both_targets(gw, catalog, target, fixture_adapter, monkeypatch):
    catalog.register_project(card(target))
    register_pair(catalog)
    calls = []
    real_invoke = fixture_adapter.invoke
    monkeypatch.setattr(fixture_adapter, "invoke", lambda op, args, ctx: calls.append(op["project_id"]) or real_invoke(op, args, ctx))
    out = gw.execute(ALICE, {"program_id": "items.pair", "idempotency_key": "pair-0",
                             "arguments": {"first": "demo-http", "second": "demo-notes"}})
    assert out["state"] == "succeeded" and len(SEEN) == 1 and calls == ["demo-notes"]


@pytest.mark.parametrize("when", ["after-fence", "before-call"])
def test_a_program_grant_withdrawn_mid_program_stops_the_next_dispatch(gw, catalog, target, fixture_adapter,
                                                                        monkeypatch, when):
    """C201: only the enclosing program grant is withdrawn; project rights and bindings stay. The next call is not
    sent: during B's fence (after-fence) or between A's answer and B's planning (before-call)."""
    catalog.register_project(card(target))
    register_pair(catalog)
    calls = []
    real_invoke = fixture_adapter.invoke
    monkeypatch.setattr(fixture_adapter, "invoke", lambda op, args, ctx: calls.append(op["project_id"]) or real_invoke(op, args, ctx))
    fired = []

    def withdraw():
        fired.append(1)
        gw.policy.actors["demo/alice"]["programs"] = []

    if when == "after-fence":
        real = catalog.ledger_update

        def update(i, gen, **kw):
            out = real(i, gen, **kw)
            if not fired and kw.get("state") == "running" and any(
                    s["state"] == "dispatched" and s["project_id"] == "demo-notes" for s in kw["steps"]):
                withdraw()
            return out

        monkeypatch.setattr(catalog, "ledger_update", update)
    else:  # withdrawn as A's answer returns, before the program plans B
        http = gw.adapters["http"]
        real_http = http.invoke
        monkeypatch.setattr(http, "invoke", lambda op, args, ctx: (real_http(op, args, ctx), withdraw())[0])
    e = code_of(lambda: gw.execute(ALICE, {"program_id": "items.pair", "idempotency_key": "grant-1",
                                           "arguments": {"first": "demo-http", "second": "demo-notes"}}))
    assert fired and e.code == "NOT_FOUND" and "result" not in e.details
    assert len(SEEN) == 1 and calls == []
    inv = catalog.ledger_by_key("demo/alice", "grant-1")
    states = [(s["project_id"], s["state"]) for s in inv["steps"]]
    assert states == [("demo-http", "succeeded")] + ([("demo-notes", "failed")] if when == "after-fence" else [])
    assert inv["result"] is None


# ---------------------------------------------------------------- fixed query (MAIL-01: a read that must stay a peek)
def peek_card(port, fixed=None, query=None, result="name", out=None):
    """A direct personal read whose query is fixed at registration: the caller supplies no arguments at all."""
    c = card(port, direct=True)
    op = c["operations"][0]
    op["operation_id"] = "remote.peek"
    op["exec"].pop("implements", None)
    op["exec"]["input_schema"] = {"type": "object", "additionalProperties": False, "properties": {}}
    op["exec"]["output_schema"] = out or {"type": "string", "maxLength": 128}
    cfg = op["exec"]["adapter"]["config"]
    cfg["query"] = {} if query is None else query
    cfg["fixed_query"] = {"peek": "true", "limit": "1"} if fixed is None else fixed
    cfg["result"] = result
    return c


def peek(gw, catalog, actor, **over):
    from test_gateway import v1_request

    req = v1_request(catalog.operation("demo-http", "remote.peek"), **{"input": {}, **over})
    return gw.execute(actor, {"capability_request": req})


def test_a_fixed_query_is_sent_on_every_call_and_only_the_selected_member_is_kept(gw, catalog, target):
    catalog.register_project(peek_card(target))
    outs = [peek(gw, catalog, a) for a in (ALICE, BOB)]
    assert [o["result"] for o in outs] == ["svc-alice", "svc-bob"]
    assert [s["query"] for s in SEEN] == [{"peek": "true", "limit": "1"}] * 2
    assert [s["key"] for s in SEEN] == ["alice-key-1", "bob-key-1"]
    for o in outs:   # the item list and the profile of the answer were never kept
        kept = json.dumps(o) + json.dumps(catalog.ledger_get(o["invocation_id"]))
        assert "item 0" not in kept and "private@example.invalid" not in kept


def test_a_caller_cannot_drop_or_change_a_fixed_query_member(gw, catalog, target):
    catalog.register_project(peek_card(target))
    for attempt in ({"peek": "false"}, {"peek": False}, {"limit": 50}, {"peek": None}):
        e = code_of(lambda: peek(gw, catalog, ALICE, input=attempt))
        assert e.code == "INVALID_ARGUMENTS", attempt
    assert SEEN == []   # refused before the target; a read without peek never left the gateway
    assert peek(gw, catalog, ALICE)["result"] == "svc-alice"   # control: the plain call still works
    assert SEEN[-1]["query"] == {"peek": "true", "limit": "1"}


@pytest.mark.parametrize("fixed,query", [
    ({"peek": "true"}, {"peek": "peek"}),            # an argument slot under a fixed name could override it
    ({"peek": True}, {}),                            # values are sent as written: strings only
    ({"": "true"}, {}),
    ({"peek": ""}, {}),
    ("peek=true", {}),
    ([["peek", "true"]], {}),
    ({"peek": "true", "x" * 65: "1"}, {}),
])
def test_a_malformed_or_overridable_fixed_query_is_refused_at_registration(catalog, target, fixed, query):
    e = code_of(lambda: catalog.register_project(peek_card(target, fixed=fixed, query=query)))
    assert e.code == "INVALID_REQUEST" and "fixed_query" in e.message
    assert catalog.operation("demo-http", "remote.peek") is None


def test_an_operation_without_a_fixed_query_sends_none(gw, catalog, target):
    catalog.register_project(card(target))
    assert run(gw, ALICE)["state"] == "succeeded"
    assert SEEN[-1]["query"] == {"state": "open", "limit": "2"}


def test_a_fixed_query_key_that_is_present_but_null_is_refused(catalog, target):
    """A card that names the key expects a flag; treating null as "none" would drop it without a sound."""
    c = peek_card(target)
    c["operations"][0]["exec"]["adapter"]["config"]["fixed_query"] = None
    e = code_of(lambda: catalog.register_project(c))
    assert e.code == "INVALID_REQUEST" and "fixed_query" in e.message
    assert catalog.operation("demo-http", "remote.peek") is None


@pytest.mark.parametrize("fixed,query", [
    ({"peek": "true"}, {"Peek": "p"}),               # a target may read Peek as peek: the slot could override
    ({"PEEK": "true"}, {"peek": "p"}),
    ({"peek": "true", "Peek": "false"}, {}),         # two fixed members that differ only by case
])
def test_names_that_differ_only_by_case_are_refused_at_registration(catalog, target, fixed, query):
    e = code_of(lambda: catalog.register_project(peek_card(target, fixed=fixed, query=query)))
    assert e.code == "INVALID_REQUEST" and "fixed_query" in e.message
    assert catalog.operation("demo-http", "remote.peek") is None
