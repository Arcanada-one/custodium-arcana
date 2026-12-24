"""Batch form of custodium.describe: one catalog snapshot, hidden equals nonexistent, single form unchanged."""

from __future__ import annotations

import asyncio
import copy
import json

import pytest
from conftest import ALICE, BOB, POLICY, project_card
from mcp.server.fastmcp.exceptions import ToolError

import custodium.gateway as gateway_mod
from custodium import TOOL_NAMES
from custodium.auth_arcana_port import AuthArcanaAuthPort
from custodium.bootstrap import fixtures_dir
from custodium.catalog import LIFECYCLE_MANAGE_SCOPE, LifecycleAuthority
from custodium.digest import canonical, digest
from custodium.errors import (
    ARGUMENTS_REQUIRED,
    AUTHZ_DENIED,
    BUDGET_EXCEEDED,
    INVALID_ARGUMENTS,
    NOT_FOUND,
    UNAVAILABLE,
    CustodiumError,
)
from custodium.gateway import Gateway
from custodium.ports import Actor, FilePolicy, MemorySecrets
from custodium.role_switch import MultiRoleParentConfig, RoleKeyBinding, RoleSwitchPEP, hash_role_key
from custodium.server import build_mcp

HIDDEN_FROM_BOB = "demo-notes:notes.list"
INVENTED = "demo-nothing:notes.list"
VISIBLE_TO_ALICE = ["demo-notes:notes.list", "demo-work:tasks.create", "demo-work:tasks.list", "items.add", "items.titles"]
ALL_SECTIONS = ["summary", "input", "output", "effects", "errors", "source"]

# Made-up values, joined at run time: a scanner reads the source and must not find a credential-shaped literal here.
CHILD_VALUE = "rk_describe_batch_" + "child_0123456789"
WRONG_VALUE = "wrong-key-" + "0123456789"


def _err_of(fn) -> CustodiumError:
    with pytest.raises(CustodiumError) as ei:
        fn()
    return ei.value


def _tool(gateway, actor, args: dict) -> dict:
    """Call the MCP tool itself, so its argument schema and its dispatch are covered too."""
    out = asyncio.run(build_mcp(gateway, actor_of=lambda: actor).call_tool(TOOL_NAMES[1], args))
    content = out[0] if isinstance(out, tuple) else out
    return json.loads(content[0].text)


def _tool_error(gateway, actor, args: dict) -> dict:
    with pytest.raises(ToolError) as ei:
        _tool(gateway, actor, args)
    text = str(ei.value)
    return json.loads(text[text.index("{"):])["error"]


@pytest.fixture
def bulk(catalog, fixture_adapter):
    """A gateway whose caller sees 20 more operations, enough to fill and to overfill one batch."""
    card = project_card("demo-work")
    base = card["operations"][0]
    card["project_id"] = "demo-bulk"
    card["operations"] = [{**copy.deepcopy(base), "operation_id": f"bulk.op{n:02d}"} for n in range(20)]
    catalog.register_project(card)
    policy = copy.deepcopy(POLICY)
    policy["demo/alice"]["projects"]["demo-bulk"] = ["read"]
    gw = Gateway(catalog, FilePolicy(policy), MemorySecrets({}), {"fixture": fixture_adapter})
    return gw, [f"demo-bulk:bulk.op{n:02d}" for n in range(20)]


def _items_titles(program_id: str, revision: str = "1") -> tuple[dict, str]:
    folder = fixtures_dir() / "programs"
    manifest = json.loads((folder / "items.titles.json").read_text())
    return {**manifest, "program_id": program_id, "revision": revision}, (folder / "items.titles.js").read_text()


# ---------------------------------------------------------------- result shape and equality with the single form
@pytest.mark.parametrize("sections", [None, ["summary"], ALL_SECTIONS])
def test_every_object_equals_the_single_form(gateway, sections):
    out = gateway.describe_batch(ALICE, VISIBLE_TO_ALICE, sections)
    assert set(out) == {"profile", "catalog_revision", "snapshot_digest", "objects", "missing"}
    assert out["profile"] == "custodium.mcp/2"
    assert out["catalog_revision"] == gateway.catalog.catalog_revision()
    assert out["missing"] == []
    assert out["objects"] == [gateway.describe(ALICE, ref, sections)["object"] for ref in VISIBLE_TO_ALICE]


def test_objects_and_missing_are_sorted_and_deduplicated(gateway):
    ids = ["zz.none", "items.titles", "aa.none", "demo-work:tasks.list", "items.titles", "zz.none"]
    out = gateway.describe_batch(ALICE, ids)
    assert [o["id"] for o in out["objects"]] == ["demo-work:tasks.list", "items.titles"]
    assert out["missing"] == ["aa.none", "zz.none"]
    assert canonical(out) == canonical(gateway.describe_batch(ALICE, list(reversed(ids))))


def test_every_object_carries_the_pin_that_execute_expects(gateway):
    for ref, kind in (("demo-work:tasks.list", "operation"), ("items.titles", "program")):
        (obj,) = gateway.describe_batch(ALICE, [ref], ["errors"])["objects"]
        assert {"id": obj["id"], "kind": obj["kind"]} == {"id": ref, "kind": kind}
        assert obj["revision"] and obj["contract_digest"].startswith("sha256:")
    (op,) = gateway.describe_batch(ALICE, ["demo-work:tasks.list"], ["input"])["objects"]
    template = op["execute_template"]["capability_request"]
    assert (op["revision"], op["contract_digest"]) == (template["operation_version"], template["contract_digest"])


# ---------------------------------------------------------------- hidden equals nonexistent
def _hidden_equals_invented(gw) -> None:
    out = gw.describe_batch(BOB, ["demo-work:tasks.list", HIDDEN_FROM_BOB, INVENTED])
    assert [o["id"] for o in out["objects"]] == ["demo-work:tasks.list"]
    assert out["missing"] == sorted([HIDDEN_FROM_BOB, INVENTED])
    # Two calls that differ in one id give the same bytes once that id is replaced. missing is sorted by id, so the
    # invented id is chosen to take the rank of the hidden one: alone, and between two others.
    for others in ([], ["aaa.none", "zzz.none"], ["demo-work:tasks.list", "aaa.none", "zzz.none"]):
        answers = []
        for ref in (HIDDEN_FROM_BOB, INVENTED):
            result = gw.describe_batch(BOB, [*others, ref])
            text = json.dumps(_tool(gw, BOB, {"ids": [*others, ref]}))
            answers.append((canonical(result).replace(ref.encode(), b"X"), text.replace(ref, "X")))
        assert answers[0] == answers[1]


def test_hidden_equals_nonexistent(gateway):
    _hidden_equals_invented(gateway)


def test_the_hidden_check_fails_when_the_visibility_filter_is_bypassed(gateway, monkeypatch):
    """Negative control: the check above has to notice a policy that shows every project."""
    monkeypatch.setattr(gateway.policy, "visible_projects", lambda actor: {"demo-work", "demo-notes"})
    with pytest.raises(AssertionError):
        _hidden_equals_invented(gateway)


def test_a_denied_program_and_malformed_ids_are_only_missing(catalog, fixture_adapter):
    policy = copy.deepcopy(POLICY)
    policy["demo/bob"]["programs"] = []
    gw = Gateway(catalog, FilePolicy(policy), MemorySecrets({}), {"fixture": fixture_adapter})
    ids = ["items.titles", "no.such.program", ":", "demo-work:", ":tasks.list", "demo-work:tasks.list:x", " ", "\x00"]
    out = gw.describe_batch(BOB, ids)
    assert out["objects"] == [] and out["missing"] == sorted(ids)


def test_an_operation_the_caller_may_see_but_not_use_is_an_object_and_not_missing(gateway):
    """Only NOT_FOUND of the single form means missing: this operation is shown there, marked as not allowed."""
    ref = "demo-work:tasks.create"
    out = gateway.describe_batch(BOB, [ref])
    assert out["missing"] == [] and out["objects"] == [gateway.describe(BOB, ref)["object"]]
    assert out["objects"][0]["effects"]["allowed_for_caller"] is False


def test_a_batch_with_nothing_visible_succeeds(gateway):
    out = gateway.describe_batch(BOB, [HIDDEN_FROM_BOB, INVENTED])
    assert out["objects"] == [] and out["snapshot_digest"] == digest([])


def test_any_other_refusal_while_reading_fails_the_whole_batch(gateway, monkeypatch):
    real = gateway.catalog.operation

    def operation(project_id, operation_id):
        if operation_id == "tasks.list":
            raise CustodiumError(UNAVAILABLE, "synthetic")
        return real(project_id, operation_id)

    monkeypatch.setattr(gateway.catalog, "operation", operation)
    with pytest.raises(CustodiumError) as ei:
        gateway.describe_batch(ALICE, ["demo-notes:notes.list", "demo-work:tasks.list"])
    assert ei.value.code == UNAVAILABLE


# ---------------------------------------------------------------- digest
def test_snapshot_digest_covers_exactly_the_visible_objects(gateway):
    ids = ["demo-work:tasks.list", HIDDEN_FROM_BOB]
    bob, alice = gateway.describe_batch(BOB, ids), gateway.describe_batch(ALICE, ids)
    assert bob["snapshot_digest"] == digest(bob["objects"]) == gateway.describe_batch(BOB, ids)["snapshot_digest"]
    assert bob["snapshot_digest"] != alice["snapshot_digest"]
    # the digest does not move with an id the caller cannot see, asked for or not
    assert bob["snapshot_digest"] == gateway.describe_batch(BOB, ["demo-work:tasks.list"])["snapshot_digest"]
    assert bob["snapshot_digest"] == gateway.describe_batch(BOB, ["demo-work:tasks.list", INVENTED])["snapshot_digest"]


def test_a_hidden_object_that_appears_changes_and_goes_leaves_the_answer_alone(gateway, record_property):
    # items.titles runs on every project that offers items.list/1, so a leak would also show in its summary
    ids = ["demo-work:tasks.list", "items.titles", "demo-later:tasks.list"]
    card = project_card("demo-work")
    card["project_id"] = "demo-later"
    changed = copy.deepcopy(card)
    for op in changed["operations"]:
        op["description"] = "changed"
    catalog, answers = gateway.catalog, [gateway.describe_batch(BOB, ids)]
    for step in (lambda: catalog.register_project(card), lambda: catalog.register_project(changed),
                 lambda: catalog.tombstone_project("demo-later")):
        assert step()["changed"]
        answers.append(gateway.describe_batch(BOB, ids))
    # catalog_revision is one counter for the whole catalog today: recorded here, not asserted
    record_property("catalog_revisions", [a.pop("catalog_revision") for a in answers])
    assert answers[0]["missing"] == ["demo-later:tasks.list"] and len(answers[0]["objects"]) == 2
    assert all(a == answers[0] for a in answers)


def test_a_hidden_program_that_appears_changes_and_goes_leaves_the_answer_alone(gateway, record_property):
    ids = ["demo-work:tasks.list", "items.titles", "later.titles"]
    catalog, answers = gateway.catalog, [gateway.describe_batch(BOB, ids)]
    owner = LifecycleAuthority(subject="owner/describe-batch", scopes=(LIFECYCLE_MANAGE_SCOPE,), verified=True)

    def archive():
        shown = catalog.program("later.titles")
        return catalog.apply_program_lifecycle_event("later.titles", shown["revision"], action="archive", event_seq=1,
                                                     contract_digest=shown["contract_digest"], authority=owner)

    for step in (lambda: catalog.register_program(*_items_titles("later.titles")),
                 lambda: catalog.register_program(*_items_titles("later.titles", "2")), archive):
        assert step()["changed"]
        answers.append(gateway.describe_batch(BOB, ids))
    record_property("catalog_revisions", [a.pop("catalog_revision") for a in answers])
    assert answers[0]["missing"] == ["later.titles"] and len(answers[0]["objects"]) == 2
    assert all(a == answers[0] for a in answers)


# ---------------------------------------------------------------- same work for hidden and invented
class _Spy:
    """Record every call to a collaborator: name, arguments with each asked id replaced by its rank, size of the answer."""

    def __init__(self, target, label: str, ids: list[str], log: list):
        self._target, self._label, self._log = target, label, log
        ranks = {}
        for n, ref in enumerate(ids):
            ranks[ref] = f"id-{n}"
            if ":" in ref:
                project, operation = ref.split(":", 1)
                ranks[project], ranks[operation] = "project", f"operation-{n}"
        self._ranks = ranks

    def _plain(self, value):
        return self._ranks.get(value, value) if isinstance(value, str) else value

    def __getattr__(self, name):
        real = getattr(self._target, name)
        if not callable(real):
            return real

        def call(*args, **kwargs):
            out = real(*args, **kwargs)
            rows = 0 if out is None else len(out) if isinstance(out, (list, set, tuple)) else 1
            shown = out if isinstance(out, (bool, str)) else None
            self._log.append((self._label, name, tuple(self._plain(a) for a in args),
                              tuple(sorted((k, repr(self._plain(v))) for k, v in kwargs.items())), rows, shown))
            return out

        return call


def _work_done(gw, actor, ids: list[str], **role) -> list:
    """Everything one batch asks of the catalog, the policy and the role check."""
    log: list = []
    parts = {name: getattr(gw, name) for name in ("catalog", "policy", "role_switch_pep")}
    for name, part in parts.items():
        if part is not None:
            setattr(gw, name, _Spy(part, name, ids, log))
    try:
        out = gw.describe_batch(actor, ids, **role)
    finally:
        for name, part in parts.items():
            setattr(gw, name, part)
    assert out["objects"] == [] and out["missing"] == ids
    return log


HIDDEN_AND_INVENTED = {
    "operations": ([f"demo-bulk:bulk.op{n:02d}" for n in range(16)], [f"demo-none:bulk.op{n:02d}" for n in range(16)]),
    "programs": ([f"prog.hidden{n:02d}" for n in range(16)], [f"prog.absent{n:02d}" for n in range(16)]),
}


@pytest.fixture
def bulk_with_programs(bulk):
    gw, _ids = bulk
    for ref in HIDDEN_AND_INVENTED["programs"][0]:
        gw.catalog.register_program(*_items_titles(ref))
    # both kinds exist: without this the comparison below would compare invented with invented
    assert gw.catalog.operation("demo-bulk", "bulk.op00") and gw.catalog.program("prog.hidden15")
    return gw


@pytest.mark.parametrize("kind", sorted(HIDDEN_AND_INVENTED))
def test_sixteen_hidden_ids_cost_the_same_work_as_sixteen_invented_ones(bulk_with_programs, kind):
    hidden, invented = HIDDEN_AND_INVENTED[kind]
    work = _work_done(bulk_with_programs, BOB, hidden)
    assert work == _work_done(bulk_with_programs, BOB, invented)
    # the spies were in place: the visible projects and every refused program are asked at the start and at the end,
    # and no row was read for any id
    asked = [name for label, name, *_rest in work if label == "policy"]
    assert asked.count("visible_projects") == 2
    assert asked.count("allows_program") == (32 if kind == "programs" else 0)
    assert {name for label, name, *_rest in work if label == "catalog"} == {"catalog_revision"}


@pytest.mark.parametrize("kind", sorted(HIDDEN_AND_INVENTED))
def test_a_delegated_role_costs_the_same_work_for_hidden_and_invented_ids(bulk_with_programs, fixture_adapter, kind):
    gw, key = _role_gateway(bulk_with_programs.catalog, fixture_adapter)
    gw.policy.actors["demo/alice"]["programs"] = ["items.titles"]
    role = {"acting_role": "demo/alice", "role_key": key, "chat_session_ref": "chat-1"}
    hidden, invented = HIDDEN_AND_INVENTED[kind]
    work = _work_done(gw, Actor("parent", "demo"), hidden, **role)
    assert work == _work_done(gw, Actor("parent", "demo"), invented, **role)
    assert [name for label, name, *_rest in work if label == "role_switch_pep"] == ["resolve"]  # once, not once per id


@pytest.mark.parametrize("kind", sorted(HIDDEN_AND_INVENTED))
def test_the_work_check_fails_when_a_row_is_read_before_the_right_is_asked(bulk_with_programs, monkeypatch, kind):
    """Positive control: the comparison above has to notice a row that is read first and thrown away."""
    gw, hidden, invented = bulk_with_programs, *HIDDEN_AND_INVENTED[kind]
    if kind == "programs":
        right = FilePolicy.allows_program
        monkeypatch.setattr(FilePolicy, "allows_program", lambda self, actor, ref: (gw.catalog.program(ref), right(self, actor, ref))[1])
    else:
        single = gw._describe_as
        monkeypatch.setattr(gw, "_describe_as", lambda actor, ref, *rest: (gw.catalog.operation(*ref.split(":", 1)), single(actor, ref, *rest))[1])
    assert _work_done(gw, BOB, hidden) != _work_done(gw, BOB, invented)


def test_the_catalog_is_not_read_for_an_id_the_caller_may_not_see(gateway, monkeypatch):
    """A lookup made only to be thrown away would let the answer time tell a hidden id from an invented one."""
    asked = []
    for name in ("operation", "program"):
        real = getattr(gateway.catalog, name)
        monkeypatch.setattr(gateway.catalog, name, lambda *a, _real=real: asked.append(a) or _real(*a))
    monkeypatch.setattr(gateway.policy, "allows_program", lambda actor, ref: ref == "items.titles")
    out = gateway.describe_batch(BOB, ["items.titles", "items.add", "no.such.program", HIDDEN_FROM_BOB, INVENTED])
    assert out["missing"] == sorted(["items.add", "no.such.program", HIDDEN_FROM_BOB, INVENTED])
    assert set(asked) <= {("items.titles",), ("demo-work", "tasks.list"), ("demo-work", "tasks.create")}


# ---------------------------------------------------------------- arguments
def test_seventeen_distinct_ids_are_refused_and_duplicates_do_not_count(bulk):
    gw, ids = bulk
    assert len(gw.describe_batch(ALICE, ids[:16])["objects"]) == 16
    assert _err_of(lambda: gw.describe_batch(ALICE, ids[:17])).code == INVALID_ARGUMENTS
    assert len(gw.describe_batch(ALICE, ids[:16] * 2)["objects"]) == 16
    # the same three answers through the tool: its schema must not refuse duplicates before the gateway counts
    assert _tool_error(gw, ALICE, {"ids": ids[:17]})["code"] == INVALID_ARGUMENTS
    assert len(_tool(gw, ALICE, {"ids": ids[:16] * 2})["objects"]) == 16


@pytest.mark.parametrize("ids", [[], [""], ["x" * 301], ["items.titles", 5], [None], [["items.titles"]], "items.titles", {}])
def test_ids_outside_the_declared_form_are_refused(gateway, ids):
    assert _err_of(lambda: gateway.describe_batch(ALICE, ids)).code == INVALID_ARGUMENTS


def test_the_longest_allowed_id_is_accepted(gateway):
    assert gateway.describe_batch(ALICE, ["x" * 300])["missing"] == ["x" * 300]


def test_id_and_ids_exclude_each_other_and_one_is_required(gateway):
    both = _tool_error(gateway, ALICE, {"id": "items.titles", "ids": ["items.titles"]})
    neither = _tool_error(gateway, ALICE, {})
    single_missing = _err_of(lambda: gateway.describe(ALICE, ""))
    assert both["code"] == neither["code"] == single_missing.code == ARGUMENTS_REQUIRED


# ---------------------------------------------------------------- the tool
def test_tool_answers_both_forms(gateway):
    single = _tool(gateway, ALICE, {"id": "items.titles", "sections": ["summary"]})
    assert single == gateway.describe(ALICE, "items.titles", ["summary"])
    batch = _tool(gateway, ALICE, {"ids": ["items.titles", INVENTED], "sections": ["summary"]})
    assert batch["objects"] == [single["object"]] and batch["missing"] == [INVENTED]
    gone = _tool_error(gateway, BOB, {"id": HIDDEN_FROM_BOB})
    assert gone == {"code": NOT_FOUND, "message": "no visible object has this id"}


def test_there_are_still_three_tools_and_describe_names_the_batch_form(gateway):
    tools = {t.name: t for t in asyncio.run(build_mcp(gateway, actor_of=lambda: ALICE).list_tools())}
    assert sorted(tools) == sorted(TOOL_NAMES) and len(tools) == 3
    assert "ids" in tools[TOOL_NAMES[1]].description
    assert "ids" in tools[TOOL_NAMES[1]].inputSchema["properties"]
    # what the limit counts is said to the caller, with the number the gateway enforces
    limit = f"{gateway_mod.DEFAULT_MAX_RESPONSE_BYTES // 1024} KiB limit of the ids form counts the canonical JSON"
    assert limit in tools[TOOL_NAMES[1]].description


# ---------------------------------------------------------------- one snapshot
def _publish_during_read(gateway, monkeypatch, times: int) -> list[int]:
    """Change demo-work:tasks.create in the catalog right after the batch has read its first object."""
    real, left, reads = gateway._describe_as, [times], []

    def describe_as(actor, ref, *rest):
        out = real(actor, ref, *rest)
        reads.append(ref)
        if ref == "demo-notes:notes.list" and left[0]:
            left[0] -= 1
            card = project_card("demo-work")
            for op in card["operations"]:
                op["title"] = f"changed {left[0]}"
            assert gateway.catalog.register_project(card)
        return out

    monkeypatch.setattr(gateway, "_describe_as", describe_as)
    return reads


def test_a_catalog_change_during_the_read_is_retried_once_and_never_mixed(gateway, monkeypatch):
    ids = ["demo-notes:notes.list", "demo-work:tasks.create"]
    before = gateway.catalog.catalog_revision()
    reads = _publish_during_read(gateway, monkeypatch, times=1)
    out = gateway.describe_batch(ALICE, ids)
    assert reads == ids * 2
    assert out["catalog_revision"] == gateway.catalog.catalog_revision() != before
    monkeypatch.undo()
    assert out == gateway.describe_batch(ALICE, ids)


def test_a_catalog_that_keeps_changing_is_unavailable(gateway, monkeypatch):
    ids = ["demo-notes:notes.list", "demo-work:tasks.create"]
    reads = _publish_during_read(gateway, monkeypatch, times=5)
    assert _err_of(lambda: gateway.describe_batch(ALICE, ids)).code == UNAVAILABLE
    assert reads == ids * 2


# ---------------------------------------------------------------- authority
def _role_gateway(catalog, adapter, *more_projects: str):
    key = CHILD_VALUE
    more = {project: ["read"] for project in more_projects}
    policy = copy.deepcopy(POLICY)
    policy["demo/alice"]["projects"].update(more)
    pep = RoleSwitchPEP(
        parents={"demo/parent": MultiRoleParentConfig(
            parent_principal="demo/parent", child_roles=("demo/alice",), parent_ceiling={"demo-work": ["read"], **more},
            direct_root_grants={}, allow_tier2_claimed=False, revoked_children=frozenset())},
        child_grants={"demo/alice": {"demo-work": ["read", "write_reversible"], "demo-notes": ["read"], **more}},
        role_keys=[RoleKeyBinding(key_id="k1", parent_principal="demo/parent", child_principal="demo/alice",
                                  sha256_digest=hash_role_key(key), revoked=False)],
    )
    return Gateway(catalog, FilePolicy(policy), MemorySecrets({}), {"fixture": adapter}, role_switch_pep=pep), key


def test_a_delegated_role_sees_in_a_batch_only_what_it_sees_one_by_one(catalog, fixture_adapter):
    gw, key = _role_gateway(catalog, fixture_adapter)
    role = {"acting_role": "demo/alice", "role_key": key, "chat_session_ref": "chat-1"}
    parent = Actor("parent", "demo")
    out = gw.describe_batch(parent, ["demo-work:tasks.create", "demo-notes:notes.list"], **role)
    # demo-notes is granted to the role itself but not to the parent, so it stays hidden
    assert out["missing"] == ["demo-notes:notes.list"]
    assert out["objects"] == [gw.describe(parent, "demo-work:tasks.create", **role)["object"]]
    assert _tool(gw, parent, {"ids": ["demo-work:tasks.create", "demo-notes:notes.list"], **role}) == out


@pytest.mark.parametrize("count", [1, 16])
def test_a_batch_resolves_its_role_once_for_any_number_of_ids(bulk, fixture_adapter, monkeypatch, count):
    gw, ids = bulk
    gw, key = _role_gateway(gw.catalog, fixture_adapter, "demo-bulk")
    resolved, real = [], gw.role_switch_pep.resolve
    monkeypatch.setattr(gw.role_switch_pep, "resolve", lambda *a, **k: (resolved.append(1), real(*a, **k))[1])
    role = {"acting_role": "demo/alice", "role_key": key, "chat_session_ref": "chat-1"}
    out = gw.describe_batch(Actor("parent", "demo"), ids[:count], **role)
    assert [o["id"] for o in out["objects"]] == ids[:count]
    assert len(resolved) == 1


def test_a_refused_role_is_an_error_and_not_a_missing_id(catalog, fixture_adapter, gateway):
    gw, _key = _role_gateway(catalog, fixture_adapter)
    parent = Actor("parent", "demo")
    for role in ({}, {"acting_role": "demo/alice"}, {"acting_role": "demo/alice", "role_key": WRONG_VALUE}):
        assert _err_of(lambda r=role: gw.describe_batch(parent, ["demo-work:tasks.list"], **r)).code == AUTHZ_DENIED
    # a server without role switching refuses the claim in the batch form as in the single form
    assert _err_of(lambda: gateway.describe_batch(ALICE, ["items.titles"], acting_role="demo/bob")).code == AUTHZ_DENIED


class _IdentityChecks:
    """A policy that, like AuthBackedPolicy, checks the identity behind every question and answers a failure like no right."""

    def __init__(self, inner, fails):
        self._inner, self._fails, self.asked = inner, fails, 0

    def _identity(self) -> bool:
        self.asked += 1
        return not self._fails(self.asked)

    def visible_projects(self, actor):
        return self._inner.visible_projects(actor) if self._identity() else set()

    def allows(self, *args, **kwargs):
        return self._identity() and self._inner.allows(*args, **kwargs)

    def allows_program(self, *args):
        return self._identity() and self._inner.allows_program(*args)


@pytest.mark.parametrize("lasts", [1, 2, 5, None])
@pytest.mark.parametrize("kind", ["operations", "both", "programs"])
def test_a_failed_identity_check_never_names_a_visible_item_missing(bulk, kind, lasts):
    """The check fails from call number ``at`` on, for ``lasts`` calls or for good, wherever in the batch that falls."""
    gw, ids = bulk
    ids = {"operations": ids[:16], "both": [*ids[:14], "items.add", "items.titles"], "programs": ["items.add", "items.titles"]}[kind]
    granted, gw.policy = gw.policy, _IdentityChecks(gw.policy, lambda n: False)
    if kind == "programs":
        granted.actors["demo/alice"]["projects"] = {}
    whole, calls, refused = gw.describe_batch(ALICE, ids), gw.policy.asked, 0
    assert whole["missing"] == [] and calls >= len(ids) + 2
    for at in range(1, calls + 1):
        gw.policy = _IdentityChecks(granted, lambda n, at=at: at <= n < at + (lasts or 10**6))
        try:
            out = gw.describe_batch(ALICE, ids)
        except CustodiumError as exc:
            assert exc.code == UNAVAILABLE
            refused += 1
        else:
            # Never a mixture: nothing at all while no right was confirmed yet, as in the single form, or the whole
            # answer when the failed check changed none of it.
            assert out == whole or (out["objects"] == [] and (at == 1 or kind == "programs")), at
    assert refused >= (1 if kind == "programs" else len(ids))


def test_a_token_revoked_during_the_batch_refuses_it(bulk, monkeypatch):
    """The same with the real port: AuthArcanaAuthPort revokes the caller after the first object was read."""
    gw, ids = bulk
    auth = AuthArcanaAuthPort(default_namespace="demo")
    value = "-".join(["batch", "caller"])
    auth.register_binding(value, actor_id="alice", namespace="demo")
    caller, gw.policy = auth.authenticate(value), auth.wrap_policy(gw.policy)
    assert len(gw.describe_batch(caller, ids[:16])["objects"]) == 16
    real = gw._describe_as

    def describe_as(*args):
        out = real(*args)
        auth.revoke("demo/alice")
        return out

    monkeypatch.setattr(gw, "_describe_as", describe_as)
    assert _err_of(lambda: gw.describe_batch(caller, ids[:16])).code == UNAVAILABLE


# ---------------------------------------------------------------- budget
def test_a_result_over_the_byte_limit_fails_whole(gateway, monkeypatch):
    out = gateway.describe_batch(ALICE, VISIBLE_TO_ALICE)
    size = len(canonical(out))
    monkeypatch.setattr(gateway_mod, "DEFAULT_MAX_RESPONSE_BYTES", size)
    assert gateway.describe_batch(ALICE, VISIBLE_TO_ALICE) == out
    monkeypatch.setattr(gateway_mod, "DEFAULT_MAX_RESPONSE_BYTES", size - 1)
    err = _err_of(lambda: gateway.describe_batch(ALICE, VISIBLE_TO_ALICE))
    assert err.code == BUDGET_EXCEEDED and err.details["maximum"] == size - 1
