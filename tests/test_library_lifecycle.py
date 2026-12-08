"""LIB-02-2, LIB-02-3, and LIB-02-4 end-to-end lifecycle tests through Gateway and imported library packages.

Covers:
- LIB-02-2: Parameterized execution of an admitted imported program via served Gateway with varied parameter sets
  and current provider data, failing closed on any arbitrary/generated-code bypass.
- LIB-02-3: Two-program lifecycle control (A and B) with monotonic sequence/revision events: archiving/invalidating A
  while unrelated B remains usable, idempotent duplicate convergence, and refusal of stale/conflicting events.
- LIB-02-4: Authorized newer restoration (strictly higher sequence + compatible dependencies/rights) restoring A,
  while archived original invocations retain full recovery provenance and never repeat an uncertain business effect.
"""

from __future__ import annotations

import asyncio
import copy
import hashlib
import json
import os
import socket
import subprocess
import threading
import time
from datetime import datetime, timezone
from importlib import resources
from typing import Any

import httpx
import pytest
import uvicorn
from mcp import ClientSession
from mcp.client.streamable_http import streamablehttp_client

from custodium import catalog as catalog_mod, library_import
from custodium.adapters import FixtureAdapter
from custodium.bootstrap import fixtures_dir
from custodium.catalog import LIFECYCLE_MANAGE_SCOPE, Catalog, LifecycleAuthority, verify_lifecycle_authority
from custodium.errors import (
    ARGUMENTS_REQUIRED,
    AUTHZ_DENIED,
    INCOMPATIBLE_OPERATION,
    INVALID_ARGUMENTS,
    NOT_FOUND,
    OUTCOME_UNKNOWN,
    PROGRAM_REQUIRED,
    STALE_CONTRACT,
    CustodiumError,
    OutcomeUnknown,
)
from custodium.gateway import Gateway
from custodium.library_import import import_package
from custodium.ports import Actor, Adapter, CallContext, FilePolicy, MemorySecrets, TokenFileAuth
from custodium.server import create_app

from conftest import ALICE, BOB, POLICY, project_card

OWNER = "arcanada-custodium-fixture"
LIFECYCLE_OWNER = LifecycleAuthority(
    subject="owner/library-lifecycle-owner",
    scopes=(LIFECYCLE_MANAGE_SCOPE,),
    verified=True,
)
PKG_A = "programs/items/items.titles/revisions/1"
PKG_B = "programs/notes/notes.summary/revisions/1"

NOTES_INSPECT_INTERFACE = {
    "interface_id": "notes.inspect/1",
    "title": "Inspect notes",
    "purpose": "Read notes for summary aggregation.",
    "input_schema": {
        "type": "object",
        "properties": {"tag": {"type": "string", "minLength": 1}},
        "additionalProperties": False,
    },
    "output_schema": {
        "type": "object",
        "properties": {
            "notes": {
                "type": "array",
                "items": {
                    "type": "object",
                    "properties": {"id": {"type": "string"}, "title": {"type": "string"}, "tag": {"type": "string"}},
                    "required": ["id", "title", "tag"],
                    "additionalProperties": False,
                },
            }
        },
        "required": ["notes"],
        "additionalProperties": False,
    },
    "risk_class": "read",
    "idempotency": "read_only",
}

NOTES_SUMMARY_JS = """\
function step(input, state) {
  if (state.round === 0) {
    return {
      calls: [{
        project_id: input.project_id,
        interface: "notes.inspect/1",
        args: input.tag ? { tag: input.tag } : {}
      }]
    };
  }
  const resp = state.results[0];
  return {
    result: {
      project_id: input.project_id,
      count: resp.notes.length,
      titles: resp.notes.map(n => n.title)
    }
  };
}
"""

NOTES_SUMMARY_INPUT_SCHEMA = {
    "type": "object",
    "properties": {
        "project_id": {"type": "string", "minLength": 1},
        "tag": {"type": "string", "minLength": 1},
    },
    "required": ["project_id"],
    "additionalProperties": False,
}

NOTES_SUMMARY_OUTPUT_SCHEMA = {
    "type": "object",
    "properties": {
        "project_id": {"type": "string"},
        "count": {"type": "integer", "minimum": 0},
        "titles": {"type": "array", "items": {"type": "string"}},
    },
    "required": ["project_id", "count", "titles"],
    "additionalProperties": False,
}


def _git(repo, *args: str) -> str:
    env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "t",
        "GIT_AUTHOR_EMAIL": "t@example.invalid",
        "GIT_COMMITTER_NAME": "t",
        "GIT_COMMITTER_EMAIL": "t@example.invalid",
        "GIT_CONFIG_GLOBAL": os.devnull,
    }
    return subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, env=env).stdout.decode().strip()


def _package_record(
    program_id: str,
    revision: str,
    files: dict[str, bytes],
    *,
    title: str,
    purpose: str,
    tags: list[str],
    use_cases: list[str],
    requires: list[str],
    budgets: dict[str, int],
) -> dict:
    return {
        "schema": "custodium.library-package/1",
        "program_id": program_id,
        "revision": revision,
        "semver": "1.0.0",
        "title": title,
        "purpose": purpose,
        "tags": tags,
        "use_cases": use_cases,
        "runtime": {"profile": "pure-step/1", "abi": "step(input,state)"},
        "entrypoint": "program.js",
        "source_closure": [
            {
                "path": p,
                "sha256": hashlib.sha256(b).hexdigest(),
                "bytes": len(b),
                "media_type": "text/javascript" if p.endswith(".js") else "application/schema+json",
            }
            for p, b in files.items()
        ],
        "input_schema": "input.schema.json",
        "output_schema": "output.schema.json",
        "dependencies": [{"kind": "interface", "ref": iid} for iid in requires],
        "effects": {"max_risk_class": "read", "kinds": ["read"]},
        "budgets": dict(budgets),
        "provenance": {"authoring_basis": "human", "license": "MIT"},
    }


class LibraryRepo:
    """Throwaway Git repository holding one or more custodium.library-package/1 packages."""

    def __init__(self, root) -> None:
        self.root = root
        root.mkdir()
        _git(root, "init", "-q")
        schema = resources.files("custodium").joinpath("library/package-v1.schema.json").read_bytes()
        (root / "schemas/library-package").mkdir(parents=True)
        (root / library_import.PACKAGE_SCHEMA_PATH).write_bytes(schema)

    def commit_package(self, package_path: str, record: dict, files: dict[str, bytes]) -> str:
        pkg = self.root / package_path
        if pkg.exists():
            _git(self.root, "rm", "-r", "-q", package_path)
        pkg.mkdir(parents=True, exist_ok=True)
        for rel, data in files.items():
            (pkg / rel).parent.mkdir(parents=True, exist_ok=True)
            (pkg / rel).write_bytes(data)
        (pkg / "manifest.json").write_bytes((json.dumps(record, indent=2) + "\n").encode())
        _git(self.root, "add", "-A")
        _git(self.root, "commit", "-q", "--allow-empty", "-m", f"publish {package_path}")
        return _git(self.root, "rev-parse", "HEAD")


def _files_program_a() -> tuple[dict, dict[str, bytes]]:
    seeded = json.loads((fixtures_dir() / "programs" / "items.titles.json").read_text())
    files = {
        "program.js": (fixtures_dir() / "programs" / "items.titles.js").read_bytes(),
        "input.schema.json": (json.dumps(seeded["input_schema"], indent=2) + "\n").encode(),
        "output.schema.json": (json.dumps(seeded["output_schema"], indent=2) + "\n").encode(),
    }
    rec = _package_record(
        "items.titles",
        "1",
        files,
        title=seeded["title"],
        purpose=seeded["purpose"] + ".",
        tags=seeded["tags"],
        use_cases=seeded["use_cases"],
        requires=["items.list/1"],
        budgets=seeded["limits"],
    )
    return rec, files


def _files_program_b() -> tuple[dict, dict[str, bytes]]:
    files = {
        "program.js": NOTES_SUMMARY_JS.encode("utf-8"),
        "input.schema.json": (json.dumps(NOTES_SUMMARY_INPUT_SCHEMA, indent=2) + "\n").encode(),
        "output.schema.json": (json.dumps(NOTES_SUMMARY_OUTPUT_SCHEMA, indent=2) + "\n").encode(),
    }
    rec = _package_record(
        "notes.summary",
        "1",
        files,
        title="Summarize notes",
        purpose="Count and list titles of notes via notes.inspect/1.",
        tags=["notes", "summary"],
        use_cases=["Count notes by tag"],
        requires=["notes.inspect/1"],
        budgets={"max_calls": 4, "wall_time_ms": 2000, "memory_mib": 64, "max_output_bytes": 65536},
    )
    return rec, files


class MutableProviderAdapter(Adapter):
    """Wraps FixtureAdapter for items.list/items.create and serves mutable notes.inspect data."""

    def __init__(self, fixture: FixtureAdapter) -> None:
        self.fixture = fixture
        self.calls: list[dict[str, Any]] = []
        self.notes: list[dict[str, str]] = [
            {"id": "n-1", "title": "Alpha note", "tag": "ops"},
            {"id": "n-2", "title": "Beta note", "tag": "eng"},
        ]
        self.fail_write_unknown = False

    def invoke(self, op: dict, args: dict, ctx: CallContext) -> Any:
        self.calls.append({"operation_id": op["operation_id"], "args": copy.deepcopy(args), "call_key": ctx.call_key})
        if op["operation_id"] == "notes.inspect":
            tag = args.get("tag")
            rows = [n for n in self.notes if tag is None or n["tag"] == tag]
            return {"notes": copy.deepcopy(rows)}
        if self.fail_write_unknown and op["exec"]["risk_class"] != "read":
            raise OutcomeUnknown("simulated lost acknowledgement after write dispatch")
        return self.fixture.invoke(op, args, ctx)


def _notes_card_with_inspect() -> dict:
    card = project_card("demo-notes")
    card["operations"].append({
        "operation_id": "notes.inspect",
        "version": "1",
        "doc": {
            "title": "Inspect notes",
            "purpose": "Inspect notes by optional tag.",
            "tags": ["notes"],
            "use_cases": ["Inspect notes"],
        },
        "exec": {
            "implements": "notes.inspect/1",
            "input_schema": NOTES_INSPECT_INTERFACE["input_schema"],
            "output_schema": NOTES_INSPECT_INTERFACE["output_schema"],
            "risk_class": "read",
            "idempotency": "read_only",
            "direct_call": False,
            "adapter": {"kind": "fixture", "config": {"dataset": "demo-notes"}},
        },
    })
    return card


@pytest.fixture
def env(tmp_path):
    """Isolated catalog with interfaces, projects, mutable provider adapter, and Git library repo."""
    cat = Catalog(tmp_path / "catalog.db")
    for f in sorted((fixtures_dir() / "interfaces").glob("*.json")):
        cat.register_interface(json.loads(f.read_text()))
    cat.register_interface(NOTES_INSPECT_INTERFACE)
    cat.register_project(project_card("demo-work"))
    cat.register_project(_notes_card_with_inspect())

    fixture = FixtureAdapter.from_dir(fixtures_dir() / "datasets")
    adapter = MutableProviderAdapter(fixture)
    policy = FilePolicy(copy.deepcopy(POLICY))
    gw = Gateway(cat, policy, MemorySecrets({}), {"fixture": adapter})
    repo = LibraryRepo(tmp_path / "library")
    return {"catalog": cat, "gateway": gw, "adapter": adapter, "fixture": fixture, "policy": policy, "repo": repo}


def _import_a_and_b(env) -> tuple[dict, dict, str, str]:
    rec_a, files_a = _files_program_a()
    commit_a = env["repo"].commit_package(PKG_A, rec_a, files_a)
    res_a = import_package(env["catalog"], str(env["repo"].root), commit_a, PKG_A, OWNER)

    rec_b, files_b = _files_program_b()
    commit_b = env["repo"].commit_package(PKG_B, rec_b, files_b)
    res_b = import_package(env["catalog"], str(env["repo"].root), commit_b, PKG_B, OWNER)
    return res_a, res_b, commit_a, commit_b


# ================================================================ LIB-02-2
def test_lib02_2_imported_program_executes_with_varied_params_and_current_provider_data(env):
    """Same admitted imported program executes with two varied parameter sets and reflects live provider data."""
    res_a, _, _, _ = _import_a_and_b(env)
    gw = env["gateway"]
    fixture = env["fixture"]

    run1 = gw.execute(
        ALICE,
        {
            "program_id": "items.titles",
            "arguments": {"project_id": "demo-work", "state": "open", "limit": 2, "page_size": 1},
        },
    )
    assert run1["state"] == "succeeded"
    assert run1["result"]["titles"] == ["Synthetic task 1", "Synthetic task 2"]
    assert run1["result"]["complete"] is False
    assert run1["request"]["contract_digest"] == res_a["contract_digest"]

    # Mutate current provider data before running the second parameter set and re-reading demo-work.
    fixture._data["demo-work"].append({"id": "t-live", "title": "Live provider task", "state": "open"})
    fixture._data["demo-notes"].append({"id": "n-live", "title": "Live closed note", "state": "closed"})

    run2 = gw.execute(
        ALICE,
        {
            "mode": "reuse",
            "program_id": "items.titles",
            "expected_contract_digest": res_a["contract_digest"],
            "arguments": {"project_id": "demo-notes", "state": "closed", "limit": 5},
        },
    )
    assert run2["state"] == "succeeded"
    assert run2["result"]["project_id"] == "demo-notes"
    assert run2["result"]["titles"] == ["Synthetic note 2", "Synthetic note 4", "Synthetic note 6", "Live closed note"]
    assert run2["request"] == run1["request"]
    assert run2["arguments_digest"] != run1["arguments_digest"]
    assert run2["invocation_id"] != run1["invocation_id"]

    run3 = gw.execute(
        ALICE,
        {
            "mode": "reuse",
            "program_id": "items.titles",
            "expected_contract_digest": res_a["contract_digest"],
            "arguments": {"project_id": "demo-work", "state": "open", "limit": 10},
        },
    )
    assert run3["state"] == "succeeded"
    assert "Live provider task" in run3["result"]["titles"]


def test_lib02_2_no_arbitrary_or_generated_code_bypass(env):
    """Unadmitted programs, raw/inline code, extra argument fields, and non-direct operations fail closed."""
    res_a, _, _, _ = _import_a_and_b(env)
    gw = env["gateway"]
    adapter = env["adapter"]
    before_calls = len(adapter.calls)

    # 1. Raw code without an admitted program_id
    with pytest.raises(CustodiumError) as ei:
        gw.execute(ALICE, {"source": "function step(){ return {done: {ok: true}}; }", "arguments": {}})
    assert ei.value.code == ARGUMENTS_REQUIRED

    # 2. Unadmitted program_id with inline generated code
    with pytest.raises(CustodiumError) as ei:
        gw.execute(
            ALICE,
            {
                "program_id": "generated.adhoc",
                "source": "function step(){ return {done: {ok: true}}; }",
                "arguments": {"project_id": "demo-work"},
            },
        )
    assert ei.value.code == NOT_FOUND

    # 3. Attempting to smuggle raw code inside arguments of an admitted program (closed input schema)
    with pytest.raises(CustodiumError) as ei:
        gw.execute(
            ALICE,
            {
                "program_id": "items.titles",
                "arguments": {
                    "project_id": "demo-work",
                    "state": "open",
                    "limit": 1,
                    "source": "function step(){ return {done: {}}; }",
                },
            },
        )
    assert ei.value.code == INVALID_ARGUMENTS

    # 4. Attempting to bypass programs by calling a non-direct-call operation directly
    op = env["catalog"].operation("demo-notes", "notes.inspect")
    with pytest.raises(CustodiumError) as ei:
        gw.execute(
            ALICE,
            {
                "capability_request": {
                    "schema_version": "1",
                    "request_id": "req-bypass-1",
                    "trace_id": "trace-bypass-1",
                    "operation_id": "notes.inspect",
                    "operation_version": op["version"],
                    "contract_digest": op["contract_digest"],
                    "context": {"project_id": "demo-notes", "environment": "test", "purpose": "bypass-probe"},
                    "mandate_ref": None,
                    "input": {},
                }
            },
        )
    assert ei.value.code == PROGRAM_REQUIRED

    # 5. Stale contract digest in reuse mode
    with pytest.raises(CustodiumError) as ei:
        gw.execute(
            ALICE,
            {
                "mode": "reuse",
                "program_id": "items.titles",
                "expected_contract_digest": "sha256:" + "0" * 64,
                "arguments": {"project_id": "demo-work", "state": "open", "limit": 1},
            },
        )
    assert ei.value.code == STALE_CONTRACT
    assert ei.value.details["current_contract_digest"] == res_a["contract_digest"]
    assert len(adapter.calls) == before_calls


def test_lib02_2_served_mcp_gateway_executes_imported_program_and_refuses_unadmitted(env, tmp_path):
    """End-to-end verification over the served MCP HTTP Gateway transport."""
    res_a, _, _, _ = _import_a_and_b(env)
    token = "tok-lifecycle-test"
    token_file = tmp_path / "tokens.json"
    token_file.write_text(json.dumps({
        "tokens": {
            hashlib.sha256(token.encode()).hexdigest(): {
                "actor_id": ALICE.actor_id, "namespace": ALICE.namespace, "expires_at": None,
            }
        }
    }))
    app = create_app(env["gateway"], TokenFileAuth(token_file))

    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()

    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    try:
        base = f"http://127.0.0.1:{port}"
        for _ in range(50):
            try:
                if httpx.get(f"{base}/health", timeout=0.5).status_code == 200:
                    break
            except Exception:
                time.sleep(0.05)

        async def _drive_mcp():
            headers = {"Authorization": f"Bearer {token}"}
            async with streamablehttp_client(f"{base}/mcp", headers=headers) as (read, write, _):
                async with ClientSession(read, write) as session:
                    await session.initialize()
                    r1 = await session.call_tool(
                        "custodium.execute",
                        {
                            "mode": "run",
                            "program_id": "items.titles",
                            "arguments": {"project_id": "demo-work", "state": "open", "limit": 2},
                        },
                    )
                    p1 = json.loads(r1.content[0].text)
                    assert not r1.isError and p1["state"] == "succeeded"
                    assert p1["result"]["titles"] == ["Synthetic task 1", "Synthetic task 2"]

                    r2 = await session.call_tool(
                        "custodium.execute",
                        {
                            "mode": "reuse",
                            "program_id": "items.titles",
                            "expected_contract_digest": res_a["contract_digest"],
                            "arguments": {"project_id": "demo-notes", "state": "closed", "limit": 1},
                        },
                    )
                    p2 = json.loads(r2.content[0].text)
                    assert not r2.isError and p2["state"] == "succeeded"
                    assert p2["result"]["titles"] == ["Synthetic note 2"]

                    bad = await session.call_tool(
                        "custodium.execute",
                        {"mode": "run", "program_id": "unadmitted.generated", "arguments": {}},
                    )
                    assert bad.isError
                    raw_err = bad.content[0].text
                    err = json.loads(raw_err[raw_err.index("{"):])
                    assert err["error"]["code"] == NOT_FOUND

        asyncio.run(_drive_mcp())
    finally:
        server.should_exit = True
        thread.join(timeout=5)


# ================================================================ LIB-02-3
def test_lib02_3_monotonic_lifecycle_archives_program_a_while_program_b_remains_usable(env):
    """A monotonic lifecycle event archives program A while unrelated program B remains searchable and executable."""
    res_a, res_b, _, _ = _import_a_and_b(env)
    cat, gw, adapter = env["catalog"], env["gateway"], env["adapter"]

    # Both A and B work before lifecycle event.
    assert gw.execute(ALICE, {"program_id": "items.titles",
                              "arguments": {"project_id": "demo-work", "state": "open", "limit": 1}})["state"] == "succeeded"
    b_before = gw.execute(ALICE, {"program_id": "notes.summary", "arguments": {"project_id": "demo-notes"}})
    assert b_before["state"] == "succeeded" and b_before["result"]["count"] == 2

    ev_before = len(cat.events_since(0))
    snap_before = cat.snapshot_digest()

    archived = cat.apply_program_lifecycle_event(
        "items.titles",
        "1",
        action="archive",
        event_seq=1,
        contract_digest=res_a["contract_digest"],
        authority=LIFECYCLE_OWNER,
        reason="dependency_audit_hold",
        dependency_ref="items.list/1",
    )
    assert archived["changed"] is True
    assert archived["duplicate"] is False
    assert archived["state"] == "archived"
    assert archived["event_seq"] == 1
    assert archived["authority_subject"] == LIFECYCLE_OWNER.subject
    assert archived["authority_scope"] == LIFECYCLE_MANAGE_SCOPE
    assert cat.snapshot_digest() != snap_before

    new_events = cat.events_since(0)[ev_before:]
    assert [e["kind"] for e in new_events] == ["program_archived"]
    assert new_events[0]["event_seq"] == 1
    assert new_events[0]["dependency_ref"] == "items.list/1"
    assert new_events[0]["authority_subject"] == LIFECYCLE_OWNER.subject
    assert new_events[0]["authority_scope"] == LIFECYCLE_MANAGE_SCOPE

    # Program A is no longer discoverable, describable, or executable.
    assert cat.program("items.titles", "1") is None
    lc_a = cat.program_lifecycle("items.titles", "1")
    assert lc_a["state"] == "archived"
    assert lc_a["authority_subject"] == LIFECYCLE_OWNER.subject
    assert lc_a["authority_scope"] == LIFECYCLE_MANAGE_SCOPE
    search_a = gw.search(ALICE, "items.titles", kinds=["program"])
    assert "items.titles" not in [it["id"] for it in search_a["items"]]
    with pytest.raises(CustodiumError) as ei:
        gw.describe(ALICE, "items.titles")
    assert ei.value.code == NOT_FOUND
    calls_before = len(adapter.calls)
    with pytest.raises(CustodiumError) as ei:
        gw.execute(ALICE, {"program_id": "items.titles",
                           "arguments": {"project_id": "demo-work", "state": "open", "limit": 1}})
    assert ei.value.code == NOT_FOUND
    assert len(adapter.calls) == calls_before

    # Unrelated program B remains fully usable.
    assert cat.program("notes.summary", "1")["contract_digest"] == res_b["contract_digest"]
    search_b = gw.search(ALICE, "notes.summary", kinds=["program"])
    assert len(search_b["items"]) == 1 and search_b["items"][0]["id"] == "notes.summary"
    b_after = gw.execute(ALICE, {"program_id": "notes.summary", "arguments": {"project_id": "demo-notes", "tag": "ops"}})
    assert b_after["state"] == "succeeded"
    assert b_after["result"] == {"project_id": "demo-notes", "count": 1, "titles": ["Alpha note"]}


def test_lib02_3_duplicate_lifecycle_event_converges_idempotently(env):
    """Re-delivering the exact same lifecycle event converges idempotently without advancing outbox or state."""
    res_a, _, _, _ = _import_a_and_b(env)
    cat = env["catalog"]

    first = cat.apply_program_lifecycle_event(
        "items.titles",
        "1",
        action="invalidate",
        event_seq=1,
        contract_digest=res_a["contract_digest"],
        authority=LIFECYCLE_OWNER,
        reason="upstream_contract_changed",
        dependency_ref="items.list/1",
    )
    assert first["changed"] is True and first["duplicate"] is False

    rev_before = cat.catalog_revision()
    ev_count = len(cat.events_since(0))
    snap_before = cat.snapshot_digest()

    dup = cat.apply_program_lifecycle_event(
        "items.titles",
        "1",
        action="invalidate",
        event_seq=1,
        contract_digest=res_a["contract_digest"],
        authority=LIFECYCLE_OWNER,
        reason="upstream_contract_changed",
        dependency_ref="items.list/1",
    )
    assert dup["changed"] is False
    assert dup["duplicate"] is True
    assert dup["state"] == "invalidated"
    assert dup["event_seq"] == 1
    assert dup["event_digest"] == first["event_digest"]
    assert dup["authority_subject"] == LIFECYCLE_OWNER.subject
    assert dup["authority_scope"] == LIFECYCLE_MANAGE_SCOPE
    assert cat.catalog_revision() == rev_before
    assert len(cat.events_since(0)) == ev_count
    assert cat.snapshot_digest() == snap_before


def test_lib02_3_stale_or_conflicting_lifecycle_event_cannot_resurrect_a(env):
    """Lower/equal sequence events, mismatched digests, and replayed imports cannot resurrect archived A."""
    res_a, _, commit_a, _ = _import_a_and_b(env)
    cat, gw = env["catalog"], env["gateway"]

    cat.apply_program_lifecycle_event(
        "items.titles", "1", action="invalidate", event_seq=1,
        contract_digest=res_a["contract_digest"], authority=LIFECYCLE_OWNER, reason="dep_revoked",
    )
    cat.apply_program_lifecycle_event(
        "items.titles", "1", action="archive", event_seq=2,
        contract_digest=res_a["contract_digest"], authority=LIFECYCLE_OWNER, reason="archived_after_invalidation",
    )
    rev_before = cat.catalog_revision()

    # 1. Stale lower sequence restore attempt (seq 1 < 2)
    with pytest.raises(CustodiumError) as ei:
        cat.apply_program_lifecycle_event(
            "items.titles", "1", action="restore", event_seq=1,
            contract_digest=res_a["contract_digest"], authority=LIFECYCLE_OWNER, reason="stale_restore",
        )
    assert ei.value.code == STALE_CONTRACT

    # 2. Conflicting equal sequence restore attempt (seq 2 == 2, different action)
    with pytest.raises(CustodiumError) as ei:
        cat.apply_program_lifecycle_event(
            "items.titles", "1", action="restore", event_seq=2,
            contract_digest=res_a["contract_digest"], authority=LIFECYCLE_OWNER, reason="conflicting_restore",
        )
    assert ei.value.code == STALE_CONTRACT

    # 3. Higher sequence restore attempt with mismatched contract_digest
    with pytest.raises(CustodiumError) as ei:
        cat.apply_program_lifecycle_event(
            "items.titles", "1", action="restore", event_seq=3,
            contract_digest="sha256:" + "f" * 64, authority=LIFECYCLE_OWNER, reason="wrong_digest",
        )
    assert ei.value.code == STALE_CONTRACT

    # 4. Replaying import_package for the same commit does NOT resurrect archived A
    reimp = import_package(cat, str(env["repo"].root), commit_a, PKG_A, OWNER)
    assert reimp["changed"] is False

    # A stays archived at seq=2 and unusable in Gateway
    assert cat.catalog_revision() == rev_before
    lc = cat.program_lifecycle("items.titles", "1")
    assert lc["state"] == "archived" and lc["event_seq"] == 2
    assert cat.program("items.titles", "1") is None
    with pytest.raises(CustodiumError) as ei:
        gw.execute(ALICE, {"program_id": "items.titles",
                           "arguments": {"project_id": "demo-work", "state": "open", "limit": 1}})
    assert ei.value.code == NOT_FOUND


# ================================================================ LIB-02-4
@pytest.mark.parametrize("action", ["archive", "invalidate", "restore"])
def test_lib02_4_lifecycle_authority_fails_closed_on_all_actions(env, action):
    """Missing, unverified, revoked, expired, or unscoped authority fails closed with AUTHZ_DENIED on every action."""
    res_a, _, _, _ = _import_a_and_b(env)
    cat = env["catalog"]
    rev_before = cat.catalog_revision()
    ev_before = len(cat.events_since(0))

    # 1. Omitted authority (no default allow)
    with pytest.raises(CustodiumError) as ei:
        cat.apply_program_lifecycle_event(
            "items.titles", "1", action=action, event_seq=1,
            contract_digest=res_a["contract_digest"], reason="omitted_authority",
        )
    assert ei.value.code == AUTHZ_DENIED

    bad_authorities = [
        None,
        LifecycleAuthority(subject="owner/unverified", scopes=(LIFECYCLE_MANAGE_SCOPE,), verified=False),
        LifecycleAuthority(subject="owner/no-scope", scopes=(), verified=True),
        LifecycleAuthority(subject="owner/wrong-scope", scopes=("custodium.lifecycle:read",), verified=True),
        LifecycleAuthority(subject="owner/revoked", scopes=(LIFECYCLE_MANAGE_SCOPE,), verified=True, revoked=True),
        LifecycleAuthority(
            subject="owner/expired",
            scopes=(LIFECYCLE_MANAGE_SCOPE,),
            verified=True,
            expires_at="2000-01-01T00:00:00Z",
        ),
        LifecycleAuthority(subject="   ", scopes=(LIFECYCLE_MANAGE_SCOPE,), verified=True),
    ]
    for bad_auth in bad_authorities:
        with pytest.raises(CustodiumError) as ei:
            cat.apply_program_lifecycle_event(
                "items.titles", "1", action=action, event_seq=1,
                contract_digest=res_a["contract_digest"], authority=bad_auth, reason="bad_authority",
            )
        assert ei.value.code == AUTHZ_DENIED

    assert cat.catalog_revision() == rev_before
    assert len(cat.events_since(0)) == ev_before
    lc = cat.program_lifecycle("items.titles", "1")
    assert lc["state"] == "approved" and lc["event_seq"] == 0
    assert lc["authority_subject"] is None and lc["authority_scope"] is None


def test_lib02_4_authorized_newer_restoration_requires_auth_higher_seq_and_compatible_deps(env):
    """Authorized newer restoration restores A only when verified authority, higher seq, and compatible deps hold."""
    res_a, _, _, _ = _import_a_and_b(env)
    cat, gw = env["catalog"], env["gateway"]

    # Tombstone both projects providing items.list/1 and invalidate A at seq=1.
    cat.tombstone_project("demo-work")
    # Remove items.list/1 from demo-notes while keeping notes.inspect/1 active so B stays usable.
    notes_only_inspect = _notes_card_with_inspect()
    notes_only_inspect["operations"] = [op for op in notes_only_inspect["operations"] if op["operation_id"] == "notes.inspect"]
    cat.register_project(notes_only_inspect)

    cat.apply_program_lifecycle_event(
        "items.titles", "1", action="invalidate", event_seq=1,
        contract_digest=res_a["contract_digest"], authority=LIFECYCLE_OWNER,
        reason="no_compatible_items_list", dependency_ref="items.list/1",
    )

    # Program B remains usable even while A's dependency is gone.
    assert gw.execute(ALICE, {"program_id": "notes.summary", "arguments": {"project_id": "demo-notes"}})["state"] == "succeeded"

    # 1. Unauthorized restoration (missing scope / unverified) is refused.
    unscoped = LifecycleAuthority(subject="owner/read-only", scopes=("custodium.lifecycle:read",), verified=True)
    with pytest.raises(CustodiumError) as ei:
        cat.apply_program_lifecycle_event(
            "items.titles", "1", action="restore", event_seq=2,
            contract_digest=res_a["contract_digest"], authority=unscoped, reason="unauth_restore",
        )
    assert ei.value.code == AUTHZ_DENIED
    assert cat.program_lifecycle("items.titles", "1")["event_seq"] == 1

    # 2. Authorized restoration while required dependency has no compatible active operation is refused.
    with pytest.raises(CustodiumError) as ei:
        cat.apply_program_lifecycle_event(
            "items.titles", "1", action="restore", event_seq=2,
            contract_digest=res_a["contract_digest"], authority=LIFECYCLE_OWNER, reason="premature_restore",
        )
    assert ei.value.code == INCOMPATIBLE_OPERATION
    assert cat.program_lifecycle("items.titles", "1")["state"] == "invalidated"
    assert cat.program_lifecycle("items.titles", "1")["event_seq"] == 1

    # 3. Restore compatible dependency project (demo-work), then apply authorized newer restoration at seq=2.
    cat.register_project(project_card("demo-work"))
    ev_before = len(cat.events_since(0))
    restored = cat.apply_program_lifecycle_event(
        "items.titles", "1", action="restore", event_seq=2,
        contract_digest=res_a["contract_digest"], authority=LIFECYCLE_OWNER, reason="dependency_restored",
    )
    assert restored["changed"] is True
    assert restored["state"] == "approved"
    assert restored["event_seq"] == 2
    assert restored["authority_subject"] == LIFECYCLE_OWNER.subject
    assert restored["authority_scope"] == LIFECYCLE_MANAGE_SCOPE
    new_events = cat.events_since(0)[ev_before:]
    assert [e["kind"] for e in new_events] == ["program_restored"]
    assert new_events[0]["authority_subject"] == LIFECYCLE_OWNER.subject
    assert new_events[0]["authority_scope"] == LIFECYCLE_MANAGE_SCOPE
    lc_restored = cat.program_lifecycle("items.titles", "1")
    assert lc_restored["authority_subject"] == LIFECYCLE_OWNER.subject
    assert lc_restored["authority_scope"] == LIFECYCLE_MANAGE_SCOPE

    # 4. A is eligible and executable again for authorized callers, while rights remain enforced.
    out = gw.execute(
        ALICE,
        {"program_id": "items.titles", "arguments": {"project_id": "demo-work", "state": "open", "limit": 2}},
    )
    assert out["state"] == "succeeded"
    assert out["result"]["titles"] == ["Synthetic task 1", "Synthetic task 2"]

    # Bob has access to demo-work (read) and items.titles, so he can run it on demo-work,
    # but NOT on demo-notes (hidden from Bob).
    bob_ok = gw.execute(
        BOB,
        {"program_id": "items.titles", "arguments": {"project_id": "demo-work", "state": "open", "limit": 1}},
    )
    assert bob_ok["state"] == "succeeded"
    with pytest.raises(CustodiumError) as ei:
        gw.execute(
            BOB,
            {"program_id": "items.titles", "arguments": {"project_id": "demo-notes", "state": "open", "limit": 1}},
        )
    assert ei.value.code == NOT_FOUND


def test_lib02_4_archived_invocation_retains_recovery_provenance_and_never_repeats_uncertain_effect(env):
    """Archived invocations keep full recovery provenance and never repeat an uncertain business effect."""
    res_a, _, _, _ = _import_a_and_b(env)
    cat, gw, adapter = env["catalog"], env["gateway"], env["adapter"]

    # Part 1: Terminal succeeded invocation of imported program A retains full provenance after A is archived.
    ok_inv = gw.execute(
        ALICE,
        {
            "program_id": "items.titles",
            "idempotency_key": "lib02-4-read-once",
            "arguments": {"project_id": "demo-work", "state": "open", "limit": 1},
        },
    )
    assert ok_inv["state"] == "succeeded"
    calls_after_ok = len(adapter.calls)

    cat.apply_program_lifecycle_event(
        "items.titles", "1", action="archive", event_seq=1,
        contract_digest=res_a["contract_digest"], authority=LIFECYCLE_OWNER, reason="archived_post_run",
    )

    status_ok = gw.execute(ALICE, {"mode": "status", "invocation_id": ok_inv["invocation_id"]})
    assert status_ok["invocation_id"] == ok_inv["invocation_id"]
    assert status_ok["state"] == "succeeded"
    assert status_ok["request"]["program_id"] == "items.titles"
    assert status_ok["request"]["revision"] == "1"
    assert status_ok["request"]["contract_digest"] == res_a["contract_digest"]
    assert status_ok["result"] == ok_inv["result"]
    assert len(adapter.calls) == calls_after_ok

    # Part 2: Uncertain business effect on a write program with idempotency="unsupported".
    # Register a write operation with unsupported idempotency and a program that invokes it.
    write_iface = {
        "interface_id": "items.commit/1",
        "title": "Commit item",
        "purpose": "Non-idempotent write operation for uncertain-effect testing.",
        "input_schema": {
            "type": "object",
            "properties": {"title": {"type": "string", "minLength": 1}},
            "required": ["title"],
            "additionalProperties": False,
        },
        "output_schema": {
            "type": "object",
            "properties": {"id": {"type": "string"}, "title": {"type": "string"}},
            "required": ["id", "title"],
            "additionalProperties": False,
        },
        "risk_class": "write_reversible",
        "idempotency": "unsupported",
    }
    cat.register_interface(write_iface)
    work_card = project_card("demo-work")
    work_card["operations"].append({
        "operation_id": "tasks.commit",
        "version": "1",
        "doc": {"title": "Commit task", "purpose": "Write task without idempotency."},
        "exec": {
            "implements": "items.commit/1",
            "input_schema": write_iface["input_schema"],
            "output_schema": write_iface["output_schema"],
            "risk_class": "write_reversible",
            "idempotency": "unsupported",
            "direct_call": False,
            "adapter": {"kind": "fixture", "config": {"dataset": "demo-work"}},
        },
    })
    cat.register_project(work_card)

    write_manifest = {
        "program_id": "items.commit",
        "revision": "1",
        "title": "Commit item",
        "purpose": "Execute one non-idempotent write.",
        "requires": ["items.commit/1"],
        "max_risk_class": "write_reversible",
        "input_schema": {
            "type": "object",
            "properties": {"project_id": {"type": "string"}, "title": {"type": "string"}},
            "required": ["project_id", "title"],
            "additionalProperties": False,
        },
        "output_schema": {"type": "object"},
        "limits": {"max_calls": 2, "wall_time_ms": 2000, "memory_mib": 64, "max_output_bytes": 65536},
    }
    write_source = (
        'function step(input, state) {\n'
        '  if (state.round === 0) return { calls: [{ project_id: input.project_id, interface: "items.commit/1", '
        'args: { title: input.title } }] };\n'
        '  return { result: state.results[0] };\n'
        '}\n'
    )
    w_reg = cat.register_program(write_manifest, write_source)

    # First execution dispatches the write once and loses acknowledgement -> outcome_unknown.
    adapter.fail_write_unknown = True
    calls_before_write = len(adapter.calls)
    with pytest.raises(CustodiumError) as ei:
        gw.execute(
            ALICE,
            {
                "program_id": "items.commit",
                "idempotency_key": "lib02-4-write-uncertain",
                "arguments": {"project_id": "demo-work", "title": "Uncertain effect"},
            },
        )
    assert ei.value.code == OUTCOME_UNKNOWN
    uncertain_id = ei.value.details["invocation_id"]
    assert len(adapter.calls) == calls_before_write + 1

    # Archive the write program while the invocation is outcome_unknown.
    cat.apply_program_lifecycle_event(
        "items.commit", "1", action="archive", event_seq=1,
        contract_digest=w_reg["contract_digest"], authority=LIFECYCLE_OWNER, reason="archived_with_uncertain_invocation",
    )

    # Status still exposes full recovery provenance.
    st_archived = gw.execute(ALICE, {"mode": "status", "invocation_id": uncertain_id})
    assert st_archived["invocation_id"] == uncertain_id
    assert st_archived["state"] == "outcome_unknown"
    assert st_archived["request"]["program_id"] == "items.commit"
    assert st_archived["request"]["revision"] == "1"
    assert st_archived["request"]["contract_digest"] == w_reg["contract_digest"]
    assert len(st_archived["effects"]["possible"]) == 1

    # Resuming while archived fails closed and does NOT repeat the business effect.
    with pytest.raises(CustodiumError) as ei:
        gw.execute(ALICE, {"mode": "resume", "invocation_id": uncertain_id})
    assert ei.value.code == OUTCOME_UNKNOWN
    assert ei.value.details["attempt_error"]["code"] == STALE_CONTRACT
    assert len(adapter.calls) == calls_before_write + 1

    # Even after authorized restoration of items.commit, resuming cannot repeat the uncertain write.
    adapter.fail_write_unknown = False
    cat.apply_program_lifecycle_event(
        "items.commit", "1", action="restore", event_seq=2,
        contract_digest=w_reg["contract_digest"], authority=LIFECYCLE_OWNER, reason="restored_after_audit",
    )
    with pytest.raises(CustodiumError) as ei:
        gw.execute(ALICE, {"mode": "resume", "invocation_id": uncertain_id})
    assert ei.value.code == OUTCOME_UNKNOWN
    assert len(adapter.calls) == calls_before_write + 1

    # Cancelling settles the invocation to terminal status while preserving full provenance and possible effect record.
    cancelled = gw.execute(ALICE, {"mode": "cancel", "invocation_id": uncertain_id})
    assert cancelled["invocation_id"] == uncertain_id
    assert cancelled["state"] == "cancelled"
    assert cancelled["request"]["revision"] == "1"
    assert cancelled["request"]["contract_digest"] == w_reg["contract_digest"]
    assert len(cancelled["effects"]["possible"]) == 1
    assert len(adapter.calls) == calls_before_write + 1


def test_lib02_4_served_mcp_gateway_lifecycle_archive_refuse_restore_execute_receipt(env, tmp_path):
    """Real served MCP/HTTP lifecycle flow: execute -> verified owner archive -> refuse -> verified owner restore -> execute."""
    from pathlib import Path

    res_a, _, _, _ = _import_a_and_b(env)
    cat = env["catalog"]
    token = "demo"
    token_file = tmp_path / "tokens.json"
    token_file.write_text(json.dumps({
        "tokens": {
            hashlib.sha256(token.encode()).hexdigest(): {
                "actor_id": ALICE.actor_id, "namespace": ALICE.namespace, "expires_at": None,
            }
        }
    }))
    app = create_app(env["gateway"], TokenFileAuth(token_file))

    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()

    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    try:
        base = f"http://127.0.0.1:{port}"
        for _ in range(50):
            try:
                if httpx.get(f"{base}/health", timeout=0.5).status_code == 200:
                    break
            except Exception:
                time.sleep(0.05)

        async def _drive_served_lifecycle() -> dict[str, Any]:
            headers = {"Authorization": f"Bearer {token}"}
            async with streamablehttp_client(f"{base}/mcp", headers=headers) as (read, write, _):
                async with ClientSession(read, write) as session:
                    await session.initialize()

                    # 1. Initial execution of imported program over real MCP/HTTP.
                    r_init = await session.call_tool(
                        "custodium.execute",
                        {
                            "mode": "run",
                            "program_id": "items.titles",
                            "arguments": {"project_id": "demo-work", "state": "open", "limit": 2},
                        },
                    )
                    p_init = json.loads(r_init.content[0].text)
                    assert not r_init.isError and p_init["state"] == "succeeded"
                    assert len(p_init["result"]["titles"]) == 2

                    # 2. Unauthorized archive probes fail closed with AUTHZ_DENIED.
                    probe_codes: dict[str, str] = {}
                    probes = {
                        "missing_authority": None,
                        "unverified_authority": LifecycleAuthority(
                            subject="owner/unverified", scopes=(LIFECYCLE_MANAGE_SCOPE,), verified=False,
                        ),
                        "missing_scope": LifecycleAuthority(
                            subject="owner/unscoped", scopes=("custodium.lifecycle:read",), verified=True,
                        ),
                        "revoked_authority": LifecycleAuthority(
                            subject="owner/revoked", scopes=(LIFECYCLE_MANAGE_SCOPE,), verified=True, revoked=True,
                        ),
                    }
                    for label, bad_auth in probes.items():
                        with pytest.raises(CustodiumError) as ei:
                            cat.apply_program_lifecycle_event(
                                "items.titles", "1", action="archive", event_seq=1,
                                contract_digest=res_a["contract_digest"], authority=bad_auth,
                                reason=f"probe_{label}",
                            )
                        assert ei.value.code == AUTHZ_DENIED
                        probe_codes[label] = ei.value.code

                    # 3. Verified owner archives program A.
                    ev_before_archive = len(cat.events_since(0))
                    archived = cat.apply_program_lifecycle_event(
                        "items.titles", "1", action="archive", event_seq=1,
                        contract_digest=res_a["contract_digest"], authority=LIFECYCLE_OWNER,
                        reason="served_lifecycle_archive", dependency_ref="items.list/1",
                    )
                    archive_events = cat.events_since(0)[ev_before_archive:]
                    assert archived["state"] == "archived" and archived["changed"] is True
                    assert archive_events[-1]["kind"] == "program_archived"
                    assert archive_events[-1]["authority_subject"] == LIFECYCLE_OWNER.subject
                    assert archive_events[-1]["authority_scope"] == LIFECYCLE_MANAGE_SCOPE

                    # 4. Execution while archived is refused over real MCP/HTTP.
                    r_refused = await session.call_tool(
                        "custodium.execute",
                        {
                            "mode": "run",
                            "program_id": "items.titles",
                            "arguments": {"project_id": "demo-work", "state": "open", "limit": 1},
                        },
                    )
                    assert r_refused.isError
                    raw_err = r_refused.content[0].text
                    err_body = json.loads(raw_err[raw_err.index("{"):])
                    assert err_body["error"]["code"] == NOT_FOUND

                    # 5. Verified owner restores program A with higher seq and compatible dependencies.
                    ev_before_restore = len(cat.events_since(0))
                    restored = cat.apply_program_lifecycle_event(
                        "items.titles", "1", action="restore", event_seq=2,
                        contract_digest=res_a["contract_digest"], authority=LIFECYCLE_OWNER,
                        reason="served_lifecycle_restore", dependency_ref="items.list/1",
                    )
                    restore_events = cat.events_since(0)[ev_before_restore:]
                    assert restored["state"] == "approved" and restored["changed"] is True
                    assert restore_events[-1]["kind"] == "program_restored"
                    assert restore_events[-1]["authority_subject"] == LIFECYCLE_OWNER.subject
                    assert restore_events[-1]["authority_scope"] == LIFECYCLE_MANAGE_SCOPE

                    # 6. Restored program executes again over real MCP/HTTP.
                    r_restored = await session.call_tool(
                        "custodium.execute",
                        {
                            "mode": "reuse",
                            "program_id": "items.titles",
                            "expected_contract_digest": res_a["contract_digest"],
                            "arguments": {"project_id": "demo-notes", "state": "closed", "limit": 1},
                        },
                    )
                    p_restored = json.loads(r_restored.content[0].text)
                    assert not r_restored.isError and p_restored["state"] == "succeeded"
                    assert len(p_restored["result"]["titles"]) == 1

                    lc_row = cat.program_lifecycle("items.titles", "1")
                    assert lc_row["state"] == "approved"
                    assert lc_row["event_seq"] == 2
                    assert lc_row["authority_subject"] == LIFECYCLE_OWNER.subject
                    assert lc_row["authority_scope"] == LIFECYCLE_MANAGE_SCOPE

                    return {
                        "schema": "custodium.lib02-4-served-lifecycle-receipt/1",
                        "work_item": "f9983804-20a3-4c5b-ad5e-a6fce0ee1790",
                        "transport": "mcp_streamable_http",
                        "program_id": "items.titles",
                        "revision": "1",
                        "contract_digest": res_a["contract_digest"],
                        "authority_subject": LIFECYCLE_OWNER.subject,
                        "authority_scope": LIFECYCLE_MANAGE_SCOPE,
                        "steps": {
                            "initial_execute": {
                                "state": p_init["state"],
                                "invocation_id": p_init["invocation_id"],
                                "arguments_digest": p_init["arguments_digest"],
                                "contract_digest": p_init["request"]["contract_digest"],
                                "result_count": len(p_init["result"]["titles"]),
                            },
                            "unauthorized_archive_probes": probe_codes,
                            "verified_owner_archive": {
                                "action": "archive",
                                "state": archived["state"],
                                "event_seq": archived["event_seq"],
                                "event_digest": archived["event_digest"],
                                "authority_subject": archived["authority_subject"],
                                "authority_scope": archived["authority_scope"],
                                "outbox_kind": archive_events[-1]["kind"],
                                "changed": archived["changed"],
                            },
                            "archived_execute_refusal": {
                                "is_error": r_refused.isError,
                                "error_code": err_body["error"]["code"],
                            },
                            "verified_owner_restore": {
                                "action": "restore",
                                "state": restored["state"],
                                "event_seq": restored["event_seq"],
                                "event_digest": restored["event_digest"],
                                "authority_subject": restored["authority_subject"],
                                "authority_scope": restored["authority_scope"],
                                "outbox_kind": restore_events[-1]["kind"],
                                "changed": restored["changed"],
                            },
                            "restored_execute": {
                                "state": p_restored["state"],
                                "invocation_id": p_restored["invocation_id"],
                                "arguments_digest": p_restored["arguments_digest"],
                                "contract_digest": p_restored["request"]["contract_digest"],
                                "result_count": len(p_restored["result"]["titles"]),
                            },
                        },
                        "catalog_lifecycle_row": {
                            "program_id": lc_row["program_id"],
                            "revision": lc_row["revision"],
                            "state": lc_row["state"],
                            "event_seq": lc_row["event_seq"],
                            "contract_digest": lc_row["contract_digest"],
                            "event_digest": lc_row["event_digest"],
                            "authority_subject": lc_row["authority_subject"],
                            "authority_scope": lc_row["authority_scope"],
                        },
                    }

        receipt = asyncio.run(_drive_served_lifecycle())
        out_env = os.environ.get("CUSTODIUM_LIFECYCLE_RECEIPT_OUT")
        out_path = Path(out_env) if out_env else (tmp_path / "lib02-4-served-lifecycle-receipt.json")
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        raw_receipt = out_path.read_text(encoding="utf-8")
        assert token not in raw_receipt
        assert "Synthetic" not in raw_receipt
    finally:
        server.should_exit = True
        thread.join(timeout=5)


# ================================================================ C626: LifecycleAuthority UTC expiry & in-tx verification
def test_c626_lifecycle_authority_expires_at_utc_instants_offsets_and_microseconds():
    """verify_lifecycle_authority normalizes RFC 3339 instants to UTC with microsecond precision and denies at equality."""
    now_dt = datetime(2026, 12, 8, 12, 0, 0, 500000, tzinfo=timezone.utc)

    def _auth(expires_at: Any) -> LifecycleAuthority:
        return LifecycleAuthority(
            subject="owner/expiry-check",
            scopes=(LIFECYCLE_MANAGE_SCOPE,),
            verified=True,
            expires_at=expires_at,
        )

    # Future instants (Z, lowercase z, positive/negative offsets) succeed
    for valid_future in (
        "2026-12-08T12:00:00.500001Z",       # 1 microsecond after now
        "2026-12-08T12:00:00.500001z",       # lowercase z
        "2026-12-08T14:00:00.500001+02:00",  # equivalent +02:00 offset, 1 microsecond in future
        "2026-12-08T07:00:01-05:00",         # -05:00 offset in future
    ):
        subj, scope = verify_lifecycle_authority(_auth(valid_future), now_utc=now_dt)
        assert (subj, scope) == ("owner/expiry-check", LIFECYCLE_MANAGE_SCOPE)

    # Exact equality (expires_utc == now_utc) and past instants across offsets fail closed with AUTHZ_DENIED
    for expired_or_equal in (
        "2026-12-08T12:00:00.500000Z",       # exact equality in Z
        "2026-12-08T14:00:00.500000+02:00",  # exact equality in +02:00
        "2026-12-08T07:00:00.500000-05:00",  # exact equality in -05:00
        "2026-12-08T12:00:00.499999Z",       # 1 microsecond before now
        "2026-12-08T12:00:00Z",              # 500ms before now
        "2026-12-08T13:59:59+02:00",         # 1.5s before now despite larger wall-clock hour string
    ):
        with pytest.raises(CustodiumError) as ei:
            verify_lifecycle_authority(_auth(expired_or_equal), now_utc=now_dt)
        assert ei.value.code == AUTHZ_DENIED, expired_or_equal

    # Non-expiring authority allowed only when issuer profile enables allow_no_expiry=True
    assert verify_lifecycle_authority(_auth(None), now_utc=now_dt, allow_no_expiry=True) == (
        "owner/expiry-check", LIFECYCLE_MANAGE_SCOPE,
    )
    with pytest.raises(CustodiumError) as ei:
        verify_lifecycle_authority(_auth(None), now_utc=now_dt, allow_no_expiry=False)
    assert ei.value.code == AUTHZ_DENIED


def test_c626_lifecycle_authority_rejects_naive_malformed_and_non_finite_expires_at():
    """Naive timestamps, malformed strings, non-strings, and non-finite values fail closed with AUTHZ_DENIED."""
    now_dt = datetime(2026, 12, 8, 12, 0, 0, tzinfo=timezone.utc)
    bad_values: list[Any] = [
        "",
        "   ",
        "2099-01-01T00:00:00",             # naive (missing timezone designator)
        "2099-01-01 00:00:00Z",            # space separator instead of T/t
        "2099-01-01T00:00:00+0200",        # offset missing colon
        "2099-01-01T00:00:00Z\n",          # trailing newline
        "2099-02-30T00:00:00Z",            # invalid calendar date
        "2099-01-01T00:00:00+25:00",       # out-of-range offset
        "not-a-timestamp",
        "infinity",
        "NaN",
        float("inf"),
        float("-inf"),
        float("nan"),
        1796731200,
        True,
        datetime(2099, 1, 1, tzinfo=timezone.utc),
    ]
    for bad in bad_values:
        auth = LifecycleAuthority(
            subject="owner/bad-expiry",
            scopes=(LIFECYCLE_MANAGE_SCOPE,),
            verified=True,
            expires_at=bad,
        )
        with pytest.raises(CustodiumError) as ei:
            verify_lifecycle_authority(auth, now_utc=now_dt)
        assert ei.value.code == AUTHZ_DENIED, repr(bad)


def test_c626_queued_transaction_expiry_refuses_without_mutation_for_all_actions(env, monkeypatch):
    """Authority valid before lock but expired when BEGIN IMMEDIATE acquires lock is denied with zero mutation."""
    res_a, _, _, _ = _import_a_and_b(env)
    cat = env["catalog"]
    digest_a = res_a["contract_digest"]

    def _snapshot() -> tuple[str, dict, int, str]:
        prog_state = cat.db.execute(
            "SELECT state FROM programs WHERE program_id=? AND revision=?",
            ("items.titles", "1"),
        ).fetchone()["state"]
        lc = cat.program_lifecycle("items.titles", "1")
        outbox_count = cat.db.execute("SELECT COUNT(*) AS n FROM outbox").fetchone()["n"]
        return prog_state, lc, outbox_count, cat.catalog_revision()

    def _run_queued_expiry(action: str, event_seq: int) -> None:
        expires_iso = "2026-12-08T14:00:00.500000+02:00"  # == 2026-12-08T12:00:00.500000Z
        t_before = datetime(2026, 12, 8, 12, 0, 0, 499999, tzinfo=timezone.utc)
        t_at_expiry = datetime(2026, 12, 8, 12, 0, 0, 500000, tzinfo=timezone.utc)
        clock_state = {"now": t_before, "calls": 0}
        outer_checked = threading.Event()
        lock_held = threading.Event()
        release_lock = threading.Event()

        def _fake_utc_now() -> datetime:
            clock_state["calls"] += 1
            if clock_state["calls"] == 1:
                outer_checked.set()
            return clock_state["now"]

        monkeypatch.setattr(catalog_mod, "utc_now", _fake_utc_now)

        before = _snapshot()
        auth = LifecycleAuthority(
            subject="owner/queued-expiry",
            scopes=(LIFECYCLE_MANAGE_SCOPE,),
            verified=True,
            expires_at=expires_iso,
        )

        def _holder() -> None:
            with cat._tx():
                lock_held.set()
                release_lock.wait(timeout=5)

        outcome: dict[str, Any] = {}

        def _contender() -> None:
            try:
                cat.apply_program_lifecycle_event(
                    "items.titles",
                    "1",
                    action=action,
                    event_seq=event_seq,
                    contract_digest=digest_a,
                    authority=auth,
                    reason=f"queued_expiry_{action}",
                )
            except BaseException as exc:  # noqa: BLE001
                outcome["exc"] = exc

        t_hold = threading.Thread(target=_holder)
        t_hold.start()
        assert lock_held.wait(timeout=5)

        t_wait = threading.Thread(target=_contender)
        t_wait.start()
        # Wait until outer verify_lifecycle_authority succeeded at t_before and thread is queued for BEGIN IMMEDIATE
        assert outer_checked.wait(timeout=5)
        time.sleep(0.02)
        clock_state["now"] = t_at_expiry
        release_lock.set()

        t_hold.join(timeout=5)
        t_wait.join(timeout=5)

        assert isinstance(outcome.get("exc"), CustodiumError)
        assert outcome["exc"].code == AUTHZ_DENIED
        assert clock_state["calls"] >= 2
        assert _snapshot() == before

    # 1. Denied archive (while approved): zero mutation
    _run_queued_expiry("archive", event_seq=1)

    # 2. Denied invalidate (while approved): zero mutation
    _run_queued_expiry("invalidate", event_seq=1)

    # Archive legitimately so restore is a real state-changing transition, then deny queued restore
    monkeypatch.setattr(catalog_mod, "utc_now", lambda: datetime(2026, 12, 8, 11, 0, 0, tzinfo=timezone.utc))
    archived = cat.apply_program_lifecycle_event(
        "items.titles",
        "1",
        action="archive",
        event_seq=1,
        contract_digest=digest_a,
        authority=LIFECYCLE_OWNER,
        reason="legit_archive_before_restore_expiry_probe",
    )
    assert archived["state"] == "archived"

    # 3. Denied restore (while archived): zero mutation
    _run_queued_expiry("restore", event_seq=2)


def test_c627_strict_rfc3339_offset_range_and_fractional_precision_unit():
    """Out-of-range RFC 3339 offsets and >=7 fractional-second digits fail closed with AUTHZ_DENIED."""
    now_dt = datetime(2026, 12, 8, 12, 0, 0, tzinfo=timezone.utc)

    def _auth(expires_at: str) -> LifecycleAuthority:
        return LifecycleAuthority(
            subject="owner/c627-unit",
            scopes=(LIFECYCLE_MANAGE_SCOPE,),
            verified=True,
            expires_at=expires_at,
        )

    invalid_timestamps = (
        "2026-12-08T14:00:00+00:99",
        "2026-12-08T14:00:00+01:60",
        "2026-12-08T14:00:00-00:60",
        "2026-12-08T14:00:00+24:00",
        "2026-12-08T14:00:00-24:00",
        "2026-12-08T14:00:00.5000009Z",
        "2026-12-08T14:00:00.1234567+00:00",
        "2026-12-08T14:00:00.123456789Z",
        "2026-12-08T14:00:00.Z",
    )
    for bad in invalid_timestamps:
        with pytest.raises(CustodiumError) as ei:
            verify_lifecycle_authority(_auth(bad), now_utc=now_dt)
        assert ei.value.code == AUTHZ_DENIED, bad

    # Valid boundary offsets (00..23:00..59) and 1..6 fractional digits still succeed
    valid_timestamps = (
        "2026-12-08T14:00:00.5Z",
        "2026-12-08T14:00:00.500000Z",
        "2026-12-09T12:00:00+23:59",
        "2026-12-08T00:00:00-23:59",
    )
    for good in valid_timestamps:
        assert verify_lifecycle_authority(_auth(good), now_utc=now_dt) == (
            "owner/c627-unit", LIFECYCLE_MANAGE_SCOPE,
        ), good


def test_c627_strict_rfc3339_rejects_without_mutation_for_all_actions(env, monkeypatch):
    """Strict RFC 3339 offset/precision rejections leave catalog state completely unchanged across archive/invalidate/restore."""
    res_a, _, _, _ = _import_a_and_b(env)
    cat = env["catalog"]
    digest_a = res_a["contract_digest"]
    monkeypatch.setattr(catalog_mod, "utc_now", lambda: datetime(2026, 12, 8, 12, 0, 0, tzinfo=timezone.utc))

    def _snapshot() -> tuple[str, dict, int, str]:
        prog_state = cat.db.execute(
            "SELECT state FROM programs WHERE program_id=? AND revision=?",
            ("items.titles", "1"),
        ).fetchone()["state"]
        lc = cat.program_lifecycle("items.titles", "1")
        outbox_count = cat.db.execute("SELECT COUNT(*) AS n FROM outbox").fetchone()["n"]
        return prog_state, lc, outbox_count, cat.catalog_revision()

    rejected_timestamps = (
        "2026-12-08T14:00:00+00:99",
        "2026-12-08T14:00:00+01:60",
        "2026-12-08T14:00:00-00:60",
        "2026-12-08T14:00:00+24:00",
        "2026-12-08T14:00:00.5000009Z",
    )

    def _assert_denied_no_mutation(action: str, event_seq: int) -> None:
        before = _snapshot()
        for bad_ts in rejected_timestamps:
            auth = LifecycleAuthority(
                subject="owner/c627-probe",
                scopes=(LIFECYCLE_MANAGE_SCOPE,),
                verified=True,
                expires_at=bad_ts,
            )
            with pytest.raises(CustodiumError) as ei:
                cat.apply_program_lifecycle_event(
                    "items.titles",
                    "1",
                    action=action,
                    event_seq=event_seq,
                    contract_digest=digest_a,
                    authority=auth,
                    reason=f"c627_{action}",
                )
            assert ei.value.code == AUTHZ_DENIED, (action, bad_ts)
            assert _snapshot() == before, (action, bad_ts)

    # 1. archive and 2. invalidate while approved
    _assert_denied_no_mutation("archive", event_seq=1)
    _assert_denied_no_mutation("invalidate", event_seq=1)

    # Legitimately archive so restore is a real state-changing transition
    archived = cat.apply_program_lifecycle_event(
        "items.titles",
        "1",
        action="archive",
        event_seq=1,
        contract_digest=digest_a,
        authority=LIFECYCLE_OWNER,
        reason="legit_archive_before_c627_restore_probe",
    )
    assert archived["state"] == "archived"

    # 3. restore while archived
    _assert_denied_no_mutation("restore", event_seq=2)


