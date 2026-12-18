"""End-to-end tests for CUST-ROLES-01 Option D Phase 1 server/gateway/catalog/CLI wiring."""
from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from custodium.catalog import Catalog
from custodium.cli import _build_serve_runtime
from custodium.errors import AUTHZ_DENIED, IDEMPOTENCY_CONFLICT, INVALID_REQUEST, NOT_FOUND, CustodiumError
from custodium.gateway import Gateway
from custodium.ports import Actor, EnvSecrets, FilePolicy
from custodium.role_switch import hash_role_key
from custodium.role_switch_wiring import (
    AttenuatedPolicy,
    extract_role_claim,
    load_multi_role_pep_from_file,
    resolve_gateway_context,
    sanitize_execute_request,
)


class _StubAdapter:
    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []

    def invoke(self, op: dict, args: dict, ctx: Any) -> dict:
        self.calls.append({"op": op["operation_id"], "args": args, "actor": ctx.actor.principal})
        return {"ok": True, "who": ctx.actor.principal}
    def reconcile(self, op: dict, args: dict, ctx: Any) -> tuple[bool, Any]:
        return False, None


def _seed_gateway(tmp_path: Path, *, pep=None, policy_actors: dict[str, Any] | None = None) -> tuple[Catalog, Gateway, _StubAdapter]:
    cat = Catalog(tmp_path / "catalog.db")
    cat.register_project({
        "project_id": "collective-mailbox",
        "namespace": "arcanada",
        "operations": [
            {
                "operation_id": "mail.mailbox.whoami", "version": "1",
                "doc": {"title": "Whoami", "purpose": "Identity check", "description": "Check caller identity"},
                "exec": {
                    "adapter": {"kind": "stub"}, "risk_class": "read", "idempotency": "read_only", "direct_call": True,
                    "input_schema": {"type": "object", "properties": {}, "additionalProperties": False},
                    "output_schema": {"type": "object", "properties": {"ok": {"type": "boolean"}}},
                },
            },
            {
                "operation_id": "mail.mailbox.send_message", "version": "1",
                "doc": {"title": "Send", "purpose": "Send message", "description": "Send collective mail"},
                "exec": {
                    "adapter": {"kind": "stub"}, "risk_class": "write_reversible", "idempotency": "target_key", "direct_call": True,
                    "input_schema": {"type": "object", "properties": {"to_agent": {"type": "string"}, "body": {"type": "string"}}, "required": ["to_agent", "body"], "additionalProperties": False},
                    "output_schema": {"type": "object", "properties": {"ok": {"type": "boolean"}}},
                },
            },
            {
                "operation_id": "canon.write", "version": "1",
                "doc": {"title": "Canon Write", "purpose": "Write canon", "description": "Protected D137 write"},
                "exec": {
                    "adapter": {"kind": "stub"}, "risk_class": "write_irreversible", "idempotency": "target_key", "direct_call": True,
                    "input_schema": {"type": "object", "properties": {"note": {"type": "string"}}, "additionalProperties": False},
                    "output_schema": {"type": "object", "properties": {"ok": {"type": "boolean"}}},
                },
            },
        ],
    })
    cat.register_project({
        "project_id": "secret-ops",
        "namespace": "arcanada",
        "operations": [
            {
                "operation_id": "mail.mailbox.whoami", "version": "1",
                "doc": {"title": "Secret", "purpose": "Restricted", "description": "Restricted project"},
                "exec": {
                    "adapter": {"kind": "stub"}, "risk_class": "read", "idempotency": "read_only", "direct_call": True,
                    "input_schema": {"type": "object", "properties": {}, "additionalProperties": False},
                    "output_schema": {"type": "object", "properties": {"ok": {"type": "boolean"}}},
                },
            },
        ],
    })
    actors = policy_actors or {
        "arcanada/single-agent": {"projects": {"collective-mailbox": ["read", "write_reversible"]}},
        "arcanada/mcp-chatgpt-researchers": {"projects": {}},
        "arcanada/custodium-research": {"projects": {"collective-mailbox": ["read", "write_reversible"], "secret-ops": ["read"]}},
        "arcanada/auth-research": {"projects": {"collective-mailbox": ["read", "write_reversible"]}},
    }
    pol_path = tmp_path / "policy.json"
    pol_path.write_text(json.dumps({"actors": actors, "enforce_capabilities": False}))
    adapter = _StubAdapter()
    gw = Gateway(cat, FilePolicy.load(pol_path), EnvSecrets({}), {"stub": adapter}, role_switch_pep=pep)
    return cat, gw, adapter


def _cap_req(gw: Gateway, actor: Actor, op_id: str, inp: dict[str, Any], *, acting_role=None, role_key=None) -> dict[str, Any]:
    desc = gw.describe(actor, f"collective-mailbox:{op_id}", acting_role=acting_role, role_key=role_key)["object"]
    return {
        "schema_version": "1",
        "request_id": f"req-{op_id}",
        "operation_id": op_id,
        "operation_version": desc["revision"],
        "contract_digest": desc["contract_digest"],
        "context": {"project_id": "collective-mailbox", "environment": "production", "purpose": "test"},
        "input": inp,
        "mandate_ref": None,
        "trace_id": "trace-wiring-test",
    }


def test_end_to_end_multi_role_wiring_audit_redaction_and_isolation(tmp_path: Path) -> None:
    key_cust = "rk_custodium_research_secret_1234567890"
    key_auth = "rk_auth_research_secret_abcdef0123456789"
    cfg_path = tmp_path / "multi_role.json"
    cfg_path.write_text(json.dumps({
        "parents": [{
            "parent_principal": "arcanada/mcp-chatgpt-researchers",
            "child_roles": ["arcanada/custodium-research", "arcanada/auth-research"],
            "parent_ceiling": {"collective-mailbox": ["read", "write_reversible"]},
            "direct_root_grants": {},
            "allow_tier2_claimed": True,
        }],
        "role_keys": [
            {"key_id": "k-cust-1", "parent_principal": "arcanada/mcp-chatgpt-researchers",
             "child_principal": "arcanada/custodium-research", "sha256_digest": hash_role_key(key_cust)},
            {"key_id": "k-auth-1", "parent_principal": "arcanada/mcp-chatgpt-researchers",
             "child_principal": "arcanada/auth-research", "sha256_digest": hash_role_key(key_auth)},
        ],
        "child_grants": {
            "arcanada/custodium-research": {"collective-mailbox": ["read", "write_reversible"], "secret-ops": ["read"]},
            "arcanada/auth-research": {"collective-mailbox": ["read"]},
        },
        "d137_protected_ops": ["canon.write"],
        "excluded_namespaces": ["fable-relic", "adar", "angry-robot"],
    }))
    pep = load_multi_role_pep_from_file(cfg_path)
    cat, gw, adapter = _seed_gateway(tmp_path, pep=pep)

    parent = Actor("mcp-chatgpt-researchers", "arcanada")
    single = Actor("single-agent", "arcanada")

    # 1. Single-role caller passes through untouched with zero acting_role
    s_res = gw.search(single, "whoami")
    assert len(s_res["items"]) >= 1

    # 2. Multi-role parent fails closed if acting_role is omitted on search/describe/execute
    with pytest.raises(CustodiumError) as e_miss:
        gw.search(parent, "whoami")
    assert e_miss.value.code == AUTHZ_DENIED

    # 3. Child sees ONLY parent_ceiling ∩ child_grants (secret-ops is attenuated away even though FilePolicy has it!)
    ch_search = gw.search(parent, "Restricted", acting_role="arcanada/custodium-research", role_key=key_cust)
    assert all(c["project_id"] != "secret-ops" for c in ch_search["items"])
    with pytest.raises(CustodiumError) as e_sec:
        gw.describe(parent, "secret-ops:mail.mailbox.whoami", acting_role="arcanada/custodium-research", role_key=key_cust)
    assert e_sec.value.code == NOT_FOUND

    # 4. Tier 1B valid role_key executes, writes dual-principal audit columns, and NEVER leaks raw role_key into DB
    cr = _cap_req(gw, parent, "mail.mailbox.send_message", {"to_agent": "custodium-brain", "body": "hello"},
                  acting_role="arcanada/custodium-research", role_key=key_cust)
    out = gw.execute(parent, {
        "capability_request": cr,
        "acting_role": "arcanada/custodium-research",
        "role_key": key_cust,
        "idempotency_key": "idem-cust-1",
    })
    assert out["state"] == "succeeded"
    inv_id = out["invocation_id"]
    inv = cat.ledger_get(inv_id)
    assert inv is not None
    assert inv["actor"] == "arcanada/custodium-research"
    assert inv["parent_actor"] == "arcanada/mcp-chatgpt-researchers"
    assert inv["role_proof"] == "role_key:k-cust-1"
    raw_rows = cat.db.execute("SELECT * FROM invocations").fetchall()
    obs_rows = cat.db.execute("SELECT * FROM invocation_observations").fetchall()
    dumped = json.dumps([dict(r) for r in raw_rows] + [dict(r) for r in obs_rows])
    assert key_cust not in dumped

    # 5. Cross-chat sibling isolation: auth-research cannot read status of custodium-research invocation
    with pytest.raises(CustodiumError) as e_sib:
        gw.execute(parent, {
            "mode": "status", "invocation_id": inv_id,
            "acting_role": "arcanada/auth-research", "role_key": key_auth,
        })
    assert e_sib.value.code == NOT_FOUND
    st = gw.execute(parent, {
        "mode": "status", "invocation_id": inv_id,
        "acting_role": "arcanada/custodium-research", "role_key": key_cust,
    })
    assert st["invocation_id"] == inv_id

    # 6. Cross-parent idempotency conflict (direct custodium-research token cannot collide with parent-delegated key)
    direct_child = Actor("custodium-research", "arcanada")
    with pytest.raises(CustodiumError) as e_idem:
        gw.execute(direct_child, {"capability_request": cr, "idempotency_key": "idem-cust-1"})
    assert e_idem.value.code == IDEMPOTENCY_CONFLICT

    # 7. Tier 2 claimed is barred from writes (even if child has write_reversible!)
    with pytest.raises(CustodiumError) as e_t2:
        gw.execute(parent, {"capability_request": cr, "acting_role": "arcanada/custodium-research"})
    assert e_t2.value.code == AUTHZ_DENIED

    # 8. AttenuatedPolicy blocks auth-research (read-only child_grants) from write_reversible even if base FilePolicy allows it
    with pytest.raises(CustodiumError) as e_att:
        gw.execute(parent, {
            "capability_request": cr,
            "acting_role": "arcanada/auth-research",
            "role_key": key_auth,
        })
    assert e_att.value.code == AUTHZ_DENIED


def test_wiring_helpers_edge_cases_and_cli_integration(tmp_path: Path) -> None:
    pol_file = tmp_path / "p.json"
    pol_file.write_text(json.dumps({
        "actors": {
            "arcanada/a": {"projects": {"p1": ["read", "write_reversible"]}, "programs": ["prog1"]},
            "arcanada/other": {"projects": {"p1": ["read"], "p2": ["read"]}, "programs": ["prog1"]},
        }
    }))
    base = FilePolicy.load(pol_file)
    att_read = AttenuatedPolicy(base, "arcanada/a", {"p1": ["read"]})
    other = Actor("other", "arcanada")
    a = Actor("a", "arcanada")
    assert att_read.visible_projects(other) == {"p1", "p2"}
    assert att_read.allows(other, "p1", "read") is True
    assert att_read.allows(a, "missing", "read") is False
    assert att_read.allows(a, "p1", "write_reversible") is False
    assert att_read.allows(a, "p1", "read") is True
    assert att_read.allows_program(a, "prog1") is True

    att_empty = AttenuatedPolicy(base, "arcanada/a", {})
    assert att_empty.allows_program(a, "prog1") is False

    assert extract_role_claim() is None
    with pytest.raises(CustodiumError) as e_bad_rc:
        extract_role_claim(req={"role_claim": "not-a-dict"})
    assert e_bad_rc.value.code == INVALID_REQUEST
    rc = extract_role_claim(
        acting_role="arcanada/c",
        role_key="rk_1234567890123456",
        chat_session_ref="chat-1",
        req={"role_claim": {"acting_role": "arcanada/old"}, "chat_session_ref": "chat-old"},
    )
    assert rc == {"acting_role": "arcanada/c", "role_key": "rk_1234567890123456", "chat_session_ref": "chat-1"}
    rc_req_only = extract_role_claim(req={"acting_role": "arcanada/c", "role_key": "rk_1234567890123456"})
    assert rc_req_only == {"acting_role": "arcanada/c", "role_key": "rk_1234567890123456"}
    cleaned = sanitize_execute_request({"mode": "run", "acting_role": "a", "role_key": "secret", "role_claim": {"role_key": "s"}, "chat_session_ref": "c", "arguments": {"role_key": "nested", "x": 1}})
    assert cleaned == {"mode": "run", "arguments": {"x": 1}}

    with pytest.raises(CustodiumError) as e_off:
        resolve_gateway_context(None, base, a, {"acting_role": "arcanada/b"}, operation_id="op", risk_class="read")
    assert e_off.value.code == AUTHZ_DENIED
    eff_a, eff_p, eff_r = resolve_gateway_context(None, base, a, None, operation_id="op", risk_class="read")
    assert eff_a == a and eff_p is base and eff_r is None

    for idx, bad in enumerate([
        [],
        {"parents": []},
        {"parents": ["not-obj"]},
        {"parents": [{"parent_principal": "arcanada/p", "child_roles": ["arcanada/c"], "parent_ceiling": {"p1": ["read"]}}, {"parent_principal": "arcanada/p", "child_roles": ["arcanada/c"], "parent_ceiling": {"p1": ["read"]}}]},
        {"parents": [{"parent_principal": "arcanada/p", "child_roles": ["arcanada/c"], "parent_ceiling": {"p1": ["read"]}}], "role_keys": {}},
        {"parents": [{"parent_principal": "arcanada/p", "child_roles": ["arcanada/c"], "parent_ceiling": {"p1": ["read"]}}], "role_keys": ["bad"]},
        {"parents": [{"parent_principal": "arcanada/p", "child_roles": ["arcanada/c"], "parent_ceiling": {"p1": ["read"]}}], "child_grants": "bad"},
    ]):
        bf = tmp_path / f"bad_{idx}.json"
        bf.write_text(json.dumps(bad))
        with pytest.raises(ValueError):
            load_multi_role_pep_from_file(bf)

    good_cfg = tmp_path / "good_mr.json"
    good_cfg.write_text(json.dumps({
        "parents": [{"parent_principal": "arcanada/p", "child_roles": ["arcanada/c"], "parent_ceiling": {"p1": ["read"]}}],
        "role_keys": [],
        "child_grants": {"arcanada/c": {"p1": ["read"]}},
    }))
    tok_file = tmp_path / "tokens.json"
    tok_file.write_text(json.dumps({"tokens": {}}))
    args = SimpleNamespace(
        catalog=str(tmp_path / "cli_cat.db"),
        policy=str(pol_file),
        tokens=str(tok_file),
        auth_arcana_config=None,
        oauth_pairs=None,
        secrets_map=None,
        fixtures=False,
        sql_config=None,
        effect_config=None,
        multi_role_config=str(good_cfg),
    )
    _app, cli_gw, _auth = _build_serve_runtime(args)
    assert cli_gw.role_switch_pep is not None


def test_program_path_enforces_attenuated_ceiling_and_blocks_keyless_tier2_writes(tmp_path: Path) -> None:
    """DEVIL #15337 B2 & B3 regressions: program execution enforces parent_ceiling per step and fails closed on keyless Tier-2 writes."""
    import copy
    from custodium.adapters import FixtureAdapter, HttpReadAdapter
    from custodium.bootstrap import fixtures_dir, load_tree
    from custodium.ports import MemorySecrets
    from conftest import POLICY

    pol = copy.deepcopy(POLICY)
    pol["demo/parent"] = {"projects": {}, "programs": []}
    key = "rk_demo_alice_program_test_1234567890"
    cfg = tmp_path / "mr_prog.json"
    cfg.write_text(json.dumps({
        "parents": [{
            "parent_principal": "demo/parent",
            "child_roles": ["demo/alice"],
            "parent_ceiling": {"demo-work": ["read"]},
            "direct_root_grants": {},
            "allow_tier2_claimed": True,
        }],
        "role_keys": [{
            "key_id": "k-alice",
            "parent_principal": "demo/parent",
            "child_principal": "demo/alice",
            "sha256_digest": hash_role_key(key),
        }],
        "child_grants": {"demo/alice": {"demo-work": ["read"], "demo-notes": ["read"]}},
    }))
    cat = Catalog(tmp_path / "prog_cat.db")
    load_tree(cat, fixtures_dir())
    gw = Gateway(
        cat,
        FilePolicy(pol),
        MemorySecrets({"demo-http-key": "synthetic-secret-value"}),
        {"fixture": FixtureAdapter.from_dir(fixtures_dir() / "datasets"), "http": HttpReadAdapter()},
        role_switch_pep=load_multi_role_pep_from_file(cfg),
    )
    parent = Actor("parent", "demo")

    # B2 positive control: inside parent_ceiling (demo-work) succeeds
    r_ok = gw.execute(parent, {
        "program_id": "items.titles",
        "arguments": {"project_id": "demo-work", "state": "open", "limit": 1},
        "acting_role": "demo/alice",
        "role_key": key,
    })
    assert r_ok["state"] == "succeeded"

    # B2 negative: outside parent_ceiling (demo-notes) MUST be refused (NOT_FOUND), NEVER returning demo-notes titles!
    with pytest.raises(CustodiumError) as e_out:
        gw.execute(parent, {
            "program_id": "items.titles",
            "arguments": {"project_id": "demo-notes", "state": "closed", "limit": 2},
            "acting_role": "demo/alice",
            "role_key": key,
        })
    assert e_out.value.code == NOT_FOUND

    # B2 control: parent without role claim refused AUTHZ_DENIED
    with pytest.raises(CustodiumError) as e_par:
        gw.execute(parent, {"program_id": "items.titles", "arguments": {"project_id": "demo-notes", "state": "closed", "limit": 1}})
    assert e_par.value.code == AUTHZ_DENIED

    # B3: keyless Tier-2 write program (items.add) MUST be refused BEFORE dispatch (AUTHZ_DENIED, 0 invocations created!)
    d = json.loads(cfg.read_text())
    d["parents"][0]["parent_ceiling"] = {"demo-work": ["read", "write_reversible"]}
    d["child_grants"]["demo/alice"]["demo-work"] = ["read", "write_reversible"]
    cfg2 = tmp_path / "mr_prog_w.json"
    cfg2.write_text(json.dumps(d))
    gw.role_switch_pep = load_multi_role_pep_from_file(cfg2)

    before_invs = cat.db.execute("SELECT COUNT(*) FROM invocations").fetchone()[0]
    with pytest.raises(CustodiumError) as e_kw:
        gw.execute(parent, {
            "program_id": "items.add",
            "arguments": {"project_id": "demo-work", "title": "keyless-write-probe"},
            "acting_role": "demo/alice",
        })
    assert e_kw.value.code == AUTHZ_DENIED
    after_invs = cat.db.execute("SELECT COUNT(*) FROM invocations").fetchone()[0]
    assert after_invs == before_invs

    # B3 positive control: same items.add WITH valid Tier-1B role_key reaches dispatch (FixtureAdapter faults 1st write -> OUTCOME_UNKNOWN),
    # then keyless resume is refused (per-step claimed guard!) while keyed resume succeeds!
    with pytest.raises(CustodiumError) as e_unk:
        gw.execute(parent, {
            "program_id": "items.add",
            "arguments": {"project_id": "demo-work", "title": "keyed-write-ok"},
            "acting_role": "demo/alice",
            "role_key": key,
        })
    assert e_unk.value.code == "OUTCOME_UNKNOWN"
    write_inv_id = e_unk.value.details["invocation_id"]
    with pytest.raises(CustodiumError) as e_kr:
        gw.execute(parent, {"mode": "resume", "invocation_id": write_inv_id, "acting_role": "demo/alice"})
    assert e_kr.value.code == AUTHZ_DENIED
    r_add = gw.execute(parent, {
        "mode": "resume",
        "invocation_id": write_inv_id,
        "acting_role": "demo/alice",
        "role_key": key,
    })
    assert r_add["state"] == "succeeded"
    assert r_add["result"]["title"] == "keyed-write-ok"
