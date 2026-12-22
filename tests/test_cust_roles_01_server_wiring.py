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



def test_n2_search_and_describe_use_effective_attenuated_policy(tmp_path: Path) -> None:
    """DEVIL #15384 N2 + C-W1: search, describe, and admission respect eff_policy (ops & programs)."""
    import copy
    from custodium.adapters import FixtureAdapter, HttpReadAdapter
    from custodium.bootstrap import fixtures_dir, load_tree
    from custodium.ports import MemorySecrets
    from conftest import POLICY

    pol = copy.deepcopy(POLICY)
    pol["demo/parent"] = {"projects": {}, "programs": []}
    key = "rk_demo_alice_n2_test_1234567890"
    cfg = tmp_path / "mr_n2.json"
    cfg.write_text(json.dumps({
        "parents": [{
            "parent_principal": "demo/parent",
            "child_roles": ["demo/alice"],
            "parent_ceiling": {"demo-work": ["read"]},
            "direct_root_grants": {},
            "allow_tier2_claimed": True,
        }],
        "role_keys": [{
            "key_id": "k-alice-n2",
            "parent_principal": "demo/parent",
            "child_principal": "demo/alice",
            "sha256_digest": hash_role_key(key),
        }],
        "child_grants": {"demo/alice": {"demo-work": ["read", "write_reversible"]}},
    }))
    cat = Catalog(tmp_path / "n2_cat.db")
    load_tree(cat, fixtures_dir())
    gw = Gateway(
        cat,
        FilePolicy(pol),
        MemorySecrets({"demo-http-key": "synthetic-secret-value"}),
        {"fixture": FixtureAdapter.from_dir(fixtures_dir() / "datasets"), "http": HttpReadAdapter()},
        role_switch_pep=load_multi_role_pep_from_file(cfg),
    )
    parent = Actor("parent", "demo")

    # Search for operations on demo-work: read op allowed_for_caller=True, write op allowed_for_caller=False.
    sr_ops = gw.search(parent, "tasks", kinds=["operation"], project_ids=["demo-work"], acting_role="demo/alice", role_key=key)
    by_id = {item["id"]: item for item in sr_ops["items"]}
    assert by_id["demo-work:tasks.list"]["allowed_for_caller"] is True
    assert by_id["demo-work:tasks.create"]["allowed_for_caller"] is False

    # Describe operation effects: write op MUST report allowed_for_caller=False under read-only ceiling.
    desc_w = gw.describe(parent, "demo-work:tasks.create", acting_role="demo/alice", role_key=key)["object"]
    assert desc_w["effects"]["allowed_for_caller"] is False
    desc_r = gw.describe(parent, "demo-work:tasks.list", acting_role="demo/alice", role_key=key)["object"]
    assert desc_r["effects"]["allowed_for_caller"] is True

    # Search and describe programs: write program items.add has NO permitted projects under read-only ceiling,
    # whereas read program items.titles remains permitted on demo-work.
    sr_progs = gw.search(parent, "items", kinds=["program"], project_ids=["demo-work"], acting_role="demo/alice", role_key=key)
    progs_by_id = {item["id"]: item for item in sr_progs["items"]}
    assert progs_by_id["items.titles"]["allowed_for_caller"] is True
    assert progs_by_id["items.titles"]["projects"] == ["demo-work"]
    assert progs_by_id["items.add"]["allowed_for_caller"] is False
    assert progs_by_id["items.add"]["projects"] == []

    desc_p_add = gw.describe(parent, "items.add", acting_role="demo/alice", role_key=key)["object"]
    assert desc_p_add["summary"]["projects"] == []
    desc_p_titles = gw.describe(parent, "items.titles", acting_role="demo/alice", role_key=key)["object"]
    assert desc_p_titles["summary"]["projects"] == ["demo-work"]

    # Kill L177, L356, L454 (allows_program in search, describe, execute admission):
    pol_no_titles = copy.deepcopy(pol)
    pol_no_titles["demo/alice"]["programs"] = ["items.add"]
    gw.policy = FilePolicy(pol_no_titles)
    sr_filtered = gw.search(parent, "items", kinds=["program"], project_ids=["demo-work"], acting_role="demo/alice", role_key=key)
    assert "items.titles" not in {item["id"] for item in sr_filtered["items"]}
    with pytest.raises(CustodiumError) as e_desc_p:
        gw.describe(parent, "items.titles", acting_role="demo/alice", role_key=key)
    assert e_desc_p.value.code == NOT_FOUND
    before_cnt = cat.db.execute("SELECT COUNT(*) FROM invocations").fetchone()[0]
    with pytest.raises(CustodiumError) as e_exec_p:
        gw.execute(parent, {
            "program_id": "items.titles",
            "arguments": {"project_id": "demo-work", "state": "open", "limit": 1},
            "acting_role": "demo/alice",
            "role_key": key,
        })
    assert e_exec_p.value.code == NOT_FOUND
    assert cat.db.execute("SELECT COUNT(*) FROM invocations").fetchone()[0] == before_cnt


def test_cw1_and_n1_gateway_security_guards_and_lifecycle_attenuation(tmp_path: Path) -> None:
    """DEVIL #15384 C-W1 + N1: kill all gateway.py wiring/security guards and verify lifecycle attenuation."""
    import copy
    from custodium.adapters import FixtureAdapter, HttpReadAdapter
    from custodium.bootstrap import fixtures_dir, load_tree
    from custodium.ports import MemorySecrets
    from conftest import POLICY

    pol = copy.deepcopy(POLICY)
    pol["demo/parent"] = {"projects": {}, "programs": []}
    key = "rk_demo_alice_cw1_secret_1234567890"

    def _make_pep(ceiling: dict[str, list[str]], child_grants: dict[str, dict[str, list[str]]]):
        p = tmp_path / f"mr_{abs(hash(json.dumps([ceiling, child_grants], sort_keys=True)))}.json"
        p.write_text(json.dumps({
            "parents": [{
                "parent_principal": "demo/parent",
                "child_roles": ["demo/alice"],
                "parent_ceiling": ceiling,
                "direct_root_grants": {},
                "allow_tier2_claimed": True,
            }],
            "role_keys": [{
                "key_id": "k-alice-cw1",
                "parent_principal": "demo/parent",
                "child_principal": "demo/alice",
                "sha256_digest": hash_role_key(key),
            }],
            "child_grants": child_grants,
        }))
        return load_multi_role_pep_from_file(p)

    cat = Catalog(tmp_path / "cw1_cat.db")
    load_tree(cat, fixtures_dir())
    # Register a personal-binding op where demo/alice has NO entry in auth.callers (kills L494)
    # and a direct-call read op on demo-notes for L483/L492 direct checks.
    cat.register_project({
        "project_id": "personal-proj",
        "namespace": "demo",
        "operations": [{
            "operation_id": "personal.read",
            "version": "1",
            "doc": {"title": "Personal Read", "purpose": "Read personal data", "description": "Personal binding test"},
            "exec": {
                "adapter": {
                    "kind": "http",
                    "config": {
                        "base_url": "https://example.invalid",
                        "path": "/me",
                        "auth": {
                            "header": "Authorization",
                            "scheme": "Bearer",
                            "identity_field": "name",
                            "callers": {
                                "demo/bob": {"secret_ref": "demo-http-key", "identity": "bob", "epoch": 1},
                            },
                        },
                    },
                },
                "risk_class": "read",
                "idempotency": "read_only",
                "direct_call": False,
                "input_schema": {"type": "object", "properties": {}, "additionalProperties": False},
                "output_schema": {"type": "object", "properties": {}},
            },
        }],
    })
    pol["demo/alice"]["projects"]["personal-proj"] = ["read"]
    base_policy = FilePolicy(pol)
    pep_full = _make_pep(
        {"demo-work": ["read", "write_reversible"], "personal-proj": ["read"]},
        {"demo/alice": {"demo-work": ["read", "write_reversible"], "personal-proj": ["read"]}},
    )
    fixture_adapter = FixtureAdapter.from_dir(fixtures_dir() / "datasets")
    gw = Gateway(
        cat,
        base_policy,
        MemorySecrets({"demo-http-key": "synthetic-secret-value"}),
        {"fixture": fixture_adapter, "http": HttpReadAdapter()},
        role_switch_pep=pep_full,
    )
    parent = Actor("parent", "demo")

    # 0. Kill L393 (if inv is None in status/resume/cancel): nonexistent invocation_id -> NOT_FOUND.
    with pytest.raises(CustodiumError) as e_inv_none:
        gw.execute(parent, {
            "mode": "status",
            "invocation_id": "inv-does-not-exist",
            "acting_role": "demo/alice",
            "role_key": key,
        })
    assert e_inv_none.value.code == NOT_FOUND

    # 1. Kill L483 (visible_projects in _direct) & L492 (_policy_allows in _direct) & L494 (has_caller_binding in _direct):
    notes_op = cat.operation("demo-notes", "notes.list")
    assert notes_op is not None
    # demo-notes is NOT in parent_ceiling -> _direct MUST raise NOT_FOUND (not AUTHZ_DENIED).
    with pytest.raises(CustodiumError) as e_vis:
        gw.execute(parent, {
            "capability_request": {
                "schema_version": "1",
                "request_id": "req-invisible-proj",
                "operation_id": "notes.list",
                "operation_version": notes_op["version"],
                "contract_digest": notes_op["contract_digest"],
                "context": {"project_id": "demo-notes", "environment": "production", "purpose": "test"},
                "input": {},
                "mandate_ref": None,
                "trace_id": "trace-cw1",
            },
            "acting_role": "demo/alice",
            "role_key": key,
        })
    assert e_vis.value.code == NOT_FOUND

    # demo-work:tasks.create is visible under read-only ceiling, direct_call=False -> L492 MUST raise AUTHZ_DENIED before PROGRAM_REQUIRED.
    gw.role_switch_pep = _make_pep(
        {"demo-work": ["read"], "personal-proj": ["read"]},
        {"demo/alice": {"demo-work": ["read", "write_reversible"], "personal-proj": ["read"]}},
    )
    w_op = cat.operation("demo-work", "tasks.create")
    assert w_op is not None
    with pytest.raises(CustodiumError) as e_pol:
        gw.execute(parent, {
            "capability_request": {
                "schema_version": "1",
                "request_id": "req-direct-write-denied",
                "operation_id": "tasks.create",
                "operation_version": w_op["version"],
                "contract_digest": w_op["contract_digest"],
                "context": {"project_id": "demo-work", "environment": "production", "purpose": "test"},
                "input": {"title": "blocked"},
                "mandate_ref": None,
                "trace_id": "trace-cw1",
            },
            "acting_role": "demo/alice",
            "role_key": key,
        })
    assert e_pol.value.code == AUTHZ_DENIED
    gw.role_switch_pep = pep_full

    # personal-proj:personal.read has missing personal binding -> L494 MUST raise AUTHZ_DENIED before PROGRAM_REQUIRED.
    pdesc = gw.describe(parent, "personal-proj:personal.read", acting_role="demo/alice", role_key=key)["object"]
    assert pdesc["effects"]["allowed_for_caller"] is False
    with pytest.raises(CustodiumError) as e_bind:
        gw.execute(parent, {
            "capability_request": {
                "schema_version": "1",
                "request_id": "req-personal-nobind",
                "operation_id": "personal.read",
                "operation_version": pdesc["revision"],
                "contract_digest": pdesc["contract_digest"],
                "context": {"project_id": "personal-proj", "environment": "production", "purpose": "test"},
                "input": {},
                "mandate_ref": None,
                "trace_id": "trace-cw1",
            },
            "acting_role": "demo/alice",
            "role_key": key,
        })
    assert e_bind.value.code == AUTHZ_DENIED

    # 2. Kill prog_risk derivation lines (L427, L431, L434, L440, L449):
    #    a) Keyless Tier-2 read-only program items.titles MUST SUCCEED (kills L427, L431, L440, L449).
    r_tier2_read = gw.execute(parent, {
        "program_id": "items.titles",
        "arguments": {"project_id": "demo-work", "state": "open", "limit": 1},
        "acting_role": "demo/alice",
    })
    assert r_tier2_read["state"] == "succeeded"

    #    b) Synthetic program whose manifest carries a write call in manifest["calls"] while max_risk_class="read"
    #       and requires=[] MUST be derived as write_reversible and blocked for keyless Tier-2 (kills L434).
    orig_program = cat.program

    def _program_with_calls(pid: str, rev: str | None = None):
        if pid == "synthetic.calls.write":
            return {
                "program_id": "synthetic.calls.write",
                "revision": "1",
                "contract_digest": "d-syn",
                "manifest": {
                    "max_risk_class": "read",
                    "calls": [{"project_id": "demo-work", "operation_id": "tasks.create"}],
                    "requires": [],
                    "input_schema": {"type": "object", "properties": {}},
                    "output_schema": {"type": "object", "properties": {}},
                },
            }
        return orig_program(pid, rev)

    cat.program = _program_with_calls  # type: ignore[method-assign]
    try:
        with pytest.raises(CustodiumError) as e_calls_risk:
            gw.execute(parent, {
                "program_id": "synthetic.calls.write",
                "arguments": {},
                "acting_role": "demo/alice",
            })
        assert e_calls_risk.value.code == AUTHZ_DENIED
    finally:
        cat.program = orig_program  # type: ignore[method-assign]

    #    c) Synthetic program whose manifest carries a write interface in manifest["requires"] while max_risk_class="read"
    #       MUST be derived as write_reversible and blocked for keyless Tier-2 (kills L440 even if L431 alone ran).
    items_add_obj = cat.program("items.add")
    assert items_add_obj is not None
    req_write_ifaces = list(items_add_obj["manifest"]["requires"])

    def _program_with_write_req(pid: str, rev: str | None = None):
        if pid == "synthetic.req.write":
            return {
                "program_id": "synthetic.req.write",
                "revision": "1",
                "contract_digest": "d-req",
                "manifest": {
                    "max_risk_class": "read",
                    "requires": req_write_ifaces,
                    "input_schema": {"type": "object", "properties": {}},
                    "output_schema": {"type": "object", "properties": {}},
                },
            }
        return orig_program(pid, rev)

    cat.program = _program_with_write_req  # type: ignore[method-assign]
    try:
        with pytest.raises(CustodiumError) as e_req_risk:
            gw.execute(parent, {
                "program_id": "synthetic.req.write",
                "arguments": {},
                "acting_role": "demo/alice",
            })
        assert e_req_risk.value.code == AUTHZ_DENIED
    finally:
        cat.program = orig_program  # type: ignore[method-assign]

    #    d) Synthetic program with max_risk_class="read" and empty requires/calls MUST derive prog_risk="read"
    #       so keyless Tier-2 passes resolve_gateway_context and reaches L454 (NOT_FOUND, not AUTHZ_DENIED) (kills L431).
    def _program_with_maxrc_read(pid: str, rev: str | None = None):
        if pid == "synthetic.maxrc.read":
            return {
                "program_id": "synthetic.maxrc.read",
                "revision": "1",
                "contract_digest": "d-maxrc-r",
                "manifest": {
                    "max_risk_class": "read",
                    "requires": [],
                    "input_schema": {"type": "object", "properties": {}},
                    "output_schema": {"type": "object", "properties": {}},
                },
            }
        return orig_program(pid, rev)

    cat.program = _program_with_maxrc_read  # type: ignore[method-assign]
    try:
        with pytest.raises(CustodiumError) as e_maxrc_risk:
            gw.execute(parent, {
                "program_id": "synthetic.maxrc.read",
                "expected_contract_digest": "wrong-digest-proves-read-passed-pep",
                "arguments": {},
                "acting_role": "demo/alice",
            })
        assert e_maxrc_risk.value.code == "STALE_CONTRACT"
    finally:
        cat.program = orig_program  # type: ignore[method-assign]

    # 3. Create a succeeded program invocation AND an outcome_unknown write invocation for lifecycle checks.
    r_prog = gw.execute(parent, {
        "program_id": "items.titles",
        "arguments": {"project_id": "demo-work", "state": "open", "limit": 1},
        "acting_role": "demo/alice",
        "role_key": key,
    })
    assert r_prog["state"] == "succeeded"
    prog_inv_id = r_prog["invocation_id"]

    with pytest.raises(CustodiumError) as e_unk:
        gw.execute(parent, {
            "program_id": "items.add",
            "arguments": {"project_id": "demo-work", "title": "lifecycle-test"},
            "acting_role": "demo/alice",
            "role_key": key,
        })
    assert e_unk.value.code == "OUTCOME_UNKNOWN"
    write_inv_id = e_unk.value.details["invocation_id"]

    # 4. Kill L573 (_release_check effect revocation under eff_policy): lower parent_ceiling to read-only.
    gw.role_switch_pep = _make_pep(
        {"demo-work": ["read"]},
        {"demo/alice": {"demo-work": ["read", "write_reversible"]}},
    )
    for lifecycle_mode in ("status", "cancel", "resume"):
        with pytest.raises(CustodiumError) as e_lc:
            gw.execute(parent, {
                "mode": lifecycle_mode,
                "invocation_id": write_inv_id,
                "acting_role": "demo/alice",
                "role_key": key,
            })
        assert e_lc.value.code == AUTHZ_DENIED, f"{lifecycle_mode} leaked under read-only ceiling"

    # 5. Kill N1 (_release_check passes policy=pol into _binding_lost):
    seen_policies: list[Any] = []
    orig_binding_lost = gw._binding_lost

    def _spy_binding_lost(*args, **kwargs):
        seen_policies.append(kwargs.get("policy"))
        return orig_binding_lost(*args, **kwargs)

    gw._binding_lost = _spy_binding_lost  # type: ignore[method-assign]
    try:
        st = gw.execute(parent, {
            "mode": "status",
            "invocation_id": prog_inv_id,
            "acting_role": "demo/alice",
            "role_key": key,
        })
        assert st["state"] == "succeeded"
        assert seen_policies and all(isinstance(p, AttenuatedPolicy) for p in seen_policies)
    finally:
        gw._binding_lost = orig_binding_lost  # type: ignore[method-assign]

    # 6. Restore full ceiling -> cancel on the outcome_unknown write invocation succeeds cleanly.
    gw.role_switch_pep = pep_full
    cancelled = gw.execute(parent, {
        "mode": "cancel",
        "invocation_id": write_inv_id,
        "acting_role": "demo/alice",
        "role_key": key,
    })
    assert cancelled["state"] == "cancelled"

    # 7. Kill L550 (_release_check allows_program check): revoke items.titles program grant -> status returns NOT_FOUND.
    pol_no_prog = copy.deepcopy(pol)
    pol_no_prog["demo/alice"]["programs"] = ["items.add"]
    gw.policy = FilePolicy(pol_no_prog)
    with pytest.raises(CustodiumError) as e_l550:
        gw.execute(parent, {
            "mode": "status",
            "invocation_id": prog_inv_id,
            "acting_role": "demo/alice",
            "role_key": key,
        })
    assert e_l550.value.code == NOT_FOUND
    gw.policy = base_policy

    # 8. Kill L682 (call_one _policy_allows inside _drive): assert adapter.invoke is NEVER called!
    ro_policy = AttenuatedPolicy(base_policy, "demo/alice", {"demo-work": ("read",)})
    w_desc = gw.describe(parent, "demo-work:tasks.create", acting_role="demo/alice", role_key=key)["object"]
    direct_write_inv = {
        "invocation_id": "inv-cw1-l677",
        "actor": "demo/alice",
        "parent_actor": "demo/parent",
        "role_proof": "verified_key",
        "idempotency_key": None,
        "request_digest": "rdig-cw1-l677",
        "request": {
            "kind": "operation",
            "project_id": "demo-work",
            "operation_id": "tasks.create",
            "revision": w_desc["revision"],
            "contract_digest": w_desc["contract_digest"],
            "arguments": {"title": "must-not-dispatch"},
        },
        "state": "running",
        "steps": [],
    }
    cat.ledger_create(direct_write_inv)
    adapter_calls: list[Any] = []
    orig_invoke = fixture_adapter.invoke

    def _spy_invoke(*args, **kwargs):
        adapter_calls.append((args, kwargs))
        return orig_invoke(*args, **kwargs)

    l682_fences: list[Any] = []
    orig_lu_682 = cat.ledger_update

    def _spy_lu_682(*args, **kwargs):
        if kwargs.get("state") == "running":
            l682_fences.append(kwargs.get("steps"))
        return orig_lu_682(*args, **kwargs)

    fixture_adapter.invoke = _spy_invoke  # type: ignore[method-assign]
    cat.ledger_update = _spy_lu_682  # type: ignore[method-assign]
    try:
        with pytest.raises(CustodiumError) as e_l677:
            gw._drive(Actor("alice", "demo"), direct_write_inv, direct_write_inv["generation"], policy=ro_policy)
        assert e_l677.value.code == AUTHZ_DENIED
        assert l682_fences == [], "L682 bypassed: reached pre-dispatch ledger fence"
        assert adapter_calls == [], "L682 bypassed: adapter.invoke ran despite read-only policy"
    finally:
        fixture_adapter.invoke = orig_invoke  # type: ignore[method-assign]
        cat.ledger_update = orig_lu_682  # type: ignore[method-assign]

    # 9. Kill L783 (allows_program at _drive entry), L654 (pre-planned-call), and L725 (post-fence) INDIVIDUALLY:
    prog_obj = cat.program("items.titles")
    assert prog_obj is not None

    # 9a. Kill L783: assert runtime.run is NEVER entered!
    inv_l783 = {
        "invocation_id": "inv-cw1-l783",
        "actor": "demo/alice",
        "parent_actor": "demo/parent",
        "role_proof": "verified_key",
        "idempotency_key": None,
        "request_digest": "rdig-cw1-l783",
        "request": {
            "kind": "program",
            "program_id": "items.titles",
            "revision": prog_obj["revision"],
            "contract_digest": prog_obj["contract_digest"],
            "arguments": {"project_id": "demo-work", "state": "open", "limit": 1},
        },
        "state": "running",
        "steps": [],
    }
    cat.ledger_create(inv_l783)
    prog_lookups = []
    orig_cat_program = cat.program

    def _spy_cat_program(*args, **kwargs):
        prog_lookups.append(args)
        return orig_cat_program(*args, **kwargs)

    cat.program = _spy_cat_program  # type: ignore[method-assign]
    try:
        with pytest.raises(CustodiumError) as e_l783:
            gw._drive(Actor("alice", "demo"), inv_l783, inv_l783["generation"], policy=FilePolicy(pol_no_prog))
        assert e_l783.value.code == NOT_FOUND
        assert prog_lookups == [], "L783 bypassed: catalog.program queried despite revoked program grant"
    finally:
        cat.program = orig_cat_program  # type: ignore[method-assign]

    class _RevokeOnCallPolicy:
        def __init__(self, inner: FilePolicy, revoke_on: int) -> None:
            self._inner = inner
            self._revoke_on = revoke_on
            self._calls = 0

        def visible_projects(self, actor: Actor) -> set[str]:
            return self._inner.visible_projects(actor)

        def allows(self, actor: Actor, project_id: str, risk_class: str, *, required_capabilities=()) -> bool:
            return self._inner.allows(actor, project_id, risk_class, required_capabilities=required_capabilities)

        def allows_program(self, actor: Actor, program_id: str) -> bool:
            self._calls += 1
            if self._calls >= self._revoke_on:
                return False
            return self._inner.allows_program(actor, program_id)

    # 9b. Kill L654: revoke on 2nd allows_program call -> MUST stop BEFORE ledger_update (fence) is written!
    inv_l654 = {
        "invocation_id": "inv-cw1-l654",
        "actor": "demo/alice",
        "parent_actor": "demo/parent",
        "role_proof": "verified_key",
        "idempotency_key": None,
        "request_digest": "rdig-cw1-l654",
        "request": {
            "kind": "program",
            "program_id": "items.titles",
            "revision": prog_obj["revision"],
            "contract_digest": prog_obj["contract_digest"],
            "arguments": {"project_id": "demo-work", "state": "open", "limit": 1},
        },
        "state": "running",
        "steps": [],
    }
    cat.ledger_create(inv_l654)
    fence_writes = []
    orig_ledger_update = cat.ledger_update

    def _spy_ledger_update(*args, **kwargs):
        if kwargs.get("state") == "running":
            fence_writes.append(kwargs.get("steps"))
        return orig_ledger_update(*args, **kwargs)

    cat.ledger_update = _spy_ledger_update  # type: ignore[method-assign]
    try:
        with pytest.raises(CustodiumError) as e_l654:
            gw._drive(Actor("alice", "demo"), inv_l654, inv_l654["generation"], policy=_RevokeOnCallPolicy(base_policy, 2))
        assert e_l654.value.code == NOT_FOUND
        assert fence_writes == [], "L654 bypassed: reached pre-dispatch ledger fence"
    finally:
        cat.ledger_update = orig_ledger_update  # type: ignore[method-assign]

    # 9c. Kill L725: revoke on 3rd allows_program call (after fence, before dispatch) -> MUST stop BEFORE adapter.invoke!
    inv_l725 = {
        "invocation_id": "inv-cw1-l725",
        "actor": "demo/alice",
        "parent_actor": "demo/parent",
        "role_proof": "verified_key",
        "idempotency_key": None,
        "request_digest": "rdig-cw1-l725",
        "request": {
            "kind": "program",
            "program_id": "items.titles",
            "revision": prog_obj["revision"],
            "contract_digest": prog_obj["contract_digest"],
            "arguments": {"project_id": "demo-work", "state": "open", "limit": 1},
        },
        "state": "running",
        "steps": [],
    }
    cat.ledger_create(inv_l725)
    adapter_calls.clear()
    fixture_adapter.invoke = _spy_invoke  # type: ignore[method-assign]
    try:
        with pytest.raises(CustodiumError) as e_l725:
            gw._drive(Actor("alice", "demo"), inv_l725, inv_l725["generation"], policy=_RevokeOnCallPolicy(base_policy, 3))
        assert e_l725.value.code == NOT_FOUND
        assert adapter_calls == [], "L725 bypassed: adapter.invoke ran despite post-fence program revocation"
    finally:
        fixture_adapter.invoke = orig_invoke  # type: ignore[method-assign]


def test_wave6_private_auth_helpers_require_explicit_policy_kwarg_and_preserve_docstring() -> None:
    """DEVIL #15792 follow-ups: private Gateway auth helpers MUST NOT have a fail-open policy=None default,
    and _release_check MUST preserve its docstring."""
    import inspect

    assert Gateway._release_check.__doc__ is not None and "Owning an invocation" in Gateway._release_check.__doc__
    for meth_name in ("_policy_allows", "_may_use", "_binding_permitted", "_release_check", "_binding_lost"):
        sig = inspect.signature(getattr(Gateway, meth_name))
        param = sig.parameters["policy"]
        assert param.kind is inspect.Parameter.KEYWORD_ONLY, f"{meth_name}.policy must be keyword-only"
        assert param.default is inspect.Parameter.empty, f"{meth_name}.policy must not have a fail-open default"
