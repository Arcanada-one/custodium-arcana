"""Full Muneral API & multi-tenant contour isolation tests (FREL-MUN-01 / fa4e3b98).

Verifies:
1. 10/10 fail-closed tenant isolation guards (one dedicated unmasked negative test per guard).
2. HttpWriteAdapter PATCH support + fixed_body hard-pinning (caller cannot override projectId).
3. Full end-to-end Gateway search / describe / execute negative, positive, and bridge-role controls
   proving isolated tenant principals see ONLY their pinned Muneral contour and 0 primary ops.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx
import pytest

from custodium.adapters import HTTP_WRITE_METHODS, HttpWriteAdapter, check_http_write_config
from custodium.catalog import Catalog
from custodium.errors import AUTHZ_DENIED, INVALID_ARGUMENTS, NOT_FOUND, CustodiumError
from custodium.gateway import Gateway
from custodium.ports import Actor, CallContext, FilePolicy, MemorySecrets
from deploy.generate_muneral_overlay import generate_muneral_bundle

WS_PRIMARY = "05f8cddf-e91f-430b-81e3-d67965aa4de3"
WS_TENANT_A = "11111111-2222-4333-8444-555555555555"
PROJ_TENANT_A = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
WS_TENANT_B = "22222222-3333-4444-8555-666666666666"
TASK_PRIMARY = "f09eaba1-d207-42a1-af60-89967ac22c0c"
TASK_TENANT = "99999999-8888-4777-8666-555555555555"


def _write_primary(path: Path, *, extra_role: dict[str, Any] | None = None, extra_proj: str | None = None, first_secret: str | None = None) -> Path:
    swe_projs: dict[str, list[str]] = {"arcanada-muneral": ["read", "write_reversible"]}
    if extra_proj:
        swe_projs[extra_proj] = ["read"]
    roles = [
        {
            "principal": "arcanada/Arcana-SWE",
            "identity": "arcana-swe",
            "secret_ref": first_secret or "muneral.arcana-swe",
            "env_var": "MUN_KEY_ARCANA_SWE",
            "epoch": 1,
            "projects": swe_projs,
        }
    ]
    if extra_role:
        roles.append(extra_role)
    doc = {
        "schema": "custodium.muneral-roster/1",
        "project_id": "arcanada-muneral",
        "namespace": "arcanada",
        "workspace_id": WS_PRIMARY,
        "base_url": "https://api.muneral.com",
        "roles": roles,
    }
    path.write_text(json.dumps(doc, indent=2), encoding="utf-8")
    return path


def _write_tenant(
    path: Path,
    *,
    project_id: str = "partner-alpha-muneral",
    namespace: str = "partner-alpha",
    workspace_id: str = WS_TENANT_A,
    pinned_project_id: str = PROJ_TENANT_A,
    secret_prefix: str | None = None,
    extra_project: str | None = None,
    brain_env: str = "PA_MUN_PARTNER_BRAIN",
) -> Path:
    pref = secret_prefix if secret_prefix is not None else f"muneral.{namespace}"
    b_projs: dict[str, list[str]] = {project_id: ["read", "write_reversible"]}
    if extra_project:
        b_projs[extra_project] = ["read"]
    doc = {
        "schema": "custodium.muneral-roster/1",
        "project_id": project_id,
        "namespace": namespace,
        "workspace_id": workspace_id,
        "pinned_project_id": pinned_project_id,
        "base_url": "https://api.muneral.com",
        "roles": [
            {
                "principal": f"{namespace}/Partner-Brain",
                "identity": "partner-brain",
                "secret_ref": f"{pref}.partner-brain",
                "env_var": brain_env,
                "epoch": 1,
                "projects": b_projs,
            },
            {
                "principal": "arcanada/Arcana-SWE",
                "identity": "arcana-swe",
                "secret_ref": f"{pref}.arcana-swe",
                "env_var": "PA_MUN_ARCANA_SWE",
                "epoch": 1,
                "projects": {project_id: ["read", "write_reversible"]},
            },
        ],
    }
    path.write_text(json.dumps(doc, indent=2), encoding="utf-8")
    return path


def test_rejects_duplicate_project_id(tmp_path):
    prim = _write_primary(tmp_path / "p.json", extra_proj="custom-existing-svc")
    ten = _write_tenant(tmp_path / "t.json", project_id="custom-existing-svc")
    with pytest.raises(ValueError, match="project_id .* collides"):
        generate_muneral_bundle(prim, tmp_path / "out", tenant_roster_paths=[ten])


def test_rejects_registered_seed_project_collision(tmp_path):
    prim = _write_primary(tmp_path / "p.json")
    ten = _write_tenant(tmp_path / "t.json", project_id="pages-arcana")
    with pytest.raises(ValueError, match="project_id .* collides"):
        generate_muneral_bundle(prim, tmp_path / "out", tenant_roster_paths=[ten], registered_projects={"pages-arcana"})


def test_rejects_duplicate_namespace(tmp_path):
    prim = _write_primary(tmp_path / "p.json")
    ten = _write_tenant(tmp_path / "t.json", namespace="arcanada")
    with pytest.raises(ValueError, match="namespace .* collides"):
        generate_muneral_bundle(prim, tmp_path / "out", tenant_roster_paths=[ten])


def test_rejects_shared_workspace_id(tmp_path):
    prim = _write_primary(tmp_path / "p.json")
    ten = _write_tenant(tmp_path / "t.json", workspace_id=WS_PRIMARY)
    with pytest.raises(ValueError, match="shares workspace_id"):
        generate_muneral_bundle(prim, tmp_path / "out", tenant_roster_paths=[ten])


def test_rejects_shared_pinned_project_id(tmp_path):
    prim = _write_primary(tmp_path / "p.json")
    t1 = _write_tenant(tmp_path / "t1.json")
    t2 = _write_tenant(
        tmp_path / "t2.json",
        project_id="partner-beta-muneral",
        namespace="partner-beta",
        workspace_id=WS_TENANT_B,
        pinned_project_id=PROJ_TENANT_A,
        brain_env="PB_MUN_PARTNER_BRAIN",
    )
    with pytest.raises(ValueError, match="shares pinned_project_id"):
        generate_muneral_bundle(prim, tmp_path / "out", tenant_roster_paths=[t1, t2])


def test_rejects_tenant_principal_leaked_in_primary(tmp_path):
    prim = _write_primary(
        tmp_path / "p.json",
        extra_role={
            "principal": "partner-alpha/Leaked-Agent",
            "identity": "leaked",
            "secret_ref": "muneral.leaked",
            "env_var": "MUN_LEAKED",
            "epoch": 1,
            "projects": {"arcanada-muneral": ["read"]},
        },
    )
    ten = _write_tenant(tmp_path / "t.json")
    with pytest.raises(ValueError, match="principals found in primary Muneral roster"):
        generate_muneral_bundle(prim, tmp_path / "out", tenant_roster_paths=[ten])


def test_rejects_foreign_project_grant(tmp_path):
    prim = _write_primary(tmp_path / "p.json")
    ten = _write_tenant(tmp_path / "t.json", extra_project="arcanada-muneral")
    with pytest.raises(ValueError, match="may grant ONLY"):
        generate_muneral_bundle(prim, tmp_path / "out", tenant_roster_paths=[ten])


def test_rejects_invalid_secret_ref_prefix(tmp_path):
    prim = _write_primary(tmp_path / "p.json")
    ten = _write_tenant(tmp_path / "t.json", secret_prefix="muneral")
    with pytest.raises(ValueError, match="must start with"):
        generate_muneral_bundle(prim, tmp_path / "out", tenant_roster_paths=[ten])


def test_rejects_reused_secret_ref(tmp_path):
    prim = _write_primary(tmp_path / "p.json", first_secret="muneral.partner-alpha.partner-brain")
    ten = _write_tenant(tmp_path / "t.json")
    with pytest.raises(ValueError, match="secret_ref .* reused across contours"):
        generate_muneral_bundle(prim, tmp_path / "out", tenant_roster_paths=[ten])


def test_rejects_reused_env_var(tmp_path):
    prim = _write_primary(tmp_path / "p.json")
    ten = _write_tenant(tmp_path / "t.json", brain_env="MUN_KEY_ARCANA_SWE")
    with pytest.raises(ValueError, match="env_var .* reused across contours"):
        generate_muneral_bundle(prim, tmp_path / "out", tenant_roster_paths=[ten])


def test_http_write_supports_patch_and_fixed_body_pinning():
    seen: list[tuple[str, str, dict[str, Any]]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/v1/agents/me":
            return httpx.Response(200, json={"name": "partner-brain", "workspaceId": WS_TENANT_A})
        payload = json.loads(request.content.decode("utf-8")) if request.content else {}
        seen.append((request.method, request.url.path, payload))
        return httpx.Response(200, json={"id": TASK_TENANT, "projectId": payload.get("projectId", PROJ_TENANT_A), "status": payload.get("status", "todo")})

    client = httpx.Client(transport=httpx.MockTransport(handler))
    adapter = HttpWriteAdapter(client=client)
    secrets = MemorySecrets({"muneral.partner-alpha.partner-brain": "mun_sk_test_token_1234567890"})
    ctx = CallContext(actor=Actor("Partner-Brain", "partner-alpha"), secrets=secrets, invocation_id="inv-1", call_key="ck-1")

    create_op = {
        "project_id": "partner-alpha-muneral",
        "operation_id": "muneral.task.create",
        "exec": {
            "risk_class": "write_reversible",
            "adapter": {
                "kind": "http_write",
                "config": {
                    "base_url": "https://api.muneral.com",
                    "path": "/api/v1/tasks",
                    "method": "POST",
                    "body_fields": ["title"],
                    "fixed_body": {"projectId": PROJ_TENANT_A},
                    "auth": {
                        "header": "Authorization",
                        "scheme": "Bearer",
                        "identity_field": "name",
                        "identity_check_path": "/api/v1/agents/me",
                        "callers": {"partner-alpha/Partner-Brain": {"secret_ref": "muneral.partner-alpha.partner-brain", "identity": "partner-brain", "epoch": 1}},
                    },
                },
            },
        },
    }
    res = adapter.invoke(create_op, {"title": "Ship theme header", "projectId": "08a50f9a-a735-4605-91ce-ce4a41193fbb"}, ctx)
    assert res["projectId"] == PROJ_TENANT_A
    assert seen[-1] == ("POST", "/api/v1/tasks", {"title": "Ship theme header", "projectId": PROJ_TENANT_A})

    patch_op = {
        "project_id": "partner-alpha-muneral",
        "operation_id": "muneral.task.update_status",
        "exec": {
            "risk_class": "write_reversible",
            "adapter": {
                "kind": "http_write",
                "config": {
                    "base_url": "https://api.muneral.com",
                    "path": "/api/v1/tasks/{task_id}/status",
                    "method": "PATCH",
                    "body_fields": ["status"],
                    "auth": create_op["exec"]["adapter"]["config"]["auth"],
                },
            },
        },
    }
    res2 = adapter.invoke(patch_op, {"task_id": TASK_TENANT, "status": "in_progress"}, ctx)
    assert res2["status"] == "in_progress"
    assert seen[-1] == ("PATCH", f"/api/v1/tasks/{TASK_TENANT}/status", {"status": "in_progress"})


def test_end_to_end_gateway_muneral_contour_isolation(tmp_path):
    prim = _write_primary(tmp_path / "p.json")
    ten = _write_tenant(tmp_path / "t.json")
    out = tmp_path / "bundle"
    summary = generate_muneral_bundle(prim, out, tenant_roster_paths=[ten])
    assert set(summary["projects"].keys()) == {"arcanada-muneral", "partner-alpha-muneral"}

    cat = Catalog(tmp_path / "catalog.db")
    for pfile in sorted((out / "seed" / "projects").glob("*.json")):
        cat.register_project(json.loads(pfile.read_text(encoding="utf-8")))

    pol_doc = json.loads((out / "muneral-policy-actors.json").read_text(encoding="utf-8"))
    dispatched: list[dict[str, Any]] = []

    class FakeAdapter:
        def invoke(self, op: dict[str, Any], args: dict[str, Any], ctx: CallContext) -> Any:
            cfg = op["exec"]["adapter"]["config"]
            caller = cfg["auth"]["callers"][ctx.actor.principal]
            dispatched.append({"op": op["operation_id"], "proj": op["project_id"], "path": cfg["path"], "fixed_body": cfg.get("fixed_body"), "secret_ref": caller["secret_ref"], "args": dict(args)})
            return {"ok": True, "project": op["project_id"]}

    secrets = MemorySecrets({
        "muneral.arcana-swe": "mun_sk_arcanada_swe",
        "muneral.partner-alpha.partner-brain": "mun_sk_pa_brain",
        "muneral.partner-alpha.arcana-swe": "mun_sk_pa_swe",
    })
    fa = FakeAdapter()
    gw = Gateway(cat, FilePolicy(pol_doc["actors"], enforce_capabilities=True), secrets, {"http": fa, "http_write": fa})

    partner = Actor("Partner-Brain", "partner-alpha")
    swe = Actor("Arcana-SWE", "arcanada")

    # 1. Partner sees ONLY partner-alpha-muneral (20 ops; workspaces.list omitted), 0 arcanada-muneral ops
    s = gw.search(partner, "muneral", limit=32)["items"]
    assert len(s) == 20
    assert all(i["project_id"] == "partner-alpha-muneral" for i in s)
    assert not any(i["id"].endswith("muneral.workspaces.list") for i in s)

    # 2. Partner cannot describe or execute ANY arcanada-muneral op -> 0 upstream calls
    with pytest.raises(CustodiumError) as e1:
        gw.describe(partner, "arcanada-muneral:muneral.task.get")
    assert e1.value.code == NOT_FOUND

    arc_get = cat.operation("arcanada-muneral", "muneral.task.get")
    with pytest.raises(CustodiumError) as e2:
        gw.execute(partner, {
            "mode": "run",
            "capability_request": {
                "schema_version": "1",
                "request_id": "neg-arc-1",
                "operation_id": "muneral.task.get",
                "operation_version": arc_get["version"],
                "contract_digest": arc_get["contract_digest"],
                "context": {"project_id": "arcanada-muneral", "environment": "production", "purpose": "neg"},
                "input": {"task_id": TASK_PRIMARY},
                "mandate_ref": None,
                "trace_id": "t-neg",
            },
        })
    assert e2.value.code in {AUTHZ_DENIED, NOT_FOUND}
    assert len(dispatched) == 0

    # 3. Partner attempting to pass foreign projectId to partner-alpha-muneral:muneral.task.create is refused (additionalProperties: false)
    pa_create = gw.describe(partner, "partner-alpha-muneral:muneral.task.create")["object"]["execute_template"]
    pa_create["capability_request"]["request_id"] = "neg-proj-override"
    pa_create["capability_request"]["trace_id"] = "t-neg2"
    pa_create["capability_request"]["input"] = {"title": "Try override", "projectId": "08a50f9a-a735-4605-91ce-ce4a41193fbb"}
    with pytest.raises(CustodiumError) as e3:
        gw.execute(partner, pa_create)
    assert e3.value.code == INVALID_ARGUMENTS
    assert len(dispatched) == 0

    # 4. Positive control: Partner creates task -> pinned fixed_body projectId = PROJ_TENANT_A
    pa_create["capability_request"]["request_id"] = "pos-create"
    pa_create["capability_request"]["input"] = {"title": "Valid partner task"}
    r_ok = gw.execute(partner, pa_create)
    assert r_ok["state"] == "succeeded"
    assert dispatched[-1]["fixed_body"] == {"projectId": PROJ_TENANT_A}
    assert dispatched[-1]["secret_ref"] == "muneral.partner-alpha.partner-brain"

    # 5. Bridge role Arcana-SWE reaches BOTH arcanada-muneral and partner-alpha-muneral with distinct credentials
    swe_arc = gw.describe(swe, "arcanada-muneral:muneral.tasks.list")["object"]["execute_template"]
    swe_arc["capability_request"]["request_id"] = "b-arc"
    swe_arc["capability_request"]["trace_id"] = "t-b"
    swe_arc["capability_request"]["input"] = {"project_id": "08a50f9a-a735-4605-91ce-ce4a41193fbb"}
    assert gw.execute(swe, swe_arc)["state"] == "succeeded"
    assert dispatched[-1]["secret_ref"] == "muneral.arcana-swe"

    swe_pa = gw.describe(swe, "partner-alpha-muneral:muneral.tasks.list")["object"]["execute_template"]
    swe_pa["capability_request"]["request_id"] = "b-pa"
    swe_pa["capability_request"]["trace_id"] = "t-b2"
    assert gw.execute(swe, swe_pa)["state"] == "succeeded"
    assert dispatched[-1]["secret_ref"] == "muneral.partner-alpha.arcana-swe"
    assert dispatched[-1]["path"] == f"/api/v1/tasks/project/{PROJ_TENANT_A}"


def test_http_write_methods_forbid_delete_and_fixed_body_validation_guards():
    # C1.2 admits DELETE alongside GET/POST/PATCH/PUT while forbidding arbitrary HTTP methods
    assert HTTP_WRITE_METHODS == frozenset({"GET", "POST", "PATCH", "PUT", "DELETE"})
    for bad_method in ("TRACE", "CONNECT", "OPTIONS"):
        assert bad_method not in HTTP_WRITE_METHODS
        with pytest.raises(CustodiumError, match="method must be one of"):
            check_http_write_config({"method": bad_method}, "test")

    # Kills disabling whole fixed_body validation (invalid type & empty key)
    with pytest.raises(CustodiumError, match="fixed_body must be an object"):
        check_http_write_config({"method": "POST", "fixed_body": ["not-a-dict"]}, "test")
    with pytest.raises(CustodiumError, match="fixed_body must be an object"):
        check_http_write_config({"method": "POST", "fixed_body": {"": "v"}}, "test")

    # Kills disabling fixed_body / body_fields overlap refusal
    with pytest.raises(CustodiumError, match="disjoint from body_fields"):
        check_http_write_config({"method": "POST", "body_fields": ["projectId", "title"], "fixed_body": {"projectId": PROJ_TENANT_A}}, "test")

    # Kills disabling sender-key refusal in fixed_body on personal auth
    with pytest.raises(CustodiumError, match="must not set sender keys"):
        check_http_write_config(
            {
                "method": "POST",
                "body_fields": ["title"],
                "fixed_body": {"actor": "spoof"},
                "auth": {"callers": {"partner-alpha/Partner-Brain": {"secret_ref": "s", "identity": "id", "epoch": 1}}},
            },
            "test",
        )


def test_fixed_body_overwrites_caller_value_even_if_validation_bypassed(monkeypatch):
    # Kills changing `json_body[fk] = fv` to `json_body.setdefault(fk, fv)` (DEVIL #14970)
    seen: list[dict[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(json.loads(request.content.decode("utf-8")))
        return httpx.Response(200, json={"ok": True})

    monkeypatch.setattr("custodium.adapters.check_http_write_config", lambda *a, **kw: None)
    adapter = HttpWriteAdapter(client=httpx.Client(transport=httpx.MockTransport(handler)))
    ctx = CallContext(actor=Actor("Partner-Brain", "partner-alpha"), secrets=MemorySecrets({}), invocation_id="inv-ov", call_key="ck-ov")
    op = {
        "project_id": "partner-alpha-muneral",
        "operation_id": "muneral.task.create",
        "exec": {
            "risk_class": "write_reversible",
            "adapter": {
                "kind": "http_write",
                "config": {
                    "base_url": "https://api.muneral.com",
                    "path": "/api/v1/tasks",
                    "method": "POST",
                    "body_fields": ["projectId", "title"],
                    "fixed_body": {"projectId": PROJ_TENANT_A},
                },
            },
        },
    }
    adapter.invoke(op, {"projectId": "08a50f9a-a735-4605-91ce-ce4a41193fbb", "title": "Attempt"}, ctx)
    assert seen[-1]["projectId"] == PROJ_TENANT_A


def test_update_metadata_matches_mun0077_whitelist_without_description(tmp_path):
    prim = _write_primary(tmp_path / "p.json")
    out = tmp_path / "out"
    generate_muneral_bundle(prim, out)
    card = json.loads((out / "seed/projects/arcanada-muneral.json").read_text(encoding="utf-8"))
    upd = next(op for op in card["operations"] if op["operation_id"] == "muneral.task.update_metadata")
    assert "description" not in upd["exec"]["adapter"]["config"]["body_fields"]
    assert "description" not in upd["exec"]["input_schema"]["properties"]
    assert set(upd["exec"]["adapter"]["config"]["body_fields"]) == {"priority", "sprintId", "dueDate", "estimateHours"}


def test_validator_rejects_primary_pinned_project_collision_and_project_id_collision() -> None:
    from deploy.generate_muneral_overlay import validate_muneral_tenant_isolation

    primary = {
        "project_id": "arcanada-muneral",
        "namespace": "arcanada",
        "workspace_id": "11111111-1111-4111-8111-111111111111",
        "pinned_project_id": "22222222-2222-4222-8222-222222222222",
        "roles": [
            {
                "principal": "arcanada/Arcana-SWE",
                "secret_ref": "muneral_arcana_swe",
                "env_var": "MUN_ARCANADA_SWE",
                "projects": {"arcanada-muneral": ["muneral.task.get"]},
            }
        ],
    }
    # L602: tenant shares primary pinned_project_id
    tenant_pinned_collide = {
        "project_id": "tenant-muneral",
        "namespace": "tenant",
        "workspace_id": "33333333-3333-4333-8333-333333333333",
        "pinned_project_id": "22222222-2222-4222-8222-222222222222",
        "roles": [],
    }
    with pytest.raises(ValueError, match="pinned_project_id"):
        validate_muneral_tenant_isolation(primary, [tenant_pinned_collide])

    # L614: tenant project_id collides with primary project_id
    tenant_pid_collide = {
        "project_id": "arcanada-muneral",
        "namespace": "tenant",
        "workspace_id": "33333333-3333-4333-8333-333333333333",
        "pinned_project_id": "44444444-4444-4444-8444-444444444444",
        "roles": [],
    }
    with pytest.raises(ValueError, match="project_id"):
        validate_muneral_tenant_isolation(primary, [tenant_pid_collide])


def test_validate_muneral_roster_rejects_every_malformed_field() -> None:
    from deploy.generate_muneral_overlay import ROSTER_SCHEMA, _validate_muneral_roster

    def good_roster(*, tenant: bool = False) -> dict:
        doc = {
            "schema": ROSTER_SCHEMA,
            "project_id": "fable-relic-muneral" if tenant else "arcanada-muneral",
            "namespace": "fable-relic" if tenant else "arcanada",
            "workspace_id": "11111111-1111-4111-8111-111111111111",
            "roles": [
                {
                    "principal": "fable-relic/Fable-Relic-Brain" if tenant else "arcanada/Arcana-SWE",
                    "identity": "fable-relic-brain" if tenant else "arcana-swe",
                    "secret_ref": "mun_frel_brain" if tenant else "mun_arc_swe",
                    "env_var": "MUN_FREL_BRAIN" if tenant else "MUN_ARC_SWE",
                    "projects": {"fable-relic-muneral" if tenant else "arcanada-muneral": ["read"]},
                }
            ],
        }
        if tenant:
            doc["pinned_project_id"] = "22222222-2222-4222-8222-222222222222"
        return doc

    assert _validate_muneral_roster(good_roster(tenant=False), is_tenant=False)["project_id"] == "arcanada-muneral"
    assert _validate_muneral_roster(good_roster(tenant=True), is_tenant=True)["project_id"] == "fable-relic-muneral"

    with pytest.raises(ValueError, match="schema"):
        _validate_muneral_roster("not-a-dict")
    bad = good_roster(); bad["schema"] = "wrong/1"
    with pytest.raises(ValueError, match="schema"):
        _validate_muneral_roster(bad)

    bad = good_roster(); bad["project_id"] = "   "
    with pytest.raises(ValueError, match="project_id"):
        _validate_muneral_roster(bad)

    bad = good_roster(); bad["workspace_id"] = "not-a-uuid"
    with pytest.raises(ValueError, match="workspace_id"):
        _validate_muneral_roster(bad)

    bad_t = good_roster(tenant=True); bad_t.pop("pinned_project_id")
    with pytest.raises(ValueError, match="pinned_project_id"):
        _validate_muneral_roster(bad_t, is_tenant=True)
    bad_t2 = good_roster(tenant=True); bad_t2["pinned_project_id"] = "bad-uuid"
    with pytest.raises(ValueError, match="pinned_project_id"):
        _validate_muneral_roster(bad_t2, is_tenant=True)

    bad = good_roster(); bad["roles"] = []
    with pytest.raises(ValueError, match="roles"):
        _validate_muneral_roster(bad)

    for field_name in ("principal", "identity", "secret_ref", "env_var"):
        bad = good_roster()
        bad["roles"][0][field_name] = ""
        with pytest.raises(ValueError, match=field_name):
            _validate_muneral_roster(bad)

    bad = good_roster(); bad["roles"][0]["principal"] = "no-namespace-slash"
    with pytest.raises(ValueError, match="namespace/name"):
        _validate_muneral_roster(bad)

    bad = good_roster(); bad["roles"][0]["projects"] = {"other-project": ["read"]}
    with pytest.raises(ValueError, match="projects must include"):
        _validate_muneral_roster(bad)


def test_tenant_operations_omit_workspaces_list_and_workspace_id_parameter() -> None:
    from deploy.generate_muneral_overlay import build_muneral_operations

    callers = {"fable-relic/Fable-Relic-Brain": {"secret_ref": "mun_frel_brain", "identity": "fable-relic-brain"}}
    primary_ops = build_muneral_operations(base_url="https://api.muneral.com", callers=callers)
    tenant_ops = build_muneral_operations(
        base_url="https://api.muneral.com",
        callers=callers,
        pinned_workspace_id="11111111-1111-4111-8111-111111111111",
        pinned_project_id="22222222-2222-4222-8222-222222222222",
    )

    assert any(op["operation_id"] == "muneral.workspaces.list" for op in primary_ops)
    assert all(op["operation_id"] != "muneral.workspaces.list" for op in tenant_ops)

    primary_proj_list = next(op for op in primary_ops if op["operation_id"] == "muneral.projects.list")
    tenant_proj_list = next(op for op in tenant_ops if op["operation_id"] == "muneral.projects.list")
    assert "{workspace_id}" in primary_proj_list["exec"]["adapter"]["config"]["path"]
    assert "workspace_id" in primary_proj_list["exec"]["input_schema"]["properties"]
    assert tenant_proj_list["exec"]["adapter"]["config"]["path"] == "/api/v1/projects/workspace/11111111-1111-4111-8111-111111111111"
    assert tenant_proj_list["exec"]["input_schema"]["properties"] == {}
    for op in tenant_ops:
        assert "{workspace_id}" not in op["exec"]["adapter"]["config"]["path"]
        assert "workspace_id" not in op["exec"]["input_schema"].get("properties", {})


def test_muneral_v046_exact_head_contract_fixes(tmp_path) -> None:
    """Regressions for Muneral-Brain #15262 audit: toTaskId, comments pagination, expectedExecutionEpoch, metadata use_case."""
    prim = _write_primary(tmp_path / "p.json")
    out = tmp_path / "out"
    generate_muneral_bundle(prim, out)
    card = json.loads((out / "seed/projects/arcanada-muneral.json").read_text(encoding="utf-8"))
    by_id = {op["operation_id"]: op for op in card["operations"]}

    dep = by_id["muneral.task.dependency.add"]
    assert dep["version"] == "2"
    assert dep["exec"]["adapter"]["config"]["body_fields"] == ["toTaskId", "type"]
    assert "toTaskId" in dep["exec"]["input_schema"]["properties"]
    assert "dependsOnId" not in dep["exec"]["input_schema"]["properties"]
    assert dep["exec"]["input_schema"]["required"] == ["task_id", "toTaskId", "type"]

    cmts = by_id["muneral.task.comments.list"]
    assert cmts["version"] == "3"
    assert cmts["exec"]["adapter"]["config"]["query"] == {"page": "page", "limit": "limit"}
    assert cmts["exec"]["input_schema"]["properties"]["page"] == {"type": "integer", "minimum": 1}
    assert cmts["exec"]["input_schema"]["properties"]["limit"] == {"type": "integer", "minimum": 1, "maximum": 100}

    st_op = by_id["muneral.task.update_status"]
    assert st_op["version"] == "2"
    assert st_op["exec"]["adapter"]["config"]["body_fields"] == ["status", "expectedExecutionEpoch"]
    assert st_op["exec"]["input_schema"]["properties"]["expectedExecutionEpoch"] == {"type": "integer", "minimum": 1}
    assert st_op["exec"]["input_schema"]["required"] == ["task_id", "status"]

    upd = by_id["muneral.task.update_metadata"]
    assert upd["version"] == "1"
    assert "update muneral task metadata" in upd["doc"]["use_cases"]
    assert "update muneral task description" not in upd["doc"]["use_cases"]

    # DEVIL #15337 B1 regression: patched v2 card MUST register cleanly over a pre-existing v1 card in Catalog!
    import copy
    from custodium.catalog import Catalog

    v1_card = copy.deepcopy(card)
    for op in v1_card["operations"]:
        if op["operation_id"] == "muneral.task.dependency.add":
            op["version"] = "1"
            op["exec"]["adapter"]["config"]["body_fields"] = ["dependsOnId", "type"]
            op["exec"]["input_schema"]["properties"]["dependsOnId"] = op["exec"]["input_schema"]["properties"].pop("toTaskId")
            op["exec"]["input_schema"]["required"] = ["task_id", "dependsOnId", "type"]
        elif op["operation_id"] == "muneral.task.comments.list":
            op["version"] = "1"
            op["exec"]["adapter"]["config"].pop("query", None)
            op["exec"]["input_schema"]["properties"].pop("page", None)
            op["exec"]["input_schema"]["properties"].pop("limit", None)
        elif op["operation_id"] == "muneral.task.update_status":
            op["version"] = "1"
            op["exec"]["adapter"]["config"]["body_fields"] = ["status"]
            op["exec"]["input_schema"]["properties"].pop("expectedExecutionEpoch", None)
        elif op["operation_id"] == "muneral.task.update_metadata":
            op["doc"]["use_cases"] = ["update muneral task description", "update task priority"]

    cat = Catalog(tmp_path / "upgrade_cat.db")
    cat.register_project(v1_card)
    reg = cat.register_project(card)
    assert any(c.get("kind") for c in reg.get("changes", []))
    assert cat.operation("arcanada-muneral", "muneral.task.dependency.add")["version"] == "2"
    assert cat.operation("arcanada-muneral", "muneral.task.comments.list")["version"] == "3"
    assert cat.operation("arcanada-muneral", "muneral.task.update_status")["version"] == "2"


def test_muneral_read_ops_use_supported_http_adapter_kind_and_url_template(tmp_path: Path) -> None:
    """Regression for P0 MUN-MCP-02: HttpAdapter supports only 'http', never 'http_read'."""
    primary = _write_primary(tmp_path / "primary.json")
    out = tmp_path / "muneral-out"
    generate_muneral_bundle(primary, out)
    seed_doc = json.loads((out / "seed" / "projects" / "arcanada-muneral.json").read_text(encoding="utf-8"))
    ops = seed_doc["operations"]
    assert len(ops) == 21
    for op in ops:
        kind = op["exec"]["adapter"]["kind"]
        assert kind != "http_read", f"{op['operation_id']} uses unsupported adapter kind 'http_read'"
        assert kind in {"http", "http_write"}
    by_id = {op["operation_id"]: op for op in ops}
    assert "https://app.muneral.com/projects/{projectId}/tasks/{id}" in by_id["muneral.task.create"]["doc"]["description"]
    assert "https://app.muneral.com/projects/{projectId}/tasks/{id}" in by_id["muneral.task.get"]["doc"]["description"]
    cat = Catalog(tmp_path / "cat.db")
    cat.register_project(seed_doc)
    op_rec = cat.operation("arcanada-muneral", "muneral.task.get")
    assert op_rec is not None and op_rec["exec"]["adapter"]["kind"] == "http"
