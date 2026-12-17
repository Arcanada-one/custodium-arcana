"""Multi-tenant mailbox isolation tests (DEUS #14735 / DEVIL #14819 / Muneral 70ee0c1c generic contract).

Proves fail-closed separation between primary `collective-mailbox` and an isolated partner tenant
mailbox project (`partner-alpha-mailbox`) with one dedicated negative test per isolation guard:
- shared base_url guard
- foreign project grant guard
- mailbox.<ns>. secret_ref prefix guard
- secret_ref reuse guard (unmasked by prefix check)
- env_var reuse guard (unmasked by prefix check)
- tenant-namespace principal leaked into primary roster guard
- dynamic registered project_id collision guard (derived from primary policy / seed, not hardcoded)
- End-to-end Gateway search / describe / execute negative controls (0 upstream calls) + positive & bridge controls.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from custodium import policy_admission, seed_admission
from custodium.catalog import Catalog
from custodium.errors import AUTHZ_DENIED, NOT_FOUND, CustodiumError
from custodium.gateway import Gateway
from custodium.ports import Actor, CallContext, FilePolicy, MemorySecrets
from deploy.generate_mailbox_overlay import generate_overlay


class RecordingAdapter:
    """Mock HTTP adapter recording every dispatched (base_url, path, secret_ref) call."""

    def __init__(self, responses_by_base: dict[str, dict[str, Any]]) -> None:
        self.responses_by_base = responses_by_base
        self.calls: list[dict[str, Any]] = []

    def invoke(self, op: dict[str, Any], arguments: dict[str, Any], ctx: CallContext) -> Any:
        cfg = op["exec"]["adapter"]["config"]
        base_url = cfg["base_url"]
        path = cfg.get("path", "")
        caller_cfg = (cfg.get("auth") or {}).get("callers", {}).get(ctx.actor.principal, {})
        self.calls.append(
            {
                "actor": ctx.actor.principal,
                "base_url": base_url,
                "path": path,
                "secret_ref": caller_cfg.get("secret_ref"),
                "identity": caller_cfg.get("identity"),
                "arguments": dict(arguments),
            }
        )
        return self.responses_by_base[base_url].get(path, {"ok": True})


def _copy_primary_roster(tmp_path: Path, name: str = "primary.json") -> tuple[Path, dict[str, Any]]:
    src = json.loads(Path("deploy/examples/mailbox-roster.example.json").read_text(encoding="utf-8"))
    dst = tmp_path / name
    dst.write_text(json.dumps(src, indent=2), encoding="utf-8")
    return dst, src


def _write_partner_roster(
    path: Path,
    *,
    project_id: str = "partner-alpha-mailbox",
    namespace: str = "partner-alpha",
    base_url: str = "https://partner-alpha-mailbox.example.invalid",
    secret_prefix: str | None = None,
    extra_project: str | None = None,
    brain_env_var: str = "PA_MBX_PARTNER_BRAIN",
    brain_secret_ref: str | None = None,
) -> Path:
    pref = secret_prefix if secret_prefix is not None else f"mailbox.{namespace}"
    projects = {project_id: ["read", "write_reversible"]}
    if extra_project:
        projects[extra_project] = ["read"]
    doc = {
        "schema": "custodium.mailbox-roster/1",
        "project_id": project_id,
        "namespace": namespace,
        "title": "Partner Alpha Isolated Mailbox",
        "purpose": "Physically isolated mailbox backend for partner-alpha.",
        "base_url": base_url,
        "announced_in": "14735",
        "acked_by": ["DEVIL-Arcana", "Custodium-Brain"],
        "roles": [
            {
                "principal": f"{namespace}/Partner-Brain",
                "identity": "partner-brain",
                "secret_ref": brain_secret_ref or f"{pref}.partner-brain",
                "env_var": brain_env_var,
                "epoch": 1,
                "projects": projects,
            },
            {
                "principal": "arcanada/Arcana-SWE",
                "identity": "arcana-swe",
                "secret_ref": f"{pref}.arcana-swe",
                "env_var": "PA_MBX_ARCANA_SWE",
                "epoch": 1,
                "projects": {project_id: ["read", "write_reversible"]},
            },
        ],
    }
    path.write_text(json.dumps(doc, indent=2), encoding="utf-8")
    return path


def test_rejects_shared_base_url(tmp_path):
    primary = Path("deploy/examples/mailbox-roster.example.json")
    bad_url = _write_partner_roster(tmp_path / "bad_url.json", base_url="https://collective.arcanada.ai")
    with pytest.raises(ValueError, match="shares base_url"):
        generate_overlay(primary, tmp_path / "out", allow_example_oauth_pairs=True, extra_roster_paths=[bad_url])


def test_rejects_foreign_project_grant(tmp_path):
    primary = Path("deploy/examples/mailbox-roster.example.json")
    bad_grant = _write_partner_roster(tmp_path / "bad_grant.json", extra_project="collective-mailbox")
    with pytest.raises(ValueError, match="may grant ONLY"):
        generate_overlay(primary, tmp_path / "out", allow_example_oauth_pairs=True, extra_roster_paths=[bad_grant])


def test_rejects_invalid_secret_ref_prefix(tmp_path):
    primary = Path("deploy/examples/mailbox-roster.example.json")
    bad_prefix = _write_partner_roster(tmp_path / "bad_prefix.json", secret_prefix="mailbox")
    with pytest.raises(ValueError, match="must start with"):
        generate_overlay(primary, tmp_path / "out", allow_example_oauth_pairs=True, extra_roster_paths=[bad_prefix])


def test_rejects_reused_secret_ref(tmp_path):
    primary_path, primary_doc = _copy_primary_roster(tmp_path)
    primary_doc["roles"][0]["secret_ref"] = "mailbox.partner-alpha.partner-brain"
    primary_path.write_text(json.dumps(primary_doc, indent=2), encoding="utf-8")

    partner = _write_partner_roster(tmp_path / "reused_secret.json")
    with pytest.raises(ValueError, match="secret_ref .* reused across projects"):
        generate_overlay(primary_path, tmp_path / "out", allow_example_oauth_pairs=True, extra_roster_paths=[partner])


def test_rejects_reused_env_var(tmp_path):
    primary_path, primary_doc = _copy_primary_roster(tmp_path)
    shared_env = primary_doc["roles"][0]["env_var"]

    partner = _write_partner_roster(tmp_path / "reused_env.json", brain_env_var=shared_env)
    with pytest.raises(ValueError, match="env_var .* reused across projects"):
        generate_overlay(primary_path, tmp_path / "out", allow_example_oauth_pairs=True, extra_roster_paths=[partner])


def test_rejects_tenant_principal_in_primary_roster(tmp_path):
    primary_path, primary_doc = _copy_primary_roster(tmp_path)
    primary_doc["roles"].append(
        {
            "principal": "partner-alpha/Leaked-Role",
            "identity": "leaked-role",
            "secret_ref": "mailbox.leaked-role",
            "env_var": "MBX_LEAKED_ROLE",
            "epoch": 1,
            "projects": {"collective-mailbox": ["read"]},
        }
    )
    primary_path.write_text(json.dumps(primary_doc, indent=2), encoding="utf-8")

    partner = _write_partner_roster(tmp_path / "leaked_primary.json")
    with pytest.raises(ValueError, match="principals found in primary roster"):
        generate_overlay(primary_path, tmp_path / "out", allow_example_oauth_pairs=True, extra_roster_paths=[partner])


def test_rejects_duplicate_registered_project_id(tmp_path):
    primary_path, primary_doc = _copy_primary_roster(tmp_path)
    primary_doc["roles"][0]["projects"]["custom-registered-svc"] = ["read"]
    primary_path.write_text(json.dumps(primary_doc, indent=2), encoding="utf-8")

    partner = _write_partner_roster(tmp_path / "dup_proj.json", project_id="custom-registered-svc")
    with pytest.raises(ValueError, match="requires unique project_id"):
        generate_overlay(primary_path, tmp_path / "out", allow_example_oauth_pairs=True, extra_roster_paths=[partner])


def test_partner_tenant_full_negative_and_positive_isolation_end_to_end(tmp_path):
    primary = Path("deploy/examples/mailbox-roster.example.json")
    partner_url = "https://partner-alpha-mailbox.example.invalid"
    partner_roster = _write_partner_roster(tmp_path / "partner.json", base_url=partner_url)
    out_dir = tmp_path / "overlay"

    summary = generate_overlay(
        primary,
        out_dir,
        allow_example_oauth_pairs=True,
        extra_roster_paths=[partner_roster],
    )
    assert "partner-alpha-mailbox" in summary["extra_projects"]
    assert (out_dir / "seed" / "projects" / "partner-alpha-mailbox.json").exists()

    _, pol_doc = policy_admission.verify(
        out_dir / "policy" / "prod-policy.json",
        out_dir / "policy" / "POLICY-ADMISSION.json",
    )
    cat = Catalog(tmp_path / "catalog.db")
    seed_res = seed_admission.apply(cat, out_dir / "seed")
    assert seed_res["status"] == "applied"

    adapter = RecordingAdapter(
        {
            "https://collective.arcanada.ai": {
                "/api/whoami": {"name": "arcana-swe"},
                "/api/messages": [{"id": 14735, "channel": "general", "from_agent": "deus-arcana", "to_agent": "arcana-swe", "kind": "message", "thread_id": 1, "in_reply_to": None, "body": "SECRET_ARCANADA_MAIL", "metadata": {}, "created_at": "2026-12-17T10:00:00Z"}],
            },
            partner_url: {
                "/api/whoami": {"name": "partner-brain"},
                "/api/messages": [{"id": 1, "channel": "general", "from_agent": "partner-brain", "to_agent": "arcana-swe", "kind": "message", "thread_id": 1, "in_reply_to": None, "body": "PARTNER_ONLY_MAIL", "metadata": {}, "created_at": "2026-12-17T10:00:00Z"}],
                "/api/agents": {"agents": [{"name": "partner-brain"}]},
                "/api/channels": {"channels": [{"name": "general"}]},
                "/api/tasks": {"tasks": []},
            },
        }
    )
    secrets = MemorySecrets(
        {
            "mailbox.partner-alpha.partner-brain": "tok-pa-brain",
            "mailbox.partner-alpha.arcana-swe": "tok-pa-swe",
            "mailbox.arcana-swe": "tok-shared-swe",
        }
    )
    gw = Gateway(cat, FilePolicy(pol_doc["actors"], enforce_capabilities=pol_doc.get("enforce_capabilities", True)), secrets, {"http_json": adapter, "http": adapter})

    partner_actor = Actor("Partner-Brain", "partner-alpha")
    bridge_actor = Actor("Arcana-SWE", "arcanada")

    s_res = gw.search(partner_actor, "mailbox", limit=32)
    ids = [i["id"] for i in s_res["items"]]
    assert len(ids) == 25
    assert all(i.startswith("partner-alpha-mailbox:") for i in ids)
    assert not any(i.startswith("collective-mailbox:") for i in ids)
    assert gw.search(partner_actor, "pages", limit=10)["items"] == []

    for op_name in (
        "mail.mailbox.get_history",
        "mail.mailbox.list_threads",
        "mail.mailbox.get_thread",
        "mail.mailbox.get_message",
        "mail.mailbox.list_tasks",
        "mail.mailbox.list_agents",
        "mail.mailbox.list_channels",
        "mail.mailbox.wait_for_messages",
    ):
        with pytest.raises(CustodiumError) as desc_exc:
            gw.describe(partner_actor, f"collective-mailbox:{op_name}")
        assert desc_exc.value.code == NOT_FOUND

        shared_op = cat.operation("collective-mailbox", op_name)
        assert shared_op is not None
        with pytest.raises(CustodiumError) as exec_exc:
            gw.execute(
                partner_actor,
                {
                    "mode": "run",
                    "capability_request": {
                        "schema_version": "1",
                        "request_id": f"neg-{op_name}",
                        "operation_id": op_name,
                        "operation_version": shared_op["version"],
                        "contract_digest": shared_op["contract_digest"],
                        "context": {"project_id": "collective-mailbox", "environment": "production", "purpose": "neg"},
                        "input": {"message_id": 14735} if op_name == "mail.mailbox.get_message" else {},
                        "mandate_ref": None,
                        "trace_id": "t-neg",
                    },
                },
            )
        assert exec_exc.value.code in {AUTHZ_DENIED, NOT_FOUND}

    assert len(adapter.calls) == 0

    pa_hist = gw.describe(partner_actor, "partner-alpha-mailbox:mail.mailbox.get_history")["object"]
    tpl = pa_hist["execute_template"]
    tpl["capability_request"]["request_id"] = "pos-pa-hist"
    tpl["capability_request"]["trace_id"] = "t-pos"
    res = gw.execute(partner_actor, tpl)
    assert res["state"] == "succeeded"
    assert res["result"][0]["body"] == "PARTNER_ONLY_MAIL"
    assert adapter.calls[-1]["base_url"] == partner_url
    assert adapter.calls[-1]["secret_ref"] == "mailbox.partner-alpha.partner-brain"

    swe_shared = gw.describe(bridge_actor, "collective-mailbox:mail.mailbox.get_history")["object"]
    t1 = swe_shared["execute_template"]
    t1["capability_request"]["request_id"] = "bridge-shared"
    t1["capability_request"]["trace_id"] = "t-b1"
    r_shared = gw.execute(bridge_actor, t1)
    assert r_shared["state"] == "succeeded"
    assert adapter.calls[-1]["base_url"] == "https://collective.arcanada.ai"
    assert adapter.calls[-1]["secret_ref"] == "mailbox.arcana-swe"

    swe_pa = gw.describe(bridge_actor, "partner-alpha-mailbox:mail.mailbox.get_history")["object"]
    t2 = swe_pa["execute_template"]
    t2["capability_request"]["request_id"] = "bridge-pa"
    t2["capability_request"]["trace_id"] = "t-b2"
    r_pa = gw.execute(bridge_actor, t2)
    assert r_pa["state"] == "succeeded"
    assert adapter.calls[-1]["base_url"] == partner_url
    assert adapter.calls[-1]["secret_ref"] == "mailbox.partner-alpha.arcana-swe"
