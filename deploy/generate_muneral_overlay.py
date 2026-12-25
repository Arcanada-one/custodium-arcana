#!/usr/bin/env python3
"""Generate deterministic Custodium Single-MCP project seed cards and policy fragments for Muneral.

Supports:
- Primary Muneral project (e.g. `arcanada-muneral`) with full 21 agent-allowed Muneral API operations.
- Isolated tenant Muneral projects (e.g. `tenant-alpha-muneral`) with hard-pinned `workspace_id`
  and `project_id` in both path templates and `fixed_body`, per-caller `mun_sk_*` credentials
  (`identity_check_path: /api/v1/agents/me`), and fail-closed `validate_muneral_tenant_isolation()`.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
from pathlib import Path
from typing import Any

ROSTER_SCHEMA = "custodium.muneral-roster/1"
# Bound to "<operation id>/1" on the primary card, for the read program mail.tick.open.
TICK_OPERATIONS = ("muneral.task.comments.list", "muneral.task.get")
DEFAULT_MUNERAL_BASE_URL = "https://api.muneral.com"
UUID_PATTERN = r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
_UUID_RE = re.compile(UUID_PATTERN)


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _uuid_schema(desc: str) -> dict[str, Any]:
    return {"type": "string", "pattern": UUID_PATTERN, "description": desc}


def _op(
    op_id: str,
    title: str,
    purpose: str,
    description: str,
    use_cases: list[str],
    risk_class: str,
    adapter_kind: str,
    adapter_cfg: dict[str, Any],
    input_schema: dict[str, Any],
    *,
    version: str = "1",
    interface: str | None = "work.tasks/1",
) -> dict[str, Any]:
    return {
        "operation_id": op_id,
        "version": version,
        "doc": {
            "title": title,
            "purpose": purpose,
            "description": description,
            "tags": ["muneral", "work-tasks", "tasks"],
            "use_cases": use_cases,
            "owner_route": "arcanada/Custodium-Brain",
        },
        "exec": {
            "input_schema": input_schema,
            "output_schema": {"type": ["object", "array", "null"]},
            "risk_class": risk_class,
            "idempotency": "read_only" if risk_class == "read" else "target_key",
            "data_class": "internal",
            "direct_call": True,
            "adapter": {"kind": adapter_kind, "config": adapter_cfg},
        },
    }


def _personal_auth(callers: dict[str, dict[str, Any]], *, check_me: bool = True) -> dict[str, Any]:
    auth: dict[str, Any] = {
        "header": "Authorization",
        "scheme": "Bearer",
        "identity_field": "name",
        "callers": callers,
    }
    if check_me:
        auth["identity_check_path"] = "/api/v1/agents/me"
    return auth


def build_muneral_operations(
    callers: dict[str, dict[str, Any]],
    base_url: str,
    *,
    pinned_workspace_id: str | None = None,
    pinned_project_id: str | None = None,
) -> list[dict[str, Any]]:
    """Build full agent-allowed Muneral API operations.

    When `pinned_workspace_id` and `pinned_project_id` are supplied (isolated tenant contour):
    - `muneral.workspaces.list` is omitted (zero cross-workspace enumeration).
    - Project/task listing and index paths hard-pin the tenant workspace & project UUIDs.
    - `muneral.task.create` hard-pins `projectId` in `fixed_body` (caller cannot pass or override `projectId`).
    """
    base = base_url.rstrip("/")
    read_auth = _personal_auth(callers, check_me=True)
    me_auth = _personal_auth(callers, check_me=False)
    write_auth = _personal_auth(callers, check_me=True)

    ops: list[dict[str, Any]] = []

    ops.append(
        _op(
            "muneral.whoami",
            "Identify authenticated Muneral agent key",
            "Verify the caller's bound Muneral agent identity and workspace via GET /api/v1/agents/me",
            "Calls GET /api/v1/agents/me using the caller's bound mun_sk_* credential.",
            ["verify muneral agent identity", "check muneral workspace binding"],
            "read",
            "http",
            {"base_url": base, "path": "/api/v1/agents/me", "auth": me_auth},
            {"type": "object", "properties": {}, "additionalProperties": False},
        )
    )

    if not pinned_workspace_id:
        ops.append(
            _op(
                "muneral.workspaces.list",
                "List Muneral workspaces",
                "List workspaces visible to the authenticated Muneral agent key",
                "Calls GET /api/v1/workspaces.",
                ["list muneral workspaces"],
                "read",
                "http",
                {"base_url": base, "path": "/api/v1/workspaces", "auth": read_auth},
                {"type": "object", "properties": {}, "additionalProperties": False},
            )
        )

    if pinned_workspace_id:
        proj_list_path = f"/api/v1/projects/workspace/{pinned_workspace_id}"
        proj_list_schema: dict[str, Any] = {"type": "object", "properties": {}, "additionalProperties": False}
    else:
        proj_list_path = "/api/v1/projects/workspace/{workspace_id}"
        proj_list_schema = {
            "type": "object",
            "properties": {"workspace_id": _uuid_schema("Muneral workspace UUID")},
            "required": ["workspace_id"],
            "additionalProperties": False,
        }
    ops.append(
        _op(
            "muneral.projects.list",
            "List Muneral projects in workspace",
            "List projects inside the caller's scoped Muneral workspace",
            "Calls GET /api/v1/projects/workspace/{workspace_id}. Tenant contours hard-pin workspace_id.",
            ["list muneral projects"],
            "read",
            "http",
            {"base_url": base, "path": proj_list_path, "auth": read_auth},
            proj_list_schema,
        )
    )

    if pinned_project_id:
        proj_get_path = f"/api/v1/projects/{pinned_project_id}"
        proj_get_schema: dict[str, Any] = {"type": "object", "properties": {}, "additionalProperties": False}
        tasks_list_path = f"/api/v1/tasks/project/{pinned_project_id}"
        tasks_index_path = f"/api/v1/tasks/project/{pinned_project_id}/index"
        proj_scoped_schema: dict[str, Any] = {"type": "object", "properties": {}, "additionalProperties": False}
    else:
        proj_get_path = "/api/v1/projects/{project_id}"
        proj_get_schema = {
            "type": "object",
            "properties": {"project_id": _uuid_schema("Muneral project UUID")},
            "required": ["project_id"],
            "additionalProperties": False,
        }
        tasks_list_path = "/api/v1/tasks/project/{project_id}"
        tasks_index_path = "/api/v1/tasks/project/{project_id}/index"
        proj_scoped_schema = {
            "type": "object",
            "properties": {"project_id": _uuid_schema("Muneral project UUID")},
            "required": ["project_id"],
            "additionalProperties": False,
        }

    ops.extend(
        [
            _op(
                "muneral.project.get",
                "Get Muneral project metadata",
                "Read project metadata for a scoped Muneral project",
                "Calls GET /api/v1/projects/{project_id}. Tenant contours hard-pin project_id.",
                ["get muneral project metadata"],
                "read",
                "http",
                {"base_url": base, "path": proj_get_path, "auth": read_auth},
                proj_get_schema,
            ),
            _op(
                "muneral.tasks.list",
                "List tasks in Muneral project",
                "List tasks in a Muneral project visible to this agent key",
                "Calls GET /api/v1/tasks/project/{project_id}. Tenant contours hard-pin project_id.",
                ["list muneral tasks", "list project tasks"],
                "read",
                "http",
                {"base_url": base, "path": tasks_list_path, "auth": read_auth},
                proj_scoped_schema,
            ),
            _op(
                "muneral.tasks.index",
                "Read Muneral project task index (MUN-0052)",
                "Read project-wide task index (ids, status, title hashes) when MUN-0052 grant is active",
                "Calls GET /api/v1/tasks/project/{project_id}/index. Tenant contours hard-pin project_id.",
                ["read muneral project index"],
                "read",
                "http",
                {"base_url": base, "path": tasks_index_path, "auth": read_auth},
                proj_scoped_schema,
            ),
            _op(
                "muneral.tasks.my_tasks",
                "List tasks assigned to caller",
                "List tasks assigned to the authenticated Muneral agent key in its workspace",
                "Calls GET /api/v1/agents/tasks.",
                ["list my muneral tasks"],
                "read",
                "http",
                {"base_url": base, "path": "/api/v1/agents/tasks", "auth": read_auth},
                {"type": "object", "properties": {}, "additionalProperties": False},
            ),
            _op(
                "muneral.task.get",
                "Get single Muneral task",
                "Fetch full details of a Muneral task by UUID (workspace-enforced by AgentTaskScopeGuard)",
                "Calls GET /api/v1/tasks/{task_id}. Foreign workspace tasks return HTTP 403. Canonical UI URL template: https://app.muneral.com/projects/{projectId}/tasks/{id}.",
                ["get muneral task", "read task details"],
                "read",
                "http",
                {"base_url": base, "path": "/api/v1/tasks/{task_id}", "auth": read_auth},
                {
                    "type": "object",
                    "properties": {"task_id": _uuid_schema("Muneral task UUID")},
                    "required": ["task_id"],
                    "additionalProperties": False,
                },
            ),
        ]
    )

    create_props: dict[str, Any] = {
        "title": {"type": "string", "minLength": 1, "maxLength": 500},
        "description": {"type": "string", "maxLength": 65536},
        "priority": {"type": "string", "enum": ["critical", "high", "medium", "low"]},
        "status": {"type": "string", "enum": ["todo", "in_progress", "review", "done"]},
        "parentId": _uuid_schema("Optional parent epic/task UUID"),
        "contractDigest": {"type": "string", "pattern": r"^sha256:[0-9a-f]{64}$"},
    }
    create_body_fields = ["title", "description", "priority", "status", "parentId", "contractDigest"]
    create_required = ["title"]
    create_cfg: dict[str, Any] = {
        "base_url": base,
        "path": "/api/v1/tasks",
        "method": "POST",
        "auth": write_auth,
        "body_fields": create_body_fields,
        "forward_idempotency_key": True,
    }
    if pinned_project_id:
        create_cfg["fixed_body"] = {"projectId": pinned_project_id}
    else:
        create_props["projectId"] = _uuid_schema("Target Muneral project UUID")
        create_body_fields.insert(0, "projectId")
        create_required.insert(0, "projectId")

    ops.extend(
        [
            _op(
                "muneral.task.create",
                "Create Muneral task",
                "Create a new task in Muneral (hard-pinned to tenant project on isolated contours)",
                "Calls POST /api/v1/tasks. On isolated tenant contours projectId is fixed server-side and cannot be overridden. Response returns id and projectId (no url field); build UI links as https://app.muneral.com/projects/{projectId}/tasks/{id}.",
                ["create muneral task", "create work item"],
                "write_reversible",
                "http_write",
                create_cfg,
                {
                    "type": "object",
                    "properties": create_props,
                    "required": create_required,
                    "additionalProperties": False,
                },
            ),
            _op(
                "muneral.task.update_metadata",
                "Update Muneral task metadata (MUN-0077)",
                "Update agent-safe metadata fields (priority, sprintId, dueDate, estimateHours) on a Muneral task",
                "Calls PATCH /api/v1/tasks/{task_id}.",
                ["update muneral task metadata", "update task priority"],
                "write_reversible",
                "http_write",
                {
                    "base_url": base,
                    "path": "/api/v1/tasks/{task_id}",
                    "method": "PATCH",
                    "auth": write_auth,
                    "body_fields": ["priority", "sprintId", "dueDate", "estimateHours"],
                    "forward_idempotency_key": True,
                },
                {
                    "type": "object",
                    "properties": {
                        "task_id": _uuid_schema("Muneral task UUID"),
                        "priority": {"type": "string", "enum": ["critical", "high", "medium", "low"]},
                        "sprintId": _uuid_schema("Optional sprint UUID"),
                        "dueDate": {"type": "string"},
                        "estimateHours": {"type": "number", "minimum": 0},
                    },
                    "required": ["task_id"],
                    "additionalProperties": False,
                },
            ),
            _op(
                "muneral.task.update_status",
                "Update Muneral task status",
                "Advance or change a Muneral task status one legal state-machine step (todo/in_progress/review/done)",
                "Calls PATCH /api/v1/tasks/{task_id}/status.",
                ["update muneral task status", "move task to in_progress or done"],
                "write_reversible",
                "http_write",
                {
                    "base_url": base,
                    "path": "/api/v1/tasks/{task_id}/status",
                    "method": "PATCH",
                    "auth": write_auth,
                    "body_fields": ["status", "expectedExecutionEpoch"],
                    "forward_idempotency_key": True,
                },
                {
                    "type": "object",
                    "properties": {
                        "task_id": _uuid_schema("Muneral task UUID"),
                        "status": {"type": "string", "enum": ["todo", "in_progress", "review", "done"]},
                        "expectedExecutionEpoch": {"type": "integer", "minimum": 1},
                    },
                    "required": ["task_id", "status"],
                    "additionalProperties": False,
                },
                version="2",
            ),
            _op(
                "muneral.task.comments.list",
                "List comments on Muneral task (MUN-0078)",
                "Read comments on a Muneral task without scraping mixed activity rows",
                "Calls GET /api/v1/tasks/{task_id}/comments.",
                ["list muneral task comments", "read comments"],
                "read",
                "http",
                {
                    "base_url": base,
                    "path": "/api/v1/tasks/{task_id}/comments",
                    "query": {"page": "page", "limit": "limit"},
                    "auth": read_auth,
                },
                {
                    "type": "object",
                    "properties": {
                        "task_id": _uuid_schema("Muneral task UUID"),
                        "page": {"type": "integer", "minimum": 1},
                        "limit": {"type": "integer", "minimum": 1, "maximum": 100},
                    },
                    "required": ["task_id"],
                    "additionalProperties": False,
                },
                version="2",
            ),
            _op(
                "muneral.task.comment.add",
                "Add comment to Muneral task",
                "Post a comment on a Muneral task attributed to the caller's bound agent key",
                "Calls POST /api/v1/tasks/{task_id}/comments.",
                ["add comment to muneral task", "comment on work item"],
                "write_reversible",
                "http_write",
                {
                    "base_url": base,
                    "path": "/api/v1/tasks/{task_id}/comments",
                    "method": "POST",
                    "auth": write_auth,
                    "body_fields": ["body"],
                    "forward_idempotency_key": True,
                },
                {
                    "type": "object",
                    "properties": {
                        "task_id": _uuid_schema("Muneral task UUID"),
                        "body": {"type": "string", "minLength": 1, "maxLength": 65536},
                    },
                    "required": ["task_id", "body"],
                    "additionalProperties": False,
                },
            ),
            _op(
                "muneral.task.activity",
                "List activity log of Muneral task",
                "Read status transitions, comments, and audit history for a Muneral task",
                "Calls GET /api/v1/tasks/{task_id}/activity.",
                ["read muneral task activity"],
                "read",
                "http",
                {
                    "base_url": base,
                    "path": "/api/v1/tasks/{task_id}/activity",
                    "query": {"limit": "limit", "page": "page"},
                    "auth": read_auth,
                },
                {
                    "type": "object",
                    "properties": {
                        "task_id": _uuid_schema("Muneral task UUID"),
                        "limit": {"type": "integer", "minimum": 1, "maximum": 200},
                        "page": {"type": "integer", "minimum": 1},
                    },
                    "required": ["task_id"],
                    "additionalProperties": False,
                },
            ),
            _op(
                "muneral.task.dependencies.list",
                "List dependencies of Muneral task",
                "Read dependency edges (depends_on, blocks, related_to, duplicates) for a task",
                "Calls GET /api/v1/tasks/{task_id}/dependencies.",
                ["list muneral task dependencies"],
                "read",
                "http",
                {"base_url": base, "path": "/api/v1/tasks/{task_id}/dependencies", "auth": read_auth},
                {
                    "type": "object",
                    "properties": {"task_id": _uuid_schema("Muneral task UUID")},
                    "required": ["task_id"],
                    "additionalProperties": False,
                },
            ),
            _op(
                "muneral.task.dependency.add",
                "Add dependency edge between Muneral tasks",
                "Link two Muneral tasks with depends_on, blocks, related_to, or duplicates",
                "Calls POST /api/v1/tasks/{task_id}/dependencies.",
                ["add muneral task dependency", "link tasks"],
                "write_reversible",
                "http_write",
                {
                    "base_url": base,
                    "path": "/api/v1/tasks/{task_id}/dependencies",
                    "method": "POST",
                    "auth": write_auth,
                    "body_fields": ["toTaskId", "type"],
                    "forward_idempotency_key": True,
                },
                {
                    "type": "object",
                    "properties": {
                        "task_id": _uuid_schema("Source Muneral task UUID"),
                        "toTaskId": _uuid_schema("Target Muneral task UUID"),
                        "type": {"type": "string", "enum": ["depends_on", "blocks", "related_to", "duplicates"]},
                    },
                    "required": ["task_id", "toTaskId", "type"],
                    "additionalProperties": False,
                },
                version="2",
            ),
            _op(
                "muneral.task.readiness",
                "Check Muneral task readiness",
                "Check whether a task's dependencies are satisfied",
                "Calls GET /api/v1/tasks/{task_id}/readiness.",
                ["check task readiness"],
                "read",
                "http",
                {"base_url": base, "path": "/api/v1/tasks/{task_id}/readiness", "auth": read_auth},
                {
                    "type": "object",
                    "properties": {"task_id": _uuid_schema("Muneral task UUID")},
                    "required": ["task_id"],
                    "additionalProperties": False,
                },
            ),
            _op(
                "muneral.task.assignees.list",
                "List assignees on Muneral task (MUN-0081)",
                "Read agent assignments on a Muneral task",
                "Calls GET /api/v1/tasks/{task_id}/assignees.",
                ["list muneral task assignees"],
                "read",
                "http",
                {"base_url": base, "path": "/api/v1/tasks/{task_id}/assignees", "auth": read_auth},
                {
                    "type": "object",
                    "properties": {"task_id": _uuid_schema("Muneral task UUID")},
                    "required": ["task_id"],
                    "additionalProperties": False,
                },
            ),
            _op(
                "muneral.task.assign",
                "Assign agent to Muneral task (MUN-0051)",
                "Assign an agent role (executor or reviewer) to a Muneral task",
                "Calls POST /api/v1/agents/tasks/{task_id}/assign.",
                ["assign agent to muneral task"],
                "write_reversible",
                "http_write",
                {
                    "base_url": base,
                    "path": "/api/v1/agents/tasks/{task_id}/assign",
                    "method": "POST",
                    "auth": write_auth,
                    "body_fields": ["agentId", "role"],
                    "forward_idempotency_key": True,
                },
                {
                    "type": "object",
                    "properties": {
                        "task_id": _uuid_schema("Muneral task UUID"),
                        "agentId": _uuid_schema("Target Muneral agent UUID"),
                        "role": {"type": "string", "enum": ["lead", "executor", "reviewer"]},
                    },
                    "required": ["task_id", "agentId", "role"],
                    "additionalProperties": False,
                },
            ),
            _op(
                "muneral.task.checklist.list",
                "List checklist items on Muneral task (MUN-0080)",
                "Read checklist items attached to a Muneral task",
                "Calls GET /api/v1/tasks/{task_id}/checklist.",
                ["list muneral task checklist"],
                "read",
                "http",
                {"base_url": base, "path": "/api/v1/tasks/{task_id}/checklist", "auth": read_auth},
                {
                    "type": "object",
                    "properties": {"task_id": _uuid_schema("Muneral task UUID")},
                    "required": ["task_id"],
                    "additionalProperties": False,
                },
            ),
            _op(
                "muneral.task.artifacts.list",
                "List content artifacts on Muneral task",
                "Read content artifact records attached to a Muneral task",
                "Calls GET /api/v1/tasks/{task_id}/artifacts.",
                ["list muneral task artifacts"],
                "read",
                "http",
                {
                    "base_url": base,
                    "path": "/api/v1/tasks/{task_id}/artifacts",
                    "query": {"page": "page"},
                    "auth": read_auth,
                },
                {
                    "type": "object",
                    "properties": {
                        "task_id": _uuid_schema("Muneral task UUID"),
                        "page": {"type": "integer", "minimum": 1},
                    },
                    "required": ["task_id"],
                    "additionalProperties": False,
                },
            ),
        ]
    )
    return ops


def _validate_muneral_roster(doc: Any, *, is_tenant: bool = False) -> dict[str, Any]:
    if not isinstance(doc, dict) or doc.get("schema") != ROSTER_SCHEMA:
        raise ValueError(f"muneral roster must have schema {ROSTER_SCHEMA!r}")
    pid = doc.get("project_id")
    if not isinstance(pid, str) or not pid.strip():
        raise ValueError("muneral roster requires non-empty project_id")
    ws_id = doc.get("workspace_id")
    if not isinstance(ws_id, str) or not _UUID_RE.fullmatch(ws_id):
        raise ValueError(f"muneral roster {pid!r} requires valid UUID workspace_id")
    if is_tenant:
        pinned_proj = doc.get("pinned_project_id")
        if not isinstance(pinned_proj, str) or not _UUID_RE.fullmatch(pinned_proj):
            raise ValueError(f"tenant muneral roster {pid!r} requires valid UUID pinned_project_id")
    roles = doc.get("roles")
    if not isinstance(roles, list) or not roles:
        raise ValueError(f"muneral roster {pid!r} requires non-empty roles list")
    for idx, role in enumerate(roles):
        for field in ("principal", "identity", "secret_ref", "env_var"):
            v = role.get(field)
            if not isinstance(v, str) or not v.strip():
                raise ValueError(f"role #{idx}: missing {field}")
        if "/" not in role["principal"]:
            raise ValueError(f"role #{idx}: principal must be namespace/name")
        projects = role.get("projects")
        if not isinstance(projects, dict) or pid not in projects:
            raise ValueError(f"role #{idx}: projects must include {pid!r}")
    return doc


def validate_muneral_tenant_isolation(
    primary_roster: dict[str, Any],
    tenant_rosters: list[dict[str, Any]],
    *,
    registered_projects: set[str] | None = None,
) -> None:
    """Fail-closed multi-tenant Muneral isolation checks before writing any seed/policy bytes."""
    seen_projects: set[str] = {primary_roster["project_id"]}
    for r in primary_roster["roles"]:
        seen_projects.update(r["projects"].keys())
    if registered_projects:
        seen_projects.update(registered_projects)

    seen_namespaces: set[str] = {str(primary_roster.get("namespace") or "arcanada")}
    seen_workspaces: set[str] = {primary_roster["workspace_id"].lower()}
    seen_pinned_projects: set[str] = set()
    if primary_roster.get("pinned_project_id"):
        seen_pinned_projects.add(str(primary_roster["pinned_project_id"]).lower())
    primary_principals = {r["principal"] for r in primary_roster["roles"]}
    seen_secret_refs = {r["secret_ref"] for r in primary_roster["roles"]}
    seen_env_vars = {r["env_var"] for r in primary_roster["roles"]}

    for tr in tenant_rosters:
        pid = tr.get("project_id")
        ns = tr.get("namespace")
        ws = str(tr.get("workspace_id") or "").lower()
        pinned_proj = str(tr.get("pinned_project_id") or "").lower()

        if not isinstance(pid, str) or not pid.strip() or pid in seen_projects:
            raise ValueError(f"muneral tenant isolation violation: project_id {pid!r} collides or is invalid")
        if not isinstance(ns, str) or not ns.strip() or ns in seen_namespaces:
            raise ValueError(f"muneral tenant isolation violation: namespace {ns!r} collides or is invalid")
        if not _UUID_RE.fullmatch(ws) or ws in seen_workspaces:
            raise ValueError(f"muneral tenant isolation violation: project {pid!r} shares workspace_id {ws!r}")
        if not _UUID_RE.fullmatch(pinned_proj) or pinned_proj in seen_pinned_projects:
            raise ValueError(f"muneral tenant isolation violation: project {pid!r} shares pinned_project_id {pinned_proj!r}")

        seen_projects.add(pid)
        seen_namespaces.add(ns)
        seen_workspaces.add(ws)
        seen_pinned_projects.add(pinned_proj)

        ns_prefix = ns + "/"
        leaked = sorted(pr for pr in primary_principals if pr.startswith(ns_prefix))
        if leaked:
            raise ValueError(
                f"muneral tenant isolation violation: namespace {ns!r} principals found in primary Muneral roster: {leaked}"
            )

        for role in tr["roles"]:
            if set(role["projects"].keys()) != {pid}:
                raise ValueError(
                    f"muneral tenant isolation violation: tenant {pid!r} role {role['principal']!r} "
                    f"may grant ONLY {pid!r}, got {sorted(role['projects'].keys())}"
                )
            want_prefix = f"muneral.{ns}."
            if not role["secret_ref"].startswith(want_prefix):
                raise ValueError(
                    f"muneral tenant isolation violation: secret_ref {role['secret_ref']!r} must start with {want_prefix!r}"
                )
            if role["secret_ref"] in seen_secret_refs:
                raise ValueError(
                    f"muneral tenant isolation violation: secret_ref {role['secret_ref']!r} reused across contours"
                )
            if role["env_var"] in seen_env_vars:
                raise ValueError(
                    f"muneral tenant isolation violation: env_var {role['env_var']!r} reused across contours"
                )
            seen_secret_refs.add(role["secret_ref"])
            seen_env_vars.add(role["env_var"])


def generate_muneral_bundle(
    primary_roster_path: Path,
    out_dir: Path,
    *,
    tenant_roster_paths: list[Path] | None = None,
    registered_projects: set[str] | None = None,
) -> dict[str, Any]:
    """Generate deterministic Muneral project seed cards, secrets-map fragment, and policy actors fragment."""
    primary = _validate_muneral_roster(json.loads(primary_roster_path.read_text(encoding="utf-8")), is_tenant=False)
    tenants = [
        _validate_muneral_roster(json.loads(tp.read_text(encoding="utf-8")), is_tenant=True)
        for tp in (tenant_roster_paths or [])
    ]
    if tenants:
        validate_muneral_tenant_isolation(primary, tenants, registered_projects=registered_projects)

    proj_dir = out_dir / "seed" / "projects"
    proj_dir.mkdir(parents=True, exist_ok=True)
    actors: dict[str, dict[str, Any]] = {}
    secrets_map: dict[str, str] = {}
    project_shas: dict[str, str] = {}

    def _emit(roster_doc: dict[str, Any], *, is_tenant: bool) -> None:
        pid = roster_doc["project_id"]
        ns = str(roster_doc.get("namespace") or "arcanada")
        base_url = str(roster_doc.get("base_url") or DEFAULT_MUNERAL_BASE_URL)
        roles = sorted(roster_doc["roles"], key=lambda r: r["principal"])
        callers = {
            r["principal"]: {
                "secret_ref": r["secret_ref"],
                "identity": r["identity"],
                "epoch": int(r.get("epoch", 1)),
            }
            for r in roles
        }
        ops = build_muneral_operations(
            callers,
            base_url,
            pinned_workspace_id=roster_doc["workspace_id"] if is_tenant else None,
            pinned_project_id=roster_doc["pinned_project_id"] if is_tenant else None,
        )
        if not is_tenant:
            for op in ops:
                if op["operation_id"] in TICK_OPERATIONS:
                    op["exec"]["implements"] = f"{op['operation_id']}/1"
                    op["version"] = str(int(op["version"]) + 1)
        card = {
            "schema_version": "custodium.project/1",
            "namespace": ns,
            "project_id": pid,
            "title": str(roster_doc.get("title") or f"{pid} Tasks"),
            "purpose": str(roster_doc.get("purpose") or f"Muneral task API contour {pid}."),
            "owner_route": "arcanada/Custodium-Brain",
            "operations": ops,
        }
        raw = (json.dumps(card, indent=2) + "\n").encode("utf-8")
        (proj_dir / f"{pid}.json").write_bytes(raw)
        project_shas[pid] = _sha256_bytes(raw)

        for r in roles:
            pr = r["principal"]
            actors.setdefault(pr, {"projects": {}})
            for k, eff in sorted(r["projects"].items()):
                actors[pr]["projects"][k] = list(eff)
            actors[pr]["projects"] = dict(sorted(actors[pr]["projects"].items()))
            secrets_map[r["secret_ref"]] = r["env_var"]

    _emit(primary, is_tenant=False)
    for t in tenants:
        _emit(t, is_tenant=True)

    pol_path = out_dir / "muneral-policy-actors.json"
    pol_bytes = (json.dumps({"enforce_capabilities": True, "actors": dict(sorted(actors.items()))}, indent=2) + "\n").encode("utf-8")
    pol_path.write_bytes(pol_bytes)

    smap_path = out_dir / "muneral-secrets-map.json"
    smap_bytes = (json.dumps(dict(sorted(secrets_map.items())), indent=2) + "\n").encode("utf-8")
    smap_path.write_bytes(smap_bytes)

    return {
        "projects": project_shas,
        "actors_count": len(actors),
        "secrets_count": len(secrets_map),
        "policy_sha256": _sha256_bytes(pol_bytes),
        "secrets_map_sha256": _sha256_bytes(smap_bytes),
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Generate Muneral Custodium Single-MCP seed cards and isolated tenant bundles")
    ap.add_argument("--primary-roster", required=True, type=Path)
    ap.add_argument("--tenant-roster", action="append", type=Path, default=None)
    ap.add_argument("--out-dir", required=True, type=Path)
    args = ap.parse_args(argv)
    summary = generate_muneral_bundle(args.primary_roster, args.out_dir, tenant_roster_paths=args.tenant_roster)
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
