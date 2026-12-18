"""CUST-ROLES-01 Option D Phase 1 — Server/Gateway/CLI Wiring Helpers.

Applies fail-closed config loading, attenuated policy intersection, stateless per-call
role resolution, and role_key redaction across Gateway and CLI serve without modifying
auth-arcana or agent-mailbox.
"""
from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from .catalog import RISK_ORDER
from .errors import AUTHZ_DENIED, INVALID_REQUEST, CustodiumError
from .ports import Actor, PolicyPort
from .role_switch import (
    DEFAULT_D137_PROTECTED_OPS,
    MultiRoleParentConfig,
    RoleKeyBinding,
    RoleResolutionResult,
    RoleSwitchPEP,
    redact_role_key,
    validate_multi_role_config,
)


class AttenuatedPolicy:
    """Wrap a base PolicyPort so a delegated child actor cannot exceed `effective_grants`."""

    def __init__(self, base: PolicyPort, effective_actor: str, effective_grants: Mapping[str, Sequence[str]]) -> None:
        self._base = base
        self._actor = effective_actor
        self._grants: dict[str, set[str]] = {p: set(effs) for p, effs in effective_grants.items()}

    def visible_projects(self, actor: Actor) -> set[str]:
        base_vis = self._base.visible_projects(actor)
        if actor.principal != self._actor:
            return base_vis
        return base_vis & set(self._grants.keys())

    def allows(
        self,
        actor: Actor,
        project_id: str,
        risk_class: str,
        required_capabilities: Sequence[str] = (),
    ) -> bool:
        if actor.principal == self._actor:
            allowed = self._grants.get(project_id)
            if not allowed:
                return False
            req_rank = RISK_ORDER.get(risk_class, 999)
            max_rank = max((RISK_ORDER.get(r, -1) for r in allowed), default=-1)
            if req_rank > max_rank:
                return False
        return self._base.allows(actor, project_id, risk_class, required_capabilities)

    def allows_program(self, actor: Actor, program_id: str) -> bool:
        if actor.principal == self._actor and not self._grants:
            return False
        return self._base.allows_program(actor, program_id)


def extract_role_claim(
    *,
    acting_role: str | None = None,
    role_key: str | None = None,
    chat_session_ref: str | None = None,
    req: Mapping[str, Any] | None = None,
) -> dict[str, Any] | None:
    """Build a normalized role_claim dict from explicit args or a Gateway request payload."""
    claim: dict[str, Any] = {}
    if isinstance(req, Mapping):
        raw_rc = req.get("role_claim")
        if raw_rc is not None:
            if not isinstance(raw_rc, Mapping):
                raise CustodiumError(INVALID_REQUEST, "role_claim must be an object")
            claim.update(raw_rc)
        for field_name in ("acting_role", "role_key", "chat_session_ref"):
            if field_name in req and req[field_name] is not None and field_name not in claim:
                claim[field_name] = req[field_name]
    if acting_role is not None:
        claim["acting_role"] = acting_role
    if role_key is not None:
        claim["role_key"] = role_key
    if chat_session_ref is not None:
        claim["chat_session_ref"] = chat_session_ref
    return claim or None


def sanitize_execute_request(req: Mapping[str, Any]) -> dict[str, Any]:
    """Strip role_key and role_claim transport wrappers before hashing or persisting."""
    cleaned = redact_role_key(dict(req))
    cleaned.pop("role_claim", None)
    cleaned.pop("acting_role", None)
    cleaned.pop("chat_session_ref", None)
    return cleaned


def load_multi_role_pep_from_file(path: str | Path) -> RoleSwitchPEP:
    """Load and fail-closed validate a JSON multi-role configuration file."""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("multi-role config must be a JSON object")

    raw_parents = data.get("parents")
    if not isinstance(raw_parents, list) or not raw_parents:
        raise ValueError("multi-role config requires a non-empty parents list")

    parents: dict[str, MultiRoleParentConfig] = {}
    for entry in raw_parents:
        if not isinstance(entry, dict):
            raise ValueError("each parent entry must be an object")
        cfg = MultiRoleParentConfig(
            parent_principal=str(entry["parent_principal"]),
            child_roles=tuple(str(c) for c in entry.get("child_roles", [])),
            parent_ceiling={str(k): list(v) for k, v in dict(entry.get("parent_ceiling") or {}).items()},
            direct_root_grants={str(k): list(v) for k, v in dict(entry.get("direct_root_grants") or {}).items()},
            allow_tier2_claimed=bool(entry.get("allow_tier2_claimed", False)),
            revoked_children=frozenset(str(c) for c in entry.get("revoked_children", [])),
        )
        if cfg.parent_principal in parents:
            raise ValueError(f"duplicate parent_principal: {cfg.parent_principal}")
        parents[cfg.parent_principal] = cfg

    raw_keys = data.get("role_keys", [])
    if not isinstance(raw_keys, list):
        raise ValueError("role_keys must be a list")
    key_bindings: list[RoleKeyBinding] = []
    for k in raw_keys:
        if not isinstance(k, dict):
            raise ValueError("each role_keys entry must be an object")
        key_bindings.append(
            RoleKeyBinding(
                key_id=str(k["key_id"]),
                parent_principal=str(k["parent_principal"]),
                child_principal=str(k["child_principal"]),
                sha256_digest=str(k["sha256_digest"]),
                revoked=bool(k.get("revoked", False)),
            )
        )

    raw_grants = data.get("child_grants", {})
    if not isinstance(raw_grants, dict):
        raise ValueError("child_grants must be an object")
    child_grants: dict[str, dict[str, list[str]]] = {
        str(child): {str(proj): list(effs) for proj, effs in dict(proj_map).items()}
        for child, proj_map in raw_grants.items()
    }

    raw_d137 = data.get("d137_protected_ops")
    d137_ops = frozenset(str(op) for op in raw_d137) if raw_d137 is not None else DEFAULT_D137_PROTECTED_OPS
    raw_excl = data.get("excluded_namespaces")
    excluded_ns = frozenset(str(n) for n in raw_excl) if raw_excl is not None else None

    return RoleSwitchPEP(
        parents=parents,
        child_grants=child_grants,
        role_keys=key_bindings,
        d137_protected_ops=d137_ops,
        excluded_namespaces=excluded_ns if excluded_ns is not None else frozenset(),
    )


def resolve_gateway_context(
    pep: RoleSwitchPEP | None,
    base_policy: PolicyPort,
    authenticated_actor: Actor,
    role_claim: Mapping[str, Any] | None,
    *,
    operation_id: str,
    risk_class: str,
) -> tuple[Actor, PolicyPort, RoleResolutionResult | None]:
    """Resolve effective actor & attenuated policy; pass through untouched when pep is None."""
    if pep is None:
        if role_claim is not None:
            raise CustodiumError(AUTHZ_DENIED, "role switching is not enabled on this server")
        return authenticated_actor, base_policy, None
    res = pep.resolve(
        authenticated_actor=authenticated_actor,
        role_claim=dict(role_claim) if role_claim is not None else None,
        operation_id=operation_id,
        risk_class=risk_class,
    )
    if res.parent_actor is None:
        return res.effective_actor, base_policy, res
    att_policy = AttenuatedPolicy(base_policy, res.effective_actor.principal, res.effective_grants)
    return res.effective_actor, att_policy, res
