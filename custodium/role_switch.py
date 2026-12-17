"""CUST-ROLES-01 Option D Phase 1 — Central Custodium PEP for Multi-Role Cloud Connectors.

Operator-approved architecture (Pax-Arcana #14882, Consilium 5/5 Synthesis 00268005be):
- Stateless per-call explicit role resolution (compatible with `stateless_http=True`, zero changes
  to `auth-arcana` or `agent-mailbox`, byte-identical `oauth_pairs.json`).
- Single-role connections pass through untouched (`role_proof="oauth_client"`).
- Multi-role parents MUST have empty direct root grants and an explicit `child_roles` allowlist.
- Missing, unknown, or revoked child roles fail closed (`AUTHZ_DENIED` / `ROLE_REVOKED`).
- Two-tier assurance:
  * Tier 1A (`oauth_client`): dedicated per-role OAuth client or `cst_` token.
  * Tier 1B (`role_key:<key_id>`): parent-bound SHA-256 `role_key`, redacted BEFORE `arguments_digest`
    and ledger persistence. Stops cross-chat sibling impersonation; NEVER lifts D137 §4 second
    confirmation requirements.
  * Tier 2 (`claimed`): self-declared acting_role without `role_key`, capped at low-risk read/draft
    operations and hard-blocked from all D137 protected actions.
- Monotonic attenuation: effective grants = `child_grants ∩ parent_ceiling`.
- Dual-principal invocation ownership isolation: `(actor.principal, parent_actor)` check stops sibling
  chats from reading or cancelling each other's invocations.
"""
from __future__ import annotations

import copy
import hashlib
import hmac
from dataclasses import dataclass, field
from typing import Any

from .errors import AUTHZ_DENIED, INVALID_REQUEST, CustodiumError
from .ports import Actor

ROLE_REVOKED = "ROLE_REVOKED"
REDACTED_ROLE_KEY_PLACEHOLDER = "[REDACTED_ROLE_KEY]"

DEFAULT_D137_PROTECTED_OPS: frozenset[str] = frozenset(
    {
        "publisher.post.publish",
        "publisher.job.enqueue",
        "canon.write",
        "decision.record",
        "grant.modify",
        "muneral.task.update_priority",
        "deploy.production",
        "secrets.read",
    }
)


def hash_role_key(raw_key: str) -> str:
    """Compute canonical SHA-256 hex digest for a per-chat role_key (never store plaintext)."""
    if not isinstance(raw_key, str) or len(raw_key) < 16:
        raise ValueError("role_key must be a string of at least 16 characters")
    return "sha256:" + hashlib.sha256(raw_key.encode("utf-8")).hexdigest()


def redact_role_key(payload: Any) -> Any:
    """Return a deep copy of *payload* with any `role_key` stripped BEFORE digest or ledger write."""
    if isinstance(payload, dict):
        out: dict[str, Any] = {}
        for k, v in payload.items():
            if isinstance(k, str) and k.lower() == "role_key":
                continue
            out[k] = redact_role_key(v)
        return out
    if isinstance(payload, list):
        return [redact_role_key(item) for item in payload]
    return copy.deepcopy(payload)


def intersect_project_grants(
    parent_ceiling: dict[str, list[str]],
    child_grants: dict[str, list[str]],
) -> dict[str, list[str]]:
    """Monotonic attenuation: effective grants are strictly `child ∩ parent_ceiling`."""
    effective: dict[str, list[str]] = {}
    for proj, c_effs in child_grants.items():
        if proj not in parent_ceiling:
            continue
        allowed = sorted(set(c_effs) & set(parent_ceiling[proj]))
        if allowed:
            effective[proj] = allowed
    return effective


@dataclass(frozen=True)
class RoleKeyBinding:
    key_id: str
    parent_principal: str
    child_principal: str
    sha256_digest: str
    revoked: bool = False


@dataclass(frozen=True)
class MultiRoleParentConfig:
    parent_principal: str
    child_roles: tuple[str, ...]
    parent_ceiling: dict[str, list[str]]
    direct_root_grants: dict[str, list[str]] = field(default_factory=dict)
    allow_tier2_claimed: bool = False
    revoked_children: frozenset[str] = frozenset()


@dataclass(frozen=True)
class RoleResolutionResult:
    effective_actor: Actor
    parent_actor: str | None
    human_sub: str | None
    oauth_client_id: str | None
    role_proof: str  # "oauth_client" | "role_key:<key_id>" | "claimed"
    effective_grants: dict[str, list[str]]
    requires_d137_confirmation: bool
    chat_session_ref_claimed: str | None = None

    def audit_record(self) -> dict[str, Any]:
        return {
            "actor": self.effective_actor.principal,
            "parent_actor": self.parent_actor,
            "human_sub": self.human_sub,
            "oauth_client_id": self.oauth_client_id,
            "role_proof": self.role_proof,
            "requires_d137_confirmation": self.requires_d137_confirmation,
            "chat_session_ref_claimed": self.chat_session_ref_claimed,
        }


def validate_multi_role_config(
    parents: dict[str, MultiRoleParentConfig],
    *,
    excluded_namespaces: frozenset[str] = frozenset(),
) -> None:
    """Fail-closed overlay validation for Option D multi-role parent declarations."""
    for principal, cfg in parents.items():
        if "/" not in principal:
            raise ValueError(f"invalid parent principal {principal!r}")
        ns = principal.split("/", 1)[0]
        if ns in excluded_namespaces:
            raise ValueError(f"namespace {ns!r} is excluded from multi-role parent delegation")
        if cfg.direct_root_grants:
            raise ValueError(
                f"multi-role parent {principal!r} MUST have empty direct root grants (got {sorted(cfg.direct_root_grants)})"
            )
        if not cfg.child_roles:
            raise ValueError(f"multi-role parent {principal!r} must declare at least one child role")
        for child in cfg.child_roles:
            if "/" not in child:
                raise ValueError(f"invalid child principal {child!r} under {principal!r}")
            if child.split("/", 1)[0] in excluded_namespaces:
                raise ValueError(f"excluded namespace child {child!r} forbidden under {principal!r}")


def _parse_actor(principal: str) -> Actor:
    ns, name = principal.split("/", 1)
    return Actor(name, ns)


class RoleSwitchPEP:
    """Central Policy Enforcement Point for CUST-ROLES-01 Option D Phase 1."""

    def __init__(
        self,
        *,
        parents: dict[str, MultiRoleParentConfig],
        child_grants: dict[str, dict[str, list[str]]],
        role_keys: list[RoleKeyBinding] = (),
        d137_protected_ops: frozenset[str] = DEFAULT_D137_PROTECTED_OPS,
        excluded_namespaces: frozenset[str] = frozenset(),
    ) -> None:
        validate_multi_role_config(parents, excluded_namespaces=excluded_namespaces)
        self._parents = dict(parents)
        self._child_grants = {k: copy.deepcopy(v) for k, v in child_grants.items()}
        self._keys_by_pair: dict[tuple[str, str], list[RoleKeyBinding]] = {}
        for kb in role_keys:
            self._keys_by_pair.setdefault((kb.parent_principal, kb.child_principal), []).append(kb)
        self._d137_ops = d137_protected_ops

    def resolve(
        self,
        *,
        authenticated_actor: Actor,
        operation_id: str,
        risk_class: str,
        role_claim: dict[str, Any] | None = None,
        human_sub: str | None = None,
        oauth_client_id: str | None = None,
    ) -> RoleResolutionResult:
        """Resolve effective actor, assurance tier (`role_proof`), and attenuated grants for one call."""
        parent_cfg = self._parents.get(authenticated_actor.principal)

        # Single-role principals (all 40 DEVS tokens, dedicated OAuth clients) pass through untouched!
        if parent_cfg is None:
            if role_claim and role_claim.get("acting_role") and role_claim["acting_role"] != authenticated_actor.principal:
                raise CustodiumError(AUTHZ_DENIED, "single-role principal may not act as a different role")
            return RoleResolutionResult(
                effective_actor=authenticated_actor,
                parent_actor=None,
                human_sub=human_sub,
                oauth_client_id=oauth_client_id,
                role_proof="oauth_client",
                effective_grants=copy.deepcopy(self._child_grants.get(authenticated_actor.principal, {})),
                requires_d137_confirmation=False,
                chat_session_ref_claimed=None,
            )

        # Multi-role parent MUST supply an explicit acting_role on every stateless call
        if not isinstance(role_claim, dict) or not isinstance(role_claim.get("acting_role"), str) or not role_claim["acting_role"].strip():
            raise CustodiumError(AUTHZ_DENIED, "multi-role parent must declare explicit acting_role per call")

        child_principal = role_claim["acting_role"].strip()
        chat_ref = role_claim.get("chat_session_ref")
        chat_ref_str = str(chat_ref) if isinstance(chat_ref, str) and chat_ref.strip() else None

        if child_principal in parent_cfg.revoked_children:
            raise CustodiumError(ROLE_REVOKED, f"child role {child_principal!r} has been revoked")
        if child_principal not in parent_cfg.child_roles:
            raise CustodiumError(AUTHZ_DENIED, f"child role {child_principal!r} is not in parent's child_roles allowlist")

        raw_key = role_claim.get("role_key")
        is_d137_op = operation_id in self._d137_ops
        role_proof: str
        requires_d137_confirm = False

        if raw_key is not None:
            if not isinstance(raw_key, str) or len(raw_key) < 16:
                raise CustodiumError(AUTHZ_DENIED, "invalid role_key format")
            presented_digest = hash_role_key(raw_key)
            bindings = self._keys_by_pair.get((parent_cfg.parent_principal, child_principal), [])
            matched: RoleKeyBinding | None = None
            revoked_match = False
            for kb in bindings:
                if hmac.compare_digest(kb.sha256_digest, presented_digest):
                    if kb.revoked:
                        revoked_match = True
                    else:
                        matched = kb
                        break
            if revoked_match and matched is None:
                raise CustodiumError(ROLE_REVOKED, f"role_key for {child_principal!r} has been revoked")
            if matched is None:
                raise CustodiumError(AUTHZ_DENIED, f"role_key does not match ({parent_cfg.parent_principal}, {child_principal})")
            role_proof = f"role_key:{matched.key_id}"
            # Critical Pax-Arcana #14882 & DEVIL #14218 invariant: role_key NEVER lifts D137 §4 confirmation!
            if is_d137_op:
                requires_d137_confirm = True
        else:
            # Tier 2: claimed (sandbox-only, strictly barred from D137 actions & non-read unless explicitly allowed)
            if not parent_cfg.allow_tier2_claimed:
                raise CustodiumError(AUTHZ_DENIED, "role_key is required for this multi-role parent (Tier 2 claimed disabled)")
            if is_d137_op or risk_class != "read":
                raise CustodiumError(
                    AUTHZ_DENIED,
                    "Tier 2 claimed role_proof is barred from D137 protected actions and state-changing writes",
                )
            role_proof = "claimed"

        effective_grants = intersect_project_grants(
            parent_cfg.parent_ceiling,
            self._child_grants.get(child_principal, {}),
        )
        return RoleResolutionResult(
            effective_actor=_parse_actor(child_principal),
            parent_actor=parent_cfg.parent_principal,
            human_sub=human_sub,
            oauth_client_id=oauth_client_id,
            role_proof=role_proof,
            effective_grants=effective_grants,
            requires_d137_confirmation=requires_d137_confirm,
            chat_session_ref_claimed=chat_ref_str,
        )


def check_invocation_owner(
    invocation_record: dict[str, Any],
    *,
    caller_actor: str,
    caller_parent: str | None,
) -> None:
    """Enforce dual-principal invocation ownership `(actor, parent_actor)` to isolate sibling chats."""
    rec_actor = invocation_record.get("actor")
    rec_parent = invocation_record.get("parent_actor")
    if rec_actor != caller_actor or rec_parent != caller_parent:
        raise CustodiumError(AUTHZ_DENIED, "invocation does not belong to this (actor, parent_actor) principal pair")
