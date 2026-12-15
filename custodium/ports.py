"""Provider ports. A deployment binds each port to its own identity, policy, secret and target systems.

The portable release ships file-backed implementations for development and self-hosting. They
are explicit: nothing falls back to a development identity or grant when a real port fails.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

from .catalog import RISK_ORDER


def _refuse_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """json object_pairs_hook: a repeated key would let a later grant silently replace an earlier one."""
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError(f"duplicate JSON key: {key!r}")
        out[key] = value
    return out


@dataclass(frozen=True)
class Actor:
    actor_id: str
    namespace: str
    audience: str = "custodium"
    expires_at: str | None = None

    @property
    def principal(self) -> str:
        """The namespace-qualified identity that owns invocations and keys policy grants."""
        return f"{self.namespace}/{self.actor_id}"


class AuthPort(Protocol):
    def authenticate(self, bearer: str) -> Actor | None: ...


class PolicyPort(Protocol):
    def visible_projects(self, actor: Actor) -> set[str]: ...
    def allows(
        self,
        actor: Actor,
        project_id: str,
        risk_class: str,
        required_capabilities: Sequence[str] = (),
    ) -> bool: ...
    def allows_program(self, actor: Actor, program_id: str) -> bool: ...


def actor_capabilities(actor: Actor) -> frozenset[str] | None:
    """Return the actor's attached named-capability set when present, or None if unset.

    Recognizes ``actor.attributes["capabilities"]`` (explicit capability list) or
    ``actor.attributes["_auth_scopes"]`` (attached by ``AuthArcanaAuthPort``).
    A malformed non-collection value fails closed as an empty set.
    """
    attrs = getattr(actor, "attributes", None)
    if not isinstance(attrs, Mapping):
        return None
    for key in ("capabilities", "_auth_scopes"):
        if key in attrs:
            raw = attrs[key]
            if not isinstance(raw, (list, tuple, set, frozenset)):
                return frozenset()
            return frozenset(c for c in raw if isinstance(c, str) and c)
    return None


class SecretsPort(Protocol):
    def resolve(self, ref: str) -> str: ...


class TokenFileAuth:
    """Maps sha256(token) to an actor. The file never holds a token, only its digest.

    File shape: {"tokens": {"<sha256 hex>": {"actor_id": "...", "namespace": "...", "expires_at": null}}}
    """

    def __init__(self, path: str | Path) -> None:
        data = json.loads(Path(path).read_text())
        self._tokens = data.get("tokens", {})
        for rec in self._tokens.values():
            for part in ("actor_id", "namespace"):
                if not isinstance(rec.get(part), str) or not rec[part] or "/" in rec[part]:
                    # the principal is "<namespace>/<actor_id>"; a slash in either part would make two
                    # different identities spell the same principal
                    raise ValueError(f"token file: {part} must be a non-empty string without '/'")

    def authenticate(self, bearer: str) -> Actor | None:
        if not bearer:
            return None
        rec = self._tokens.get(hashlib.sha256(bearer.encode("utf-8")).hexdigest())
        if rec is None:
            return None
        exp = rec.get("expires_at")
        if exp is not None:
            from .catalog import now

            if now() >= exp:
                return None
        return Actor(actor_id=rec["actor_id"], namespace=rec["namespace"], expires_at=exp)


_COMPACT_JWS_RE = re.compile(r"^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$")


def is_compact_jws(bearer: str) -> bool:
    """Return True iff ``bearer`` has the strict 3-segment compact JWS shape."""
    return isinstance(bearer, str) and bool(_COMPACT_JWS_RE.fullmatch(bearer))


class CompositeAuthPort:
    """Dispatch bearer authentication strictly by token shape (fail-closed, zero fallthrough).

    - ``cst_`` prefix -> validated ONLY via ``token_auth`` (never falls through to OAuth).
    - Compact JWS (3 dot-separated base64url segments) -> validated ONLY via ``oauth_auth``.
    - Any other token shape -> fail closed (``None``) without invoking either backend.
    """

    def __init__(self, token_auth: AuthPort, oauth_auth: AuthPort) -> None:
        self.token_auth = token_auth
        self.oauth_auth = oauth_auth

    def authenticate(self, bearer: str) -> Actor | None:
        if not isinstance(bearer, str):
            return None
        tok = bearer.strip()
        if not tok:
            return None
        if tok.startswith("cst_"):
            return self.token_auth.authenticate(tok)
        if is_compact_jws(tok):
            return self.oauth_auth.authenticate(tok)
        return None

    def protected_resource_metadata(self) -> dict[str, Any] | None:
        fn = getattr(self.oauth_auth, "protected_resource_metadata", None)
        return fn() if callable(fn) else None

    def www_authenticate(self) -> str:
        fn = getattr(self.oauth_auth, "www_authenticate", None)
        if callable(fn):
            return fn()
        return "Bearer"


@dataclass
class FilePolicy:
    """Default-deny grants.

    {"actors": {"<namespace>/<actor_id>": {"projects": {"<project_id>": ["read", "write_reversible"]},
                                "visible": ["<project_id>"], "programs": ["<program_id>" | "*"],
                                "capabilities": ["<capability_id>"]}}}

    Grants are keyed by the namespace-qualified principal, so the same actor_id in another
    namespace gets nothing. A project the actor may not see behaves exactly like a project that does not exist. A
    visible project without the needed effect returns AUTHZ_DENIED.

    When an operation declares non-empty ``required_capabilities``, named-capability checks are always
    enforced fail-closed by default (default-deny when the required capability is absent from both the
    actor's grant ``"capabilities"`` and attached ``actor.attributes`` scopes/capabilities), regardless of
    ``enforce_capabilities``. Legacy fallback without capability fields applies only to operations with
    empty ``required_capabilities``.
    """

    actors: dict[str, dict] = field(default_factory=dict)
    enforce_capabilities: bool = False

    @classmethod
    def load(cls, path: str | Path) -> "FilePolicy":
        data = json.loads(Path(path).read_text(), object_pairs_hook=_refuse_duplicate_keys)
        return cls(
            actors=data.get("actors", {}),
            enforce_capabilities=bool(data.get("enforce_capabilities", False)),
        )

    def _grant(self, actor: Actor) -> dict:
        return self.actors.get(actor.principal, {})

    def visible_projects(self, actor: Actor) -> set[str]:
        g = self._grant(actor)
        return set(g.get("projects", {})) | set(g.get("visible", []))

    def allows(
        self,
        actor: Actor,
        project_id: str,
        risk_class: str,
        required_capabilities: Sequence[str] = (),
    ) -> bool:
        grant = self._grant(actor)
        effects = grant.get("projects", {}).get(project_id, [])
        if risk_class not in RISK_ORDER:
            return False
        if risk_class not in effects:
            return False
        if required_capabilities:
            if isinstance(required_capabilities, (str, bytes)):
                return False
            req = tuple(required_capabilities)
            if any(not isinstance(c, str) or not c for c in req):
                return False
            has_grant_caps = "capabilities" in grant
            actor_caps = actor_capabilities(actor)
            if not has_grant_caps and actor_caps is None:
                return False
            if self.enforce_capabilities or has_grant_caps:
                raw_caps = grant.get("capabilities")
                if not isinstance(raw_caps, (list, tuple, set, frozenset)):
                    return False
                granted_caps = {c for c in raw_caps if isinstance(c, str) and c}
                if not all(cap in granted_caps for cap in req):
                    return False
            if actor_caps is not None and not all(cap in actor_caps for cap in req):
                return False
        return True

    def allows_program(self, actor: Actor, program_id: str) -> bool:
        allowed = self._grant(actor).get("programs", [])
        return "*" in allowed or program_id in allowed


class EnvSecrets:
    """Resolves only the secret references the operator mapped explicitly to environment variables."""

    def __init__(self, mapping: dict[str, str] | None = None) -> None:
        self._mapping = dict(mapping or {})

    def resolve(self, ref: str) -> str:
        var = self._mapping.get(ref)
        if var is None:
            raise KeyError(f"secret reference {ref!r} is not mapped")
        value = os.environ.get(var)
        if not value:
            raise KeyError(f"secret reference {ref!r} has no value")
        return value


class MemorySecrets:
    def __init__(self, values: dict[str, str]) -> None:
        self._values = dict(values)

    def resolve(self, ref: str) -> str:
        if ref not in self._values:
            raise KeyError(f"secret reference {ref!r} is not mapped")
        return self._values[ref]


@dataclass
class CallContext:
    actor: Actor
    invocation_id: str
    call_key: str  # stable per planned call; used as the provider idempotency key
    secrets: SecretsPort


class Adapter(Protocol):
    def invoke(self, operation: dict, args: dict, ctx: CallContext) -> Any: ...

    def reconcile(self, operation: dict, args: dict, ctx: CallContext) -> tuple[bool, Any]:
        """Return (found, result) for a call whose outcome is unknown."""
        ...
