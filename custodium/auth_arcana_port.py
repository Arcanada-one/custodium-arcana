"""Dynamic AuthPort for Arcana deployments with live introspection, revocation, and binding checks.

AuthArcanaAuthPort resolves caller bearer tokens dynamically without storing raw tokens in memory
or falling back to a shared credential. It supports:
  - A revocable bound-token registry keyed by sha256(bearer), with explicit ``revoke`` and
    ``update_binding`` operations.
  - Optional live HTTP introspection / whoami verification (fail-closed on network error, redirect,
    non-2xx, malformed JSON, missing identity field, or identity mismatch).
  - ``AuthBackedPolicy`` (via ``auth.wrap_policy(policy)``) so revoking a principal or its sole
    binding immediately denies both new execution dispatch AND result release / recovery in
    ``Gateway`` with zero disclosure.
"""

from __future__ import annotations

import hashlib
import json
import threading
from dataclasses import dataclass
from typing import Any

import httpx

from .adapters import MAX_IDENTITY, check_base_url
from .catalog import now
from .ports import Actor, PolicyPort

_UNSET: Any = object()


def _token_digest(bearer: str) -> str:
    return hashlib.sha256(bearer.encode("utf-8")).hexdigest()


def _is_sha256_hex(value: str) -> bool:
    return len(value) == 64 and all(c in "0123456789abcdef" for c in value.lower())


def _validate_identity_part(value: str, name: str) -> str:
    if not isinstance(value, str) or not value or "/" in value or len(value) > MAX_IDENTITY:
        raise ValueError(f"{name} must be a non-empty string without '/' (max {MAX_IDENTITY} chars)")
    return value


@dataclass(frozen=True)
class PrincipalBinding:
    """Immutable snapshot of a principal's bound token and expected target identity."""

    actor_id: str
    namespace: str
    token_digest: str
    expected_identity: str | None = None
    audience: str = "custodium"
    epoch: int = 1
    expires_at: str | None = None
    active: bool = True

    @property
    def principal(self) -> str:
        return f"{self.namespace}/{self.actor_id}"

    @property
    def fingerprint(self) -> str:
        payload = [
            self.namespace,
            self.actor_id,
            self.audience,
            self.expected_identity or self.actor_id,
            self.epoch,
            self.token_digest,
        ]
        return hashlib.sha256(json.dumps(payload).encode("utf-8")).hexdigest()


class AuthArcanaAuthPort:
    """Dynamic ``AuthPort`` with revocable principal bindings and optional live whoami verification."""

    def __init__(
        self,
        *,
        introspection_url: str | None = None,
        introspection_header: str = "Authorization",
        introspection_scheme: str | None = "Bearer",
        identity_field: str = "name",
        timeout_s: float = 5.0,
        http_client: httpx.Client | None = None,
        default_namespace: str = "arcana",
        default_audience: str = "custodium",
        allow_unregistered_introspection: bool = False,
    ) -> None:
        if introspection_url is not None:
            # Validate scheme/host safety up front (https, or http only on loopback; no userinfo/query/fragment).
            check_base_url(introspection_url, "introspection_url")
            self._introspection_url: str | None = introspection_url
        else:
            self._introspection_url = None
        if not isinstance(identity_field, str) or not identity_field:
            raise ValueError("identity_field must be a non-empty string")
        self._introspection_header = introspection_header
        self._introspection_scheme = introspection_scheme
        self._identity_field = identity_field
        self._timeout_s = float(timeout_s)
        self._client = http_client or httpx.Client(follow_redirects=False)
        self._default_namespace = _validate_identity_part(default_namespace, "default_namespace")
        self._default_audience = default_audience
        self._allow_unregistered_introspection = bool(allow_unregistered_introspection)

        self._lock = threading.RLock()
        self._bindings_by_digest: dict[str, PrincipalBinding] = {}
        self._current_by_principal: dict[str, PrincipalBinding] = {}
        self._revoked_tokens: set[str] = set()
        self._revoked_principals: set[str] = set()

    def register_binding(
        self,
        bearer: str,
        *,
        actor_id: str,
        namespace: str | None = None,
        expected_identity: str | None = None,
        audience: str | None = None,
        epoch: int = 1,
        expires_at: str | None = None,
    ) -> PrincipalBinding:
        """Bind a caller bearer token (stored only as sha256 digest) to a principal."""
        if not isinstance(bearer, str) or not bearer.strip():
            raise ValueError("bearer token must be a non-empty string")
        ns = _validate_identity_part(namespace or self._default_namespace, "namespace")
        aid = _validate_identity_part(actor_id, "actor_id")
        if expected_identity is not None:
            _validate_identity_part(expected_identity, "expected_identity")
        if type(epoch) is not int or epoch < 0:
            raise ValueError("epoch must be a non-negative integer")
        tdig = _token_digest(bearer.strip())
        binding = PrincipalBinding(
            actor_id=aid,
            namespace=ns,
            token_digest=tdig,
            expected_identity=expected_identity or aid,
            audience=audience or self._default_audience,
            epoch=epoch,
            expires_at=expires_at,
            active=True,
        )
        with self._lock:
            if tdig in self._revoked_tokens:
                raise ValueError("cannot register a previously revoked token")
            if binding.principal in self._revoked_principals:
                raise ValueError(f"principal {binding.principal!r} is revoked")
            prev = self._current_by_principal.get(binding.principal)
            if prev is not None and prev.token_digest != tdig:
                self._bindings_by_digest.pop(prev.token_digest, None)
                self._revoked_tokens.add(prev.token_digest)
            self._bindings_by_digest[tdig] = binding
            self._current_by_principal[binding.principal] = binding
        return binding

    def update_binding(
        self,
        principal: str,
        *,
        bearer: str | None = None,
        expected_identity: str | None = _UNSET,
        epoch: int | None = None,
        expires_at: str | None = _UNSET,
        audience: str | None = None,
        invalidate_previous_token: bool = True,
    ) -> PrincipalBinding:
        """Update an existing principal's binding, bumping epoch and invalidating replaced tokens.

        Revoked principals remain revoked (fail-closed) and cannot be silently reactivated here.
        """
        with self._lock:
            if principal in self._revoked_principals:
                raise ValueError(f"principal {principal!r} is revoked")
            current = self._current_by_principal.get(principal)
            if current is None:
                raise KeyError(f"unknown principal {principal!r}")
            new_epoch = current.epoch + 1 if epoch is None else epoch
            if type(new_epoch) is not int or new_epoch < current.epoch:
                raise ValueError("epoch must be an integer >= current epoch")
            if bearer is not None:
                if not isinstance(bearer, str) or not bearer.strip():
                    raise ValueError("bearer token must be a non-empty string")
                new_tdig = _token_digest(bearer.strip())
                if new_tdig in self._revoked_tokens:
                    raise ValueError("cannot re-bind a revoked token")
            else:
                new_tdig = current.token_digest
            new_identity = current.expected_identity if expected_identity is _UNSET else expected_identity
            if new_identity is not None:
                _validate_identity_part(new_identity, "expected_identity")
            new_expires = current.expires_at if expires_at is _UNSET else expires_at
            updated = PrincipalBinding(
                actor_id=current.actor_id,
                namespace=current.namespace,
                token_digest=new_tdig,
                expected_identity=new_identity,
                audience=audience or current.audience,
                epoch=new_epoch,
                expires_at=new_expires,
                active=True,
            )
            if invalidate_previous_token and current.token_digest != new_tdig:
                self._bindings_by_digest.pop(current.token_digest, None)
                self._revoked_tokens.add(current.token_digest)
            self._bindings_by_digest[new_tdig] = updated
            self._current_by_principal[principal] = updated
            return updated

    def revoke(self, token_or_principal: str) -> bool:
        """Immediately revoke a principal ('<namespace>/<actor_id>'), raw bearer token, or token digest.

        Returns True if a known principal or token was revoked (or newly added to the deny set).
        """
        if not isinstance(token_or_principal, str) or not token_or_principal.strip():
            return False
        target = token_or_principal.strip()
        with self._lock:
            # 1. Principal form: "<namespace>/<actor_id>"
            if target.count("/") == 1 and all(target.split("/")):
                self._revoked_principals.add(target)
                cur = self._current_by_principal.pop(target, None)
                if cur is not None:
                    self._revoked_tokens.add(cur.token_digest)
                    self._bindings_by_digest.pop(cur.token_digest, None)
                for dig, b in list(self._bindings_by_digest.items()):
                    if b.principal == target:
                        self._revoked_tokens.add(dig)
                        self._bindings_by_digest.pop(dig, None)
                return True

            # 2. Raw bearer token or pre-hashed sha256 digest
            tdig = target.lower() if _is_sha256_hex(target) and target.lower() in self._bindings_by_digest else _token_digest(target)
            self._revoked_tokens.add(tdig)
            binding = self._bindings_by_digest.pop(tdig, None)
            if binding is not None:
                cur = self._current_by_principal.get(binding.principal)
                if cur is not None and cur.token_digest == tdig:
                    self._current_by_principal.pop(binding.principal, None)
                # If no other active binding remains for this principal, mark the principal revoked
                # so result release and recovery are immediately denied as well.
                if binding.principal not in self._current_by_principal:
                    self._revoked_principals.add(binding.principal)
                return True
            return True

    def is_principal_active(self, principal: str) -> bool:
        """Return True iff the principal is not revoked and (when using registry mode) has an active,
        unexpired binding."""
        with self._lock:
            if principal in self._revoked_principals:
                return False
            cur = self._current_by_principal.get(principal)
            if cur is None:
                return self._allow_unregistered_introspection and self._introspection_url is not None
            if not cur.active or cur.token_digest in self._revoked_tokens:
                return False
            if cur.expires_at is not None and now() >= cur.expires_at:
                return False
            return True

    def binding_for(self, principal: str) -> PrincipalBinding | None:
        with self._lock:
            if principal in self._revoked_principals:
                return None
            return self._current_by_principal.get(principal)

    def wrap_policy(self, policy: PolicyPort) -> "AuthBackedPolicy":
        """Wrap a PolicyPort so revoking a principal immediately denies dispatch and result release."""
        return AuthBackedPolicy(policy, self)

    def _introspect(self, bearer: str) -> str | None:
        """Verify bearer token against the configured live introspection/whoami endpoint. Fails closed."""
        assert self._introspection_url is not None
        headers = {"Accept": "application/json", "User-Agent": "custodium/0.1"}
        if self._introspection_scheme:
            headers[self._introspection_header] = f"{self._introspection_scheme} {bearer}"
        else:
            headers[self._introspection_header] = bearer
        try:
            resp = self._client.get(
                self._introspection_url,
                headers=headers,
                timeout=self._timeout_s,
                follow_redirects=False,
            )
        except httpx.HTTPError:
            return None
        if not 200 <= resp.status_code < 300:
            return None
        try:
            body = resp.json()
        except ValueError:
            return None
        if not isinstance(body, dict):
            return None
        seen = body.get(self._identity_field)
        if not isinstance(seen, str) or not seen or len(seen) > MAX_IDENTITY or "/" in seen:
            return None
        return seen

    def authenticate(self, bearer: str) -> Actor | None:
        """Authenticate a bearer token dynamically. Fails closed on unknown, revoked, expired,
        changed-binding, or wrong-identity callers."""
        if not isinstance(bearer, str):
            return None
        tok = bearer.strip()
        if not tok:
            return None
        tdig = _token_digest(tok)

        with self._lock:
            if tdig in self._revoked_tokens:
                return None
            binding = self._bindings_by_digest.get(tdig)
            if binding is not None:
                if not binding.active or binding.principal in self._revoked_principals:
                    return None
                if binding.expires_at is not None and now() >= binding.expires_at:
                    return None
                cur = self._current_by_principal.get(binding.principal)
                if cur is None or cur.token_digest != tdig or cur.fingerprint != binding.fingerprint:
                    return None
            elif not (self._introspection_url and self._allow_unregistered_introspection):
                return None

        if self._introspection_url is not None:
            seen = self._introspect(tok)
            if seen is None:
                return None
            if binding is not None:
                want = binding.expected_identity or binding.actor_id
                if seen != want:
                    return None
                # Re-check after network I/O in case revocation or binding change occurred in flight.
                with self._lock:
                    if tdig in self._revoked_tokens or binding.principal in self._revoked_principals:
                        return None
                    cur = self._current_by_principal.get(binding.principal)
                    if cur is None or cur.token_digest != tdig or cur.fingerprint != binding.fingerprint:
                        return None
                return Actor(
                    actor_id=binding.actor_id,
                    namespace=binding.namespace,
                    audience=binding.audience,
                    expires_at=binding.expires_at,
                )
            principal = f"{self._default_namespace}/{seen}"
            with self._lock:
                if tdig in self._revoked_tokens or principal in self._revoked_principals:
                    return None
                cur = self._current_by_principal.get(principal)
                if cur is not None and cur.token_digest != tdig:
                    return None
            return Actor(
                actor_id=seen,
                namespace=self._default_namespace,
                audience=self._default_audience,
            )

        assert binding is not None
        return Actor(
            actor_id=binding.actor_id,
            namespace=binding.namespace,
            audience=binding.audience,
            expires_at=binding.expires_at,
        )


class AuthBackedPolicy:
    """PolicyPort decorator that enforces live ``AuthArcanaAuthPort`` revocation on every check."""

    def __init__(self, inner: PolicyPort, auth: AuthArcanaAuthPort) -> None:
        self._inner = inner
        self._auth = auth

    def visible_projects(self, actor: Actor) -> set[str]:
        if not self._auth.is_principal_active(actor.principal):
            return set()
        return self._inner.visible_projects(actor)

    def allows(self, actor: Actor, project_id: str, risk_class: str) -> bool:
        if not self._auth.is_principal_active(actor.principal):
            return False
        return self._inner.allows(actor, project_id, risk_class)

    def allows_program(self, actor: Actor, program_id: str) -> bool:
        if not self._auth.is_principal_active(actor.principal):
            return False
        return self._inner.allows_program(actor, program_id)
