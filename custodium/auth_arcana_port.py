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
import time
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from types import MappingProxyType
from typing import Any

import httpx

from .adapters import MAX_IDENTITY, check_base_url
from .catalog import now
from .ports import Actor, PolicyPort, actor_capabilities, is_compact_jws

_UNSET: Any = object()

OAUTH_PAIRS_SCHEMA = "custodium-oauth-pairs/1"
OAUTH_JWKS_HTTP_HEADERS = {"User-Agent": "custodium-arcana/0.3 (oauth-jwks)"}
OAUTH_ALLOWED_ALGORITHMS: tuple[str, ...] = ("EdDSA", "RS256", "ES256")

_OAUTH_FORBIDDEN_SECRET_KEYS = frozenset(
    {
        "bearer",
        "token",
        "raw_token",
        "access_token",
        "secret",
        "password",
        "api_key",
        "authorization",
        "private_key",
        "client_secret",
    }
)

_OAUTH_PAIRS_ALLOWED_TOP_KEYS = frozenset(
    {
        "schema",
        "issuer",
        "audience",
        "jwks_url",
        "required_scope",
        "scopes_supported",
        "authorization_servers",
        "resource_metadata_url",
        "resource_documentation",
        "realm",
        "pairs",
    }
)

_OAUTH_PAIR_REQUIRED_KEYS = frozenset({"client", "sub", "namespace", "actor_id", "admitted_by"})
_OAUTH_PAIR_ALLOWED_KEYS = _OAUTH_PAIR_REQUIRED_KEYS | {"enabled"}


@dataclass(frozen=True)
class OAuthPair:
    """Deterministic mapping from verified OAuth (client_id, sub) to a Custodium principal."""

    client: str
    sub: str
    namespace: str
    actor_id: str
    admitted_by: str
    enabled: bool = True

    @property
    def principal(self) -> str:
        return f"{self.namespace}/{self.actor_id}"


@dataclass(frozen=True)
class OAuthJwtConfig:
    """Configuration for Auth Arcana OAuth PKCE JWT verification and RFC 9728 PRM."""

    issuer: str
    audience: str
    jwks_url: str
    required_scope: str = "custodium:mcp"
    scopes_supported: tuple[str, ...] = ("custodium:mcp", "offline_access")
    authorization_servers: tuple[str, ...] = ()
    resource_metadata_url: str = ""
    resource_documentation: str = "https://github.com/Arcanada-one/custodium-arcana"
    realm: str = "custodium"
    pairs: Mapping[tuple[str, str], OAuthPair] = field(default_factory=dict)
    jwks_cache_ttl_s: float = 3600.0

    def protected_resource_metadata(self) -> dict[str, Any]:
        return {
            "resource": self.audience,
            "authorization_servers": list(self.authorization_servers or (self.issuer,)),
            "scopes_supported": list(self.scopes_supported),
            "bearer_methods_supported": ["header"],
            "resource_documentation": self.resource_documentation,
        }

    def www_authenticate(self) -> str:
        if self.resource_metadata_url:
            return f'Bearer realm="{self.realm}", resource_metadata="{self.resource_metadata_url}"'
        return f'Bearer realm="{self.realm}"'


def _oauth_scope_tokens(scope_claim: Any) -> tuple[str, ...] | None:
    if isinstance(scope_claim, str):
        parts = [s.strip() for s in scope_claim.split() if s.strip()]
        return tuple(sorted(set(parts)))
    if isinstance(scope_claim, (list, tuple)):
        if any(not isinstance(s, str) or not s.strip() for s in scope_claim):
            return None
        return tuple(sorted({s.strip() for s in scope_claim}))
    return None


def _oauth_client_claim(claims: Mapping[str, Any]) -> str | None:
    for key in ("client_id", "azp"):
        val = claims.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return None


def load_oauth_pairs_file(path: str | Path) -> OAuthJwtConfig:
    """Load and strictly validate a repo-tracked ``oauth_pairs.json`` file.

    Error messages name only the field or 1-based entry position, never the subject UUID.
    """
    try:
        doc = json.loads(Path(path).read_text(encoding="utf-8"))
    except ValueError:
        raise ValueError("oauth pairs file is not valid JSON") from None
    if not isinstance(doc, dict) or doc.get("schema") != OAUTH_PAIRS_SCHEMA:
        raise ValueError(f"oauth pairs file must be an object with schema {OAUTH_PAIRS_SCHEMA!r}")

    bad_top = sorted(_OAUTH_FORBIDDEN_SECRET_KEYS & {str(k).lower() for k in doc})
    if bad_top:
        raise ValueError(f"oauth pairs file must not contain secret keys: {', '.join(bad_top)}")
    unknown_top = sorted(set(doc) - _OAUTH_PAIRS_ALLOWED_TOP_KEYS)
    if unknown_top:
        raise ValueError(f"oauth pairs file contains unsupported keys: {', '.join(unknown_top)}")

    issuer = doc.get("issuer")
    if not isinstance(issuer, str) or not issuer.strip():
        raise ValueError("oauth pairs file 'issuer' must be a non-empty string")
    issuer = check_base_url(issuer.strip(), "oauth_pairs.issuer")

    audience = doc.get("audience")
    if not isinstance(audience, str) or not audience.strip():
        raise ValueError("oauth pairs file 'audience' must be a non-empty string")
    audience = audience.strip()

    jwks_url = doc.get("jwks_url")
    if not isinstance(jwks_url, str) or not jwks_url.strip():
        raise ValueError("oauth pairs file 'jwks_url' must be a non-empty string")
    jwks_url = check_base_url(jwks_url.strip(), "oauth_pairs.jwks_url")

    required_scope = doc.get("required_scope", "custodium:mcp")
    if not isinstance(required_scope, str) or not required_scope.strip():
        raise ValueError("oauth pairs file 'required_scope' must be a non-empty string")
    required_scope = required_scope.strip()

    scopes_raw = doc.get("scopes_supported", [required_scope, "offline_access"])
    if (
        not isinstance(scopes_raw, list)
        or not scopes_raw
        or any(not isinstance(s, str) or not s.strip() for s in scopes_raw)
    ):
        raise ValueError("oauth pairs file 'scopes_supported' must be a non-empty list of strings")
    scopes_supported = tuple(s.strip() for s in scopes_raw)

    as_raw = doc.get("authorization_servers", [issuer])
    if (
        not isinstance(as_raw, list)
        or not as_raw
        or any(not isinstance(s, str) or not s.strip() for s in as_raw)
    ):
        raise ValueError("oauth pairs file 'authorization_servers' must be a non-empty list of strings")
    authorization_servers = tuple(check_base_url(s.strip(), "oauth_pairs.authorization_servers") for s in as_raw)

    resource_metadata_url = doc.get("resource_metadata_url", "")
    if not isinstance(resource_metadata_url, str):
        raise ValueError("oauth pairs file 'resource_metadata_url' must be a string")
    resource_metadata_url = resource_metadata_url.strip()
    if resource_metadata_url:
        resource_metadata_url = check_base_url(resource_metadata_url, "oauth_pairs.resource_metadata_url")

    resource_documentation = doc.get("resource_documentation", "https://github.com/Arcanada-one/custodium-arcana")
    if not isinstance(resource_documentation, str) or not resource_documentation.strip():
        raise ValueError("oauth pairs file 'resource_documentation' must be a non-empty string")
    resource_documentation = resource_documentation.strip()

    realm = doc.get("realm", "custodium")
    if not isinstance(realm, str) or not realm.strip() or '"' in realm:
        raise ValueError("oauth pairs file 'realm' must be a non-empty string without quotes")
    realm = realm.strip()

    pairs_raw = doc.get("pairs")
    if not isinstance(pairs_raw, list):
        raise ValueError("oauth pairs file 'pairs' must be a list")

    pairs: dict[tuple[str, str], OAuthPair] = {}
    for pos, entry in enumerate(pairs_raw, start=1):
        if not isinstance(entry, dict):
            raise ValueError(f"oauth pairs entry #{pos} must be an object")
        bad_keys = sorted(_OAUTH_FORBIDDEN_SECRET_KEYS & {str(k).lower() for k in entry})
        if bad_keys:
            raise ValueError(f"oauth pairs entry #{pos} must not contain secret keys: {', '.join(bad_keys)}")
        unknown_keys = sorted(set(entry) - _OAUTH_PAIR_ALLOWED_KEYS)
        if unknown_keys:
            raise ValueError(f"oauth pairs entry #{pos} contains unsupported keys: {', '.join(unknown_keys)}")
        missing_keys = sorted(_OAUTH_PAIR_REQUIRED_KEYS - set(entry))
        if missing_keys:
            raise ValueError(f"oauth pairs entry #{pos} missing required keys: {', '.join(missing_keys)}")
        for k in _OAUTH_PAIR_REQUIRED_KEYS:
            v = entry[k]
            if not isinstance(v, str) or not v or v.strip() != v:
                raise ValueError(f"oauth pairs entry #{pos} field {k!r} must be a trimmed non-empty string")
        enabled = entry.get("enabled", True)
        if not isinstance(enabled, bool):
            raise ValueError(f"oauth pairs entry #{pos} field 'enabled' must be a boolean")
        ns = _validate_identity_part(entry["namespace"], f"oauth pairs entry #{pos} namespace")
        aid = _validate_identity_part(entry["actor_id"], f"oauth pairs entry #{pos} actor_id")
        key = (entry["client"], entry["sub"])
        if key in pairs:
            raise ValueError(f"oauth pairs entry #{pos} duplicates an earlier (client, sub) pair")
        pairs[key] = OAuthPair(
            client=entry["client"],
            sub=entry["sub"],
            namespace=ns,
            actor_id=aid,
            admitted_by=entry["admitted_by"],
            enabled=enabled,
        )

    return OAuthJwtConfig(
        issuer=issuer,
        audience=audience,
        jwks_url=jwks_url,
        required_scope=required_scope,
        scopes_supported=scopes_supported,
        authorization_servers=authorization_servers,
        resource_metadata_url=resource_metadata_url,
        resource_documentation=resource_documentation,
        realm=realm,
        pairs=MappingProxyType(pairs),
    )


def _token_digest(bearer: str) -> str:
    return hashlib.sha256(bearer.encode("utf-8")).hexdigest()


def _is_sha256_hex(value: str) -> bool:
    return len(value) == 64 and all(c in "0123456789abcdef" for c in value.lower())


def _validate_identity_part(value: str, name: str) -> str:
    if not isinstance(value, str) or not value or "/" in value or len(value) > MAX_IDENTITY:
        raise ValueError(f"{name} must be a non-empty string without '/' (max {MAX_IDENTITY} chars)")
    return value


def _normalize_scopes(scopes: Iterable[str] | None) -> tuple[str, ...]:
    if scopes is None:
        return ()
    if isinstance(scopes, (str, bytes)):
        raise ValueError("scopes must be an iterable of non-empty strings, not a bare string")
    out: set[str] = set()
    for s in scopes:
        if not isinstance(s, str) or not s.strip():
            raise ValueError("each scope must be a non-empty string")
        out.add(s.strip())
    return tuple(sorted(out))


def _normalize_attributes(attributes: Mapping[str, Any] | None) -> tuple[tuple[str, Any], ...]:
    if attributes is None:
        return ()
    if not isinstance(attributes, Mapping):
        raise ValueError("attributes must be a mapping")
    cleaned: list[tuple[str, Any]] = []
    for k, v in sorted(attributes.items()):
        if not isinstance(k, str) or not k or k.startswith("_auth_"):
            raise ValueError("attribute keys must be non-empty strings not starting with '_auth_'")
        json.dumps(v, sort_keys=True)
        cleaned.append((k, v))
    return tuple(cleaned)


def _attach_auth_attributes(
    actor: Actor,
    *,
    binding_epoch: int,
    token_fp: str,
    binding_digest: str,
    scopes: tuple[str, ...] = (),
    binding_attrs: tuple[tuple[str, Any], ...] = (),
) -> Actor:
    """Attach immutable auth binding metadata onto an authenticated Actor instance."""
    attrs: dict[str, Any] = dict(binding_attrs)
    attrs["_auth_binding_epoch"] = binding_epoch
    attrs["_auth_token_fp"] = token_fp
    attrs["_auth_binding_digest"] = binding_digest
    if scopes:
        attrs["_auth_scopes"] = scopes
    object.__setattr__(actor, "attributes", MappingProxyType(attrs))
    return actor


@dataclass(frozen=True)
class PrincipalBinding:
    """Immutable snapshot of a principal's bound token, epoch, scopes, attributes, and expected target identity."""

    actor_id: str
    namespace: str
    token_digest: str
    expected_identity: str | None = None
    audience: str = "custodium"
    epoch: int = 1
    expires_at: str | None = None
    active: bool = True
    scopes: tuple[str, ...] = ()
    attributes: tuple[tuple[str, Any], ...] = ()

    @property
    def principal(self) -> str:
        return f"{self.namespace}/{self.actor_id}"

    @property
    def binding_epoch(self) -> int:
        return self.epoch

    @property
    def token_fingerprint(self) -> str:
        return self.token_digest

    @property
    def fingerprint(self) -> str:
        payload = [
            self.namespace,
            self.actor_id,
            self.audience,
            self.expected_identity or self.actor_id,
            self.epoch,
            self.token_digest,
            list(self.scopes),
            dict(self.attributes),
            self.expires_at,
        ]
        return hashlib.sha256(
            json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()

    @property
    def binding_digest(self) -> str:
        return self.fingerprint


def _make_live_introspector(port: "AuthArcanaAuthPort", token: str) -> Callable[[], str | None]:
    def _check() -> str | None:
        return port._introspect(token)

    return _check


class AuthArcanaAuthPort:
    """Dynamic ``AuthPort`` with revocable principal bindings, monotonic binding epochs,
    and optional live whoami / external issuer verification."""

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
        issuer_verifier: Callable[[Actor, PrincipalBinding | None], bool] | None = None,
        oauth_jwt: OAuthJwtConfig | None = None,
        jwks_client: Any = None,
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
        self._issuer_verifier = issuer_verifier
        self._oauth_jwt = oauth_jwt
        self._injected_jwks_client = jwks_client
        self._jwks_client: Any = None
        self._jwks_fetched_at: float = 0.0

        self._lock = threading.RLock()
        self._bindings_by_digest: dict[str, PrincipalBinding] = {}
        self._current_by_principal: dict[str, PrincipalBinding] = {}
        self._principal_epochs: dict[str, int] = {}
        self._unregistered_by_principal: dict[str, tuple[int, str, str]] = {}
        self._live_introspectors: dict[str, Callable[[], str | None]] = {}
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
        epoch: int | None = None,
        expires_at: str | None = None,
        scopes: Iterable[str] | None = None,
        attributes: Mapping[str, Any] | None = None,
    ) -> PrincipalBinding:
        """Bind a caller bearer token (stored only as sha256 digest) to a principal."""
        if not isinstance(bearer, str) or not bearer.strip():
            raise ValueError("bearer token must be a non-empty string")
        ns = _validate_identity_part(namespace or self._default_namespace, "namespace")
        aid = _validate_identity_part(actor_id, "actor_id")
        if expected_identity is not None:
            _validate_identity_part(expected_identity, "expected_identity")
        norm_scopes = _normalize_scopes(scopes)
        norm_attrs = _normalize_attributes(attributes)
        tdig = _token_digest(bearer.strip())
        principal = f"{ns}/{aid}"
        with self._lock:
            if tdig in self._revoked_tokens:
                raise ValueError("cannot register a previously revoked token")
            if principal in self._revoked_principals:
                raise ValueError(f"principal {principal!r} is revoked")
            prev = self._current_by_principal.get(principal)
            prev_epoch = self._principal_epochs.get(principal, 0)
            if epoch is None:
                resolved_epoch = prev_epoch + 1 if prev is not None else 1
            else:
                if type(epoch) is not int or epoch < 0:
                    raise ValueError("epoch must be a non-negative integer")
                if prev is not None and epoch < prev.epoch:
                    raise ValueError("epoch must be an integer >= current epoch")
                resolved_epoch = epoch
            binding = PrincipalBinding(
                actor_id=aid,
                namespace=ns,
                token_digest=tdig,
                expected_identity=expected_identity or aid,
                audience=audience or self._default_audience,
                epoch=resolved_epoch,
                expires_at=expires_at,
                active=True,
                scopes=norm_scopes,
                attributes=norm_attrs,
            )
            if prev is not None and prev.token_digest != tdig:
                self._bindings_by_digest.pop(prev.token_digest, None)
                self._live_introspectors.pop(prev.token_digest, None)
                self._revoked_tokens.add(prev.token_digest)
            self._bindings_by_digest[tdig] = binding
            self._current_by_principal[principal] = binding
            self._principal_epochs[principal] = max(prev_epoch, resolved_epoch)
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
        scopes: Iterable[str] | None = _UNSET,
        attributes: Mapping[str, Any] | None = _UNSET,
        invalidate_previous_token: bool = True,
    ) -> PrincipalBinding:
        """Update an existing principal's binding, bumping monotonic binding_epoch and
        invalidating replaced tokens.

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
            new_scopes = current.scopes if scopes is _UNSET else _normalize_scopes(scopes)
            new_attrs = current.attributes if attributes is _UNSET else _normalize_attributes(attributes)
            updated = PrincipalBinding(
                actor_id=current.actor_id,
                namespace=current.namespace,
                token_digest=new_tdig,
                expected_identity=new_identity,
                audience=audience or current.audience,
                epoch=new_epoch,
                expires_at=new_expires,
                active=True,
                scopes=new_scopes,
                attributes=new_attrs,
            )
            if invalidate_previous_token and current.token_digest != new_tdig:
                self._bindings_by_digest.pop(current.token_digest, None)
                self._live_introspectors.pop(current.token_digest, None)
                self._revoked_tokens.add(current.token_digest)
            self._bindings_by_digest[new_tdig] = updated
            self._current_by_principal[principal] = updated
            self._principal_epochs[principal] = max(self._principal_epochs.get(principal, 0), new_epoch)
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
                self._unregistered_by_principal.pop(target, None)
                cur = self._current_by_principal.pop(target, None)
                if cur is not None:
                    self._revoked_tokens.add(cur.token_digest)
                    self._bindings_by_digest.pop(cur.token_digest, None)
                    self._live_introspectors.pop(cur.token_digest, None)
                for dig, b in list(self._bindings_by_digest.items()):
                    if b.principal == target:
                        self._revoked_tokens.add(dig)
                        self._bindings_by_digest.pop(dig, None)
                        self._live_introspectors.pop(dig, None)
                return True

            # 2. Raw bearer token or pre-hashed sha256 digest
            tdig = target.lower() if _is_sha256_hex(target) and target.lower() in self._bindings_by_digest else _token_digest(target)
            self._revoked_tokens.add(tdig)
            self._live_introspectors.pop(tdig, None)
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

    def verify_actor(self, actor: Actor) -> bool:
        """Fail-closed authorization check for dispatch and result release/recovery.

        Verifies:
          a) Principal is still active (not revoked, not expired);
          b) Original request's ``_auth_binding_epoch``, ``_auth_token_fp``, and
             ``_auth_binding_digest`` still match the current active binding;
          c) Live external issuer verification (``whoami`` / introspection and/or
             ``issuer_verifier`` hook) still confirms the caller is active and matches identity.
        """
        if not isinstance(actor, Actor):
            return False
        attrs = getattr(actor, "attributes", None)
        if not isinstance(attrs, Mapping):
            return False
        req_epoch = attrs.get("_auth_binding_epoch")
        req_token_fp = attrs.get("_auth_token_fp")
        req_binding_digest = attrs.get("_auth_binding_digest")
        if type(req_epoch) is not int or req_epoch < 0:
            return False
        if not isinstance(req_token_fp, str) or not _is_sha256_hex(req_token_fp):
            return False
        if not isinstance(req_binding_digest, str) or not _is_sha256_hex(req_binding_digest):
            return False

        principal = actor.principal
        with self._lock:
            if principal in self._revoked_principals or req_token_fp in self._revoked_tokens:
                return False
            cur = self._current_by_principal.get(principal)
            if cur is not None:
                if not cur.active or cur.token_digest in self._revoked_tokens:
                    return False
                if cur.expires_at is not None and now() >= cur.expires_at:
                    return False
                if (
                    cur.epoch != req_epoch
                    or cur.token_digest != req_token_fp
                    or cur.fingerprint != req_binding_digest
                ):
                    return False
                expected_identity = cur.expected_identity or cur.actor_id
            else:
                if not (self._allow_unregistered_introspection and self._introspection_url is not None):
                    return False
                unreg = self._unregistered_by_principal.get(principal)
                if unreg is None or unreg != (req_epoch, req_token_fp, req_binding_digest):
                    return False
                expected_identity = actor.actor_id

            live_check = self._live_introspectors.get(req_token_fp)
            issuer_verifier = self._issuer_verifier

        if self._introspection_url is not None:
            if live_check is None:
                return False
            seen = live_check()
            if seen is None or seen != expected_identity:
                return False

        if issuer_verifier is not None:
            try:
                if not bool(issuer_verifier(actor, cur)):
                    return False
            except Exception:
                return False

        if self._introspection_url is not None or issuer_verifier is not None:
            # Re-check after external I/O to eliminate TOCTOU races with local revoke/update_binding.
            with self._lock:
                if principal in self._revoked_principals or req_token_fp in self._revoked_tokens:
                    return False
                if cur is not None:
                    cur2 = self._current_by_principal.get(principal)
                    if (
                        cur2 is None
                        or not cur2.active
                        or cur2.token_digest in self._revoked_tokens
                        or cur2.epoch != req_epoch
                        or cur2.token_digest != req_token_fp
                        or cur2.fingerprint != req_binding_digest
                    ):
                        return False
                    if cur2.expires_at is not None and now() >= cur2.expires_at:
                        return False
                else:
                    unreg2 = self._unregistered_by_principal.get(principal)
                    if unreg2 is None or unreg2 != (req_epoch, req_token_fp, req_binding_digest):
                        return False

        return True

    def wrap_policy(self, policy: PolicyPort) -> "AuthBackedPolicy":
        """Wrap a PolicyPort so revocation, binding changes, and external issuer revocation
        immediately deny dispatch and result release."""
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

    def protected_resource_metadata(self) -> dict[str, Any] | None:
        if self._oauth_jwt is None:
            return None
        return self._oauth_jwt.protected_resource_metadata()

    def www_authenticate(self) -> str:
        if self._oauth_jwt is None:
            return "Bearer"
        return self._oauth_jwt.www_authenticate()

    def _get_jwks_client(self) -> Any:
        if self._injected_jwks_client is not None:
            return self._injected_jwks_client
        assert self._oauth_jwt is not None
        with self._lock:
            now_mono = time.monotonic()
            if self._jwks_client is None or (now_mono - self._jwks_fetched_at) > self._oauth_jwt.jwks_cache_ttl_s:
                from jwt import PyJWKClient

                self._jwks_client = PyJWKClient(
                    self._oauth_jwt.jwks_url,
                    cache_keys=True,
                    headers=OAUTH_JWKS_HTTP_HEADERS,
                )
                self._jwks_fetched_at = now_mono
            return self._jwks_client

    def _authenticate_oauth_jwt(self, tok: str, tdig: str) -> Actor | None:
        """Validate an Auth Arcana OAuth PKCE compact JWS. Strictly fail-closed."""
        cfg = self._oauth_jwt
        if cfg is None or not is_compact_jws(tok):
            return None
        with self._lock:
            if tdig in self._revoked_tokens:
                return None
        try:
            import jwt

            signing_key = self._get_jwks_client().get_signing_key_from_jwt(tok).key
            claims = jwt.decode(
                tok,
                signing_key,
                algorithms=list(OAUTH_ALLOWED_ALGORITHMS),
                issuer=cfg.issuer,
                audience=cfg.audience,
                options={"require": ["exp", "iss", "aud", "sub"]},
            )
        except Exception:
            return None

        scopes = _oauth_scope_tokens(claims.get("scope"))
        if scopes is None or cfg.required_scope not in scopes:
            return None

        client_id = _oauth_client_claim(claims)
        sub_raw = claims.get("sub")
        sub = sub_raw.strip() if isinstance(sub_raw, str) else ""
        if not client_id or not sub:
            return None

        pair = cfg.pairs.get((client_id, sub))
        if pair is None or not pair.enabled:
            return None

        with self._lock:
            if tdig in self._revoked_tokens or pair.principal in self._revoked_principals:
                return None

        exp_raw = claims.get("exp")
        if isinstance(exp_raw, bool) or not isinstance(exp_raw, (int, float)):
            return None
        expires_at = datetime.fromtimestamp(float(exp_raw), tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

        binding_digest = hashlib.sha256(
            json.dumps(
                [pair.namespace, pair.actor_id, cfg.audience, client_id, tdig],
                separators=(",", ":"),
            ).encode("utf-8")
        ).hexdigest()

        actor = Actor(
            actor_id=pair.actor_id,
            namespace=pair.namespace,
            audience=cfg.audience,
            expires_at=expires_at,
        )
        # OAuth 2.1 transport scopes (e.g. custodium:mcp, offline_access) govern MCP
        # resource access and are already verified against cfg.required_scope above.
        # Record them under oauth_transport_scopes rather than _auth_scopes so
        # FilePolicy.allows() enforces fine-grained required_capabilities (e.g.
        # pages:read, pages:write) from prod-policy.json consistently for both OAuth
        # JWT and TokenFileAuth callers.
        return _attach_auth_attributes(
            actor,
            binding_epoch=1,
            token_fp=tdig,
            binding_digest=binding_digest,
            binding_attrs=(("oauth_transport_scopes", scopes),),
        )

    def authenticate(self, bearer: str) -> Actor | None:
        """Authenticate a bearer token dynamically. Fails closed on unknown, revoked, expired,
        changed-binding, or wrong-identity callers."""
        if not isinstance(bearer, str):
            return None
        tok = bearer.strip()
        if not tok:
            return None
        tdig = _token_digest(tok)

        if self._oauth_jwt is not None and is_compact_jws(tok):
            return self._authenticate_oauth_jwt(tok, tdig)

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
                    self._live_introspectors[tdig] = _make_live_introspector(self, tok)
                actor = Actor(
                    actor_id=binding.actor_id,
                    namespace=binding.namespace,
                    audience=binding.audience,
                    expires_at=binding.expires_at,
                )
                return _attach_auth_attributes(
                    actor,
                    binding_epoch=binding.epoch,
                    token_fp=binding.token_digest,
                    binding_digest=binding.fingerprint,
                    scopes=binding.scopes,
                    binding_attrs=binding.attributes,
                )
            principal = f"{self._default_namespace}/{seen}"
            with self._lock:
                if tdig in self._revoked_tokens or principal in self._revoked_principals:
                    return None
                cur = self._current_by_principal.get(principal)
                if cur is not None and cur.token_digest != tdig:
                    return None
                prev_unreg = self._unregistered_by_principal.get(principal)
                if prev_unreg is not None and prev_unreg[1] == tdig:
                    unreg_epoch = prev_unreg[0]
                else:
                    unreg_epoch = self._principal_epochs.get(principal, 0) + 1
                    self._principal_epochs[principal] = unreg_epoch
                unreg_digest = hashlib.sha256(
                    json.dumps(
                        [self._default_namespace, seen, self._default_audience, seen, unreg_epoch, tdig],
                        separators=(",", ":"),
                    ).encode("utf-8")
                ).hexdigest()
                self._unregistered_by_principal[principal] = (unreg_epoch, tdig, unreg_digest)
                self._live_introspectors[tdig] = _make_live_introspector(self, tok)
            actor = Actor(
                actor_id=seen,
                namespace=self._default_namespace,
                audience=self._default_audience,
            )
            return _attach_auth_attributes(
                actor,
                binding_epoch=unreg_epoch,
                token_fp=tdig,
                binding_digest=unreg_digest,
            )

        assert binding is not None
        actor = Actor(
            actor_id=binding.actor_id,
            namespace=binding.namespace,
            audience=binding.audience,
            expires_at=binding.expires_at,
        )
        return _attach_auth_attributes(
            actor,
            binding_epoch=binding.epoch,
            token_fp=binding.token_digest,
            binding_digest=binding.fingerprint,
            scopes=binding.scopes,
            binding_attrs=binding.attributes,
        )


class AuthBackedPolicy:
    """PolicyPort decorator that enforces live ``AuthArcanaAuthPort`` revocation, binding epoch/digest
    matching, and external issuer verification on every dispatch and release check."""

    def __init__(self, inner: PolicyPort, auth: AuthArcanaAuthPort) -> None:
        self._inner = inner
        self._auth = auth

    def authorize(self, actor: Actor) -> bool:
        """Return True iff ``actor`` is still active, matches its current binding epoch/fingerprint,
        and passes any configured live external issuer verification."""
        return self._auth.verify_actor(actor)

    def visible_projects(self, actor: Actor) -> set[str]:
        if not self.authorize(actor):
            return set()
        return self._inner.visible_projects(actor)

    def allows(
        self,
        actor: Actor,
        project_id: str,
        risk_class: str,
        required_capabilities: Sequence[str] = (),
    ) -> bool:
        if not self.authorize(actor):
            return False
        if required_capabilities:
            if isinstance(required_capabilities, (str, bytes)):
                return False
            req = tuple(required_capabilities)
            if any(not isinstance(c, str) or not c for c in req):
                return False
            actor_caps = actor_capabilities(actor)
            if actor_caps is not None and not all(cap in actor_caps for cap in req):
                return False
            return self._inner.allows(
                actor,
                project_id,
                risk_class,
                required_capabilities=req,
            )
        return self._inner.allows(actor, project_id, risk_class)

    def allows_program(self, actor: Actor, program_id: str) -> bool:
        if not self.authorize(actor):
            return False
        return self._inner.allows_program(actor, program_id)
