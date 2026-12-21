"""Provider ports. A deployment binds each port to its own identity, policy, secret and target systems.

The portable release ships file-backed implementations for development and self-hosting. They
are explicit: nothing falls back to a development identity or grant when a real port fails.
"""

from __future__ import annotations

import base64
import hashlib
import json
import math
import os
import re
import threading
import time
import urllib.parse
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

import httpx

from .catalog import RISK_ORDER

OAUTH_CLIENT_CREDENTIALS_ENV = "CUSTODIUM_OAUTH_CLIENT_CREDENTIALS_JSON"
DEFAULT_OAUTH_REFRESH_MARGIN_S = 30.0
DEFAULT_OAUTH_TIMEOUT_S = 10.0
MAX_OAUTH_EXPIRES_IN_S = 86400.0
MAX_OAUTH_RESPONSE_BYTES = 64 * 1024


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
        data = json.loads(Path(path).read_text())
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


def _parse_oauth_client_credentials_config(raw: Mapping[str, Any] | str | None) -> dict[str, dict[str, Any]]:
    """Parse optional non-secret OAuth2 client_credentials exchange metadata per secret_ref.

    Fail-closed: malformed JSON, non-HTTPS token_url, or missing required fields raise ValueError.
    """
    if raw is None:
        raw_str = os.environ.get(OAUTH_CLIENT_CREDENTIALS_ENV, "").strip()
        if not raw_str:
            return {}
        try:
            doc = json.loads(raw_str)
        except ValueError as exc:
            raise ValueError(f"{OAUTH_CLIENT_CREDENTIALS_ENV} is not valid JSON") from exc
    elif isinstance(raw, str):
        raw_str = raw.strip()
        if not raw_str:
            return {}
        try:
            doc = json.loads(raw_str)
        except ValueError as exc:
            raise ValueError("oauth_client_credentials JSON is invalid") from exc
    else:
        doc = dict(raw)

    if not isinstance(doc, Mapping):
        raise ValueError("oauth_client_credentials config must be a JSON object")

    parsed: dict[str, dict[str, Any]] = {}
    for ref, cfg in doc.items():
        if not isinstance(ref, str) or not ref.strip():
            raise ValueError("oauth_client_credentials secret_ref must be a non-empty string")
        if not isinstance(cfg, Mapping):
            raise ValueError(f"oauth_client_credentials[{ref!r}] must be an object")
        token_url = cfg.get("token_url")
        client_id = cfg.get("client_id")
        scope = cfg.get("scope")
        resource = cfg.get("resource")
        refresh_margin_s = cfg.get("refresh_margin_s", DEFAULT_OAUTH_REFRESH_MARGIN_S)
        timeout_s = cfg.get("timeout_s", DEFAULT_OAUTH_TIMEOUT_S)

        if not isinstance(token_url, str) or not token_url.strip():
            raise ValueError(f"oauth_client_credentials[{ref!r}].token_url must be an https:// URL")
        if "#" in token_url:
            raise ValueError(f"oauth_client_credentials[{ref!r}].token_url must not contain a fragment")
        parsed_url = urllib.parse.urlsplit(token_url)
        if parsed_url.scheme != "https" or not parsed_url.hostname:
            raise ValueError(f"oauth_client_credentials[{ref!r}].token_url must be an https:// URL with a hostname")
        if parsed_url.username is not None or parsed_url.password is not None or "@" in parsed_url.netloc:
            raise ValueError(f"oauth_client_credentials[{ref!r}].token_url must not contain userinfo")
        if parsed_url.fragment:
            raise ValueError(f"oauth_client_credentials[{ref!r}].token_url must not contain a fragment")
        if not isinstance(client_id, str) or not client_id.strip():
            raise ValueError(f"oauth_client_credentials[{ref!r}].client_id must be a non-empty string")
        if not isinstance(scope, str) or not scope.strip():
            raise ValueError(f"oauth_client_credentials[{ref!r}].scope must be a non-empty string")
        if resource is not None and (not isinstance(resource, str) or not resource.strip()):
            raise ValueError(f"oauth_client_credentials[{ref!r}].resource must be a non-empty string when set")
        if (
            isinstance(refresh_margin_s, bool)
            or not isinstance(refresh_margin_s, (int, float))
            or not math.isfinite(refresh_margin_s)
            or refresh_margin_s < 0
        ):
            raise ValueError(f"oauth_client_credentials[{ref!r}].refresh_margin_s must be a finite non-negative number")
        if (
            isinstance(timeout_s, bool)
            or not isinstance(timeout_s, (int, float))
            or not math.isfinite(timeout_s)
            or timeout_s <= 0
            or timeout_s > 60
        ):
            raise ValueError(f"oauth_client_credentials[{ref!r}].timeout_s must be finite and in (0, 60]")

        parsed[ref] = {
            "token_url": token_url,
            "client_id": client_id.strip(),
            "scope": scope.strip(),
            "resource": resource.strip() if isinstance(resource, str) else None,
            "refresh_margin_s": float(refresh_margin_s),
            "timeout_s": float(timeout_s),
        }
    return parsed


class EnvSecrets:
    """Resolves only the secret references the operator mapped explicitly to environment variables.

    When a secret_ref is configured in ``oauth_client_credentials`` (or ``CUSTODIUM_OAUTH_CLIENT_CREDENTIALS_JSON``),
    the mapped environment variable holds the OAuth2 ``client_secret`` and ``resolve()`` exchanges it for a
    short-lived bearer access token via OAuth2 ``client_credentials`` with in-memory caching and early refresh.
    """

    def __init__(
        self,
        mapping: dict[str, str] | None = None,
        *,
        oauth_client_credentials: Mapping[str, Any] | str | None = None,
        http_client: httpx.Client | None = None,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self._mapping = dict(mapping or {})
        self._oauth_configs = _parse_oauth_client_credentials_config(oauth_client_credentials)
        self._http_client = http_client
        self._clock = clock or time.monotonic
        self._lock = threading.Lock()
        self._token_cache: dict[str, tuple[str, float]] = {}

    def _exchange_client_credentials(self, ref: str, client_secret: str, cfg: dict[str, Any]) -> tuple[str, float]:
        client_id = cfg["client_id"]
        basic = base64.b64encode(
            f"{urllib.parse.quote(client_id, safe='')}:{urllib.parse.quote(client_secret, safe='')}".encode("utf-8")
        ).decode("ascii")
        form: dict[str, str] = {
            "grant_type": "client_credentials",
            "scope": cfg["scope"],
        }
        if cfg["resource"] is not None:
            form["resource"] = cfg["resource"]
        headers = {
            "Authorization": f"Basic {basic}",
            "Content-Type": "application/x-www-form-urlencoded",
            "Accept": "application/json",
            "User-Agent": "custodium/0.1",
        }
        try:
            if self._http_client is not None:
                resp = self._http_client.post(
                    cfg["token_url"],
                    data=form,
                    headers=headers,
                    timeout=cfg["timeout_s"],
                    follow_redirects=False,
                )
            else:
                with httpx.Client(timeout=cfg["timeout_s"], follow_redirects=False) as client:
                    resp = client.post(
                        cfg["token_url"],
                        data=form,
                        headers=headers,
                        follow_redirects=False,
                    )
        except httpx.HTTPError as exc:
            raise KeyError(
                f"oauth2 client_credentials exchange failed for {ref!r} ({exc.__class__.__name__})"
            ) from None

        if resp.status_code != 200:
            raise KeyError(
                f"oauth2 client_credentials exchange refused for {ref!r} (status {resp.status_code})"
            )
        raw_body = resp.content
        if len(raw_body) > MAX_OAUTH_RESPONSE_BYTES:
            raise KeyError(
                f"oauth2 client_credentials response for {ref!r} exceeded {MAX_OAUTH_RESPONSE_BYTES} bytes"
            )
        try:
            data = json.loads(raw_body.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            raise KeyError(f"oauth2 client_credentials response for {ref!r} was not valid JSON") from None
        if not isinstance(data, dict):
            raise KeyError(f"oauth2 client_credentials response for {ref!r} was not a JSON object")

        token_type = data.get("token_type")
        if token_type is not None and (not isinstance(token_type, str) or token_type.strip().lower() != "bearer"):
            raise KeyError(f"oauth2 client_credentials response for {ref!r} has unsupported token_type")

        access_token = data.get("access_token")
        expires_in = data.get("expires_in")
        if not isinstance(access_token, str) or not access_token.strip():
            raise KeyError(f"oauth2 client_credentials response for {ref!r} missing access_token")
        if (
            isinstance(expires_in, bool)
            or not isinstance(expires_in, (int, float))
            or not math.isfinite(expires_in)
            or expires_in <= 0
            or expires_in > MAX_OAUTH_EXPIRES_IN_S
        ):
            raise KeyError(f"oauth2 client_credentials response for {ref!r} missing valid expires_in")

        margin = cfg["refresh_margin_s"]
        ttl = float(expires_in) - margin if float(expires_in) > margin else max(1.0, float(expires_in) * 0.5)
        return access_token.strip(), self._clock() + ttl

    def resolve(self, ref: str) -> str:
        var = self._mapping.get(ref)
        if var is None:
            raise KeyError(f"secret reference {ref!r} is not mapped")
        value = os.environ.get(var)
        if not value:
            raise KeyError(f"secret reference {ref!r} has no value")
        cfg = self._oauth_configs.get(ref)
        if cfg is None:
            return value
        with self._lock:
            cached = self._token_cache.get(ref)
            if cached is not None and self._clock() < cached[1]:
                return cached[0]
            token, refresh_at = self._exchange_client_credentials(ref, value, cfg)
            self._token_cache[ref] = (token, refresh_at)
            return token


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
