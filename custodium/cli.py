"""custodium CLI: register contracts (admin), inspect the outbox, and serve the three-tool MCP."""

from __future__ import annotations

import argparse
import json
import math
import sys
from pathlib import Path
from typing import Any

from .adapters import HTTP_WRITE_ADAPTER_KIND, FixtureAdapter, HttpReadAdapter, HttpWriteAdapter
from .adapters_http_projected import HTTP_PROJECTED_ADAPTER_KIND, HttpProjectedReadAdapter
from .adapters_http_text import HTTP_TEXT_ADAPTER_KIND, HttpTextReadAdapter
from .bootstrap import fixtures_dir, load_tree
from .catalog import INT64_MAX, OBSERVATION_PAGE_MAX, Catalog
from .errors import CustodiumError
from .gateway import Gateway
from .ports import CompositeAuthPort, EnvSecrets, FilePolicy, TokenFileAuth

AUTH_ARCANA_CONFIG_SCHEMA = "custodium.auth-arcana-config/1"
SCRUTATOR_CONFIG_SCHEMA = "custodium.scrutator-config/1"
FILE_CONFIG_SCHEMA = "custodium.file-config/1"
FILE_ADAPTER_KIND = "file"

_ALLOWED_FILE_CONFIG_KEYS = frozenset(
    {
        "schema",
        "roots",
        "forbidden_paths",
        "default_max_page_size",
        "default_max_bytes",
        "default_max_file_bytes",
        "default_max_rows",
        "default_max_traversal_entries",
        "allowed_export_mimes",
    }
)

_ALLOWED_SCRUTATOR_CONFIG_KEYS = frozenset(
    {
        "schema",
        "base_url",
        "namespace",
        "bearer_secret_ref",
        "api_key_secret_ref",
        "feeder_secret_ref",
        "rollback_secret_ref",
        "write_mode",
        "auth_header",
        "auth_scheme",
        "source_prefix",
        "timeout_s",
        "fallback_mode",
        "fallback_max_records",
        "default_visibility",
        "default_owner",
        "adapter_kind",
    }
)

_FORBIDDEN_AUTH_SECRET_KEYS = frozenset(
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
    }
)

_ALLOWED_AUTH_CONFIG_KEYS = frozenset(
    {
        "schema",
        "mode",
        "introspection_url",
        "introspection_header",
        "introspection_scheme",
        "identity_field",
        "timeout_s",
        "issuer",
        "default_namespace",
        "default_audience",
        "audience",
        "allow_unregistered_introspection",
        "auth_backed_policy",
        "bindings",
        "revoked_principals",
        "revoked_token_digests",
    }
)

_ALLOWED_BINDING_KEYS = frozenset(
    {
        "token_digest",
        "actor_id",
        "namespace",
        "expected_identity",
        "audience",
        "issuer",
        "epoch",
        "expires_at",
        "active",
        "scopes",
        "attributes",
    }
)


def load_auth_arcana_from_config(config_path: str | Path) -> tuple[Any, bool]:
    """Load an ``AuthArcanaAuthPort`` and ``AuthBackedPolicy`` toggle from a non-secret JSON config.

    Raw bearer tokens and inline credentials are strictly refused; principal bindings are keyed
    solely by lowercase SHA-256 ``token_digest`` values.
    """
    from .auth_arcana_port import (
        AuthArcanaAuthPort,
        PrincipalBinding,
        _is_sha256_hex,
        _normalize_attributes,
        _normalize_scopes,
        _validate_identity_part,
    )

    raw = json.loads(Path(config_path).read_text(encoding="utf-8"))
    if not isinstance(raw, dict) or raw.get("schema") != AUTH_ARCANA_CONFIG_SCHEMA:
        raise ValueError(f"AuthArcana config must be an object with schema {AUTH_ARCANA_CONFIG_SCHEMA!r}")

    bad_top = sorted(_FORBIDDEN_AUTH_SECRET_KEYS & {str(k).lower() for k in raw})
    if bad_top:
        raise ValueError(f"AuthArcana config must not contain inline secret keys: {', '.join(bad_top)}")
    unknown_top = sorted(set(raw) - _ALLOWED_AUTH_CONFIG_KEYS)
    if unknown_top:
        raise ValueError(f"AuthArcana config contains unsupported keys: {', '.join(unknown_top)}")

    introspection_url = raw.get("introspection_url")
    if introspection_url is not None and (not isinstance(introspection_url, str) or not introspection_url.strip()):
        raise ValueError("AuthArcana config 'introspection_url' must be a non-empty string when provided")

    mode = raw.get("mode")
    if mode is None:
        mode = "introspect" if introspection_url is not None else "static"
    if mode not in ("introspect", "static"):
        raise ValueError("AuthArcana config 'mode' must be 'introspect' or 'static'")
    if mode == "introspect" and introspection_url is None:
        raise ValueError("AuthArcana config mode 'introspect' requires 'introspection_url'")
    if mode == "static" and introspection_url is not None:
        raise ValueError("AuthArcana config mode 'static' must not set 'introspection_url'")

    timeout_s = raw.get("timeout_s", 5.0)
    if isinstance(timeout_s, bool) or not isinstance(timeout_s, (int, float)):
        raise ValueError("AuthArcana config 'timeout_s' must be a positive finite number")
    timeout_val = float(timeout_s)
    if not math.isfinite(timeout_val) or timeout_val <= 0:
        raise ValueError("AuthArcana config 'timeout_s' must be a positive finite number")

    introspection_header = raw.get("introspection_header", "Authorization")
    if not isinstance(introspection_header, str) or not introspection_header.strip():
        raise ValueError("AuthArcana config 'introspection_header' must be a non-empty string")

    introspection_scheme = raw.get("introspection_scheme", "Bearer")
    if introspection_scheme is not None and (not isinstance(introspection_scheme, str) or not introspection_scheme.strip()):
        raise ValueError("AuthArcana config 'introspection_scheme' must be null or a non-empty string")

    identity_field = raw.get("identity_field", "name")
    if not isinstance(identity_field, str) or not identity_field.strip():
        raise ValueError("AuthArcana config 'identity_field' must be a non-empty string")

    default_namespace = raw.get("default_namespace", "arcana")
    explicit_audience = raw.get("audience")
    default_audience_raw = raw.get("default_audience")
    if explicit_audience is not None and (not isinstance(explicit_audience, str) or not explicit_audience.strip()):
        raise ValueError("AuthArcana config 'audience' must be a non-empty string")
    if default_audience_raw is not None and (
        not isinstance(default_audience_raw, str) or not default_audience_raw.strip()
    ):
        raise ValueError("AuthArcana config 'default_audience' must be a non-empty string")
    if explicit_audience is not None and default_audience_raw is not None and explicit_audience != default_audience_raw:
        raise ValueError("AuthArcana config 'audience' and 'default_audience' disagree")
    default_audience = explicit_audience or default_audience_raw or "custodium"

    issuer = raw.get("issuer")
    if issuer is not None and (not isinstance(issuer, str) or not issuer.strip()):
        raise ValueError("AuthArcana config 'issuer' must be a non-empty string when provided")

    allow_unregistered = raw.get("allow_unregistered_introspection", False)
    if not isinstance(allow_unregistered, bool):
        raise ValueError("AuthArcana config 'allow_unregistered_introspection' must be a boolean")

    use_auth_backed_policy = raw.get("auth_backed_policy", True)
    if not isinstance(use_auth_backed_policy, bool):
        raise ValueError("AuthArcana config 'auth_backed_policy' must be a boolean")

    bindings_raw = raw.get("bindings", [])
    if not isinstance(bindings_raw, list):
        raise ValueError("AuthArcana config 'bindings' must be a list")

    revoked_principals_raw = raw.get("revoked_principals", [])
    if not isinstance(revoked_principals_raw, list):
        raise ValueError("AuthArcana config 'revoked_principals' must be a list")

    revoked_digests_raw = raw.get("revoked_token_digests", [])
    if not isinstance(revoked_digests_raw, list):
        raise ValueError("AuthArcana config 'revoked_token_digests' must be a list")

    binding_issuers: dict[str, str] = {}

    def _issuer_and_audience_verifier(actor: Any, binding: PrincipalBinding | None) -> bool:
        if explicit_audience is not None:
            if actor.audience != explicit_audience:
                return False
            if binding is not None and binding.audience != explicit_audience:
                return False
        if issuer is not None:
            if binding is None:
                return allow_unregistered
            if binding_issuers.get(binding.principal) != issuer:
                return False
        return True

    verifier = _issuer_and_audience_verifier if (issuer is not None or explicit_audience is not None) else None

    auth = AuthArcanaAuthPort(
        introspection_url=introspection_url,
        introspection_header=introspection_header,
        introspection_scheme=introspection_scheme,
        identity_field=identity_field,
        timeout_s=timeout_val,
        default_namespace=default_namespace,
        default_audience=default_audience,
        allow_unregistered_introspection=allow_unregistered,
        issuer_verifier=verifier,
    )

    for entry in bindings_raw:
        if not isinstance(entry, dict):
            raise ValueError("each AuthArcana config binding must be an object")
        bad_keys = sorted(_FORBIDDEN_AUTH_SECRET_KEYS & {str(k).lower() for k in entry})
        if bad_keys:
            raise ValueError(f"AuthArcana binding must not contain inline secret keys: {', '.join(bad_keys)}")
        unknown_keys = sorted(set(entry) - _ALLOWED_BINDING_KEYS)
        if unknown_keys:
            raise ValueError(f"AuthArcana binding contains unsupported keys: {', '.join(unknown_keys)}")

        tdig_raw = entry.get("token_digest")
        if not isinstance(tdig_raw, str) or not _is_sha256_hex(tdig_raw):
            raise ValueError("AuthArcana binding 'token_digest' must be a 64-character SHA-256 hex digest")
        tdig = tdig_raw.lower()

        aid = _validate_identity_part(entry.get("actor_id"), "actor_id")
        ns = _validate_identity_part(entry.get("namespace") or default_namespace, "namespace")
        exp_id = entry.get("expected_identity")
        if exp_id is not None:
            _validate_identity_part(exp_id, "expected_identity")

        b_aud = entry.get("audience") or default_audience
        if not isinstance(b_aud, str) or not b_aud.strip():
            raise ValueError("AuthArcana binding 'audience' must be a non-empty string")
        if explicit_audience is not None and b_aud != explicit_audience:
            raise ValueError(f"AuthArcana binding audience {b_aud!r} does not match configured audience {explicit_audience!r}")

        b_issuer = entry.get("issuer", issuer)
        if b_issuer is not None and (not isinstance(b_issuer, str) or not b_issuer.strip()):
            raise ValueError("AuthArcana binding 'issuer' must be a non-empty string when provided")
        if issuer is not None and b_issuer != issuer:
            raise ValueError(f"AuthArcana binding issuer {b_issuer!r} does not match configured issuer {issuer!r}")

        epoch = entry.get("epoch", 1)
        if type(epoch) is not int or epoch < 0:
            raise ValueError("AuthArcana binding 'epoch' must be a non-negative integer")

        expires_at = entry.get("expires_at")
        if expires_at is not None and (not isinstance(expires_at, str) or not expires_at.strip()):
            raise ValueError("AuthArcana binding 'expires_at' must be null or a non-empty ISO timestamp string")

        active = entry.get("active", True)
        if not isinstance(active, bool):
            raise ValueError("AuthArcana binding 'active' must be a boolean")

        norm_scopes = _normalize_scopes(entry.get("scopes"))
        norm_attrs = _normalize_attributes(entry.get("attributes"))
        principal = f"{ns}/{aid}"

        binding = PrincipalBinding(
            actor_id=aid,
            namespace=ns,
            token_digest=tdig,
            expected_identity=exp_id or aid,
            audience=b_aud,
            epoch=epoch,
            expires_at=expires_at,
            active=active,
            scopes=norm_scopes,
            attributes=norm_attrs,
        )
        with auth._lock:
            if tdig in auth._bindings_by_digest or tdig in auth._revoked_tokens:
                raise ValueError(f"duplicate token_digest in AuthArcana config for principal {principal!r}")
            if principal in auth._current_by_principal:
                raise ValueError(f"duplicate principal binding {principal!r} in AuthArcana config")
            auth._bindings_by_digest[tdig] = binding
            auth._current_by_principal[principal] = binding
            auth._principal_epochs[principal] = max(auth._principal_epochs.get(principal, 0), epoch)
            if not active:
                auth._revoked_tokens.add(tdig)
                auth._revoked_principals.add(principal)
        if b_issuer is not None:
            binding_issuers[principal] = b_issuer

    for p in revoked_principals_raw:
        if not isinstance(p, str) or p.count("/") != 1 or not all(p.split("/")):
            raise ValueError("each entry in 'revoked_principals' must be '<namespace>/<actor_id>'")
        auth.revoke(p)

    for d in revoked_digests_raw:
        if not isinstance(d, str) or not _is_sha256_hex(d):
            raise ValueError("each entry in 'revoked_token_digests' must be a 64-character SHA-256 hex digest")
        dl = d.lower()
        with auth._lock:
            if dl in auth._bindings_by_digest:
                auth.revoke(dl)
            else:
                auth._revoked_tokens.add(dl)

    return auth, use_auth_backed_policy


def load_scrutator_adapter_from_config(
    config_path: str | Path,
    *,
    catalog: Catalog,
    policy: Any,
    secrets: Any,
) -> tuple[str, Any]:
    """Load ``ScrutatorV03Client`` + ``KBProjector`` + ``KBProjectionSearchAdapter`` from a non-secret JSON config.

    Inline tokens/credentials are strictly refused; all credentials resolve via ``secrets`` secret refs.
    """
    from .kb_projector import (
        DEFAULT_HTTP_TIMEOUT_S,
        DEFAULT_SCRUTATOR_SOURCE_PREFIX,
        MAX_FALLBACK_RECORDS,
        KBProjectionSearchAdapter,
        KBProjector,
        ScrutatorV03Client,
    )

    raw = json.loads(Path(config_path).read_text(encoding="utf-8"))
    if not isinstance(raw, dict) or raw.get("schema") != SCRUTATOR_CONFIG_SCHEMA:
        raise ValueError(f"Scrutator config must be an object with schema {SCRUTATOR_CONFIG_SCHEMA!r}")

    bad_top = sorted(_FORBIDDEN_AUTH_SECRET_KEYS & {str(k).lower() for k in raw})
    if bad_top:
        raise ValueError(f"Scrutator config must not contain inline secret keys: {', '.join(bad_top)}")
    unknown_top = sorted(set(raw) - _ALLOWED_SCRUTATOR_CONFIG_KEYS)
    if unknown_top:
        raise ValueError(f"Scrutator config contains unsupported keys: {', '.join(unknown_top)}")

    base_url = raw.get("base_url")
    if not isinstance(base_url, str) or not base_url.strip():
        raise ValueError("Scrutator config 'base_url' must be a non-empty string")

    namespace = raw.get("namespace")
    if not isinstance(namespace, str) or not namespace.strip():
        raise ValueError("Scrutator config 'namespace' must be a non-empty string")

    timeout_s = raw.get("timeout_s", DEFAULT_HTTP_TIMEOUT_S)
    if isinstance(timeout_s, bool) or not isinstance(timeout_s, (int, float)):
        raise ValueError("Scrutator config 'timeout_s' must be a positive finite number")
    timeout_val = float(timeout_s)
    if not math.isfinite(timeout_val) or not (0.0 < timeout_val <= 120.0):
        raise ValueError("Scrutator config 'timeout_s' must be a positive finite number up to 120")

    adapter_kind = raw.get("adapter_kind", "kb_projection")
    if not isinstance(adapter_kind, str) or not adapter_kind.strip():
        raise ValueError("Scrutator config 'adapter_kind' must be a non-empty string")

    client = ScrutatorV03Client(
        base_url.strip(),
        secrets=secrets,
        bearer_secret_ref=raw.get("bearer_secret_ref"),
        api_key_secret_ref=raw.get("api_key_secret_ref"),
        feeder_secret_ref=raw.get("feeder_secret_ref"),
        rollback_secret_ref=raw.get("rollback_secret_ref"),
        write_mode=raw.get("write_mode"),
        auth_header=raw.get("auth_header", "Authorization"),
        auth_scheme=raw.get("auth_scheme", "Bearer"),
        source_prefix=raw.get("source_prefix", DEFAULT_SCRUTATOR_SOURCE_PREFIX),
        timeout_s=timeout_val,
    )
    projector = KBProjector(
        catalog,
        client,
        namespace=namespace.strip(),
        default_visibility=raw.get("default_visibility", "workspace"),
        default_owner=raw.get("default_owner"),
    )
    adapter = KBProjectionSearchAdapter(
        catalog=catalog,
        policy=policy,
        index=client,
        projector=projector,
        fallback_mode=raw.get("fallback_mode", "stale_unavailable"),
        fallback_max_records=raw.get("fallback_max_records", MAX_FALLBACK_RECORDS),
    )
    return adapter_kind.strip(), adapter


def _gateway(args, *, auth_port: Any = None, wrap_policy: bool = False) -> Gateway:
    catalog = Catalog(args.catalog)
    policy: Any = FilePolicy.load(args.policy)
    if wrap_policy:
        if auth_port is None:
            raise ValueError("auth_port is required when wrap_policy is True")
        policy = auth_port.wrap_policy(policy)
    secrets = EnvSecrets(json.loads(Path(args.secrets_map).read_text()) if args.secrets_map else {})
    adapters: dict[str, object] = {
        "http": HttpReadAdapter(),
        HTTP_WRITE_ADAPTER_KIND: HttpWriteAdapter(),
        HTTP_PROJECTED_ADAPTER_KIND: HttpProjectedReadAdapter(),
        HTTP_TEXT_ADAPTER_KIND: HttpTextReadAdapter(),
    }
    if args.fixtures:
        adapters["fixture"] = FixtureAdapter.from_dir(fixtures_dir() / "datasets")
    if getattr(args, "sql_config", None):
        from .adapters_sql import load_sql_read_adapter_from_config

        adapters["sql_read"] = load_sql_read_adapter_from_config(args.sql_config)
    if getattr(args, "effect_config", None):
        from .adapters_effect import EFFECT_ADAPTER_KIND, ScopedEffectAdapter

        eff_cfg = json.loads(Path(args.effect_config).read_text(encoding="utf-8"))
        adapters[EFFECT_ADAPTER_KIND] = ScopedEffectAdapter(**eff_cfg)
    if getattr(args, "file_config", None):
        adapters[FILE_ADAPTER_KIND] = load_file_adapter_from_config(args.file_config)
    if getattr(args, "scrutator_config", None):
        scrutator_kind, scrutator_adapter = load_scrutator_adapter_from_config(
            args.scrutator_config,
            catalog=catalog,
            policy=policy,
            secrets=secrets,
        )
        adapters[scrutator_kind] = scrutator_adapter
    role_switch_pep = None
    if getattr(args, "multi_role_config", None):
        from .role_switch_wiring import load_multi_role_pep_from_file
        role_switch_pep = load_multi_role_pep_from_file(args.multi_role_config)
    return Gateway(catalog, policy, secrets, adapters, role_switch_pep=role_switch_pep)


def load_file_adapter_from_config(config_path: str | Path) -> Any:
    """Load a confined ``ScopedFileAdapter`` from a non-secret JSON config file."""
    from .adapters_file import ScopedFileAdapter

    raw = json.loads(Path(config_path).read_text(encoding="utf-8"))
    if not isinstance(raw, dict) or raw.get("schema") != FILE_CONFIG_SCHEMA:
        raise ValueError(f"File adapter config must be an object with schema {FILE_CONFIG_SCHEMA!r}")
    bad_keys = sorted(_FORBIDDEN_AUTH_SECRET_KEYS & {str(k).lower() for k in raw})
    if bad_keys:
        raise ValueError(f"File adapter config must not contain inline secret keys: {', '.join(bad_keys)}")
    unknown = sorted(set(raw) - _ALLOWED_FILE_CONFIG_KEYS)
    if unknown:
        raise ValueError(f"File adapter config contains unsupported keys: {', '.join(unknown)}")
    roots = raw.get("roots")
    if not isinstance(roots, dict) or not roots:
        raise ValueError("File adapter config 'roots' must be a non-empty mapping")
    kwargs: dict[str, Any] = {"roots": roots}
    for key in (
        "forbidden_paths",
        "default_max_page_size",
        "default_max_bytes",
        "default_max_file_bytes",
        "default_max_rows",
        "default_max_traversal_entries",
        "allowed_export_mimes",
    ):
        if key in raw:
            kwargs[key] = raw[key]
    return ScopedFileAdapter(**kwargs)


def _build_serve_runtime(args) -> tuple[Any, Gateway, Any]:
    from .server import create_app

    tokens_path = getattr(args, "tokens", None)
    auth_arcana_cfg = getattr(args, "auth_arcana_config", None)
    oauth_pairs_path = getattr(args, "oauth_pairs", None)
    if bool(tokens_path) == bool(auth_arcana_cfg):
        raise ValueError("serve requires exactly one of --tokens or --auth-arcana-config")
    if oauth_pairs_path and not tokens_path:
        raise ValueError("--oauth-pairs requires --tokens")
    if auth_arcana_cfg:
        auth_port, use_auth_backed_policy = load_auth_arcana_from_config(auth_arcana_cfg)
        gateway = _gateway(args, auth_port=auth_port, wrap_policy=use_auth_backed_policy)
    elif oauth_pairs_path:
        from .auth_arcana_port import AuthArcanaAuthPort, load_oauth_pairs_file

        token_auth = TokenFileAuth(tokens_path)
        oauth_cfg = load_oauth_pairs_file(oauth_pairs_path)
        oauth_auth = AuthArcanaAuthPort(oauth_jwt=oauth_cfg)
        auth_port = CompositeAuthPort(token_auth, oauth_auth)
        gateway = _gateway(args)
    else:
        auth_port = TokenFileAuth(tokens_path)
        gateway = _gateway(args)
    app = create_app(gateway, auth_port)
    return app, gateway, auth_port


def _bounded(most: int):
    """A negative --limit read nothing and then reported an empty catalog as truncated (C219). A value past what
    SQLite holds overflowed the binding (C89). --limit ends at the page cap of the reader budgets (C91)."""
    def parse(text: str) -> int:
        n = int(text)
        if n < 0:
            raise argparse.ArgumentTypeError(f"must be 0 or more: {text}")
        if n > most:
            raise argparse.ArgumentTypeError(f"must be at most {most}: {text}")
        return n
    return parse


def _build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="custodium")
    sub = ap.add_subparsers(dest="cmd", required=True)

    reg = sub.add_parser("register", help="publish interfaces, project cards and programs from a directory tree")
    reg.add_argument("--catalog", required=True)
    reg.add_argument("tree", nargs="?", help="directory with interfaces/, projects/, programs/")
    reg.add_argument("--fixtures", action="store_true", help="register the bundled synthetic fixture projects")

    tomb = sub.add_parser("tombstone", help="remove a project; its operations become unavailable")
    tomb.add_argument("--catalog", required=True)
    tomb.add_argument("project_id")

    imp = sub.add_parser("import-library", help="import one library package revision from a pinned Git commit (explicit)")
    imp.add_argument("--catalog", required=True)
    imp.add_argument("--library", required=True, help="custodium-programs Git repository; bytes come from --commit")
    imp.add_argument("--commit", required=True, help="full 40-hex commit id")
    imp.add_argument("--package", required=True, help="e.g. programs/items/items.titles/revisions/1")
    imp.add_argument("--owner", required=True, help="deployment owner bound to this import")

    ev = sub.add_parser("events", help="print outbox events after a sequence number")
    ev.add_argument("--catalog", required=True)
    ev.add_argument("--since", type=int, default=0)

    ob = sub.add_parser("observations", help="print value-free invocation observations after a sequence number; "
                        "opens the catalog read-only, so it is safe beside a serving process")
    ob.add_argument("--catalog", required=True)
    ob.add_argument("--since", type=_bounded(INT64_MAX), default=0)
    ob.add_argument("--limit", type=_bounded(OBSERVATION_PAGE_MAX), default=OBSERVATION_PAGE_MAX)
    ob.add_argument("--summary", action="store_true", help="one JSON object of counts instead of the facts")

    srv = sub.add_parser("serve", help="serve MCP over streamable HTTP")
    srv.add_argument("--catalog", required=True)
    srv.add_argument("--policy", required=True, help="FilePolicy JSON (default deny)")
    auth_group = srv.add_mutually_exclusive_group(required=True)
    auth_group.add_argument("--tokens", help="token digest file for TokenFileAuth")
    auth_group.add_argument(
        "--auth-arcana-config",
        help="JSON config for AuthArcanaAuthPort (verified bindings, live introspection, AuthBackedPolicy)",
    )
    srv.add_argument(
        "--oauth-pairs",
        help="optional JSON file enabling Auth Arcana OAuth PKCE JWT verification and RFC 9728 PRM alongside --tokens",
    )
    srv.add_argument("--secrets-map", help="JSON map of secret_ref to environment variable name")
    srv.add_argument("--sql-config", help="optional JSON config binding read-only sql_read sources and allowlisted queries")
    srv.add_argument("--effect-config", help="optional JSON config binding scoped_effect adapter")
    srv.add_argument("--file-config", help="optional JSON config binding read-only ScopedFileAdapter (file)")
    srv.add_argument("--scrutator-config", help="optional JSON config binding ScrutatorV03Client and KBProjectionSearchAdapter")
    srv.add_argument("--multi-role-config", help="optional JSON config enabling CUST-ROLES-01 Option D Phase 1 central PEP")
    srv.add_argument("--fixtures", action="store_true", help="bind the synthetic fixture adapter")
    srv.add_argument("--host", default="127.0.0.1")
    srv.add_argument("--port", type=int, default=8790)
    return ap


def main(argv: list[str] | None = None) -> int:
    ap = _build_parser()
    args = ap.parse_args(argv)
    try:
        if args.cmd == "register":
            cat = Catalog(args.catalog)
            out = []
            if args.fixtures:
                out += load_tree(cat, fixtures_dir())
            if args.tree:
                out += load_tree(cat, args.tree)
            print(json.dumps({"registered": out, "catalog_revision": cat.catalog_revision(),
                              "snapshot_digest": cat.snapshot_digest()}, indent=2))
        elif args.cmd == "tombstone":
            print(json.dumps(Catalog(args.catalog).tombstone_project(args.project_id)))
        elif args.cmd == "import-library":
            from .library_import import import_package

            cat = Catalog(args.catalog)
            out = import_package(cat, args.library, args.commit, args.package, args.owner)
            print(json.dumps({"imported": out, "catalog_revision": cat.catalog_revision(),
                              "snapshot_digest": cat.snapshot_digest()}, indent=2))
        elif args.cmd == "events":
            for e in Catalog(args.catalog).events_since(args.since):
                print(json.dumps(e, sort_keys=True))
        elif args.cmd == "observations":
            from .catalog import ObservationReadAborted, read_observations_page, summarize_observations

            # the reader looks one row past the limit, so a summary that did not see every fact says so (C86)
            try:
                obs, truncated = read_observations_page(args.catalog, args.since, args.limit)
            except ObservationReadAborted as stop:  # a budget ran out: no partial output (C91)
                print(json.dumps(stop.to_dict()), file=sys.stderr)
                return 2
            if args.summary:
                print(json.dumps({**summarize_observations(obs), "since": args.since, "limit": args.limit,
                                  "truncated": truncated}, sort_keys=True))
            else:
                for o in obs:
                    print(json.dumps(o, sort_keys=True))
        elif args.cmd == "serve":
            import uvicorn

            app, _gw, _auth = _build_serve_runtime(args)
            uvicorn.run(app, host=args.host, port=args.port)
    except CustodiumError as exc:
        print(json.dumps(exc.to_dict()), file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
