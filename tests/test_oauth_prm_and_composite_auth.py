"""Unit tests for RFC 9728 PRM, 401 WWW-Authenticate, CompositeAuthPort, and Auth Arcana OAuth PKCE JWTs."""

from __future__ import annotations

import asyncio
import hashlib
import json
import socket
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import httpx
import jwt
import pytest
import uvicorn
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa
from mcp import ClientSession
from mcp.client.streamable_http import streamablehttp_client

from custodium import TOOL_NAMES
from custodium.auth_arcana_port import (
    OAUTH_PAIRS_SCHEMA,
    AuthArcanaAuthPort,
    OAuthJwtConfig,
    OAuthPair,
    load_oauth_pairs_file,
)
from custodium.cli import _build_parser, _build_serve_runtime
from custodium.ports import Actor, CompositeAuthPort, TokenFileAuth, is_compact_jws
from custodium.server import create_app

REPO_ROOT = Path(__file__).resolve().parents[1]
REPO_OAUTH_PAIRS = REPO_ROOT / "deploy" / "examples" / "oauth_pairs.json"
NGINX_CONF = REPO_ROOT / "deploy" / "nginx" / "custodium.arcanada.ai.conf"

EXPECTED_PRM_JSON = {
    "resource": "https://custodium.arcanada.ai/mcp",
    "authorization_servers": ["https://auth.arcanada.ai"],
    "scopes_supported": ["custodium:mcp", "offline_access"],
    "bearer_methods_supported": ["header"],
    "resource_documentation": "https://github.com/Arcanada-one/custodium-arcana",
}

EXPECTED_WWW_AUTH = (
    'Bearer realm="custodium", '
    'resource_metadata="https://custodium.arcanada.ai/.well-known/oauth-protected-resource"'
)

VERIFIED_SUB = "019f5d38-c603-7e3d-8e9d-b0fd87ce52fb"
WORK_ITEM = "f9983804-20a3-4c5b-ad5e-a6fce0ee1790"


class _StaticJwksClient:
    def __init__(self, public_key):
        self._public_key = public_key
        self.calls: list[str] = []

    def get_signing_key_from_jwt(self, token: str):
        self.calls.append(token)
        return SimpleNamespace(key=self._public_key)


class _SpyAuthPort:
    def __init__(self, inner):
        self._inner = inner
        self.calls: list[str] = []

    def authenticate(self, bearer: str) -> Actor | None:
        self.calls.append(bearer)
        return self._inner.authenticate(bearer)

    def protected_resource_metadata(self):
        fn = getattr(self._inner, "protected_resource_metadata", None)
        return fn() if callable(fn) else None

    def www_authenticate(self) -> str:
        fn = getattr(self._inner, "www_authenticate", None)
        return fn() if callable(fn) else "Bearer"


@pytest.fixture(scope="module")
def rsa_keys():
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    other_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return priv, priv.public_key(), other_priv


@pytest.fixture(scope="module")
def ed_keys():
    priv = ed25519.Ed25519PrivateKey.generate()
    return priv, priv.public_key()


def _sign_jwt(
    private_key,
    *,
    alg: str = "RS256",
    iss: str = "https://auth.arcanada.ai",
    aud: str = "https://custodium.arcanada.ai/mcp",
    sub: str = VERIFIED_SUB,
    client_id: str | None = "chatgpt-collective-mcp",
    azp: str | None = None,
    scope: str | list[str] | None = "custodium:mcp offline_access",
    exp_offset: int = 3600,
) -> str:
    now_ts = int(time.time())
    payload: dict = {
        "iss": iss,
        "aud": aud,
        "sub": sub,
        "iat": now_ts,
        "exp": now_ts + exp_offset,
        "jti": "jti-test-001",
    }
    if client_id is not None:
        payload["client_id"] = client_id
    if azp is not None:
        payload["azp"] = azp
    if scope is not None:
        payload["scope"] = scope
    return jwt.encode(payload, private_key, algorithm=alg, headers={"kid": "test-kid-1"})


def _free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


# ------------------------------------------------------------------ oauth_pairs.json


def test_repo_oauth_pairs_file_matches_spec_and_verified_pairs():
    cfg = load_oauth_pairs_file(REPO_OAUTH_PAIRS)
    assert cfg.issuer == "https://auth.arcanada.ai"
    assert cfg.audience == "https://custodium.arcanada.ai/mcp"
    assert cfg.jwks_url == "https://auth.arcanada.ai/.well-known/jwks.json"
    assert cfg.required_scope == "custodium:mcp"
    assert cfg.protected_resource_metadata() == EXPECTED_PRM_JSON
    assert cfg.www_authenticate() == EXPECTED_WWW_AUTH

    assert len(cfg.pairs) == 3

    p_gpt = cfg.pairs[("chatgpt-collective-mcp", VERIFIED_SUB)]
    assert p_gpt.principal == "collective-2/kristy-cloud"
    assert p_gpt.enabled is True
    assert p_gpt.admitted_by == WORK_ITEM

    p_claude = cfg.pairs[("claude-example-pax", VERIFIED_SUB)]
    assert p_claude.principal == "example-space/example-pax"
    assert p_claude.enabled is True
    assert p_claude.admitted_by == WORK_ITEM

    p_pax = cfg.pairs[("claude-pax-arcana", VERIFIED_SUB)]
    assert p_pax.principal == "knowledge-collective/pax-arcana"
    assert p_pax.enabled is True
    assert p_pax.admitted_by == WORK_ITEM


def test_oauth_pairs_loader_rejects_malformed_configs(tmp_path):
    base = json.loads(REPO_OAUTH_PAIRS.read_text(encoding="utf-8"))

    # Duplicate (client, sub)
    dup = dict(base, pairs=[base["pairs"][0], base["pairs"][0]])
    p = tmp_path / "dup.json"
    p.write_text(json.dumps(dup))
    with pytest.raises(ValueError, match="duplicates"):
        load_oauth_pairs_file(p)

    # Inline secret key
    sec = dict(base, client_secret="nope")
    p2 = tmp_path / "sec.json"
    p2.write_text(json.dumps(sec))
    with pytest.raises(ValueError, match="secret keys"):
        load_oauth_pairs_file(p2)

    # Slash in namespace
    bad_ns = dict(base, pairs=[dict(base["pairs"][0], namespace="a/b")])
    p3 = tmp_path / "bad_ns.json"
    p3.write_text(json.dumps(bad_ns))
    with pytest.raises(ValueError, match="namespace"):
        load_oauth_pairs_file(p3)

    # Wrong schema
    bad_schema = dict(base, schema="wrong/1")
    p4 = tmp_path / "bad_schema.json"
    p4.write_text(json.dumps(bad_schema))
    with pytest.raises(ValueError, match=OAUTH_PAIRS_SCHEMA):
        load_oauth_pairs_file(p4)


# ------------------------------------------------------------------ CompositeAuthPort & JWT verification


def test_composite_auth_strict_token_shape_dispatch(tmp_path, rsa_keys):
    priv, pub, _ = rsa_keys
    valid_cst = "cst_test_valid_token_001"
    tokens_file = tmp_path / "tokens.json"
    tokens_file.write_text(
        json.dumps(
            {
                "tokens": {
                    hashlib.sha256(valid_cst.encode("utf-8")).hexdigest(): {
                        "actor_id": "Arcana-SWE",
                        "namespace": "arcanada",
                        "expires_at": None,
                    }
                }
            }
        )
    )
    cfg = load_oauth_pairs_file(REPO_OAUTH_PAIRS)
    jwks = _StaticJwksClient(pub)
    token_spy = _SpyAuthPort(TokenFileAuth(tokens_file))
    oauth_spy = _SpyAuthPort(AuthArcanaAuthPort(oauth_jwt=cfg, jwks_client=jwks))
    comp = CompositeAuthPort(token_spy, oauth_spy)

    # 1. Valid cst_ -> TokenFileAuth only, zero OAuth calls
    actor = comp.authenticate(valid_cst)
    assert actor is not None and actor.principal == "arcanada/Arcana-SWE"
    assert len(token_spy.calls) == 1 and len(oauth_spy.calls) == 0

    # 2. Unknown cst_ (even with two dots!) -> fail-closed None, never falls through to OAuth
    assert comp.authenticate("cst_unknown.with.dots") is None
    assert len(token_spy.calls) == 2 and len(oauth_spy.calls) == 0

    # 3. Valid OAuth JWS -> AuthArcanaAuthPort only, zero TokenFileAuth calls
    tok_gpt = _sign_jwt(priv, client_id="chatgpt-collective-mcp")
    assert is_compact_jws(tok_gpt)
    actor_gpt = comp.authenticate(tok_gpt)
    assert actor_gpt is not None and actor_gpt.principal == "collective-2/kristy-cloud"
    assert len(token_spy.calls) == 2 and len(oauth_spy.calls) == 1

    tok_claude = _sign_jwt(priv, client_id="claude-example-pax")
    actor_claude = comp.authenticate(tok_claude)
    assert actor_claude is not None and actor_claude.principal == "example-space/example-pax"
    assert len(token_spy.calls) == 2 and len(oauth_spy.calls) == 2

    tok_pax = _sign_jwt(priv, client_id="claude-pax-arcana")
    actor_pax = comp.authenticate(tok_pax)
    assert actor_pax is not None and actor_pax.principal == "knowledge-collective/pax-arcana"
    assert len(token_spy.calls) == 2 and len(oauth_spy.calls) == 3

    # 4. Unknown token shapes -> fail-closed None, ZERO calls to either backend
    for bad in ("", "   ", "mbx_legacy_token", "two.parts", "a.b.c.d", "a..c", "not a jwt.at.all"):
        assert comp.authenticate(bad) is None
    assert len(token_spy.calls) == 2 and len(oauth_spy.calls) == 3


def test_oauth_jwt_validation_fail_closed_cases(rsa_keys, ed_keys):
    priv, pub, other_priv = rsa_keys
    ed_priv, ed_pub = ed_keys
    base_cfg = load_oauth_pairs_file(REPO_OAUTH_PAIRS)
    oauth = AuthArcanaAuthPort(oauth_jwt=base_cfg, jwks_client=_StaticJwksClient(pub))

    # azp fallback works (including claude-pax-arcana)
    tok_azp = _sign_jwt(priv, client_id=None, azp="claude-example-pax")
    actor = oauth.authenticate(tok_azp)
    assert actor is not None and actor.principal == "example-space/example-pax"

    tok_azp_pax = _sign_jwt(priv, client_id=None, azp="claude-pax-arcana")
    actor_pax = oauth.authenticate(tok_azp_pax)
    assert actor_pax is not None and actor_pax.principal == "knowledge-collective/pax-arcana"

    # EdDSA signature works (chatgpt-collective-mcp and claude-pax-arcana)
    oauth_ed = AuthArcanaAuthPort(oauth_jwt=base_cfg, jwks_client=_StaticJwksClient(ed_pub))
    tok_ed = _sign_jwt(ed_priv, alg="EdDSA", client_id="chatgpt-collective-mcp")
    actor_ed = oauth_ed.authenticate(tok_ed)
    assert actor_ed is not None and actor_ed.principal == "collective-2/kristy-cloud"

    tok_ed_pax = _sign_jwt(ed_priv, alg="EdDSA", client_id="claude-pax-arcana")
    actor_ed_pax = oauth_ed.authenticate(tok_ed_pax)
    assert actor_ed_pax is not None and actor_ed_pax.principal == "knowledge-collective/pax-arcana"

    # Wrong signature
    assert oauth.authenticate(_sign_jwt(other_priv)) is None
    # Wrong audience
    assert oauth.authenticate(_sign_jwt(priv, aud="https://collective.arcanada.ai/mcp")) is None
    # Wrong issuer
    assert oauth.authenticate(_sign_jwt(priv, iss="https://evil.example")) is None
    # Expired token
    assert oauth.authenticate(_sign_jwt(priv, exp_offset=-60)) is None
    # Missing required scope
    assert oauth.authenticate(_sign_jwt(priv, scope="mailbox:mcp offline_access")) is None
    assert oauth.authenticate(_sign_jwt(priv, scope="")) is None
    assert oauth.authenticate(_sign_jwt(priv, scope=None)) is None
    # Mismatched sub (including on claude-pax-arcana)
    assert oauth.authenticate(_sign_jwt(priv, sub="00000000-0000-0000-0000-000000000000")) is None
    assert (
        oauth.authenticate(
            _sign_jwt(priv, client_id="claude-pax-arcana", sub="00000000-0000-0000-0000-000000000000")
        )
        is None
    )
    # Unknown client_id
    assert oauth.authenticate(_sign_jwt(priv, client_id="unknown-client")) is None

    # Disabled pairs -> fail closed (claude-example-pax and claude-pax-arcana)
    disabled_pair = OAuthPair(
        client="claude-example-pax",
        sub=VERIFIED_SUB,
        namespace="example-space",
        actor_id="example-pax",
        admitted_by=WORK_ITEM,
        enabled=False,
    )
    disabled_pax_pair = OAuthPair(
        client="claude-pax-arcana",
        sub=VERIFIED_SUB,
        namespace="knowledge-collective",
        actor_id="pax-arcana",
        admitted_by=WORK_ITEM,
        enabled=False,
    )
    disabled_cfg = OAuthJwtConfig(
        issuer=base_cfg.issuer,
        audience=base_cfg.audience,
        jwks_url=base_cfg.jwks_url,
        required_scope=base_cfg.required_scope,
        pairs={
            ("claude-example-pax", VERIFIED_SUB): disabled_pair,
            ("claude-pax-arcana", VERIFIED_SUB): disabled_pax_pair,
        },
    )
    oauth_disabled = AuthArcanaAuthPort(oauth_jwt=disabled_cfg, jwks_client=_StaticJwksClient(pub))
    assert oauth_disabled.authenticate(_sign_jwt(priv, client_id="claude-example-pax")) is None
    assert oauth_disabled.authenticate(_sign_jwt(priv, client_id="claude-pax-arcana")) is None

    # Revoked principals -> fail closed
    oauth.revoke("example-space/example-pax")
    assert oauth.authenticate(_sign_jwt(priv, client_id="claude-example-pax")) is None
    oauth.revoke("knowledge-collective/pax-arcana")
    assert oauth.authenticate(_sign_jwt(priv, client_id="claude-pax-arcana")) is None


# ------------------------------------------------------------------ HTTP / PRM / MCP end-to-end


def test_prm_endpoints_www_authenticate_and_mcp_over_composite_auth(gateway, tmp_path, rsa_keys):
    priv, pub, _ = rsa_keys
    valid_cst = "cst_live_http_test_001"
    tokens_file = tmp_path / "tokens.json"
    tokens_file.write_text(
        json.dumps(
            {
                "tokens": {
                    hashlib.sha256(valid_cst.encode("utf-8")).hexdigest(): {
                        "actor_id": "alice",
                        "namespace": "demo",
                        "expires_at": None,
                    }
                }
            }
        )
    )
    cfg = load_oauth_pairs_file(REPO_OAUTH_PAIRS)
    jwks = _StaticJwksClient(pub)
    comp = CompositeAuthPort(
        TokenFileAuth(tokens_file),
        AuthArcanaAuthPort(oauth_jwt=cfg, jwks_client=jwks),
    )
    app = create_app(gateway, comp)
    port = _free_port()
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))
    t = threading.Thread(target=server.run, daemon=True)
    t.start()
    for _ in range(100):
        if server.started:
            break
        time.sleep(0.05)

    base = f"http://127.0.0.1:{port}"
    try:
        # 1. Both RFC 9728 PRM paths return 200 with exact JSON (no auth required)
        for path in ("/.well-known/oauth-protected-resource", "/.well-known/oauth-protected-resource/mcp"):
            r = httpx.get(base + path)
            assert r.status_code == 200
            assert r.headers["content-type"].startswith("application/json")
            assert r.json() == EXPECTED_PRM_JSON
            # Read-only: POST refused with 405
            assert httpx.post(base + path, json={}).status_code == 405

        # 2. Unauthenticated POST /mcp returns 401 with exact WWW-Authenticate header
        r401 = httpx.post(base + "/mcp", json={})
        assert r401.status_code == 401
        assert r401.headers["www-authenticate"] == EXPECTED_WWW_AUTH

        # 3. Invalid cst_ returns 401 with WWW-Authenticate and zero JWKS calls
        r_bad_cst = httpx.post(base + "/mcp", json={}, headers={"Authorization": "Bearer cst_bad"})
        assert r_bad_cst.status_code == 401
        assert r_bad_cst.headers["www-authenticate"] == EXPECTED_WWW_AUTH
        assert len(jwks.calls) == 0

        # 4. Wrong-aud / missing-scope JWT returns 401
        bad_aud = _sign_jwt(priv, aud="https://collective.arcanada.ai/mcp")
        assert httpx.post(base + "/mcp", json={}, headers={"Authorization": f"Bearer {bad_aud}"}).status_code == 401
        bad_scope = _sign_jwt(priv, scope="mailbox:mcp")
        assert httpx.post(base + "/mcp", json={}, headers={"Authorization": f"Bearer {bad_scope}"}).status_code == 401

        # 5. Valid OAuth PKCE JWTs (claude-example-pax & claude-pax-arcana) authenticate and list exactly 3 MCP tools
        good_jwt = _sign_jwt(priv, client_id="claude-example-pax")
        good_pax_jwt = _sign_jwt(priv, client_id="claude-pax-arcana")

        async def list_tools_with(tok: str) -> list[str]:
            async with streamablehttp_client(base + "/mcp", headers={"Authorization": f"Bearer {tok}"}) as (r, w, _):
                async with ClientSession(r, w) as s:
                    await s.initialize()
                    return sorted(tool.name for tool in (await s.list_tools()).tools)

        assert asyncio.run(list_tools_with(good_jwt)) == sorted(TOOL_NAMES)
        assert asyncio.run(list_tools_with(good_pax_jwt)) == sorted(TOOL_NAMES)
        assert asyncio.run(list_tools_with(valid_cst)) == sorted(TOOL_NAMES)
    finally:
        server.should_exit = True
        t.join(5)


def test_cli_serve_runtime_wires_composite_auth_and_preserves_standalone(tmp_path):
    cat = tmp_path / "cat.db"
    pol = tmp_path / "policy.json"
    pol.write_text(json.dumps({"actors": {}}))
    tok = tmp_path / "tokens.json"
    tok.write_text(json.dumps({"tokens": {}}))

    parser = _build_parser()

    # Standalone (--tokens only): TokenFileAuth, no PRM routes
    args_standalone = parser.parse_args(["serve", "--catalog", str(cat), "--policy", str(pol), "--tokens", str(tok)])
    app_s, _gw_s, auth_s = _build_serve_runtime(args_standalone)
    assert isinstance(auth_s, TokenFileAuth)
    route_paths_s = {getattr(r, "path", None) for r in app_s.routes}
    assert "/.well-known/oauth-protected-resource" not in route_paths_s

    # Composite (--tokens + --oauth-pairs): CompositeAuthPort + both PRM routes
    args_comp = parser.parse_args(
        [
            "serve",
            "--catalog",
            str(cat),
            "--policy",
            str(pol),
            "--tokens",
            str(tok),
            "--oauth-pairs",
            str(REPO_OAUTH_PAIRS),
        ]
    )
    app_c, _gw_c, auth_c = _build_serve_runtime(args_comp)
    assert isinstance(auth_c, CompositeAuthPort)
    route_paths_c = {getattr(r, "path", None) for r in app_c.routes}
    assert "/.well-known/oauth-protected-resource" in route_paths_c
    assert "/.well-known/oauth-protected-resource/mcp" in route_paths_c


def test_nginx_conf_exposes_only_exact_readonly_prm_locations():
    conf = NGINX_CONF.read_text(encoding="utf-8")
    assert "location = /.well-known/oauth-protected-resource {" in conf
    assert "location = /.well-known/oauth-protected-resource/mcp {" in conf
    assert conf.count("limit_except GET { deny all; }") >= 3
    assert "location / {\n        return 404;\n    }" in conf


def test_oauth_jwt_transport_scopes_do_not_override_policy_capabilities(rsa_keys):
    """Regression (#17258): OAuth 2.1 transport scopes (custodium:mcp, offline_access)
    must not block FilePolicy.allows() for operations declaring required_capabilities
    (e.g. pages:read, pages:write) when prod-policy.json grants those capabilities,
    while still failing closed when the policy lacks the capability or effect class."""
    from custodium.ports import FilePolicy, actor_capabilities

    priv, pub, _ = rsa_keys
    cfg = load_oauth_pairs_file(REPO_OAUTH_PAIRS)
    oauth = AuthArcanaAuthPort(oauth_jwt=cfg, jwks_client=_StaticJwksClient(pub))

    tok_kristy = _sign_jwt(priv, client_id="chatgpt-collective-mcp", scope="custodium:mcp offline_access")
    actor_kristy = oauth.authenticate(tok_kristy)
    assert actor_kristy is not None and actor_kristy.principal == "collective-2/kristy-cloud"
    assert actor_kristy.attributes["oauth_transport_scopes"] == ("custodium:mcp", "offline_access")
    assert "_auth_scopes" not in actor_kristy.attributes
    assert actor_capabilities(actor_kristy) is None

    tok_pax = _sign_jwt(priv, client_id="claude-pax-arcana", scope="custodium:mcp offline_access")
    actor_pax = oauth.authenticate(tok_pax)
    assert actor_pax is not None and actor_pax.principal == "knowledge-collective/pax-arcana"

    policy = FilePolicy(
        actors={
            "collective-2/kristy-cloud": {
                "projects": {"pages-arcana": ["read", "write_reversible"]},
                "capabilities": ["pages:read", "pages:write", "pages:share"],
            },
            "knowledge-collective/pax-arcana": {
                "projects": {"pages-arcana": ["read"]},
                "capabilities": ["pages:read"],
            },
        },
        enforce_capabilities=True,
    )

    # Allowed when policy grants both effect class and required_capabilities
    assert policy.allows(actor_kristy, "pages-arcana", "read", ("pages:read",)) is True
    assert policy.allows(actor_kristy, "pages-arcana", "write_reversible", ("pages:write",)) is True
    assert policy.allows(actor_kristy, "pages-arcana", "write_reversible", ("pages:share",)) is True
    # Fail-closed on ungranted effect class or ungranted capability
    assert policy.allows(actor_kristy, "pages-arcana", "write_irreversible", ("pages:delete",)) is False
    assert policy.allows(actor_kristy, "pages-arcana", "write_reversible", ("pages:admin",)) is False
    assert policy.allows(actor_pax, "pages-arcana", "read", ("pages:read",)) is True
    assert policy.allows(actor_pax, "pages-arcana", "write_reversible", ("pages:write",)) is False
