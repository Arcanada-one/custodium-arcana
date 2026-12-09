"""Contract, digest, MCP runtime, and fail-closed tests for initiative10 i10.atlas.get_node r2."""

from __future__ import annotations

import asyncio
import copy
import hashlib
import json
import re
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import httpx
import jsonschema
import pytest
import uvicorn
from mcp import ClientSession
from mcp.client.streamable_http import streamablehttp_client

from custodium import TOOL_NAMES
from custodium.adapters_http_projected import (
    C154_CONTRACT_FIELDS,
    HTTP_PROJECTED_ADAPTER_KIND,
    HttpProjectedReadAdapter,
    catalog_operation_to_c154_descriptor,
    check_http_projected_config,
    compute_operation_contract_digest,
    compute_operation_schema_digest,
    project_card_to_c154_descriptor,
)
from custodium.bootstrap import fixtures_dir, load_tree
from custodium.catalog import Catalog
from custodium.errors import (
    ARGUMENTS_REQUIRED,
    AUTHZ_DENIED,
    BUDGET_EXCEEDED,
    INVALID_ARGUMENTS,
    NOT_FOUND,
    UPSTREAM_ERROR,
    CustodiumError,
)
from custodium.gateway import Gateway
from custodium.ports import Actor, CallContext, FilePolicy, MemorySecrets, TokenFileAuth
from custodium.server import create_app


REPO_ROOT = Path(__file__).resolve().parent.parent
OPERATION_DESCRIPTOR_SCHEMA_PATH = REPO_ROOT / "specifications" / "schemas" / "operation-descriptor.schema.json"
I10_CARD_PATH = fixtures_dir() / "producers" / "initiative10.json"

# Pinned C154-OPERATION-DIGEST-FIXTURE.json vectors (Custodium-Brain, 2026-12-09).
C154_EXPECTED_SCHEMA_DIGEST = "sha256:e72d77ac76b323e20cc35cf49da48e2b09c0ef61401d78933dce04087c689c10"
C154_EXPECTED_CONTRACT_DIGEST = "sha256:29726c1a8ccac9c955c0f259d748f75d02faa6c8d0df553353c8bac7bd3258b5"
C154_EXPECTED_ADAPTER_DIGEST = "sha256:33b7d620ed0d7248e3386568d17815c2c8ef2201cb935064944da12c8c7e9444"

C154_INVARIANT_CASES: list[tuple[str, object]] = [
    ("title", "x"),
    ("description", "y"),
    ("purpose", "z"),
    ("tags", ["t"]),
    ("status", "active"),
    ("published_at", "2027-01-01T00:00:00Z"),
    ("operation_epoch", 9),
    ("project_epoch", 9),
]

C154_SENSITIVE_CASES: list[tuple[str, object, str]] = [
    (
        "required_capabilities",
        ["i10.atlas.write"],
        "sha256:6e63c8f9a7b8b0f99884775ed5ddbf5fdc9a3a2e995bf95ad70dadef87c6521e",
    ),
    (
        "target_binding_id",
        "other-binding",
        "sha256:0a72d92f1216c7a2a0d5d764554f7f8119bc12d98f6a65bb6a33e8b5a87dad30",
    ),
    (
        "adapter_digest",
        "sha256:0000000000000000000000000000000000000000000000000000000000000000",
        "sha256:72cb07fd2007532bf728a7f1343faf06ac64385e60f01b446e988c931c462a16",
    ),
    (
        "environment",
        "test",
        "sha256:3680dad6c8b0ff20b3f8960507315a4500e723b8622e3d00af8009e39a43ec70",
    ),
    (
        "operation_version",
        "2",
        "sha256:1d23d9200eb593afd39253f2d45bc4dbdcfbddcaffbd01a2c067800bd6079f37",
    ),
]


def _load_i10_card() -> dict:
    return json.loads(I10_CARD_PATH.read_text(encoding="utf-8"))


def _make_synth_zh_node(node_id: str, pad: int) -> dict:
    """Synthetic multi-byte CJK node tuned to exercise the exact 8192 / 8193 UTF-8 byte boundary."""
    return {
        "id": node_id,
        "parentId": None,
        "depth": 1,
        "domainId": node_id[:3],
        "metadata": {"evidence_status": "NOT_MEASURED"},
        "title": {loc: "\u754c" * 300 for loc in ("en", "ru", "zh")},
        "description": {loc: "\u754c" * 1200 for loc in ("en", "ru", "zh")},
        "sources": [
            {
                "publisher": "\u754c" * 200,
                "url": (
                    "https://example.invalid/" + "a" * min(pad - 476 * i, 476)
                    if pad > 476 * i
                    else "https://example.invalid/"
                ),
            }
            for i in range(5)
        ],
    }


def _fixture_seed_payload() -> dict:
    """Realistic local atlas-seed.json fixture with root, deep multi-locale node, >10 children, >5 sources."""
    nodes = [
        {
            "id": "d01",
            "parentId": None,
            "depth": 1,
            "domainId": "d01",
            "title": {"en": "Health and Longevity", "ru": "Здоровье и долголетие", "zh": "健康与长寿"},
            "description": {
                "en": "Root domain covering human health challenges.",
                "ru": "Корневой домен проблем здоровья человека.",
                "zh": "涵盖人类健康挑战的根领域。",
            },
            "sources": [
                {"publisher": f"Publisher {i}", "url": f"https://example.invalid/src/{i}"}
                for i in range(1, 8)  # 7 sources -> must be trimmed to 5
            ],
            "metadata": {"evidence_status": "EDITORIAL"},
        },
        {
            "id": "d02-t09-p01-m02-c01",
            "parentId": "d02-t09-p01-m02",
            "depth": 5,
            "domainId": "d02",
            "title": {
                "en": "Local food logistics bottleneck",
                "ru": "Узкое место локальной продовольственной логистики",
                "zh": "本地食品物流瓶颈",
            },
            "description": {
                "en": "Editorial summary of cold-chain gaps.",
                "ru": "Редакционное описание разрывов холодовой цепи.",
                "zh": "冷链缺口的编辑摘要。",
            },
            "sources": [
                {"publisher": "FAO", "url": "https://example.invalid/fao-report"},
                {"publisher": "WFP", "url": "https://example.invalid/wfp-brief"},
            ],
            "metadata": {"evidence_status": "NOT_MEASURED"},
        },
    ]
    # 12 children for d01 -> must be capped at 10
    for idx in range(1, 13):
        nodes.append(
            {
                "id": f"d01-t{idx:02d}",
                "parentId": "d01",
                "depth": 2,
                "domainId": "d01",
                "title": {"en": f"Topic {idx}", "ru": f"Тема {idx}", "zh": f"主题 {idx}"},
                "description": {"en": "Desc", "ru": "Описание", "zh": "描述"},
                "sources": [],
                "metadata": {"evidence_status": "NOT_MEASURED"},
            }
        )
    return {"nodes": nodes}


def _direct_request(op: dict, inp: dict, *, request_id: str = "req-1", idempotency_key: str | None = None) -> dict:
    cr: dict = {
        "schema_version": "1",
        "request_id": request_id,
        "operation_id": op["operation_id"],
        "operation_version": op["version"],
        "contract_digest": op["contract_digest"],
        "context": {
            "project_id": op["project_id"],
            "environment": "production",
            "purpose": "test initiative10 producer contract",
        },
        "input": inp,
        "mandate_ref": None,
        "trace_id": "trace-i10-1",
    }
    if idempotency_key is not None:
        cr["idempotency_key"] = idempotency_key
    return {"mode": "run", "capability_request": cr}


def _parse_mcp_error(res) -> dict:
    assert res.isError
    text = res.content[0].text
    idx = text.find("{")
    assert idx != -1, text
    return json.loads(text[idx:])["error"]


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


@pytest.fixture
def i10_upstream():
    """Local HTTP test server simulating initiative10.org static seed + fault routes."""
    state: dict = {
        "requests": [],
        "seed": _fixture_seed_payload(),
        "oversize_bytes": 65_536,
    }

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            u = urlsplit(self.path)
            q = {k: v[0] for k, v in parse_qs(u.query).items()}
            state["requests"].append({"path": u.path, "query": q, "auth": self.headers.get("Authorization")})

            if u.path == "/content/atlas-seed.json":
                body = json.dumps(state["seed"], ensure_ascii=False).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            if u.path == "/content/redirect":
                code = int(q.get("code", "302"))
                body = json.dumps(state["seed"], ensure_ascii=False).encode("utf-8")
                self.send_response(code)
                self.send_header("Location", "/content/atlas-seed.json")
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            if u.path == "/content/oversize-cl":
                body = b'{"nodes":[]}' + (b" " * state["oversize_bytes"])
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                try:
                    self.wfile.write(body)
                except BrokenPipeError:
                    pass
                return

            if u.path == "/content/oversize-stream":
                # No Content-Length header; streams past cap until client closes.
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                chunk = b" " * 4096
                try:
                    self.wfile.write(b'{"nodes":[')
                    for _ in range((state["oversize_bytes"] // len(chunk)) + 2):
                        self.wfile.write(chunk)
                    self.wfile.write(b"]}")
                except (BrokenPipeError, ConnectionResetError):
                    pass
                return

            if u.path == "/content/malformed":
                body = b"{not-valid-json"
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            if u.path == "/content/benchmarks.json":
                body = json.dumps(
                    {
                        "snapshot_id": "snap-2026-12-09",
                        "records": [
                            {"suite": "cubrim-v1", "status": "pass", "score": 0.8},
                            {"suite": "cubrim-v1", "status": "pass", "score": 1.0},
                            {"suite": "cubrim-v2", "status": "pass", "score": 0.5},
                        ],
                    }
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            self.send_response(404)
            self.end_headers()

        def log_message(self, *args):
            pass

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{srv.server_address[1]}", state
    srv.shutdown()
    srv.server_close()


def _card_for_base(base_url: str, *, path: str = "/content/atlas-seed.json", **overrides) -> dict:
    card = _load_i10_card()
    cfg = card["operations"][0]["exec"]["adapter"]["config"]
    cfg["base_url"] = base_url
    cfg["path"] = path
    cfg.update(overrides)
    return card


# ---------------------------------------------------------------- 1. C154 15-field digest conformance
def test_c154_15_field_operation_digest_conformance_and_schema_validity(tmp_path):
    """Exact C154 15-field contract_digest and schema_digest conformance on initiative10.json."""
    op_schema = json.loads(OPERATION_DESCRIPTOR_SCHEMA_PATH.read_text(encoding="utf-8"))
    validator = jsonschema.Draft202012Validator(op_schema)

    card = _load_i10_card()
    desc_from_card = project_card_to_c154_descriptor(card)

    # Also verify after round-tripping through Catalog.register_project.
    cat = Catalog(tmp_path / "catalog.db")
    cat.register_project(card)
    stored_op = cat.operation("initiative10", "i10.atlas.get_node")
    assert stored_op is not None
    desc_from_catalog = catalog_operation_to_c154_descriptor(stored_op)
    assert desc_from_catalog == desc_from_card

    # Schema validity + exact pinned digests.
    validator.validate(desc_from_card)
    assert len(C154_CONTRACT_FIELDS) == 15
    assert desc_from_card["schema_digest"] == C154_EXPECTED_SCHEMA_DIGEST
    assert desc_from_card["contract_digest"] == C154_EXPECTED_CONTRACT_DIGEST
    assert desc_from_card["adapter_digest"] == C154_EXPECTED_ADAPTER_DIGEST
    assert stored_op["exec"]["schema_digest"] == C154_EXPECTED_SCHEMA_DIGEST
    assert stored_op["exec"]["descriptor_contract_digest"] == C154_EXPECTED_CONTRACT_DIGEST
    assert compute_operation_schema_digest(
        desc_from_card["input_schema"], desc_from_card["output_schema"], desc_from_card["error_schema"]
    ) == C154_EXPECTED_SCHEMA_DIGEST
    assert compute_operation_contract_digest(desc_from_card) == C154_EXPECTED_CONTRACT_DIGEST

    # Route-free metadata check (no URL or domain in presentation fields).
    meta = " ".join(
        [
            card["title"],
            card["purpose"],
            card["owner_route"],
            desc_from_card["title"],
            desc_from_card["description"],
            desc_from_card["purpose"],
            *desc_from_card["tags"],
        ]
    )
    assert not re.search(r"https?://|\b[a-z0-9-]+\.(org|com|ai|net)\b", meta)

    # 8 presentation/publication/epoch edits leave C154 contract_digest invariant and schema-valid.
    for field, value in C154_INVARIANT_CASES:
        mutated = {**desc_from_card, field: value}
        validator.validate(mutated)
        assert compute_operation_contract_digest(mutated) == C154_EXPECTED_CONTRACT_DIGEST, field

    # 5 execution-relevant edits produce the exact 5 pinned C154 digests and remain schema-valid.
    for field, value, expected_digest in C154_SENSITIVE_CASES:
        mutated = {**desc_from_card, field: value}
        validator.validate(mutated)
        got = compute_operation_contract_digest(mutated)
        assert got != C154_EXPECTED_CONTRACT_DIGEST, field
        assert got == expected_digest, field

    # Catalog presentation-only update preserves both catalog exec_digest and C154 contract_digest.
    before_exec_digest = stored_op["contract_digest"]
    card_doc_edit = copy.deepcopy(card)
    card_doc_edit["operations"][0]["doc"]["title"] = "Updated editorial title"
    card_doc_edit["operations"][0]["doc"]["status"] = "active"
    res = cat.register_project(card_doc_edit)
    assert res["changed"] is True
    assert res["changes"][0]["kind"] == "documentation_changed"
    after_op = cat.operation("initiative10", "i10.atlas.get_node")
    assert after_op["contract_digest"] == before_exec_digest
    assert catalog_operation_to_c154_descriptor(after_op)["contract_digest"] == C154_EXPECTED_CONTRACT_DIGEST


def test_c154_external_fixture_file_cross_check_if_present():
    """When the sibling collective-mailbox repo is present, verify byte-for-byte parity with r2 and C154."""
    mailbox_root = REPO_ROOT.parent.parent.parent / "Collective-Mailbox" / "code" / "collective-mailbox"
    r2_path = mailbox_root / "docs" / "initiative10" / "roles" / "I10-SWE" / "topics" / "custodium" / "i10.atlas.get_node.r2.json"
    c154_path = (
        mailbox_root
        / "docs"
        / "arcanada"
        / "roles"
        / "Custodium-Brain"
        / "topics"
        / "universal-capability-mcp"
        / "2026-12-09"
        / "C154-OPERATION-DIGEST-FIXTURE.json"
    )
    if not r2_path.is_file() or not c154_path.is_file():
        pytest.skip("sibling collective-mailbox fixture not present in this checkout")

    r2_desc = json.loads(r2_path.read_text(encoding="utf-8"))
    c154 = json.loads(c154_path.read_text(encoding="utf-8"))
    card_desc = project_card_to_c154_descriptor(_load_i10_card())

    assert card_desc == r2_desc
    assert tuple(c154["contract_fields"]) == C154_CONTRACT_FIELDS
    assert card_desc["schema_digest"] == c154["base_expected"]["schema_digest"]
    assert card_desc["contract_digest"] == c154["base_expected"]["contract_digest"]
    for case in c154["cases"]:
        mutated = {**card_desc, case["field"]: case["value"]}
        got = compute_operation_contract_digest(mutated)
        assert got == case["expected_contract_digest"]
        assert (got == card_desc["contract_digest"]) is case["expect_same_digest"]


# ---------------------------------------------------------------- 2. Served 3-tool MCP positive + revocation tests
def test_served_mcp_positive_execution_revoked_grant_denial_and_invalid_inputs(tmp_path, i10_upstream):
    """End-to-end 3-tool Streamable HTTP MCP test on a local fixture server."""
    upstream_url, upstream_state = i10_upstream
    cat = Catalog(tmp_path / "catalog.db")
    cat.register_project(_card_for_base(upstream_url))
    op = cat.operation("initiative10", "i10.atlas.get_node")
    assert op is not None
    output_validator = jsonschema.Draft202012Validator(op["exec"]["output_schema"])

    policy = FilePolicy(
        {
            "arcana/alice": {
                "projects": {"initiative10": ["read"]},
                "programs": [],
                "capabilities": ["i10.atlas.read"],
            },
            "arcana/revoked-visible": {"visible": ["initiative10"], "projects": {}, "programs": []},
            "arcana/outsider": {"projects": {}, "programs": []},
        }
    )
    canary_secret = "CANARY-MUST-NEVER-BE-RESOLVED-OR-LEAKED"
    resolved_secrets: list[str] = []

    class TrackingSecrets:
        def resolve(self, ref: str) -> str:
            resolved_secrets.append(ref)
            return canary_secret

    gw = Gateway(cat, policy, TrackingSecrets(), {HTTP_PROJECTED_ADAPTER_KIND: HttpProjectedReadAdapter()})

    tokens_raw = {
        "alice": "tok-i10-alice",
        "revoked-visible": "tok-i10-revoked",
        "outsider": "tok-i10-outsider",
    }
    tokens_file = tmp_path / "tokens.json"
    tokens_file.write_text(
        json.dumps(
            {
                "tokens": {
                    hashlib.sha256(tok.encode("utf-8")).hexdigest(): {"actor_id": actor_id, "namespace": "arcana"}
                    for actor_id, tok in tokens_raw.items()
                }
            }
        ),
        encoding="utf-8",
    )

    app = create_app(gw, TokenFileAuth(tokens_file))
    port = _free_port()
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    for _ in range(100):
        if server.started:
            break
        time.sleep(0.05)
    assert server.started
    mcp_url = f"http://127.0.0.1:{port}/mcp"

    async def call_mcp(token: str, fn):
        async with streamablehttp_client(mcp_url, headers={"Authorization": f"Bearer {token}"}) as (r, w, _):
            async with ClientSession(r, w) as session:
                await session.initialize()
                return await fn(session)

    try:
        # 2a. Positive 3-tool MCP flow: list_tools -> search -> describe -> execute (ru + default en + not_found).
        async def positive_flow(s: ClientSession):
            tools = sorted(t.name for t in (await s.list_tools()).tools)
            found = await s.call_tool(TOOL_NAMES[0], {"query": "Problem Atlas node", "project_ids": ["initiative10"]})
            described = await s.call_tool(
                TOOL_NAMES[1],
                {"id": "initiative10:i10.atlas.get_node", "sections": ["summary", "input", "output", "effects", "errors"]},
            )
            ru_res = await s.call_tool(
                TOOL_NAMES[2],
                _direct_request(
                    op,
                    {"node_id": "d02-t09-p01-m02-c01", "locale": "ru"},
                    request_id="req-ru",
                    idempotency_key="idem-ru-1",
                ),
            )
            root_res = await s.call_tool(
                TOOL_NAMES[2],
                _direct_request(op, {"node_id": "d01"}, request_id="req-root"),
            )
            miss_res = await s.call_tool(
                TOOL_NAMES[2],
                _direct_request(op, {"node_id": "d99-t99"}, request_id="req-miss"),
            )
            return tools, found, described, ru_res, root_res, miss_res

        tools, found, described, ru_res, root_res, miss_res = asyncio.run(call_mcp(tokens_raw["alice"], positive_flow))
        assert tools == sorted(TOOL_NAMES)

        found_body = json.loads(found.content[0].text)
        assert found_body["discovery"]["status"] == "method_only"
        assert found_body["items"][0]["id"] == "initiative10:i10.atlas.get_node"
        assert found_body["items"][0]["direct_call"] is True
        assert found_body["items"][0]["allowed_for_caller"] is True

        desc_text = described.content[0].text
        assert upstream_url not in desc_text
        assert "atlas-seed.json" not in desc_text
        assert "initiative10.org" not in desc_text

        assert not ru_res.isError
        ru_env = json.loads(ru_res.content[0].text)
        assert ru_env["state"] == "succeeded"
        output_validator.validate(ru_env["result"])
        assert ru_env["result"]["id"] == "d02-t09-p01-m02-c01"
        assert ru_env["result"]["locale"] == "ru"
        assert ru_env["result"]["evidence_status"] == "NOT_MEASURED"
        assert len(json.dumps(ru_env["result"], ensure_ascii=False).encode("utf-8")) <= 8192

        assert not root_res.isError
        root_env = json.loads(root_res.content[0].text)
        assert root_env["state"] == "succeeded"
        output_validator.validate(root_env["result"])
        assert root_env["result"]["id"] == "d01"
        assert root_env["result"]["parent_id"] is None
        assert root_env["result"]["locale"] == "en"
        assert len(root_env["result"]["sources"]) == 5  # trimmed from 7
        assert len(root_env["result"]["child_ids"]) == 10  # trimmed from 12

        miss_err = _parse_mcp_error(miss_res)
        assert miss_err["code"] == NOT_FOUND
        assert miss_err["details"]["upstream_code"] == "not_found"

        assert len(upstream_state["requests"]) == 3
        assert resolved_secrets == []  # zero secrets resolved for public upstream

        # 2b. Pre-fetch revoked-grant denial: 0 upstream fetches.
        upstream_state["requests"].clear()

        async def denied_call(s: ClientSession):
            return await s.call_tool(
                TOOL_NAMES[2],
                _direct_request(op, {"node_id": "d01"}, request_id="req-denied"),
            )

        revoked_visible_res = asyncio.run(call_mcp(tokens_raw["revoked-visible"], denied_call))
        assert _parse_mcp_error(revoked_visible_res)["code"] == AUTHZ_DENIED
        assert len(upstream_state["requests"]) == 0

        outsider_res = asyncio.run(call_mcp(tokens_raw["outsider"], denied_call))
        assert _parse_mcp_error(outsider_res)["code"] == NOT_FOUND
        assert len(upstream_state["requests"]) == 0

        # 2c. Post-success revocation: revoking Alice's read right blocks status, idempotency replay, and new calls (0 fetches).
        prior_inv_id = ru_env["invocation_id"]
        policy.actors["arcana/alice"] = {"visible": ["initiative10"], "projects": {}, "programs": []}

        async def after_revoke_flow(s: ClientSession):
            stat = await s.call_tool(TOOL_NAMES[2], {"mode": "status", "invocation_id": prior_inv_id})
            replay = await s.call_tool(
                TOOL_NAMES[2],
                _direct_request(
                    op,
                    {"node_id": "d02-t09-p01-m02-c01", "locale": "ru"},
                    request_id="req-ru",
                    idempotency_key="idem-ru-1",
                ),
            )
            fresh = await s.call_tool(
                TOOL_NAMES[2],
                _direct_request(op, {"node_id": "d01"}, request_id="req-after-revoke"),
            )
            return stat, replay, fresh

        stat_res, replay_res, fresh_res = asyncio.run(call_mcp(tokens_raw["alice"], after_revoke_flow))
        for res in (stat_res, replay_res, fresh_res):
            assert _parse_mcp_error(res)["code"] == AUTHZ_DENIED
        assert len(upstream_state["requests"]) == 0

        # Restore Alice's grant for invalid-input checks.
        policy.actors["arcana/alice"] = {
            "projects": {"initiative10": ["read"]},
            "programs": [],
            "capabilities": ["i10.atlas.read"],
        }

        # 2d. Invalid node_id, extra arg, invalid locale, and missing required arg -> pre-fetch refusal (0 fetches).
        bad_inputs = [
            ({"node_id": "../etc/passwd"}, INVALID_ARGUMENTS),
            ({"node_id": "d01", "token": "x"}, INVALID_ARGUMENTS),
            ({"node_id": "d01", "locale": "fr"}, INVALID_ARGUMENTS),
            ({}, ARGUMENTS_REQUIRED),
        ]

        async def bad_input_flow(s: ClientSession):
            results = []
            for idx, (inp, _) in enumerate(bad_inputs):
                results.append(
                    await s.call_tool(TOOL_NAMES[2], _direct_request(op, inp, request_id=f"req-bad-{idx}"))
                )
            return results

        bad_results = asyncio.run(call_mcp(tokens_raw["alice"], bad_input_flow))
        for res, (_, expected_code) in zip(bad_results, bad_inputs, strict=True):
            assert _parse_mcp_error(res)["code"] == expected_code
        assert len(upstream_state["requests"]) == 0
    finally:
        server.should_exit = True
        thread.join(5)


# ---------------------------------------------------------------- 3. Exact 8192 B UTF-8 output boundary
def test_exact_8192_utf8_byte_output_cap_boundary(tmp_path, i10_upstream):
    """Multi-byte CJK result at exactly 8192 UTF-8 bytes succeeds; 8193 UTF-8 bytes fails closed."""
    upstream_url, upstream_state = i10_upstream
    cat = Catalog(tmp_path / "catalog.db")
    cat.register_project(_card_for_base(upstream_url))
    op = cat.operation("initiative10", "i10.atlas.get_node")
    assert op is not None
    output_validator = jsonschema.Draft202012Validator(op["exec"]["output_schema"])

    alice = Actor("alice", "arcana")
    gw = Gateway(
        cat,
        FilePolicy(
            {
                "arcana/alice": {
                    "projects": {"initiative10": ["read"]},
                    "programs": [],
                    "capabilities": ["i10.atlas.read"],
                }
            }
        ),
        MemorySecrets({}),
        {HTTP_PROJECTED_ADAPTER_KIND: HttpProjectedReadAdapter()},
    )

    # Measure base serialized UTF-8 size at pad=0.
    upstream_state["seed"] = {"nodes": [_make_synth_zh_node("d98", 0)]}
    base_env = gw.execute(alice, _direct_request(op, {"node_id": "d98", "locale": "zh"}, request_id="req-pad-0"))
    base_size = len(json.dumps(base_env["result"], ensure_ascii=False).encode("utf-8"))
    pad = 8192 - base_size
    assert 0 < pad <= 5 * 476

    # Exact 8192 UTF-8 bytes -> released and schema-valid.
    upstream_state["seed"] = {"nodes": [_make_synth_zh_node("d98", pad)]}
    exact_env = gw.execute(alice, _direct_request(op, {"node_id": "d98", "locale": "zh"}, request_id="req-pad-exact"))
    exact_bytes = len(json.dumps(exact_env["result"], ensure_ascii=False).encode("utf-8"))
    assert exact_bytes == 8192
    output_validator.validate(exact_env["result"])

    # 8193 UTF-8 bytes -> refused before release with BUDGET_EXCEEDED / result_too_large.
    upstream_state["seed"] = {"nodes": [_make_synth_zh_node("d98", pad + 1)]}
    with pytest.raises(CustodiumError) as ei:
        gw.execute(alice, _direct_request(op, {"node_id": "d98", "locale": "zh"}, request_id="req-pad-over"))
    assert ei.value.code == BUDGET_EXCEEDED
    assert ei.value.details["upstream_code"] == "result_too_large"
    assert ei.value.details["result_bytes"] == 8193
    assert ei.value.details["max_output_bytes"] == 8192
    # Verify nothing was stored/released as a result in the ledger.
    inv = cat.ledger_get(ei.value.details["invocation_id"])
    assert inv["state"] == "failed"
    assert inv["result"] is None


# ---------------------------------------------------------------- 4. Redirect, oversize upstream, malformed & SSRF guards
@pytest.mark.parametrize("code", [301, 302, 307, 308])
def test_3xx_redirect_is_refused_and_never_followed(i10_upstream, code):
    """3xx redirects (even with valid JSON body and follow_redirects=True client) are refused without following."""
    upstream_url, upstream_state = i10_upstream
    card = _card_for_base(upstream_url, path="/content/redirect", fixed_query={"code": str(code)})
    op = card["operations"][0]

    # Inject a client configured with follow_redirects=True: adapter MUST still override per request.
    adapter = HttpProjectedReadAdapter(httpx.Client(follow_redirects=True))
    with pytest.raises(CustodiumError) as ei:
        adapter.invoke(
            op,
            {"node_id": "d01"},
            CallContext(actor=Actor("alice", "arcana"), invocation_id="inv-r", call_key="k-r", secrets=MemorySecrets({})),
        )
    assert ei.value.code == UPSTREAM_ERROR
    assert ei.value.details["status"] == code
    assert [r["path"] for r in upstream_state["requests"]] == ["/content/redirect"]


@pytest.mark.parametrize("route", ["/content/oversize-cl", "/content/oversize-stream"])
def test_oversize_upstream_fails_closed_without_truncation(i10_upstream, route):
    """Oversize upstream fails closed (both Content-Length and chunked stream) with upstream_malformed."""
    upstream_url, upstream_state = i10_upstream
    upstream_state["oversize_bytes"] = 32_768
    card = _card_for_base(upstream_url, path=route, max_upstream_bytes=4096)
    op = card["operations"][0]

    adapter = HttpProjectedReadAdapter()
    with pytest.raises(CustodiumError) as ei:
        adapter.invoke(
            op,
            {"node_id": "d01"},
            CallContext(actor=Actor("alice", "arcana"), invocation_id="inv-o", call_key="k-o", secrets=MemorySecrets({})),
        )
    assert ei.value.code == UPSTREAM_ERROR
    assert ei.value.details["upstream_code"] == "upstream_malformed"
    assert ei.value.details["max_upstream_bytes"] == 4096


def test_malformed_upstream_json_fails_closed(i10_upstream):
    upstream_url, _ = i10_upstream
    card = _card_for_base(upstream_url, path="/content/malformed")
    op = card["operations"][0]
    with pytest.raises(CustodiumError) as ei:
        HttpProjectedReadAdapter().invoke(
            op,
            {"node_id": "d01"},
            CallContext(actor=Actor("alice", "arcana"), invocation_id="inv-m", call_key="k-m", secrets=MemorySecrets({})),
        )
    assert ei.value.code == UPSTREAM_ERROR
    assert ei.value.details["upstream_code"] == "upstream_malformed"


def test_direct_adapter_refuses_invalid_inputs_before_any_http_request(i10_upstream):
    """Defense-in-depth: adapter itself refuses invalid node_id / extra keys before touching the network."""
    upstream_url, upstream_state = i10_upstream
    op = _card_for_base(upstream_url)["operations"][0]
    adapter = HttpProjectedReadAdapter()
    ctx = CallContext(actor=Actor("alice", "arcana"), invocation_id="inv-i", call_key="k-i", secrets=MemorySecrets({}))
    for bad in ({"node_id": "../etc/passwd"}, {"node_id": "d01", "extra": 1}, {"node_id": "d01", "locale": "de"}):
        with pytest.raises(CustodiumError) as ei:
            adapter.invoke(op, bad, ctx)
        assert ei.value.code == INVALID_ARGUMENTS
    assert upstream_state["requests"] == []


@pytest.mark.parametrize(
    "bad_cfg",
    [
        {"base_url": "http://initiative10.org", "path": "/content/atlas-seed.json", "projection": {"kind": "i10_atlas_node"}},
        {"base_url": "https://169.254.169.254", "path": "/latest/meta-data", "projection": {"kind": "i10_atlas_node"}},
        {"base_url": "https://10.0.0.1", "path": "/internal", "projection": {"kind": "i10_atlas_node"}},
        {"base_url": "https://initiative10.org", "path": "/content/../secret", "projection": {"kind": "i10_atlas_node"}},
        {"base_url": "https://initiative10.org", "path": "/content/atlas-seed.json", "max_retries": 1, "projection": {"kind": "i10_atlas_node"}},
        {"base_url": "https://initiative10.org", "path": "/content/atlas-seed.json", "timeout_s": 0, "projection": {"kind": "i10_atlas_node"}},
        {"base_url": "https://initiative10.org", "path": "/content/atlas-seed.json", "max_output_bytes": 0, "projection": {"kind": "i10_atlas_node"}},
    ],
)
def test_unsafe_egress_ssrf_retry_and_limit_configs_fail_closed(bad_cfg):
    with pytest.raises(CustodiumError):
        check_http_projected_config(bad_cfg, "test-config")


# ---------------------------------------------------------------- 5. Generalization check (cubrim aggregate style)
def test_collection_aggregate_projection_generalizes_for_future_producers(i10_upstream):
    """Demonstrates clean reuse of HttpProjectedReadAdapter for future aggregate readers (e.g. cubrim)."""
    upstream_url, _ = i10_upstream
    op = {
        "project_id": "cubrim",
        "operation_id": "cubrim.benchmark.get_aggregate",
        "exec": {
            "risk_class": "read",
            "idempotency": "read_only",
            "adapter": {
                "kind": HTTP_PROJECTED_ADAPTER_KIND,
                "config": {
                    "base_url": upstream_url,
                    "path": "/content/benchmarks.json",
                    "timeout_s": 10,
                    "max_retries": 0,
                    "max_upstream_bytes": 1_048_576,
                    "max_output_bytes": 4096,
                    "projection": {
                        "kind": "collection_aggregate",
                        "collection_path": "records",
                        "filters": [{"field": "suite", "arg": "suite", "required": True}],
                        "not_found_on_empty": True,
                        "echo_args": {"suite": "suite"},
                        "metadata_fields": {"snapshot_id": "snapshot_id"},
                        "metrics": [
                            {"as": "count", "op": "count"},
                            {"as": "mean_score", "op": "mean", "field": "score"},
                            {"as": "max_score", "op": "max", "field": "score"},
                        ],
                    },
                },
            },
        },
    }
    adapter = HttpProjectedReadAdapter()
    ctx = CallContext(actor=Actor("alice", "arcana"), invocation_id="inv-c", call_key="k-c", secrets=MemorySecrets({}))
    out = adapter.invoke(op, {"suite": "cubrim-v1"}, ctx)
    assert out == {
        "suite": "cubrim-v1",
        "snapshot_id": "snap-2026-12-09",
        "count": 2,
        "mean_score": 0.9,
        "max_score": 1.0,
    }
