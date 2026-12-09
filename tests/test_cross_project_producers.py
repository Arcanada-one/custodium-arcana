"""Contract, C154 digest, served 3-tool MCP, and fail-closed tests for the 4 cross-project Custodium producers.

Covers:
- KC r2 (contract-place / kc.journal.list_published) via http_text (kc_atom_journal)
- FoodAmmo v1/r3 (foodammo / foodammo.catalog.list_routes) via http_text (sitemap_routes)
- Talomnia C437 rev 1 (talomnia / talomnia.roadmap.stage.get) via http_text (talomnia_roadmap_stage)
- Cubrim Option A C224 v1 (cubrim / cubrim.benchmark.get_overall) via http_projected (cubrim_overall)
"""

from __future__ import annotations

import asyncio
import copy
import hashlib
import json
import re
import socket
import threading
import time
from datetime import datetime, timezone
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
    project_cubrim_overall,
)
from custodium.adapters_http_text import (
    HTTP_TEXT_ADAPTER_KIND,
    HttpTextReadAdapter,
    check_http_text_config,
    extract_kc_atom_journal,
    extract_sitemap_routes,
    extract_talomnia_roadmap_stage,
)
from custodium.bootstrap import fixtures_dir
from custodium.catalog import Catalog
from custodium.digest import digest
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
PRODUCERS_DIR = fixtures_dir() / "producers"

FIXED_NOW = datetime(2026, 12, 9, 17, 0, 0, tzinfo=timezone.utc)

# Pure-ASCII escape forms for Russian Talomnia roadmap strings.
RU_STAGE = "\u042d\u0442\u0430\u043f"  # Russian word for Stage (Etap)
RU_REV = "\u0420\u0435\u0434\u0430\u043a\u0446\u0438\u044f"  # Russian word for Revision (Redaktsiya)
MID_DOT = "\u00b7"
RU_TITLE_P1 = "\u041f\u0443\u0431\u043b\u0438\u0447\u043d\u0430\u044f \u043e\u0441\u043d\u043e\u0432\u0430"
RU_TITLE_P2 = "\u041f\u0435\u0440\u0432\u044b\u0439 \u0432\u043d\u0435\u0448\u043d\u0438\u0439 \u043a\u0435\u0439\u0441"

PRODUCER_CARDS: tuple[tuple[str, str, str], ...] = (
    ("kc.json", "contract-place", "kc.journal.list_published"),
    ("foodammo.json", "foodammo", "foodammo.catalog.list_routes"),
    ("talomnia.json", "talomnia", "talomnia.roadmap.stage.get"),
    ("cubrim.json", "cubrim", "cubrim.benchmark.get_overall"),
)

C154_INVARIANT_EDITS: tuple[tuple[str, object], ...] = (
    ("title", "Updated editorial title"),
    ("description", "Updated editorial description"),
    ("purpose", "Updated editorial purpose"),
    ("tags", ["editorial"]),
    ("status", "active"),
    ("published_at", "2027-01-01T00:00:00Z"),
    ("operation_epoch", 9),
    ("project_epoch", 9),
)

C154_SENSITIVE_EDITS: tuple[tuple[str, object], ...] = (
    ("required_capabilities", ["other.capability.write"]),
    ("target_binding_id", "other-binding-id"),
    ("adapter_digest", "sha256:0000000000000000000000000000000000000000000000000000000000000000"),
    ("environment", "test"),
    ("operation_version", "2"),
    ("semantic_revision", "99"),
    ("response_policy_revision", "99"),
)

ATOM_HEAD = (
    '<?xml version="1.0" encoding="UTF-8"?>'
    '<feed xmlns="http://www.w3.org/2005/Atom" xmlns:media="http://search.yahoo.com/mrss/">'
)


def _load_card(filename: str) -> dict:
    return json.loads((PRODUCERS_DIR / filename).read_text(encoding="utf-8"))


def _atom_entry(
    url: str,
    *,
    title: str = "Issue Title",
    published: str = "2026-12-08T12:00:00Z",
    summary: str = "Concise issue summary.",
    cover: str | None = None,
) -> str:
    thumb = f'<media:thumbnail url="{cover}"/>' if cover else ""
    return (
        f"<entry><title>{title}</title>"
        f'<link rel="alternate" href="{url}"/>'
        f"<published>{published}</published>"
        f"<summary>{summary}</summary>{thumb}</entry>"
    )


def _talomnia_article(stage: str = "P1", revision: str = "4", title: str = RU_TITLE_P1) -> str:
    return (
        f'<article data-roadmap-stage="{stage}">'
        f"<header>"
        f'<p class="stamp">{RU_STAGE} {stage} {MID_DOT} {RU_REV} {revision}</p>'
        f"<h2>{title}</h2>"
        f"<p>Secondary copy</p>"
        f"</header>"
        f"<section><p>Body text</p></section>"
        f"</article>"
    )


def _sitemap_xml(locs: list[str]) -> bytes:
    items = "".join(f"<url><loc>{loc}</loc></url>" for loc in locs)
    return (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
        f"{items}</urlset>"
    ).encode("utf-8")


def _cubrim_payload() -> dict:
    return {
        "task": "CUBR-v032-release-sync",
        "generated": "2026-07-24",
        "code_sha": "09ef2bbd00c359c5485a0ef4c6fd59f464382270+tag:v0.3.2",
        "archiver_order": [
            "cubrim",
            "gzip",
            "bzip2",
            "xz",
            "zstd",
            "brotli",
            "lz4",
            "ppmd",
            "7z",
            "rar",
        ],
        "aggregate_overall": {
            "7z": 0.23547607387132005,
            "brotli": 0.24081734064279475,
            "bzip2": 0.2670634871960059,
            "cubrim": 0.1890065868409507,
            "gzip": 0.33298831176263793,
            "lz4": 0.38219584691608144,
            "ppmd": 0.22859141249781206,
            "rar": 0.25734831466827685,
            "xz": 0.2344104966773245,
            "zstd": 0.24903377506053992,
        },
        "corpora": ["silesia", "enwik8", "canterbury"],
        "files": [
            {
                "corpus": "canterbury",
                "file": "alice29.txt",
                "type": "text",
                "orig": 152089,
                "cubrim_rank": 1,
                "ratio": {"cubrim": 0.24, "zstd": 0.32, "xz": 0.31, "gzip": 0.35},
            }
        ],
        "source": "arcanada_cubrim (cached benchmark snapshot)",
    }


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
            "purpose": "cross-project producer conformance test",
        },
        "input": inp,
        "mandate_ref": None,
        "trace_id": "trace-xproj-1",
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


def _card_for_base(filename: str, base_url: str, *, path: str | None = None, **overrides) -> dict:
    card = _load_card(filename)
    cfg = card["operations"][0]["exec"]["adapter"]["config"]
    cfg["base_url"] = base_url
    if path is not None:
        cfg["path"] = path
    cfg.update(overrides)
    return card


@pytest.fixture
def xproj_upstream():
    """Local HTTP test server simulating all 4 cross-project upstream sources and fault routes."""
    state: dict = {
        "requests": [],
        "kc_en": (
            ATOM_HEAD
            + _atom_entry(
                "https://contract.place/en/journal/issue-02/",
                title="Second Issue",
                published="2026-12-08T10:00:00Z",
                summary="Latest issue summary.",
                cover="https://contract.place/assets/issue-02.webp",
            )
            + _atom_entry(
                "https://contract.place/en/journal/issue-01/",
                title="First Issue",
                published="2026-12-07T09:00:00Z",
                summary="Earlier issue summary.",
            )
            + _atom_entry(
                "https://contract.place/en/journal/issue-00/",
                title="Zero Issue",
                published="2026-12-06T08:00:00Z",
                summary="Oldest issue summary.",
            )
            + "</feed>"
        ).encode("utf-8"),
        "kc_ru": (
            ATOM_HEAD
            + _atom_entry(
                "https://contract.place/ru/journal/vypusk-01/",
                title="\u0412\u044b\u043f\u0443\u0441\u043a 1",
                published="2026-12-08T11:30:00+03:00",
                summary="\u041a\u0440\u0430\u0442\u043a\u043e\u0435 \u043e\u043f\u0438\u0441\u0430\u043d\u0438\u0435.",
            )
            + "</feed>"
        ).encode("utf-8"),
        "kc_zh": (ATOM_HEAD + "</feed>").encode("utf-8"),
        "fa_sitemap": _sitemap_xml(
            [
                "https://foodamunition.group/projects/wiki",
                "https://foodamunition.group/",
                "https://foodamunition.group/projects/map",
                "https://foodamunition.group/contact",
                "https://foodamunition.group/projects",
                "https://foodamunition.group/projects/map",  # intentional duplicate
                "https://foodamunition.group/projects/shelters",
            ]
        ),
        "talomnia_html": (
            "<!DOCTYPE html><html lang='ru'><head><title>Roadmap</title></head><body>"
            "<script>" + _talomnia_article("P1", "99", "Fake script stage") + "</script>"
            + _talomnia_article("P1", "4", RU_TITLE_P1)
            + _talomnia_article("P2", "3", RU_TITLE_P2)
            + "</body></html>"
        ).encode("utf-8"),
        "cubrim_json": _cubrim_payload(),
        "cubrim_raw_body": b"{}",
        "cubrim_raw_status": 200,
        "oversize_bytes": 32_768,
    }

    class Handler(BaseHTTPRequestHandler):
        def _send(self, code: int, content_type: str, body: bytes, extra_headers: dict[str, str] | None = None):
            self.send_response(code)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            for k, v in (extra_headers or {}).items():
                self.send_header(k, v)
            self.end_headers()
            try:
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                pass

        def do_GET(self):
            u = urlsplit(self.path)
            q = {k: v[0] for k, v in parse_qs(u.query).items()}
            state["requests"].append({"path": u.path, "query": q, "auth": self.headers.get("Authorization")})

            if u.path == "/en/journal/atom.xml":
                self._send(200, "application/atom+xml; charset=utf-8", state["kc_en"])
                return
            if u.path == "/ru/journal/atom.xml":
                self._send(200, "text/xml; charset=utf-8", state["kc_ru"])
                return
            if u.path == "/zh-Hans/journal/atom.xml":
                self._send(200, "application/xml; charset=utf-8", state["kc_zh"])
                return
            if u.path == "/sitemap.xml":
                self._send(200, "application/xml; charset=UTF-8", state["fa_sitemap"])
                return
            if u.path == "/ru/roadmap/":
                self._send(200, "text/html; charset=utf-8", state["talomnia_html"])
                return
            if u.path == "/api/world-benchmark":
                body = json.dumps(state["cubrim_json"], ensure_ascii=False).encode("utf-8")
                self._send(200, "application/json; charset=utf-8", body)
                return
            if u.path == "/fault/cubrim-raw":
                self._send(int(state["cubrim_raw_status"]), "application/json; charset=utf-8", state["cubrim_raw_body"])
                return
            if u.path == "/fault/status":
                code = int(q.get("code", "503"))
                body = b"" if code == 204 else json.dumps(state["cubrim_json"], ensure_ascii=False).encode("utf-8")
                self._send(code, "application/json; charset=utf-8", body)
                return
            if u.path == "/fault/cubrim-oversize-cl":
                body = b'{"pad":"' + (b"a" * 1_048_577) + b'"}'
                self._send(200, "application/json; charset=utf-8", body)
                return

            if u.path == "/fault/redirect":
                code = int(q.get("code", "302"))
                self._send(code, "application/xml", state["fa_sitemap"], {"Location": "/sitemap.xml"})
                return
            if u.path == "/fault/oversize-cl":
                body = b"<urlset>" + (b" " * state["oversize_bytes"]) + b"</urlset>"
                self._send(200, "application/xml", body)
                return
            if u.path == "/fault/oversize-stream":
                self.send_response(200)
                self.send_header("Content-Type", "application/xml")
                self.end_headers()
                chunk = b" " * 4096
                try:
                    self.wfile.write(b"<urlset>")
                    for _ in range((state["oversize_bytes"] // len(chunk)) + 2):
                        self.wfile.write(chunk)
                    self.wfile.write(b"</urlset>")
                except (BrokenPipeError, ConnectionResetError):
                    pass
                return
            if u.path == "/fault/wrong-ct":
                self._send(200, "application/json", b'{"ok":true}')
                return
            if u.path == "/fault/status-503":
                self._send(503, "text/plain", b"unavailable")
                return

            self._send(404, "text/plain", b"not found")

        def log_message(self, *args):
            pass

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{srv.server_address[1]}", state
    srv.shutdown()
    srv.server_close()


# ---------------------------------------------------------------- 1. Closed C154 15-field conformance (all 4 cards)
@pytest.mark.parametrize("filename,expected_pid,expected_oid", PRODUCER_CARDS)
def test_c154_15_field_conformance_schema_and_route_free_metadata(tmp_path, filename, expected_pid, expected_oid):
    """Validate all 4 cards against operation-descriptor.schema.json and C154 15-field digest rules."""
    op_schema = json.loads(OPERATION_DESCRIPTOR_SCHEMA_PATH.read_text(encoding="utf-8"))
    op_validator = jsonschema.Draft202012Validator(op_schema)

    card = _load_card(filename)
    assert card["schema_version"] == "custodium.project/1"
    assert card["project_id"] == expected_pid
    op = card["operations"][0]
    assert op["operation_id"] == expected_oid
    ex = op["exec"]

    # Validate adapter config with its strict fail-closed config checker.
    if ex["adapter"]["kind"] == HTTP_TEXT_ADAPTER_KIND:
        check_http_text_config(ex["adapter"]["config"], filename)
    else:
        assert ex["adapter"]["kind"] == HTTP_PROJECTED_ADAPTER_KIND
        check_http_projected_config(ex["adapter"]["config"], filename)

    # Explicit closed Draft 2020-12 error_schema required by C159/C154.
    err_schema = ex["error_schema"]
    assert err_schema["type"] == "object"
    assert err_schema["additionalProperties"] is False
    jsonschema.Draft202012Validator.check_schema(err_schema)

    # Project to 28-field OperationDescriptor v1 and validate against closed schema.
    desc = project_card_to_c154_descriptor(card)
    op_validator.validate(desc)
    assert len(C154_CONTRACT_FIELDS) == 15

    # Round-trip through Catalog.register_project.
    cat = Catalog(tmp_path / f"{expected_pid}.db")
    cat.register_project(card)
    stored = cat.operation(expected_pid, expected_oid)
    assert stored is not None
    assert catalog_operation_to_c154_descriptor(stored) == desc

    # Independently recompute adapter_digest, framed schema_digest, and 15-field contract_digest.
    expected_adapter_digest = digest(ex["adapter"])
    expected_schema_digest = compute_operation_schema_digest(
        desc["input_schema"], desc["output_schema"], desc["error_schema"]
    )
    expected_contract_digest = compute_operation_contract_digest(desc)

    assert desc["adapter_digest"] == expected_adapter_digest
    assert desc["schema_digest"] == expected_schema_digest
    assert ex["schema_digest"] == expected_schema_digest
    assert ex["descriptor_contract_digest"] == expected_contract_digest
    assert desc["contract_digest"] == expected_contract_digest

    # Route-free metadata check (no URLs or domains in discovery/presentation metadata).
    meta = " ".join(
        [
            card["title"],
            card["purpose"],
            card["owner_route"],
            desc["title"],
            desc["description"],
            desc["purpose"],
            *desc["tags"],
            *op["doc"].get("use_cases", []),
            desc["service_id"],
            desc["target_binding_id"],
        ]
    )
    assert not re.search(r"https?://|\b[a-z0-9-]+\.(org|com|ai|net|place|group)\b", meta), meta

    # All 8 presentation/publication/epoch edits leave C154 contract_digest invariant.
    for field, value in C154_INVARIANT_EDITS:
        mutated = {**desc, field: value}
        op_validator.validate(mutated)
        assert compute_operation_contract_digest(mutated) == expected_contract_digest, field

    # Execution-relevant edits change C154 contract_digest while remaining schema-valid.
    for field, value in C154_SENSITIVE_EDITS:
        mutated = {**desc, field: value}
        op_validator.validate(mutated)
        assert compute_operation_contract_digest(mutated) != expected_contract_digest, field

    # Presentation-only catalog update preserves both catalog exec_digest and C154 contract_digest.
    before_exec_digest = stored["contract_digest"]
    doc_edit = copy.deepcopy(card)
    doc_edit["operations"][0]["doc"]["title"] = "Revised editorial title"
    doc_edit["operations"][0]["doc"]["status"] = "active"
    res = cat.register_project(doc_edit)
    assert res["changed"] is True
    assert res["changes"][0]["kind"] == "documentation_changed"
    after = cat.operation(expected_pid, expected_oid)
    assert after["contract_digest"] == before_exec_digest
    assert catalog_operation_to_c154_descriptor(after)["contract_digest"] == expected_contract_digest


def test_c154_fixture_contract_fields_parity_if_present():
    """Cross-check exact 15 contract_fields against sibling C154-OPERATION-DIGEST-FIXTURE.json when present."""
    c154_path = (
        REPO_ROOT.parent.parent.parent
        / "Collective-Mailbox"
        / "code"
        / "collective-mailbox"
        / "docs"
        / "arcanada"
        / "roles"
        / "Custodium-Brain"
        / "topics"
        / "universal-capability-mcp"
        / "2026-12-09"
        / "C154-OPERATION-DIGEST-FIXTURE.json"
    )
    if not c154_path.is_file():
        pytest.skip("sibling C154-OPERATION-DIGEST-FIXTURE.json not present in this checkout")
    c154 = json.loads(c154_path.read_text(encoding="utf-8"))
    assert tuple(c154["contract_fields"]) == C154_CONTRACT_FIELDS
    assert c154["schema_framing"] == {"input": "input_schema", "output": "output_schema", "error": "error_schema"}


# ---------------------------------------------------------------- 2. Served 3-tool MCP tests (all 4 producers)
def test_served_mcp_all_4_producers_positive_revocation_and_invalid_inputs(tmp_path, xproj_upstream):
    """End-to-end served 3-tool Streamable HTTP MCP test across KC, FoodAmmo, Talomnia, and Cubrim."""
    upstream_url, upstream_state = xproj_upstream
    cat = Catalog(tmp_path / "catalog.db")
    for filename, _, _ in PRODUCER_CARDS:
        cat.register_project(_card_for_base(filename, upstream_url))

    ops = {
        pid: cat.operation(pid, oid)
        for _, pid, oid in PRODUCER_CARDS
    }
    assert all(op is not None for op in ops.values())
    validators = {
        pid: jsonschema.Draft202012Validator(
            op["exec"]["output_schema"],
            format_checker=jsonschema.Draft202012Validator.FORMAT_CHECKER,
        )
        for pid, op in ops.items()
    }

    all_pids = [pid for _, pid, _ in PRODUCER_CARDS]
    all_caps = [cap for op in ops.values() for cap in op["exec"].get("required_capabilities", [])]
    policy = FilePolicy(
        {
            "arcana/alice": {
                "projects": {pid: ["read"] for pid in all_pids},
                "programs": [],
                "capabilities": all_caps,
            },
            "arcana/revoked-visible": {"visible": all_pids, "projects": {}, "programs": []},
            "arcana/outsider": {"projects": {}, "programs": []},
        }
    )

    resolved_secrets: list[str] = []

    class TrackingSecrets:
        def resolve(self, ref: str) -> str:
            resolved_secrets.append(ref)
            return "CANARY-MUST-NEVER-BE-RESOLVED"

    gw = Gateway(
        cat,
        policy,
        TrackingSecrets(),
        {
            HTTP_TEXT_ADAPTER_KIND: HttpTextReadAdapter(now_fn=lambda: FIXED_NOW),
            HTTP_PROJECTED_ADAPTER_KIND: HttpProjectedReadAdapter(),
        },
    )

    tokens_raw = {
        "alice": "tok-xproj-alice",
        "revoked-visible": "tok-xproj-revoked",
        "outsider": "tok-xproj-outsider",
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
        # 2a. Positive 3-tool MCP flow for all 4 producers.
        async def positive_flow(s: ClientSession):
            tools = sorted(t.name for t in (await s.list_tools()).tools)
            searches = {}
            describes = {}
            for _, pid, oid in PRODUCER_CARDS:
                searches[pid] = await s.call_tool(TOOL_NAMES[0], {"query": f"{pid}:{oid}", "project_ids": [pid]})
                describes[pid] = await s.call_tool(
                    TOOL_NAMES[1],
                    {"id": f"{pid}:{oid}", "sections": ["summary", "input", "output", "effects", "errors"]},
                )

            kc_en = await s.call_tool(
                TOOL_NAMES[2],
                _direct_request(
                    ops["contract-place"],
                    {"locale": "en", "limit": 2},
                    request_id="req-kc-en",
                    idempotency_key="idem-kc-1",
                ),
            )
            kc_zh = await s.call_tool(
                TOOL_NAMES[2],
                _direct_request(ops["contract-place"], {"locale": "zh-Hans"}, request_id="req-kc-zh"),
            )
            fa_all = await s.call_tool(
                TOOL_NAMES[2],
                _direct_request(
                    ops["foodammo"],
                    {},
                    request_id="req-fa-all",
                    idempotency_key="idem-fa-1",
                ),
            )
            fa_proj = await s.call_tool(
                TOOL_NAMES[2],
                _direct_request(ops["foodammo"], {"prefix": "/projects", "limit": 2}, request_id="req-fa-proj"),
            )
            tal_p1 = await s.call_tool(
                TOOL_NAMES[2],
                _direct_request(
                    ops["talomnia"],
                    {"stage_id": "P1"},
                    request_id="req-tal-p1",
                    idempotency_key="idem-tal-1",
                ),
            )
            tal_p2 = await s.call_tool(
                TOOL_NAMES[2],
                _direct_request(ops["talomnia"], {"stage_id": "P2"}, request_id="req-tal-p2"),
            )
            cub_all = await s.call_tool(
                TOOL_NAMES[2],
                _direct_request(
                    ops["cubrim"],
                    {},
                    request_id="req-cub-all",
                    idempotency_key="idem-cub-1",
                ),
            )
            return tools, searches, describes, (kc_en, kc_zh, fa_all, fa_proj, tal_p1, tal_p2, cub_all)

        tools, searches, describes, exec_results = asyncio.run(call_mcp(tokens_raw["alice"], positive_flow))
        assert tools == sorted(TOOL_NAMES)

        for _, pid, oid in PRODUCER_CARDS:
            sb = json.loads(searches[pid].content[0].text)
            assert sb["discovery"]["status"] == "method_only"
            assert sb["items"][0]["id"] == f"{pid}:{oid}"
            assert sb["items"][0]["direct_call"] is True
            assert sb["items"][0]["allowed_for_caller"] is True

            desc_obj = json.loads(describes[pid].content[0].text)["object"]
            summary_json = json.dumps(desc_obj["summary"])
            assert upstream_url not in summary_json
            assert not re.search(r"https?://|\b[a-z0-9-]+\.(org|com|ai|net|place|group)\b", summary_json)

        kc_en, kc_zh, fa_all, fa_proj, tal_p1, tal_p2, cub_all = exec_results

        # KC assertions
        kc_en_env = json.loads(kc_en.content[0].text)
        assert kc_en_env["state"] == "succeeded"
        validators["contract-place"].validate(kc_en_env["result"])
        assert kc_en_env["result"]["complete"] is False
        assert len(kc_en_env["result"]["items"]) == 2
        assert kc_en_env["result"]["items"][0]["url"] == "https://contract.place/en/journal/issue-02/"
        assert kc_en_env["result"]["items"][0]["cover_url"] == "https://contract.place/assets/issue-02.webp"

        kc_zh_env = json.loads(kc_zh.content[0].text)
        assert kc_zh_env["state"] == "succeeded"
        validators["contract-place"].validate(kc_zh_env["result"])
        assert kc_zh_env["result"]["items"] == []

        # FoodAmmo assertions
        fa_all_env = json.loads(fa_all.content[0].text)
        assert fa_all_env["state"] == "succeeded"
        validators["foodammo"].validate(fa_all_env["result"])
        assert fa_all_env["result"]["total_count"] == 6  # deduplicated from 7
        assert fa_all_env["result"]["returned_count"] == 6
        assert fa_all_env["result"]["truncated"] is False
        paths = [r["path"] for r in fa_all_env["result"]["routes"]]
        assert paths == sorted(paths)

        fa_proj_env = json.loads(fa_proj.content[0].text)
        assert fa_proj_env["state"] == "succeeded"
        validators["foodammo"].validate(fa_proj_env["result"])
        assert fa_proj_env["result"]["total_count"] == 4
        assert fa_proj_env["result"]["returned_count"] == 2
        assert fa_proj_env["result"]["truncated"] is True
        assert [r["path"] for r in fa_proj_env["result"]["routes"]] == ["/projects", "/projects/map"]

        # Talomnia assertions
        tal_p1_env = json.loads(tal_p1.content[0].text)
        assert tal_p1_env["state"] == "succeeded"
        validators["talomnia"].validate(tal_p1_env["result"])
        assert tal_p1_env["result"]["stage_id"] == "P1"
        assert tal_p1_env["result"]["revision"] == 4
        assert tal_p1_env["result"]["title_ru"] == RU_TITLE_P1

        tal_p2_env = json.loads(tal_p2.content[0].text)
        assert tal_p2_env["state"] == "succeeded"
        validators["talomnia"].validate(tal_p2_env["result"])
        assert tal_p2_env["result"]["stage_id"] == "P2"
        assert tal_p2_env["result"]["revision"] == 3
        assert tal_p2_env["result"]["title_ru"] == RU_TITLE_P2

        # Cubrim Option A C224 assertions (ONLY aggregate_overall projected)
        cub_all_env = json.loads(cub_all.content[0].text)
        assert cub_all_env["state"] == "succeeded"
        validators["cubrim"].validate(cub_all_env["result"])
        assert set(cub_all_env["result"].keys()) == {"aggregate_overall"}
        expected_order = _cubrim_payload()["archiver_order"]
        assert list(cub_all_env["result"]["aggregate_overall"].keys()) == expected_order
        assert cub_all_env["result"]["aggregate_overall"]["cubrim"] == 0.1890065868409507
        assert cub_all_env["result"]["aggregate_overall"]["gzip"] == 0.33298831176263793

        assert len(upstream_state["requests"]) == 7
        assert resolved_secrets == []

        # 2b. Pre-fetch revoked-grant denial across ALL 4 producers -> 0 upstream fetches!
        upstream_state["requests"].clear()
        valid_inputs = {
            "contract-place": {"locale": "en"},
            "foodammo": {},
            "talomnia": {"stage_id": "P1"},
            "cubrim": {},
        }

        async def denied_all_flow(s: ClientSession):
            out = {}
            for pid, inp in valid_inputs.items():
                out[pid] = await s.call_tool(
                    TOOL_NAMES[2],
                    _direct_request(ops[pid], inp, request_id=f"req-deny-{pid}"),
                )
            return out

        revoked_results = asyncio.run(call_mcp(tokens_raw["revoked-visible"], denied_all_flow))
        for pid, res in revoked_results.items():
            assert _parse_mcp_error(res)["code"] == AUTHZ_DENIED, pid
        assert len(upstream_state["requests"]) == 0

        outsider_results = asyncio.run(call_mcp(tokens_raw["outsider"], denied_all_flow))
        for pid, res in outsider_results.items():
            assert _parse_mcp_error(res)["code"] == NOT_FOUND, pid
        assert len(upstream_state["requests"]) == 0

        # 2c. Post-success revocation: revoking Alice blocks status, idempotency replay, and fresh calls (0 fetches).
        prior_inv_ids = {
            "contract-place": kc_en_env["invocation_id"],
            "foodammo": fa_all_env["invocation_id"],
            "talomnia": tal_p1_env["invocation_id"],
            "cubrim": cub_all_env["invocation_id"],
        }
        policy.actors["arcana/alice"] = {"visible": all_pids, "projects": {}, "programs": []}

        async def post_revoke_flow(s: ClientSession):
            results = []
            for pid, inv_id in prior_inv_ids.items():
                results.append(await s.call_tool(TOOL_NAMES[2], {"mode": "status", "invocation_id": inv_id}))
                results.append(
                    await s.call_tool(
                        TOOL_NAMES[2],
                        _direct_request(ops[pid], valid_inputs[pid], request_id=f"req-post-rev-{pid}"),
                    )
                )
            results.append(
                await s.call_tool(
                    TOOL_NAMES[2],
                    _direct_request(
                        ops["foodammo"],
                        {},
                        request_id="req-fa-all",
                        idempotency_key="idem-fa-1",
                    ),
                )
            )
            return results

        post_rev_results = asyncio.run(call_mcp(tokens_raw["alice"], post_revoke_flow))
        for res in post_rev_results:
            assert _parse_mcp_error(res)["code"] == AUTHZ_DENIED
        assert len(upstream_state["requests"]) == 0

        # 2d. Invalid-input pre-fetch refusal across all 4 producers (0 upstream fetches).
        policy.actors["arcana/alice"] = {
            "projects": {pid: ["read"] for pid in all_pids},
            "programs": [],
            "capabilities": all_caps,
        }
        invalid_cases = [
            ("contract-place", {"locale": "de"}, INVALID_ARGUMENTS),
            ("contract-place", {"locale": "en", "limit": 21}, INVALID_ARGUMENTS),
            ("contract-place", {}, ARGUMENTS_REQUIRED),
            ("foodammo", {"prefix": "../etc"}, INVALID_ARGUMENTS),
            ("foodammo", {"prefix": "http://evil"}, INVALID_ARGUMENTS),
            ("foodammo", {"prefix": None}, INVALID_ARGUMENTS),
            ("foodammo", {"limit": 51}, INVALID_ARGUMENTS),
            ("foodammo", {"prefix": "/", "extra": 1}, INVALID_ARGUMENTS),
            ("talomnia", {"stage_id": "P6"}, INVALID_ARGUMENTS),
            ("talomnia", {}, ARGUMENTS_REQUIRED),
            ("talomnia", {"stage_id": "P1", "extra": 1}, INVALID_ARGUMENTS),
            ("cubrim", {"corpus": "canterbury"}, INVALID_ARGUMENTS),
            ("cubrim", {"extra": True}, INVALID_ARGUMENTS),
            ("cubrim", {"url": "https://evil.example"}, INVALID_ARGUMENTS),
        ]

        async def invalid_input_flow(s: ClientSession):
            out = []
            for idx, (pid, inp, _) in enumerate(invalid_cases):
                out.append(
                    await s.call_tool(
                        TOOL_NAMES[2],
                        _direct_request(ops[pid], inp, request_id=f"req-bad-{idx}"),
                    )
                )
            return out

        bad_results = asyncio.run(call_mcp(tokens_raw["alice"], invalid_input_flow))
        for res, (pid, inp, expected_code) in zip(bad_results, invalid_cases, strict=True):
            assert _parse_mcp_error(res)["code"] == expected_code, (pid, inp)
        assert len(upstream_state["requests"]) == 0
    finally:
        server.should_exit = True
        thread.join(5)


# ---------------------------------------------------------------- 3. FoodAmmo r3 8192 B greatest-prefix & empty overflow
def test_foodammo_r3_greatest_prefix_8192_byte_budget_and_empty_overflow():
    """Verify exact greatest sorted prefix <= 8192 compact UTF-8 bytes and n=0 empty overflow refusal."""
    card = _load_card("foodammo.json")
    out_validator = jsonschema.Draft202012Validator(card["operations"][0]["exec"]["output_schema"])

    # 50 long canonical routes: each route is ~220 bytes in compact JSON -> 50 routes exceed 8192 B.
    long_locs = [
        f"https://foodamunition.group/projects/route-{i:02d}-" + ("a" * 70)
        for i in range(50)
    ]
    body = _sitemap_xml(long_locs)
    res = extract_sitemap_routes(
        body,
        prefix="/",
        limit=50,
        canonical_origin="https://foodamunition.group",
        canonical_source_url="https://foodamunition.group/sitemap.xml",
        max_limit=50,
        max_output_bytes=8192,
    )
    out_validator.validate(res)
    compact = json.dumps(res, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    assert len(compact) <= 8192
    n = res["returned_count"]
    assert 0 < n < 50
    assert res["total_count"] == 50
    assert res["truncated"] is True
    assert len(res["routes"]) == n

    # Prove n is the GREATEST prefix: n + 1 strictly exceeds 8192 bytes under the agreed serializer.
    next_routes = [{"path": f"/projects/route-{i:02d}-" + ("a" * 70), "url": long_locs[i]} for i in range(n + 1)]
    next_payload = {
        "source_url": "https://foodamunition.group/sitemap.xml",
        "http_status": 200,
        "total_count": 50,
        "returned_count": n + 1,
        "truncated": 50 > (n + 1),
        "routes": next_routes,
    }
    next_compact = json.dumps(next_payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    assert len(next_compact) > 8192

    # Empty overflow (even n=0 exceeds max_output_bytes) -> fail closed with BUDGET_EXCEEDED / result_too_large.
    with pytest.raises(CustodiumError) as ei:
        extract_sitemap_routes(
            body,
            prefix="/nonexistent",
            limit=50,
            canonical_origin="https://foodamunition.group",
            canonical_source_url="https://foodamunition.group/sitemap.xml",
            max_limit=50,
            max_output_bytes=64,
        )
    assert ei.value.code == BUDGET_EXCEEDED
    assert ei.value.details["upstream_code"] == "result_too_large"


# ---------------------------------------------------------------- 4. Redirect, oversize, malformed, SSRF guards
@pytest.mark.parametrize("code", [301, 302, 307, 308])
@pytest.mark.parametrize(
    "filename,valid_args",
    [
        ("kc.json", {"locale": "en"}),
        ("foodammo.json", {}),
        ("talomnia.json", {"stage_id": "P1"}),
        ("cubrim.json", {}),
    ],
)
def test_3xx_redirects_refused_without_following_for_all_4_producers(xproj_upstream, code, filename, valid_args):
    """3xx redirects are refused (even with follow_redirects=True injected client) and never followed."""
    upstream_url, upstream_state = xproj_upstream
    card = _card_for_base(filename, upstream_url, path="/fault/redirect", fixed_query={"code": str(code)})
    op = card["operations"][0]
    ctx = CallContext(actor=Actor("alice", "arcana"), invocation_id="inv-r", call_key="k-r", secrets=MemorySecrets({}))

    client = httpx.Client(follow_redirects=True)
    if op["exec"]["adapter"]["kind"] == HTTP_TEXT_ADAPTER_KIND:
        adapter = HttpTextReadAdapter(client=client, now_fn=lambda: FIXED_NOW)
    else:
        adapter = HttpProjectedReadAdapter(client=client)

    with pytest.raises(CustodiumError) as ei:
        adapter.invoke(op, valid_args, ctx)
    assert ei.value.code == UPSTREAM_ERROR
    assert ei.value.details["status"] == code
    assert [r["path"] for r in upstream_state["requests"]] == ["/fault/redirect"]


@pytest.mark.parametrize("route", ["/fault/oversize-cl", "/fault/oversize-stream"])
def test_http_text_oversize_upstream_fails_closed_without_truncation(xproj_upstream, route):
    """Oversize upstream fails closed (declared Content-Length and chunked stream) with upstream_oversize."""
    upstream_url, upstream_state = xproj_upstream
    upstream_state["oversize_bytes"] = 32_768
    card = _card_for_base("foodammo.json", upstream_url, path=route, max_upstream_bytes=4096)
    op = card["operations"][0]
    ctx = CallContext(actor=Actor("alice", "arcana"), invocation_id="inv-o", call_key="k-o", secrets=MemorySecrets({}))

    with pytest.raises(CustodiumError) as ei:
        HttpTextReadAdapter(now_fn=lambda: FIXED_NOW).invoke(op, {}, ctx)
    assert ei.value.code == UPSTREAM_ERROR
    assert ei.value.details["upstream_code"] == "upstream_oversize"
    assert ei.value.details["max_upstream_bytes"] == 4096


def test_http_text_wrong_content_type_and_non_200_fail_closed(xproj_upstream):
    upstream_url, _ = xproj_upstream
    ctx = CallContext(actor=Actor("alice", "arcana"), invocation_id="inv-ct", call_key="k-ct", secrets=MemorySecrets({}))
    adapter = HttpTextReadAdapter(now_fn=lambda: FIXED_NOW)

    op_ct = _card_for_base("talomnia.json", upstream_url, path="/fault/wrong-ct")["operations"][0]
    with pytest.raises(CustodiumError) as ei:
        adapter.invoke(op_ct, {"stage_id": "P1"}, ctx)
    assert ei.value.code == UPSTREAM_ERROR
    assert ei.value.details["upstream_code"] == "upstream_malformed"

    op_503 = _card_for_base("foodammo.json", upstream_url, path="/fault/status-503")["operations"][0]
    with pytest.raises(CustodiumError) as ei2:
        adapter.invoke(op_503, {}, ctx)
    assert ei2.value.code == UPSTREAM_ERROR
    assert ei2.value.details["status"] == 503
    assert ei2.value.details["upstream_code"] == "upstream_unavailable"


def test_direct_adapter_refuses_invalid_inputs_before_any_http_request(xproj_upstream):
    """Defense-in-depth: HttpTextReadAdapter itself rejects invalid inputs before touching the network."""
    upstream_url, upstream_state = xproj_upstream
    adapter = HttpTextReadAdapter(now_fn=lambda: FIXED_NOW)
    ctx = CallContext(actor=Actor("alice", "arcana"), invocation_id="inv-i", call_key="k-i", secrets=MemorySecrets({}))

    kc_op = _card_for_base("kc.json", upstream_url)["operations"][0]
    for bad in ({"locale": "de"}, {"locale": "en", "limit": 21}, {"locale": "en", "limit": True}, {"locale": "en", "x": 1}):
        with pytest.raises(CustodiumError) as ei:
            adapter.invoke(kc_op, bad, ctx)
        assert ei.value.code == INVALID_ARGUMENTS

    fa_op = _card_for_base("foodammo.json", upstream_url)["operations"][0]
    for bad in ({"prefix": "../etc"}, {"prefix": None}, {"limit": 0}, {"limit": True}, {"extra": 1}):
        with pytest.raises(CustodiumError) as ei:
            adapter.invoke(fa_op, bad, ctx)
        assert ei.value.code == INVALID_ARGUMENTS

    tal_op = _card_for_base("talomnia.json", upstream_url)["operations"][0]
    for bad in ({"stage_id": "P6"}, {}, {"stage_id": "P1", "extra": 1}):
        with pytest.raises(CustodiumError) as ei:
            adapter.invoke(tal_op, bad, ctx)
        assert ei.value.code == INVALID_ARGUMENTS

    proj_adapter = HttpProjectedReadAdapter()
    cub_op = _card_for_base("cubrim.json", upstream_url)["operations"][0]
    for bad in ({"corpus": "silesia"}, {"extra": 1}, {"url": "https://evil.example"}):
        with pytest.raises(CustodiumError) as ei:
            proj_adapter.invoke(cub_op, bad, ctx)
        assert ei.value.code == INVALID_ARGUMENTS
        assert ei.value.details["upstream_code"] == "invalid_input"

    assert upstream_state["requests"] == []


# ---------------------------------------------------------------- 5. Extractor-specific negative/security cases
def test_kc_extractor_negative_and_dtd_cases():
    en_url = "https://contract.place/en/journal/a-1/"
    ru_url = "https://contract.place/ru/journal/a-1/"
    bad_bodies = [
        b"<not-feed/>",
        b"<feed><entry/></feed>",
        b"<feed",
        b'<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY x "y">]><feed xmlns="http://www.w3.org/2005/Atom"/>',
        (ATOM_HEAD + _atom_entry(ru_url) + "</feed>").encode("utf-8"),  # en request, ru entry
        (ATOM_HEAD + _atom_entry(en_url, published="not-a-date") + "</feed>").encode("utf-8"),
        (ATOM_HEAD + _atom_entry(en_url, published="2026-13-40T00:00:00Z") + "</feed>").encode("utf-8"),
        (ATOM_HEAD + _atom_entry(en_url, title="   ") + "</feed>").encode("utf-8"),
    ]
    for body in bad_bodies:
        with pytest.raises(CustodiumError) as ei:
            extract_kc_atom_journal(
                body,
                locale="en",
                limit=10,
                canonical_origin="https://contract.place",
                observed_at=FIXED_NOW,
            )
        assert ei.value.code == UPSTREAM_ERROR
        assert ei.value.details["upstream_code"] == "upstream_malformed"


def test_foodammo_extractor_rejects_foreign_origin_noncanonical_and_dtd():
    bad_bodies = [
        b"<not-urlset/>",
        b'<?xml version="1.0"?><!DOCTYPE urlset><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"/>',
        _sitemap_xml(["https://evil.example/projects"]),
        _sitemap_xml(["https://foodamunition.group/UPPERCASE"]),
        _sitemap_xml(["https://foodamunition.group/projects?x=1"]),
        _sitemap_xml(["https://foodamunition.group/../secret"]),
    ]
    for body in bad_bodies:
        with pytest.raises(CustodiumError) as ei:
            extract_sitemap_routes(
                body,
                prefix="/",
                limit=50,
                canonical_origin="https://foodamunition.group",
                canonical_source_url="https://foodamunition.group/sitemap.xml",
            )
        assert ei.value.code == UPSTREAM_ERROR
        assert ei.value.details["upstream_code"] == "upstream_malformed"


def test_talomnia_extractor_c437_negative_cases():
    p1 = _talomnia_article("P1", "4", RU_TITLE_P1)
    bad_htmls = [
        _talomnia_article("P2", "3", RU_TITLE_P2),  # missing P1
        p1 + p1,  # duplicate stage
        _talomnia_article("P1", "04", RU_TITLE_P1),  # leading zero
        _talomnia_article("P1", "2147483648", RU_TITLE_P1),  # int32 overflow
        p1.replace(f"{RU_STAGE} P1", f"{RU_STAGE} P2"),  # stage/stamp mismatch
        _talomnia_article("P1", "4", "   "),  # empty title
        _talomnia_article("P1", "4", "\u044f" * 201),  # > 200 char title
        _talomnia_article("P1", "4", "<b>bold</b>"),  # nested markup in field
        p1.replace("</h2>", "</h2><h2>dup</h2>"),  # duplicate h2
        p1[:-10],  # truncated HTML
        p1.replace('data-roadmap-stage="P1"', 'data-roadmap-stage="P1" data-roadmap-stage="P2"'),
        "<template>" + p1 + "</template>",
        "<textarea>" + p1 + "</textarea>",
        "<title>" + p1 + "</title>",
        "<noscript>" + p1 + "</noscript>",
        "<template><template></template>" + p1 + "</template>",
    ]
    for html in bad_htmls:
        with pytest.raises(CustodiumError) as ei:
            extract_talomnia_roadmap_stage(
                html.encode("utf-8"),
                stage_id="P1",
                canonical_source_url="https://talomnia.com/ru/roadmap/",
                observed_at=FIXED_NOW,
            )
        assert ei.value.code == UPSTREAM_ERROR
        assert ei.value.details["upstream_code"] == "upstream_malformed"

    # Invalid UTF-8 and naive timestamp fail closed.
    with pytest.raises(CustodiumError) as ei_utf8:
        extract_talomnia_roadmap_stage(
            b"\xff",
            stage_id="P1",
            canonical_source_url="https://talomnia.com/ru/roadmap/",
            observed_at=FIXED_NOW,
        )
    assert ei_utf8.value.code == UPSTREAM_ERROR

    with pytest.raises(CustodiumError) as ei_naive:
        extract_talomnia_roadmap_stage(
            p1.encode("utf-8"),
            stage_id="P1",
            canonical_source_url="https://talomnia.com/ru/roadmap/",
            observed_at=FIXED_NOW.replace(tzinfo=None),
        )
    assert ei_naive.value.code == UPSTREAM_ERROR


@pytest.mark.parametrize(
    "bad_cfg",
    [
        {"base_url": "http://contract.place", "path": "/en/journal/atom.xml", "extractor": {"kind": "kc_atom_journal"}},
        {"base_url": "https://169.254.169.254", "path": "/latest", "extractor": {"kind": "sitemap_routes"}},
        {"base_url": "https://10.0.0.1", "path": "/sitemap.xml", "extractor": {"kind": "sitemap_routes"}},
        {"base_url": "https://foodamunition.group", "path": "/../secret", "extractor": {"kind": "sitemap_routes"}},
        {"base_url": "https://talomnia.com", "path": "/ru/roadmap/", "max_retries": 1, "extractor": {"kind": "talomnia_roadmap_stage"}},
        {"base_url": "https://talomnia.com", "path": "/ru/roadmap/", "timeout_s": 0, "extractor": {"kind": "talomnia_roadmap_stage"}},
        {"base_url": "https://talomnia.com", "path": "/ru/roadmap/", "max_output_bytes": 0, "extractor": {"kind": "talomnia_roadmap_stage"}},
        {"base_url": "https://talomnia.com", "path": "/ru/roadmap/", "extractor": {"kind": "unknown_kind"}},
    ],
)
def test_unsafe_http_text_configs_fail_closed(bad_cfg):
    with pytest.raises(CustodiumError):
        check_http_text_config(bad_cfg, "test-http-text-config")


# ---------------------------------------------------------------- 6. Cubrim C224 Option A strict controls
@pytest.mark.parametrize("code", [201, 202, 204, 206, 400, 404, 500, 503])
def test_cubrim_c224_rejects_any_non_200_including_201_204(xproj_upstream, code):
    """Cubrim C224 requires exact HTTP 200; any other status (including 201/204) fails closed."""
    upstream_url, _ = xproj_upstream
    card = _card_for_base("cubrim.json", upstream_url, path="/fault/status", fixed_query={"code": str(code)})
    op = card["operations"][0]
    ctx = CallContext(actor=Actor("alice", "arcana"), invocation_id="inv-c-st", call_key="k-c-st", secrets=MemorySecrets({}))

    with pytest.raises(CustodiumError) as ei:
        HttpProjectedReadAdapter().invoke(op, {}, ctx)
    assert ei.value.code == UPSTREAM_ERROR
    assert ei.value.details["status"] == code
    assert ei.value.details["upstream_code"] == "upstream_unavailable"


def test_cubrim_c224_oversize_over_1mib_enforced_before_full_buffering(xproj_upstream):
    """Upstream > 1 MiB (1048576 B) fails closed both on Content-Length and streaming before full buffering."""
    upstream_url, _ = xproj_upstream
    ctx = CallContext(actor=Actor("alice", "arcana"), invocation_id="inv-c-ov", call_key="k-c-ov", secrets=MemorySecrets({}))

    # (a) Declared Content-Length > 1 MiB rejected immediately.
    op_cl = _card_for_base("cubrim.json", upstream_url, path="/fault/cubrim-oversize-cl")["operations"][0]
    with pytest.raises(CustodiumError) as ei_cl:
        HttpProjectedReadAdapter().invoke(op_cl, {}, ctx)
    assert ei_cl.value.code == UPSTREAM_ERROR
    assert ei_cl.value.details["upstream_code"] == "upstream_malformed"
    assert ei_cl.value.details["max_upstream_bytes"] == 1_048_576

    # (b) Streaming > 1 MiB without Content-Length stops before buffering full 3 MiB stream.
    bytes_yielded = 0
    chunk_size = 65_536
    total_stream_chunks = 48  # 3 MiB total if fully buffered

    class CountingStream(httpx.SyncByteStream):
        def __iter__(self):
            nonlocal bytes_yielded
            for _ in range(total_stream_chunks):
                chunk = b" " * chunk_size
                bytes_yielded += len(chunk)
                yield chunk

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, headers={"Content-Type": "application/json"}, stream=CountingStream())

    client = httpx.Client(transport=httpx.MockTransport(handler), follow_redirects=False)
    op_stream = _load_card("cubrim.json")["operations"][0]
    with pytest.raises(CustodiumError) as ei_st:
        HttpProjectedReadAdapter(client=client).invoke(op_stream, {}, ctx)
    assert ei_st.value.code == UPSTREAM_ERROR
    assert ei_st.value.details["upstream_code"] == "upstream_malformed"
    assert ei_st.value.details["max_upstream_bytes"] == 1_048_576
    # Stopped strictly before full 3 MiB buffering (at first chunk crossing 1 MiB).
    assert 1_048_576 < bytes_yielded <= 1_048_576 + chunk_size


def test_cubrim_c224_projection_nullable_positive_and_malformed_negative_cases(xproj_upstream):
    """Validates nullable missing ratio positive case and all C224 malformed payload negative cases."""
    upstream_url, upstream_state = xproj_upstream
    card = _card_for_base("cubrim.json", upstream_url, path="/fault/cubrim-raw")
    op = card["operations"][0]
    out_validator = jsonschema.Draft202012Validator(op["exec"]["output_schema"])
    ctx = CallContext(actor=Actor("alice", "arcana"), invocation_id="inv-c-p", call_key="k-c-p", secrets=MemorySecrets({}))
    adapter = HttpProjectedReadAdapter()

    # Positive: nullable missing ratio + zero ratio + stripped extra upstream fields (no invented values).
    valid_with_null = {
        "task": "CUBR-v032-release-sync",
        "generated": "2026-07-24",
        "archiver_order": ["cubrim", "gzip", "rar"],
        "aggregate_overall": {"cubrim": 0.189, "gzip": 0.0, "rar": None},
        "files": [{"corpus": "silesia"}],
        "timing_aggregate_overall": {"cubrim": {"compress_ms": 123}},
    }
    upstream_state["cubrim_raw_status"] = 200
    upstream_state["cubrim_raw_body"] = json.dumps(valid_with_null).encode("utf-8")
    res = adapter.invoke(op, {}, ctx)
    out_validator.validate(res)
    assert res == {"aggregate_overall": {"cubrim": 0.189, "gzip": 0.0, "rar": None}}
    assert list(res["aggregate_overall"].keys()) == ["cubrim", "gzip", "rar"]

    # Negative raw HTTP JSON payloads: invalid JSON, NaN, Infinity, -Infinity, duplicate key, non-object.
    bad_raw_bodies = [
        b"{not valid json",
        b"[]",
        b'"just a string"',
        b'{"archiver_order":["cubrim"],"aggregate_overall":{"cubrim":NaN}}',
        b'{"archiver_order":["cubrim"],"aggregate_overall":{"cubrim":Infinity}}',
        b'{"archiver_order":["cubrim"],"aggregate_overall":{"cubrim":-Infinity}}',
        b'{"archiver_order":["cubrim"],"aggregate_overall":{"cubrim":0.2,"cubrim":0.3}}',
        b"\xff\xfe",
    ]
    for raw_body in bad_raw_bodies:
        upstream_state["cubrim_raw_body"] = raw_body
        with pytest.raises(CustodiumError) as ei:
            adapter.invoke(op, {}, ctx)
        assert ei.value.code == UPSTREAM_ERROR
        assert ei.value.details["upstream_code"] == "upstream_malformed"

    # Negative structured payloads: unknown archiver key, all-null, negative, bool, string, missing/empty maps.
    bad_payloads = [
        {"archiver_order": ["cubrim", "gzip"], "aggregate_overall": {"cubrim": 0.19, "unknown_arch": 0.25}},
        {"archiver_order": ["cubrim", "gzip"], "aggregate_overall": {"cubrim": None, "gzip": None}},
        {"archiver_order": ["cubrim"], "aggregate_overall": {}},
        {"archiver_order": ["cubrim"]},
        {"aggregate_overall": {"cubrim": 0.19}},
        {"archiver_order": [], "aggregate_overall": {"cubrim": 0.19}},
        {"archiver_order": ["cubrim", "cubrim"], "aggregate_overall": {"cubrim": 0.19}},
        {"archiver_order": [""], "aggregate_overall": {"": 0.19}},
        {"archiver_order": ["cubrim"], "aggregate_overall": {"cubrim": -0.01}},
        {"archiver_order": ["cubrim"], "aggregate_overall": {"cubrim": True}},
        {"archiver_order": ["cubrim"], "aggregate_overall": {"cubrim": False}},
        {"archiver_order": ["cubrim"], "aggregate_overall": {"cubrim": "0.19"}},
        {"archiver_order": ["cubrim"], "aggregate_overall": {"cubrim": [0.19]}},
        {"archiver_order": ["cubrim"], "aggregate_overall": {"cubrim": {"v": 0.19}}},
        {"archiver_order": ["cubrim"], "aggregate_overall": {"cubrim": float("nan")}},
        {"archiver_order": ["cubrim"], "aggregate_overall": {"cubrim": float("inf")}},
        {"archiver_order": ["cubrim"], "aggregate_overall": {"cubrim": float("-inf")}},
    ]
    for payload in bad_payloads:
        with pytest.raises(CustodiumError) as ei:
            project_cubrim_overall(payload, {}, {"kind": "cubrim_overall"})
        assert ei.value.code == UPSTREAM_ERROR, payload
        assert ei.value.details["upstream_code"] == "upstream_malformed", payload


def test_cubrim_c225_large_int_overflow_and_lone_surrogate_fail_closed(xproj_upstream):
    """Cubrim-Brain C225 regressions: 310-digit int and isolated UTF-16 surrogates fail closed cleanly."""
    upstream_url, upstream_state = xproj_upstream
    card = _card_for_base("cubrim.json", upstream_url, path="/fault/cubrim-raw")
    op = card["operations"][0]
    out_validator = jsonschema.Draft202012Validator(op["exec"]["output_schema"])
    ctx = CallContext(actor=Actor("alice", "arcana"), invocation_id="inv-c225", call_key="k-c225", secrets=MemorySecrets({}))
    adapter = HttpProjectedReadAdapter()
    upstream_state["cubrim_raw_status"] = 200

    # 1. 310-digit JSON integers under a valid aggregate key -> typed UPSTREAM_ERROR / upstream_malformed (no OverflowError).
    overflow_raw_bodies = [
        b'{"archiver_order":["cubrim"],"aggregate_overall":{"cubrim":' + (b"9" * 310) + b"}}",
        b'{"archiver_order":["cubrim"],"aggregate_overall":{"cubrim":1' + (b"0" * 309) + b"}}",
        b'{"archiver_order":["cubrim"],"aggregate_overall":{"cubrim":-' + (b"9" * 310) + b"}}",
    ]
    for raw_body in overflow_raw_bodies:
        upstream_state["cubrim_raw_body"] = raw_body
        with pytest.raises(CustodiumError) as ei:
            adapter.invoke(op, {}, ctx)
        assert ei.value.code == UPSTREAM_ERROR
        assert ei.value.details["upstream_code"] == "upstream_malformed"

    for huge_val in (10**309, int("9" * 310), -int("9" * 310), 2**1024):
        with pytest.raises(CustodiumError) as ei:
            project_cubrim_overall(
                {"archiver_order": ["cubrim"], "aggregate_overall": {"cubrim": huge_val}},
                {},
                {"kind": "cubrim_overall"},
            )
        assert ei.value.code == UPSTREAM_ERROR
        assert ei.value.details["upstream_code"] == "upstream_malformed"

    # Zero coercion / zero truncation positive control: valid finite int and float ratios stay untouched.
    upstream_state["cubrim_raw_body"] = (
        b'{"archiver_order":["cubrim","gzip","rar"],"aggregate_overall":{"cubrim":0.189,"gzip":0,"rar":1}}'
    )
    res = adapter.invoke(op, {}, ctx)
    out_validator.validate(res)
    assert res == {"aggregate_overall": {"cubrim": 0.189, "gzip": 0, "rar": 1}}
    assert type(res["aggregate_overall"]["cubrim"]) is float
    assert type(res["aggregate_overall"]["gzip"]) is int
    assert type(res["aggregate_overall"]["rar"]) is int

    # 2. Isolated UTF-16 surrogates (\uD800..\uDFFF) -> typed UPSTREAM_ERROR / upstream_malformed (no UnicodeEncodeError).
    surrogate_raw_bodies = [
        rb'{"archiver_order":["\uD800"],"aggregate_overall":{"\uD800":0.19}}',
        rb'{"archiver_order":["cubrim\uD800"],"aggregate_overall":{"cubrim\uD800":0.19}}',
        rb'{"archiver_order":["\uDFFF"],"aggregate_overall":{"\uDFFF":0.19}}',
        rb'{"archiver_order":["cubrim","\uD800"],"aggregate_overall":{"cubrim":0.19}}',
        rb'{"archiver_order":["cubrim"],"aggregate_overall":{"cubrim":0.19,"\uD800":0.2}}',
        rb'{"archiver_order":["\uDC00\uD800"],"aggregate_overall":{"\uDC00\uD800":0.19}}',
    ]
    for raw_body in surrogate_raw_bodies:
        upstream_state["cubrim_raw_body"] = raw_body
        with pytest.raises(CustodiumError) as ei:
            adapter.invoke(op, {}, ctx)
        assert ei.value.code == UPSTREAM_ERROR, raw_body
        assert ei.value.details["upstream_code"] == "upstream_malformed", raw_body

    for bad_name in ("\ud800", "cubrim\ud800", "\udfff", "\udc00\ud800"):
        with pytest.raises(CustodiumError) as ei:
            project_cubrim_overall(
                {"archiver_order": [bad_name], "aggregate_overall": {bad_name: 0.19}},
                {},
                {"kind": "cubrim_overall"},
            )
        assert ei.value.code == UPSTREAM_ERROR
        assert ei.value.details["upstream_code"] == "upstream_malformed"

    # 3. Adapter-level UTF-8 serialization and collection_aggregate guards catch malformed upstream across all projections.
    select_op = {
        "exec": {
            "risk_class": "read",
            "idempotency": "read_only",
            "adapter": {
                "kind": HTTP_PROJECTED_ADAPTER_KIND,
                "config": {
                    "base_url": upstream_url,
                    "path": "/fault/cubrim-raw",
                    "timeout_s": 5,
                    "max_retries": 0,
                    "max_upstream_bytes": 4096,
                    "max_output_bytes": 4096,
                    "projection": {"kind": "select_fields", "fields": {"label": "label"}},
                },
            },
        }
    }
    upstream_state["cubrim_raw_body"] = rb'{"label":"bad-\uD800-value"}'
    with pytest.raises(CustodiumError) as ei_sel:
        adapter.invoke(select_op, {}, ctx)
    assert ei_sel.value.code == UPSTREAM_ERROR
    assert ei_sel.value.details["upstream_code"] == "upstream_malformed"

    agg_op = {
        "exec": {
            "risk_class": "read",
            "idempotency": "read_only",
            "adapter": {
                "kind": HTTP_PROJECTED_ADAPTER_KIND,
                "config": {
                    "base_url": upstream_url,
                    "path": "/fault/cubrim-raw",
                    "timeout_s": 5,
                    "max_retries": 0,
                    "max_upstream_bytes": 4096,
                    "max_output_bytes": 4096,
                    "projection": {
                        "kind": "collection_aggregate",
                        "collection_path": "rows",
                        "metrics": [{"as": "max_v", "op": "max", "field": "v"}],
                    },
                },
            },
        }
    }
    upstream_state["cubrim_raw_body"] = b'{"rows":[{"v":' + (b"9" * 310) + b"}]}"
    with pytest.raises(CustodiumError) as ei_agg:
        adapter.invoke(agg_op, {}, ctx)
    assert ei_agg.value.code == UPSTREAM_ERROR
    assert ei_agg.value.details["upstream_code"] == "upstream_malformed"


def test_cubrim_c224_output_over_4096_bytes_fails_closed(xproj_upstream):
    """Projected aggregate_overall > 4096 UTF-8 bytes fails closed with BUDGET_EXCEEDED / result_too_large."""
    upstream_url, upstream_state = xproj_upstream
    card = _card_for_base("cubrim.json", upstream_url, path="/fault/cubrim-raw")
    op = card["operations"][0]
    ctx = CallContext(actor=Actor("alice", "arcana"), invocation_id="inv-c-big", call_key="k-c-big", secrets=MemorySecrets({}))

    # 180 valid archiver entries (~6.5 KB projected JSON > 4096 B, well under 1 MiB upstream).
    archivers = [f"archiver-{i:03d}-benchmark-entry" for i in range(180)]
    big_payload = {
        "archiver_order": archivers,
        "aggregate_overall": {name: 0.25 for name in archivers},
    }
    upstream_state["cubrim_raw_status"] = 200
    upstream_state["cubrim_raw_body"] = json.dumps(big_payload).encode("utf-8")

    with pytest.raises(CustodiumError) as ei:
        HttpProjectedReadAdapter().invoke(op, {}, ctx)
    assert ei.value.code == BUDGET_EXCEEDED
    assert ei.value.details["upstream_code"] == "result_too_large"
    assert ei.value.details["max_output_bytes"] == 4096
    assert ei.value.details["result_bytes"] > 4096


@pytest.mark.parametrize(
    "bad_cfg",
    [
        {
            "base_url": "https://cubrim.com",
            "path": "/api/world-benchmark",
            "timeout_s": 5,
            "max_retries": 0,
            "max_upstream_bytes": 1048576,
            "max_output_bytes": 4096,
            "projection": {"kind": "cubrim_overall"},
        },
        {
            "base_url": "https://cubrim.com",
            "path": "/api/world-benchmark",
            "timeout_s": 5,
            "max_retries": 0,
            "max_upstream_bytes": 1048576,
            "max_output_bytes": 4096,
            "exact_status_200": False,
            "projection": {"kind": "cubrim_overall"},
        },
        {
            "base_url": "https://cubrim.com",
            "path": "/api/world-benchmark",
            "timeout_s": 5,
            "max_retries": 0,
            "max_upstream_bytes": 1048576,
            "max_output_bytes": 4096,
            "exact_status_200": "yes",
            "projection": {"kind": "cubrim_overall"},
        },
        {
            "base_url": "https://cubrim.com",
            "path": "/api/world-benchmark",
            "timeout_s": 5,
            "max_retries": 0,
            "max_upstream_bytes": 1048576,
            "max_output_bytes": 4096,
            "exact_status_200": True,
            "auth": {"secret_ref": "cubrim-token", "scheme": "Bearer"},
            "projection": {"kind": "cubrim_overall"},
        },
        {
            "base_url": "https://cubrim.com",
            "path": "/api/world-benchmark",
            "timeout_s": 5,
            "max_retries": 0,
            "max_upstream_bytes": 1048576,
            "max_output_bytes": 4096,
            "exact_status_200": True,
            "query": {"corpus": "corpus"},
            "projection": {"kind": "cubrim_overall"},
        },
        {
            "base_url": "https://cubrim.com",
            "path": "/api/{slot}",
            "timeout_s": 5,
            "max_retries": 0,
            "max_upstream_bytes": 1048576,
            "max_output_bytes": 4096,
            "exact_status_200": True,
            "projection": {"kind": "cubrim_overall"},
        },
    ],
)
def test_cubrim_c224_unsafe_configs_fail_closed(bad_cfg):
    with pytest.raises(CustodiumError):
        check_http_projected_config(bad_cfg, "test-cubrim-config")


def test_cubrim_c227_named_capability_enforcement_and_revocation(tmp_path, xproj_upstream):
    """Cubrim C227: OperationDescriptor.required_capabilities ('cubrim.benchmark.read') is enforced
    fail-closed at admission, dispatch, and release before any upstream provider call."""
    from custodium.auth_arcana_port import AuthArcanaAuthPort

    upstream_url, upstream_state = xproj_upstream
    cat = Catalog(tmp_path / "cubrim_c227.db")
    cat.register_project(_card_for_base("cubrim.json", upstream_url))
    op = cat.operation("cubrim", "cubrim.benchmark.get_overall")
    assert op is not None
    assert op["exec"]["required_capabilities"] == ["cubrim.benchmark.read"]

    # Part 1: Default FilePolicy (no enforce_capabilities=True) named-capability enforcement
    # (grant, missing, legacy grant without "capabilities" field, and revocation)
    actors_cfg = {
        "arcana/granted": {
            "projects": {"cubrim": ["read"]},
            "programs": [],
            "capabilities": ["cubrim.benchmark.read"],
        },
        "arcana/missing-cap": {
            "projects": {"cubrim": ["read"]},
            "programs": [],
            "capabilities": ["other.capability.read"],
        },
        "arcana/no-caps-field": {
            "projects": {"cubrim": ["read"]},
            "programs": [],
        },
    }
    policy = FilePolicy(actors_cfg)
    assert policy.enforce_capabilities is False
    gw = Gateway(cat, policy, MemorySecrets({}), {HTTP_PROJECTED_ADAPTER_KIND: HttpProjectedReadAdapter()})

    granted = Actor("granted", "arcana")
    missing_cap = Actor("missing-cap", "arcana")
    no_caps_field = Actor("no-caps-field", "arcana")

    # (a) Actor with project read + cubrim.benchmark.read succeeds
    before_calls = len(upstream_state["requests"])
    res = gw.execute(granted, _direct_request(op, {}, request_id="req-c227-ok"))
    assert res["state"] == "succeeded"
    assert "cubrim" in res["result"]["aggregate_overall"]
    assert len(upstream_state["requests"]) == before_calls + 1
    inv_id = res["invocation_id"]

    # (b) Actor with project/read grant but missing cubrim.benchmark.read OR legacy grant lacking
    #     "capabilities" field (and actor without attached scopes) fails closed with AUTHZ_DENIED,
    #     0 provider attempts, and no status disclosure
    for idx, denied_actor in enumerate((missing_cap, no_caps_field)):
        calls_before = len(upstream_state["requests"])
        with pytest.raises(CustodiumError) as ei:
            gw.execute(denied_actor, _direct_request(op, {}, request_id=f"req-c227-deny-{idx}"))
        assert ei.value.code == AUTHZ_DENIED
        assert ei.value.details.get("required_capabilities") == ["cubrim.benchmark.read"]
        assert len(upstream_state["requests"]) == calls_before
        with pytest.raises(CustodiumError) as ei_stat:
            gw.execute(denied_actor, {"mode": "status", "invocation_id": inv_id})
        assert ei_stat.value.code == NOT_FOUND
        assert len(upstream_state["requests"]) == calls_before

    # (c) Revoking cubrim.benchmark.read from previously granted actor (both empty list and removing
    #     "capabilities" field altogether) denies new execute (0 provider calls) AND denies status/release
    #     of the prior invocation with AUTHZ_DENIED (no status disclosure)
    for revoked_caps in ([], None):
        if revoked_caps is None:
            actors_cfg["arcana/granted"].pop("capabilities", None)
        else:
            actors_cfg["arcana/granted"]["capabilities"] = revoked_caps
        calls_before = len(upstream_state["requests"])
        with pytest.raises(CustodiumError) as ei_rev:
            gw.execute(granted, _direct_request(op, {}, request_id=f"req-c227-revoked-{revoked_caps}"))
        assert ei_rev.value.code == AUTHZ_DENIED
        assert ei_rev.value.details.get("required_capabilities") == ["cubrim.benchmark.read"]
        assert len(upstream_state["requests"]) == calls_before

        with pytest.raises(CustodiumError) as ei_rel:
            gw.execute(granted, {"mode": "status", "invocation_id": inv_id})
        assert ei_rel.value.code == AUTHZ_DENIED
        assert len(upstream_state["requests"]) == calls_before

    # Part 2: AuthArcanaAuthPort + AuthBackedPolicy scopes/attributes capability enforcement & live revocation
    auth = AuthArcanaAuthPort()
    auth.register_binding("tok-cubrim-ok", actor_id="svc-ok", namespace="arcana", scopes=["cubrim.benchmark.read"])
    auth.register_binding("tok-cubrim-missing", actor_id="svc-missing", namespace="arcana", scopes=["other.read"])
    base_policy = FilePolicy(
        {
            "arcana/svc-ok": {"projects": {"cubrim": ["read"]}, "programs": []},
            "arcana/svc-missing": {"projects": {"cubrim": ["read"]}, "programs": []},
        }
    )
    gw_auth = Gateway(
        cat,
        auth.wrap_policy(base_policy),
        MemorySecrets({}),
        {HTTP_PROJECTED_ADAPTER_KIND: HttpProjectedReadAdapter()},
    )
    ok_actor = auth.authenticate("tok-cubrim-ok")
    missing_actor = auth.authenticate("tok-cubrim-missing")
    assert ok_actor is not None and missing_actor is not None

    calls_before = len(upstream_state["requests"])
    res_auth = gw_auth.execute(ok_actor, _direct_request(op, {}, request_id="req-c227-auth-ok"))
    assert res_auth["state"] == "succeeded"
    assert len(upstream_state["requests"]) == calls_before + 1

    calls_before = len(upstream_state["requests"])
    with pytest.raises(CustodiumError) as ei_auth_miss:
        gw_auth.execute(missing_actor, _direct_request(op, {}, request_id="req-c227-auth-miss"))
    assert ei_auth_miss.value.code == AUTHZ_DENIED
    assert len(upstream_state["requests"]) == calls_before

    # Revoke cubrim.benchmark.read via binding update:
    # - stale epoch-1 ok_actor fails closed with NOT_FOUND (zero disclosure) and 0 provider calls
    # - re-authenticated downgraded actor (still has cubrim/read, missing cubrim.benchmark.read) fails closed with AUTHZ_DENIED and 0 provider calls
    auth.update_binding("arcana/svc-ok", bearer="tok-cubrim-ok-v2", scopes=["other.read"])
    reauth_actor = auth.authenticate("tok-cubrim-ok-v2")
    assert reauth_actor is not None
    calls_before = len(upstream_state["requests"])
    with pytest.raises(CustodiumError) as ei_auth_stale:
        gw_auth.execute(ok_actor, _direct_request(op, {}, request_id="req-c227-auth-stale"))
    assert ei_auth_stale.value.code == NOT_FOUND
    with pytest.raises(CustodiumError) as ei_auth_rev:
        gw_auth.execute(reauth_actor, _direct_request(op, {}, request_id="req-c227-auth-rev"))
    assert ei_auth_rev.value.code == AUTHZ_DENIED
    assert len(upstream_state["requests"]) == calls_before


    # Part 3: Operations without required_capabilities continue to work under default FilePolicy with legacy grants
    legacy_card = _card_for_base("cubrim.json", upstream_url)
    legacy_card["project_id"] = "cubrim-legacy"
    legacy_card["operations"][0]["operation_id"] = "cubrim.benchmark.legacy_read"
    legacy_card["operations"][0]["exec"].pop("required_capabilities", None)
    cat.register_project(legacy_card)
    legacy_op = cat.operation("cubrim-legacy", "cubrim.benchmark.legacy_read")
    assert legacy_op is not None
    assert not legacy_op["exec"].get("required_capabilities")

    legacy_policy = FilePolicy(
        {
            "arcana/legacy-reader": {
                "projects": {"cubrim-legacy": ["read"]},
                "programs": [],
            }
        }
    )
    gw_legacy = Gateway(
        cat,
        legacy_policy,
        MemorySecrets({}),
        {HTTP_PROJECTED_ADAPTER_KIND: HttpProjectedReadAdapter()},
    )
    legacy_actor = Actor("legacy-reader", "arcana")
    calls_before = len(upstream_state["requests"])
    res_legacy = gw_legacy.execute(legacy_actor, _direct_request(legacy_op, {}, request_id="req-c227-legacy-ok"))
    assert res_legacy["state"] == "succeeded"
    assert "cubrim" in res_legacy["result"]["aggregate_overall"]
    assert len(upstream_state["requests"]) == calls_before + 1


def test_talomnia_c164_c455_error_schema_emitted_instance_boundary(tmp_path, xproj_upstream):
    """Talomnia C164/C455: Gateway emits the core CustodiumError.to_dict() envelope preserving uppercase
    code, details.upstream_code, and invocation/effect metadata, while the producer-domain projection
    {code: details.upstream_code, message} conforms to talomnia.json's closed exec.error_schema."""
    upstream_url, upstream_state = xproj_upstream
    card_template = _load_card("talomnia.json")
    error_schema = card_template["operations"][0]["exec"]["error_schema"]
    actor = Actor("alice", "arcana")
    policy = FilePolicy(
        {
            "arcana/alice": {
                "projects": {"talomnia": ["read"]},
                "programs": [],
                "capabilities": ["talomnia.roadmap.read"],
            }
        }
    )

    fault_cases = [
        ("/fault/status-503", None, "upstream_unavailable"),
        ("/fault/redirect", None, "upstream_redirect"),
        ("/fault/wrong-ct", None, "upstream_malformed"),
        ("/ru/roadmap/", b"<!DOCTYPE html><html><body>no stages</body></html>", "upstream_malformed"),
        ("/ru/roadmap/", b"<!DOCTYPE html><html><body>" + (b"x" * 1_048_577) + b"</body></html>", "upstream_oversize"),
    ]
    for idx, (fault_path, custom_html, expected_upstream_code) in enumerate(fault_cases):
        if custom_html is not None:
            upstream_state["talomnia_html"] = custom_html
        cat = Catalog(tmp_path / f"talomnia_err_{idx}.db")
        cat.register_project(_card_for_base("talomnia.json", upstream_url, path=fault_path))
        op = cat.operation("talomnia", "talomnia.roadmap.stage.get")
        assert op is not None
        gw = Gateway(
            cat,
            policy,
            MemorySecrets({}),
            {HTTP_TEXT_ADAPTER_KIND: HttpTextReadAdapter()},
        )

        with pytest.raises(CustodiumError) as ei:
            gw.execute(actor, _direct_request(op, {"stage_id": "P1"}, request_id=f"req-tal-err-{idx}"))

        emitted = ei.value.to_dict()
        # 1. Core transport envelope preserves uppercase code, upstream_code, and invocation/effect metadata
        assert emitted["code"] == UPSTREAM_ERROR
        assert emitted["code"].isupper()
        assert isinstance(emitted["message"], str) and emitted["message"]
        assert emitted["details"]["upstream_code"] == expected_upstream_code
        assert isinstance(emitted["details"]["invocation_id"], str) and emitted["details"]["invocation_id"]
        assert "effects" in emitted["details"]
        assert emitted["details"]["effects"]["applied"] == []
        assert emitted["details"]["effects"]["possible"] == []

        # Core envelope is NOT silently replaced by the closed producer schema
        with pytest.raises(jsonschema.ValidationError):
            jsonschema.validate(emitted, error_schema)

        # 2. Producer-domain error projection validates directly against talomnia.json's exec.error_schema
        projected_error = {
            "code": emitted["details"]["upstream_code"],
            "message": emitted["message"],
        }
        jsonschema.validate(projected_error, error_schema)
