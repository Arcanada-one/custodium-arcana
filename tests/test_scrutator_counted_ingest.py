"""book-package ingest with the sender's chunker, chunk count and supplier statement (ingest_book_package r5)."""

from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

import httpx
import pytest

from custodium.adapters import (
    PRIVATE_MESH_ALLOWLIST_ENV,
    HttpReadAdapter,
    HttpWriteAdapter,
)
from custodium.catalog import Catalog
from custodium.errors import CustodiumError
from custodium.gateway import Gateway
from custodium.ports import Actor, FilePolicy, MemorySecrets
from custodium.seed_admission import apply as seed_apply

REPO_ROOT = Path(__file__).resolve().parents[1]
PROGRAMS = REPO_ROOT.parent / "custodium-programs"
R4 = "programs/scrutator/scrutator.ingest_book_package/revisions/4/manifest.json"
R5 = "programs/scrutator/scrutator.ingest_book_package/revisions/5"
VENDORED = REPO_ROOT / "deploy/programs/scrutator.ingest_book_package/5"
NS = "arcanada-books-kb"
OLD, NEW = "scrutator.book_package.ingest", "scrutator.book_package.ingest_counted"
FIELDS = {"chunker": "book-count1:abc", "expected_chunks": 0, "supplier": "Example Supplier"}
DIGEST = "sha256:" + "a" * 64
REQUEST = {
    "namespace": NS,
    "package_id": "pkg-1",
    "manifest": {"schema_version": "book-package/2", "book_id": "b", "title": "t", "content_sha256": DIGEST},
    "objects": [{"object_id": "o1", "object_type": "claim", "content": "text", "metadata": {}}],
}


@pytest.fixture
def stack(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    sys.path.insert(0, str(REPO_ROOT / "deploy"))
    import generate_scrutator_overlay as gen
    from test_scrutator_mcp_onboarding import _ensure_programs_repo_for_test

    # r5 comes from the copy in this repository; without a custodium-programs checkout r2-r4 are stand-ins.
    programs = _ensure_programs_repo_for_test(tmp_path)
    gen.generate_scrutator_overlay(tmp_path / "overlay", programs_repo=programs)
    monkeypatch.setenv(PRIVATE_MESH_ALLOWLIST_ENV, "host.docker.internal:8310")
    cat = Catalog(tmp_path / "catalog.db")
    assert seed_apply(cat, tmp_path / "overlay" / "seed")["status"] == "applied"
    seen: list[tuple[str, dict, str | None]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/v1/book-package/ingest":
            body = json.loads(request.content)
            seen.append((request.url.path, body, request.headers.get("x-idempotency-key")))
            return httpx.Response(200, json={
                "package_id": "pkg-1", "namespace": NS, "doc_ids": ["d"], "content_hashes": {},
                "chunks_indexed": 1, "objects_indexed": 1, "edges_indexed": 0, "unresolved_relations": 0,
                "ingest_ms": 1.0,
            })
        return httpx.Response(200, json=[{"chunk_id": "c", "chunk_index": 0, "source_path": "books/a",
                                          "source_type": "md", "content_preview": "", "metadata": {}}])

    client = httpx.Client(transport=httpx.MockTransport(handler))
    secrets = MemorySecrets({"scrutator.feeder": "tok-feed", "scrutator.reader": "tok-read"})
    gw = Gateway(cat, FilePolicy.load(tmp_path / "overlay" / "policy" / "prod-policy.json"), secrets,
                 {"http_write": HttpWriteAdapter(client=client), "http": HttpReadAdapter(client=client)})
    return gw, cat, seen


FEEDER = Actor(actor_id="kb-feeder", namespace="arcanada")


def _direct(gw, cat, operation_id: str, payload: dict):
    op = cat.operation("scrutator", operation_id)
    assert op is not None, f"no operation {operation_id}"
    return gw.execute(FEEDER, {"capability_request": {
        "schema_version": "1", "request_id": "r", "operation_id": operation_id, "operation_version": op["version"],
        "contract_digest": op["contract_digest"], "trace_id": "t", "mandate_ref": None,
        "context": {"project_id": "scrutator", "environment": "test", "purpose": "test"}, "input": payload,
    }})


def _program(gw, revision: str, **extra):
    arguments = {**copy.deepcopy(REQUEST), "manifest_sha256": DIGEST, **extra}
    return gw.execute(FEEDER, {"program_id": "scrutator.ingest_book_package", "revision": revision,
                               "arguments": arguments})


def test_r5_fields_reach_the_service_body_with_the_call_key(stack):
    gw, _, seen = stack
    out = _program(gw, "5", **FIELDS)
    assert out["result"]["status"] == "ok", out
    _, body, call_key = seen[0]
    assert {k: body[k] for k in FIELDS} == FIELDS
    assert call_key == f"{out['invocation_id']}:0:0"


def test_the_vendored_package_is_the_library_copy():
    if not (PROGRAMS / R5 / "manifest.json").is_file():
        pytest.skip("custodium-programs with ingest_book_package r5 is not checked out beside this repository")
    names = sorted(p.name for p in VENDORED.iterdir())
    assert names == sorted(p.name for p in (PROGRAMS / R5).iterdir())
    for name in names:
        assert (VENDORED / name).read_bytes() == (PROGRAMS / R5 / name).read_bytes(), name


def test_without_the_fields_r4_and_r5_send_the_same_body(stack):
    if not (PROGRAMS / R4).is_file():
        pytest.skip("r4 is a stand-in without a custodium-programs checkout")
    gw, _, seen = stack
    assert _program(gw, "4")["result"]["status"] == "ok"
    assert _program(gw, "5")["result"]["status"] == "ok"
    assert len(seen) == 2 and seen[0][1] == seen[1][1]
    assert not set(FIELDS) & set(seen[1][1])


def test_direct_call_forwards_the_fields(stack):
    gw, cat, seen = stack
    _direct(gw, cat, NEW, {**copy.deepcopy(REQUEST), **FIELDS})
    assert {k: seen[0][1][k] for k in FIELDS} == FIELDS


def _with_metadata(key: str) -> dict:
    return {"objects": [{**REQUEST["objects"][0], "metadata": {key: "forged"}}]}


REFUSED = {
    "chunker-alone": {"chunker": "book-count1:abc"},
    "count-alone": {"expected_chunks": 1},
    "negative-count": {"chunker": "c", "expected_chunks": -1},
    "supplier-newline": {"supplier": "x\n"},
    "supplier-c1": {"supplier": "x\u0085y"},
    "supplier-long": {"supplier": "x" * 129},
    # The two "-field" cases are guards: the closed schema of r4 refuses an unknown name too.
    "caller-field": {"verified_caller": "arcanada/kb-feeder"},
    "call-key-field": {"ingest_call_key": "x:0:0"},
    "caller-in-metadata": _with_metadata("verified_caller"),
    "call-key-in-metadata": _with_metadata("ingest_call_key"),
}


@pytest.mark.parametrize("name", sorted(REFUSED))
def test_refused_before_any_write_direct_and_program(stack, name: str):
    gw, cat, seen = stack
    assert cat.operation("scrutator", NEW) is not None
    with pytest.raises(CustodiumError):
        _direct(gw, cat, NEW, {**copy.deepcopy(REQUEST), **copy.deepcopy(REFUSED[name])})
    assert cat.program("scrutator.ingest_book_package", "5") is not None
    with pytest.raises(CustodiumError):
        _program(gw, "5", **copy.deepcopy(REFUSED[name]))
    assert seen == []


def test_new_operation_keeps_the_write_contract_of_the_old_one(stack):
    _, cat, _ = stack
    old, new = (cat.operation("scrutator", o) for o in (OLD, NEW))
    a, b = old["exec"], new["exec"]
    for key in ("risk_class", "idempotency", "output_schema", "required_capabilities", "direct_call", "data_class"):
        assert a[key] == b[key], key
    ca, cb = a["adapter"]["config"], copy.deepcopy(b["adapter"]["config"])
    assert cb.pop("body_fields") == ca["body_fields"] + list(FIELDS)
    assert cb == {k: v for k, v in ca.items() if k != "body_fields"}
    assert not set(FIELDS) & set(a["input_schema"]["properties"])


def _loader_shaped() -> dict:
    """The fields the book loader sends beyond the old operation's schema, with made-up values."""
    request = copy.deepcopy(REQUEST)
    generation = {"run_id": "run-1", "tool": "t"}
    request["manifest"].update(dict.fromkeys(("repository", "source_commit", "relative_path", "revision_id",
                                              "semantic_content_digest", "generation_id")))
    request["objects"][0].update(page_end=2, text_language="eng", generation=generation,
                                 kc2_admission="not_measured", semantic_facets={"aboutness": {}})
    request["relations"] = [{"source_object_id": "o1", "target_object_id": "o1", "relation": "supports",
                             "relation_id": "rel-1", "generation": generation, "kc2_admission": "not_measured",
                             "properties": {"note": "x"}}]
    return request


@pytest.mark.parametrize("path", ["program", "direct"])
def test_loader_shaped_requests_reach_the_service_unchanged(stack, path: str):
    gw, cat, seen = stack
    request = {**_loader_shaped(), "chunker": "c", "expected_chunks": 1}
    if path == "direct":
        _direct(gw, cat, NEW, copy.deepcopy(request))
    else:
        gw.execute(FEEDER, {"program_id": "scrutator.ingest_book_package", "revision": "5",
                            "arguments": {**copy.deepcopy(request), "manifest_sha256": DIGEST}})
    body = seen[0][1]
    for key in ("manifest", "objects", "relations"):
        assert body[key] == request[key], key


def _open_objects(node):
    if isinstance(node, dict):
        if node.get("additionalProperties") is True:
            yield node
        for child in node.values():
            yield from _open_objects(child)
    elif isinstance(node, list):
        for child in node:
            yield from _open_objects(child)


def test_counted_operation_refuses_unknown_row_fields_and_reserved_relation_properties(stack):
    gw, cat, seen = stack
    assert not list(_open_objects(cat.operation("scrutator", NEW)["exec"]["input_schema"]))
    for coll, row in (("objects", {"another_field": 1}), ("relations", {"another_field": 1}),
                      ("relations", {"properties": {"verified_caller": "forged"}})):
        request = _loader_shaped()
        request[coll][0].update(row)
        with pytest.raises(CustodiumError):
            _direct(gw, cat, NEW, request)
    assert seen == []
