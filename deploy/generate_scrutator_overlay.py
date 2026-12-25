#!/usr/bin/env python3
"""Generate deterministic Custodium Single-MCP Scrutator overlay bundle (C1.7).

Emits a self-contained, fail-closed overlay bundle ready for `python -m custodium.seed_admission`
and dual co-ACK (`Custodium-Brain` + `DEVIL-Arcana`) before promotion to `deploy/ADMITTED-OVERLAY.json`:

- `seed/interfaces/scrutator.*.json` (5 interfaces required by the 2 QuickJS programs)
- `seed/projects/scrutator.json` (`custodium.project/1`, all 13 direct-call operations from §1.2)
- `seed/programs/scrutator.ingest_book_package.{json,js}` (loaded from `custodium-programs`)
- `seed/programs/scrutator.hybrid_graph_retrieve.{json,js}` (loaded from `custodium-programs`)
- `seed/SEED-MANIFEST.json` (`custodium.seed/1` with exact SHA-256 digests)
- `secrets-map.json` (`scrutator.reader`, `scrutator.feeder`, `scrutator.ltm_writer`, `scrutator.rollback`)
- `policy/prod-policy.json` (default-deny grants: readers `["read"]`; `arcanada/kb-feeder` and `arcanada/kb-bench-local` writers `["read", "write_reversible"]` + capability)
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
from pathlib import Path
from typing import Any

DEFAULT_SCRUTATOR_BASE_URL = "http://host.docker.internal:8310"
DEFAULT_BOOKS_NAMESPACE = "arcanada-books-kb"
DEFAULT_ADMITTED_BY = (
    "PENDING dual co-ACK: Custodium-Brain + DEVIL-Arcana "
    "(Track 1 C1.7, Muneral 8959e0d4-6efe-4a6d-b87f-ff04d0a0b201)"
)
BOOKS_INGEST_CAPABILITY = "scrutator.books_kb.ingest"

SCHEMA_2020_12 = "https://json-schema.org/draft/2020-12/schema"
NAMESPACE_PATTERN = r"^[a-z0-9][a-z0-9._-]{0,127}$"
SHA256_PATTERN = r"^(sha256:)?[0-9a-f]{64}$"

SCRUTATOR_SECRETS_MAP: dict[str, str] = {
    "scrutator.feeder": "SCRUTATOR_FEEDER_TOKEN",
    "scrutator.ltm_writer": "SCRUTATOR_LTM_WRITER_TOKEN",
    "scrutator.reader": "SCRUTATOR_READER_TOKEN",
    "scrutator.rollback": "SCRUTATOR_ROLLBACK_TOKEN",
}

DEFAULT_READER_PRINCIPALS: tuple[str, ...] = (
    "arcanada/Arcana-Brain",
    "arcanada/Arcana-SWE",
    "arcanada/Custodium-Brain",
    "knowledge-collective/DEVIL-Arcana",
    "knowledge-collective/KC-Brain",
    "knowledge-collective/Research-Arcana",
    "knowledge-collective/pax-arcana",
)

DEFAULT_FEEDER_PRINCIPALS: tuple[str, ...] = (
    "arcanada/kb-bench-local",
    "arcanada/kb-feeder",
)

PROGRAM_SPECS: tuple[tuple[str, str, str], ...] = (
    ("scrutator.ingest_book_package", "programs/scrutator/scrutator.ingest_book_package/revisions/2", "scrutator.ingest_book_package"),
    ("scrutator.ingest_book_package", "programs/scrutator/scrutator.ingest_book_package/revisions/3", "scrutator.ingest_book_package.r3"),
    ("scrutator.ingest_book_package", "programs/scrutator/scrutator.ingest_book_package/revisions/4", "scrutator.ingest_book_package.r4"),
    ("scrutator.ingest_book_package", "programs/scrutator/scrutator.ingest_book_package/revisions/5", "scrutator.ingest_book_package.r5"),
    ("scrutator.hybrid_graph_retrieve", "programs/scrutator/scrutator.hybrid_graph_retrieve/revisions/2", "scrutator.hybrid_graph_retrieve"),
    ("scrutator.hybrid_graph_retrieve", "programs/scrutator/scrutator.hybrid_graph_retrieve/revisions/3", "scrutator.hybrid_graph_retrieve.r3"),
)
# Revisions whose package is a byte copy of custodium-programs in this repository (as mail.tick.open), keyed by seed
# file stem. They are read from here and checked against the package's source closure.
VENDORED_PACKAGES = {
    "scrutator.ingest_book_package.r5": Path(__file__).resolve().parent / "programs/scrutator.ingest_book_package/5",
}
PROGRAM_DIRS: tuple[tuple[str, str], ...] = tuple((p, d) for p, d, _ in PROGRAM_SPECS)


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _canonical_json_bytes(obj: Any) -> bytes:
    return (json.dumps(obj, indent=2, sort_keys=False) + "\n").encode("utf-8")


def _reader_auth() -> dict[str, Any]:
    return {"header": "Authorization", "scheme": "Bearer", "secret_ref": "scrutator.reader"}


def _feeder_auth() -> dict[str, Any]:
    return {"header": "X-KB-Feeder-Token", "secret_ref": "scrutator.feeder"}


def _ltm_writer_auth() -> dict[str, Any]:
    return {"header": "X-LTM-Writer-Token", "secret_ref": "scrutator.ltm_writer"}


def _rollback_auth() -> dict[str, Any]:
    return {"header": "X-Rollback-Token", "secret_ref": "scrutator.rollback"}


def _strict_obj(
    properties: dict[str, Any],
    *,
    required: list[str] | None = None,
    title: str | None = None,
) -> dict[str, Any]:
    schema: dict[str, Any] = {
        "$schema": SCHEMA_2020_12,
        "type": "object",
        "additionalProperties": False,
        "properties": properties,
    }
    if title:
        schema["title"] = title
    if required:
        schema["required"] = required
    return schema


def _ns_prop(const_namespace: str | None = None) -> dict[str, Any]:
    if const_namespace is not None:
        return {"const": const_namespace}
    return {"type": "string", "pattern": NAMESPACE_PATTERN}


def _citation_schema() -> dict[str, Any]:
    return {
        "type": "object",
        "additionalProperties": True,
        "properties": {
            "chunk_id": {"type": "string"},
            "doc_id": {"type": "string"},
            "source_path": {"type": "string"},
            "page_start": {"type": ["integer", "null"], "minimum": 1},
            "page_end": {"type": ["integer", "null"], "minimum": 1},
            "package_id": {"type": ["string", "null"]},
            "object_id": {"type": ["string", "null"]},
            "graph_hop": {"type": ["integer", "null"], "minimum": 0, "maximum": 2},
        },
    }


def _telemetry_schema() -> dict[str, Any]:
    return {
        "type": ["object", "null"],
        "additionalProperties": False,
        "properties": {
            "embed_ms": {"type": "number", "minimum": 0},
            "dense_ms": {"type": "number", "minimum": 0},
            "sparse_ms": {"type": "number", "minimum": 0},
            "fts_ms": {"type": "number", "minimum": 0},
            "graph_ms": {"type": "number", "minimum": 0},
            "rerank_ms": {"type": "number", "minimum": 0},
            "total_ms": {"type": "number", "minimum": 0},
            "chunks_scanned": {"type": "integer", "minimum": 0},
            "returned_tokens": {"type": "integer", "minimum": 0},
            "rrf_mode": {"type": "string", "enum": ["2way", "3way", "4way"]},
            "rerank_used": {"type": "boolean"},
        },
    }


def _op(
    op_id: str,
    title: str,
    purpose: str,
    description: str,
    use_cases: list[str],
    risk_class: str,
    idempotency: str,
    adapter_kind: str,
    adapter_cfg: dict[str, Any],
    input_schema: dict[str, Any],
    output_schema: dict[str, Any],
    *,
    implements: str | None = None,
    required_capabilities: list[str] | None = None,
    version: str = "1",
) -> dict[str, Any]:
    exec_block: dict[str, Any] = {
        "input_schema": input_schema,
        "output_schema": output_schema,
        "risk_class": risk_class,
        "idempotency": idempotency,
        "data_class": "internal",
        "direct_call": True,
        "adapter": {"kind": adapter_kind, "config": adapter_cfg},
    }
    if implements:
        exec_block["implements"] = implements
    if required_capabilities:
        exec_block["required_capabilities"] = list(required_capabilities)
    return {
        "operation_id": op_id,
        "version": version,
        "doc": {
            "title": title,
            "purpose": purpose,
            "description": description,
            "tags": ["scrutator", "search", "books-kb", "knowledge"],
            "use_cases": use_cases,
            "owner_route": "arcanada/Custodium-Brain",
        },
        "exec": exec_block,
    }


def build_scrutator_operations(
    base_url: str = DEFAULT_SCRUTATOR_BASE_URL,
    *,
    books_namespace: str = DEFAULT_BOOKS_NAMESPACE,
) -> list[dict[str, Any]]:
    """Build all 13 direct-call Scrutator operations matching §1.2 and frozen Track 2 contracts."""
    base = base_url.rstrip("/")
    read_auth = _reader_auth()
    feeder_auth = _feeder_auth()
    ltm_auth = _ltm_writer_auth()
    rollback_auth = _rollback_auth()

    search_input = _strict_obj(
        {
            "query": {"type": "string", "minLength": 1, "maxLength": 4096},
            "namespace": _ns_prop(),
            "limit": {"type": "integer", "minimum": 1, "maximum": 100},
            "use_sparse": {"type": "boolean"},
            "project": {"type": "string", "minLength": 1, "maxLength": 128},
            "source_type": {"type": "string", "minLength": 1, "maxLength": 64},
            "package_id": {"type": "string", "minLength": 1, "maxLength": 128},
            "book_id": {"type": "string", "minLength": 1, "maxLength": 128},
            "object_types": {
                "type": "array",
                "minItems": 1,
                "maxItems": 32,
                "items": {"type": "string", "minLength": 1, "maxLength": 64},
            },
            "page_min": {"type": "integer", "minimum": 1},
            "page_max": {"type": "integer", "minimum": 1},
            "graph_hops": {"type": "integer", "minimum": 0, "maximum": 2},
            "graph_edge_types": {
                "type": "array",
                "minItems": 1,
                "maxItems": 32,
                "items": {"type": "string", "minLength": 1, "maxLength": 64},
            },
            "graph_weight": {"type": "number", "minimum": 0, "maximum": 10},
            "include_telemetry": {"type": "boolean"},
            "include_damaged": {"type": "boolean"},
            "exclude_restricted_verbatim": {"type": "boolean"},
        },
        required=["query", "namespace"],
        title="scrutator.search input",
    )
    search_output = {
        "$schema": SCHEMA_2020_12,
        "type": "object",
        "additionalProperties": True,
        "properties": {
            "results": {"type": "array", "items": {"type": "object"}},
            "hits": {"type": "array", "items": {"type": "object"}},
            "citations": {"type": "array", "items": _citation_schema()},
            "telemetry": _telemetry_schema(),
        },
    }

    fetch_input = _strict_obj(
        {
            "by": {"type": "string", "enum": ["document_id", "source_id", "chunk_id"]},
            "id": {"type": "string", "minLength": 1, "maxLength": 128},
            "range": {
                "oneOf": [
                    {"const": "full"},
                    {
                        "type": "object",
                        "additionalProperties": False,
                        "required": ["parent_of_chunk"],
                        "properties": {
                            "parent_of_chunk": {"type": "string", "minLength": 1, "maxLength": 128},
                        },
                    },
                    {
                        "type": "object",
                        "additionalProperties": False,
                        "required": ["offset_start", "offset_end"],
                        "properties": {
                            "offset_start": {"type": "integer", "minimum": 0},
                            "offset_end": {"type": "integer", "minimum": 0},
                        },
                    },
                ]
            },
            "include": {
                "type": "array",
                "minItems": 1,
                "maxItems": 2,
                "uniqueItems": True,
                "items": {"type": "string", "enum": ["content", "provenance"]},
            },
        },
        required=["by", "id"],
        title="scrutator.fetch input",
    )
    fetch_output = {
        "$schema": SCHEMA_2020_12,
        "type": "object",
        "additionalProperties": True,
        "required": ["source_id", "path", "content", "content_hash", "namespace"],
        "properties": {
            "source_id": {"type": "string"},
            "path": {"type": "string"},
            "content": {"type": "string"},
            "content_len_tokens": {"type": "integer", "minimum": 0},
            "content_hash": {"type": "string"},
            "index_snapshot_id": {"type": "string"},
            "indexed_at": {"type": "string"},
            "embedding_model_id": {"type": "string"},
            "namespace": {"type": "string"},
            "trust_class": {"type": "string", "enum": ["skill", "evidence"]},
            "chunk_manifest": {
                "type": "array",
                "items": {
                    "type": "object",
                    "additionalProperties": False,
                    "required": ["chunk_id", "offset_start", "offset_end"],
                    "properties": {
                        "chunk_id": {"type": "string"},
                        "offset_start": {"type": "integer", "minimum": 0},
                        "offset_end": {"type": "integer", "minimum": 0},
                    },
                },
            },
            "stale": {"type": "boolean"},
            "trust_tier": {"type": "string", "enum": ["raw", "curated"]},
            "content_exact": {"type": "boolean"},
        },
    }

    traverse_input = _strict_obj(
        {
            "namespace": _ns_prop(),
            "seed_chunk_ids": {
                "type": "array",
                "minItems": 1,
                "maxItems": 64,
                "items": {"type": "string", "minLength": 1, "maxLength": 128},
            },
            "seed_entity_names": {
                "type": "array",
                "minItems": 1,
                "maxItems": 64,
                "items": {"type": "string", "minLength": 1, "maxLength": 256},
            },
            "seed_object_ids": {
                "type": "array",
                "minItems": 1,
                "maxItems": 64,
                "items": {"type": "string", "minLength": 1, "maxLength": 128},
            },
            "max_hops": {"type": "integer", "enum": [1, 2]},
            "edge_types": {
                "type": "array",
                "minItems": 1,
                "maxItems": 32,
                "items": {"type": "string", "minLength": 1, "maxLength": 64},
            },
            "limit": {"type": "integer", "minimum": 1, "maximum": 200},
        },
        required=["namespace"],
        title="scrutator.graph.traverse input",
    )
    traverse_output = {
        "$schema": SCHEMA_2020_12,
        "type": "object",
        "additionalProperties": False,
        "required": ["namespace", "neighbor_chunks", "entities", "edges"],
        "properties": {
            "namespace": {"type": "string"},
            "neighbor_chunks": {"type": "array", "items": {"type": "object"}},
            "entities": {"type": "array", "items": {"type": "object"}},
            "edges": {"type": "array", "items": {"type": "object"}},
            "telemetry": _telemetry_schema(),
        },
    }

    chunks_list_input = _strict_obj(
        {
            "namespace": _ns_prop(),
            "doc_id": {"type": "string", "minLength": 1, "maxLength": 128},
            "source_path": {"type": "string", "minLength": 1, "maxLength": 512},
            "package_id": {"type": "string", "minLength": 1, "maxLength": 128},
            "include_content": {"type": "boolean"},
            "include_metadata": {"type": "boolean"},
            "limit": {"type": "integer", "minimum": 1, "maximum": 2000},
            "offset": {"type": "integer", "minimum": 0},
        },
        required=["namespace"],
        title="scrutator.chunks.list input",
    )
    chunks_list_output = {
        "$schema": SCHEMA_2020_12,
        "oneOf": [
            {
                "type": "array",
                "items": {
                    "type": "object",
                    "additionalProperties": True,
                    "properties": {
                        "chunk_id": {"type": "string"},
                        "chunk_index": {"type": "integer", "minimum": 0},
                        "source_path": {"type": "string"},
                        "source_type": {"type": "string"},
                        "content_preview": {"type": "string"},
                        "metadata": {"type": "object"},
                    },
                },
            },
            {
                "type": "object",
                "additionalProperties": True,
                "properties": {
                    "chunk_count": {"type": "integer", "minimum": 0},
                    "chunks": {"type": "array", "items": {"type": "object"}},
                },
            },
        ],
    }

    kc2_map_or_tags: dict[str, Any] = {
        "oneOf": [
            {"type": "object"},
            {
                "type": "array",
                "maxItems": 64,
                "items": {"type": "string", "minLength": 1, "maxLength": 256},
            },
        ]
    }

    book_ingest_input = _strict_obj(
        {
            "namespace": _ns_prop(books_namespace),
            "package_id": {"type": "string", "minLength": 1, "maxLength": 128},
            "manifest": {
                "type": "object",
                "additionalProperties": False,
                "required": ["schema_version", "book_id", "title", "content_sha256"],
                "properties": {
                    "schema_version": {"const": "book-package/2"},
                    "book_id": {"type": "string", "minLength": 1, "maxLength": 128},
                    "title": {"type": "string", "minLength": 1, "maxLength": 512},
                    "language": {"type": "string", "minLength": 2, "maxLength": 16},
                    "content_sha256": {"type": "string", "pattern": SHA256_PATTERN},
                    "repository": {"type": "string", "minLength": 1, "maxLength": 256},
                    "source_commit": {"type": "string", "minLength": 1, "maxLength": 128},
                    "relative_path": {"type": "string", "minLength": 1, "maxLength": 512},
                    "revision_id": {"type": "string", "minLength": 1, "maxLength": 128},
                    "byte_digest": {"type": "string", "pattern": SHA256_PATTERN},
                    "semantic_content_digest": {"type": "string", "pattern": SHA256_PATTERN},
                    "generation_id": {"type": "string", "minLength": 1, "maxLength": 128},
                    "kc2_admission": {
                        "oneOf": [
                            {"type": "string", "minLength": 1, "maxLength": 128},
                            {"type": "object"},
                        ]
                    },
                    "semantics_status": {"type": "string", "minLength": 1, "maxLength": 64},
                    "extraction_status": {"type": "string", "minLength": 1, "maxLength": 64},
                    "quality_status": {"type": "string", "minLength": 1, "maxLength": 64},
                    "damage_place_count": {"type": "integer", "minimum": 0},
                    "package_status": {"type": "string", "minLength": 1, "maxLength": 64},
                    "rights_license_class": {"type": "string", "minLength": 1, "maxLength": 64},
                    "publishable_layers": {
                        "type": "array",
                        "maxItems": 32,
                        "items": {"type": "string", "minLength": 1, "maxLength": 64},
                    },
                    "integrity_status": {"type": "string", "minLength": 1, "maxLength": 64},
                    "objects_only": {"type": "boolean"},
                },
            },
            "objects_only": {"type": "boolean"},
            "batch_index": {"type": "integer", "minimum": 0},
            "batch_total": {"type": "integer", "minimum": 1},
            "document_slices": {
                "type": "array",
                "maxItems": 32,
                "items": {
                    "type": "object",
                    "additionalProperties": False,
                    "required": ["source_path", "content"],
                    "properties": {
                        "source_path": {"type": "string", "minLength": 1, "maxLength": 512},
                        "content": {"type": "string", "minLength": 1, "maxLength": 262144},
                    },
                },
            },
            "objects": {
                "type": "array",
                "maxItems": 256,
                "items": {
                    "type": "object",
                    "additionalProperties": False,
                    "required": ["object_id", "object_type", "content"],
                    "properties": {
                        "object_id": {"type": "string", "minLength": 1, "maxLength": 128},
                        "object_type": {"type": "string", "minLength": 1, "maxLength": 64},
                        "page": {"type": "integer", "minimum": 1},
                        "content": {"type": "string", "minLength": 1, "maxLength": 65536},
                        "metadata": {"type": "object"},
                        "origin": {"type": "string", "minLength": 1, "maxLength": 128},
                        "presented_as_author": {"type": "boolean"},
                        "status": {"type": "string", "minLength": 1, "maxLength": 64},
                        "qualifiers": kc2_map_or_tags,
                        "conditions": kc2_map_or_tags,
                        "facets": kc2_map_or_tags,
                    },
                },
            },
            "relations": {
                "type": "array",
                "maxItems": 512,
                "items": {
                    "type": "object",
                    "additionalProperties": False,
                    "required": ["source_object_id", "target_object_id", "relation"],
                    "properties": {
                        "source_object_id": {"type": "string", "minLength": 1, "maxLength": 128},
                        "target_object_id": {"type": "string", "minLength": 1, "maxLength": 128},
                        "relation": {"type": "string", "minLength": 1, "maxLength": 64},
                        "weight": {"type": "number", "minimum": 0, "maximum": 100},
                        "page": {"type": "integer", "minimum": 1},
                        "evidence": {"type": "string", "maxLength": 4096},
                        "origin": {"type": "string", "minLength": 1, "maxLength": 128},
                        "presented_as_author": {"type": "boolean"},
                        "status": {"type": "string", "minLength": 1, "maxLength": 64},
                        "qualifiers": kc2_map_or_tags,
                        "conditions": kc2_map_or_tags,
                        "facets": kc2_map_or_tags,
                    },
                },
            },
            "project": {"type": "string", "minLength": 1, "maxLength": 128},
        },
        required=["namespace", "package_id", "manifest"],
        title="scrutator.book_package.ingest input",
    )
    book_ingest_output = _strict_obj(
        {
            "package_id": {"type": "string"},
            "namespace": {"type": "string"},
            "doc_ids": {"type": "array", "items": {"type": "string"}},
            "content_hashes": {"type": "object", "additionalProperties": {"type": "string"}},
            "chunks_indexed": {"type": "integer", "minimum": 0},
            "objects_indexed": {"type": "integer", "minimum": 0},
            "edges_indexed": {"type": "integer", "minimum": 0},
            "unresolved_relations": {"type": "integer", "minimum": 0},
            "ingest_ms": {"type": "number", "minimum": 0},
        },
        required=[
            "package_id",
            "namespace",
            "doc_ids",
            "content_hashes",
            "chunks_indexed",
            "objects_indexed",
            "edges_indexed",
            "unresolved_relations",
            "ingest_ms",
        ],
        title="scrutator.book_package.ingest output",
    )

    ops: list[dict[str, Any]] = [
        # 1. scrutator.search (POST-read)
        _op(
            "scrutator.search",
            "Hybrid vector+sparse+FTS+graph search",
            "Search Scrutator chunks with dense, sparse, FTS, and optional 1-2 hop graph RRF fusion and telemetry",
            "Calls POST /v1/search with strict allowlisted body fields and returns hits, citations, and latency telemetry.",
            ["search knowledge base", "hybrid books-kb search", "4-way RRF graph search"],
            "read",
            "read_only",
            "http",
            {
                "base_url": base,
                "method": "POST",
                "path": "/v1/search",
                "body_fields": [
                    "query",
                    "namespace",
                    "limit",
                    "use_sparse",
                    "project",
                    "source_type",
                    "package_id",
                    "book_id",
                    "object_types",
                    "page_min",
                    "page_max",
                    "graph_hops",
                    "graph_edge_types",
                    "graph_weight",
                    "include_telemetry",
                    "include_damaged",
                    "exclude_restricted_verbatim",
                ],
                "timeout_s": 30,
                "max_response_bytes": 2 * 1024 * 1024,
                "auth": read_auth,
            },
            search_input,
            search_output,
            implements="scrutator.search/2",
            version="2",
        ),
        # 2. scrutator.fetch (POST-read)
        _op(
            "scrutator.fetch",
            "Exact or slice document fetch",
            "Fetch exact chunk or document slice content and citation metadata from Scrutator",
            "Calls POST /v1/fetch with allowlisted identifiers (max_response_bytes 2 MiB).",
            ["fetch chunk content", "read exact book slice"],
            "read",
            "read_only",
            "http",
            {
                "base_url": base,
                "method": "POST",
                "path": "/v1/fetch",
                "body_fields": ["by", "id", "range", "include"],
                "timeout_s": 30,
                "max_response_bytes": 2 * 1024 * 1024,
                "auth": read_auth,
            },
            fetch_input,
            fetch_output,
            implements="scrutator.fetch/1",
        ),
        # 3. scrutator.graph.traverse (POST-read)
        _op(
            "scrutator.graph.traverse",
            "Bounded 1-2 hop graph traversal",
            "Traverse chunk and entity graph edges 1-2 hops from seed chunks, entities, or objects",
            "Calls POST /v1/graph/traverse returning neighbor_chunks, entities, edges, and optional telemetry.",
            ["traverse knowledge graph", "expand search hits by 1-2 hops"],
            "read",
            "read_only",
            "http",
            {
                "base_url": base,
                "method": "POST",
                "path": "/v1/graph/traverse",
                "body_fields": [
                    "namespace",
                    "seed_chunk_ids",
                    "seed_entity_names",
                    "seed_object_ids",
                    "max_hops",
                    "edge_types",
                    "limit",
                ],
                "timeout_s": 30,
                "max_response_bytes": 2 * 1024 * 1024,
                "auth": read_auth,
            },
            traverse_input,
            traverse_output,
            implements="scrutator.graph.traverse/1",
        ),
        # 4. scrutator.edges.list (GET)
        _op(
            "scrutator.edges.list",
            "List 1-hop chunk edges",
            "Look up 1-hop outgoing and incoming edges for a specific chunk ID",
            "Calls GET /v1/edges/{chunk_id}.",
            ["inspect chunk edges"],
            "read",
            "read_only",
            "http",
            {
                "base_url": base,
                "method": "GET",
                "path": "/v1/edges/{chunk_id}",
                "query": {"namespace": "namespace"},
                "timeout_s": 30,
                "max_response_bytes": 512 * 1024,
                "auth": read_auth,
            },
            _strict_obj(
                {
                    "chunk_id": {"type": "string", "minLength": 1, "maxLength": 128},
                    "namespace": _ns_prop(),
                },
                required=["chunk_id"],
                title="scrutator.edges.list input",
            ),
            {"$schema": SCHEMA_2020_12, "type": "object", "additionalProperties": True},
        ),
        # 5. scrutator.chunks.list (GET)
        _op(
            "scrutator.chunks.list",
            "List persisted chunks for readback",
            "List chunks by namespace, doc_id, source_path, or package_id for verification and reconciliation",
            "Calls GET /v1/chunks.",
            ["verify ingested chunks", "list document chunks"],
            "read",
            "read_only",
            "http",
            {
                "base_url": base,
                "method": "GET",
                "path": "/v1/chunks",
                "query": {
                    "namespace": "namespace",
                    "doc_id": "doc_id",
                    "source_path": "source_path",
                    "package_id": "package_id",
                    "include_content": "include_content",
                    "include_metadata": "include_metadata",
                    "limit": "limit",
                    "offset": "offset",
                },
                "timeout_s": 30,
                "max_response_bytes": 1024 * 1024,
                "auth": read_auth,
            },
            chunks_list_input,
            chunks_list_output,
            implements="scrutator.chunks.list/3",
            version="3",
        ),
        # 6. scrutator.navigate.outline (GET)
        _op(
            "scrutator.navigate.outline",
            "Read book table-of-contents outline",
            "Retrieve the hierarchical outline tree for an indexed document or book",
            "Calls GET /v1/navigate/outline.",
            ["navigate book outline", "inspect document TOC"],
            "read",
            "read_only",
            "http",
            {
                "base_url": base,
                "method": "GET",
                "path": "/v1/navigate/outline",
                "query": {"namespace": "namespace", "source_path": "source_path", "doc_id": "doc_id"},
                "timeout_s": 30,
                "max_response_bytes": 1024 * 1024,
                "auth": read_auth,
            },
            _strict_obj(
                {
                    "namespace": _ns_prop(),
                    "source_path": {"type": "string", "minLength": 1, "maxLength": 512},
                    "doc_id": {"type": "string", "minLength": 1, "maxLength": 128},
                },
                required=["namespace"],
                title="scrutator.navigate.outline input",
            ),
            {"$schema": SCHEMA_2020_12, "type": "object", "additionalProperties": True},
        ),
        # 7. scrutator.navigate.section (GET)
        _op(
            "scrutator.navigate.section",
            "Read document section hierarchy",
            "Fetch a section and its child content from an indexed document or book",
            "Calls GET /v1/navigate/section.",
            ["read book section", "navigate section hierarchy"],
            "read",
            "read_only",
            "http",
            {
                "base_url": base,
                "method": "GET",
                "path": "/v1/navigate/section",
                "query": {
                    "namespace": "namespace",
                    "source_path": "source_path",
                    "doc_id": "doc_id",
                    "section_id": "section_id",
                },
                "timeout_s": 30,
                "max_response_bytes": 2 * 1024 * 1024,
                "auth": read_auth,
            },
            _strict_obj(
                {
                    "namespace": _ns_prop(),
                    "source_path": {"type": "string", "minLength": 1, "maxLength": 512},
                    "doc_id": {"type": "string", "minLength": 1, "maxLength": 128},
                    "section_id": {"type": "string", "minLength": 1, "maxLength": 256},
                },
                required=["namespace", "section_id"],
                title="scrutator.navigate.section input",
            ),
            {"$schema": SCHEMA_2020_12, "type": "object", "additionalProperties": True},
        ),
        # 8. scrutator.ltm.graph (GET)
        _op(
            "scrutator.ltm.graph",
            "Read LTM entity graph",
            "Read entities and entity-relation edges stored in Scrutator LTM graph",
            "Calls GET /v1/ltm/graph.",
            ["inspect LTM entity graph"],
            "read",
            "read_only",
            "http",
            {
                "base_url": base,
                "method": "GET",
                "path": "/v1/ltm/graph",
                "query": {"namespace": "namespace", "entity": "entity", "limit": "limit"},
                "timeout_s": 30,
                "max_response_bytes": 2 * 1024 * 1024,
                "auth": read_auth,
            },
            _strict_obj(
                {
                    "namespace": _ns_prop(),
                    "entity": {"type": "string", "minLength": 1, "maxLength": 256},
                    "limit": {"type": "integer", "minimum": 1, "maximum": 500},
                },
                required=["namespace"],
                title="scrutator.ltm.graph input",
            ),
            {"$schema": SCHEMA_2020_12, "type": "object", "additionalProperties": True},
        ),
        # 9. scrutator.stats (GET)
        _op(
            "scrutator.stats",
            "Read Scrutator namespace statistics",
            "Read namespace, chunk, entity, and edge counts from Scrutator",
            "Calls GET /v1/stats.",
            ["check scrutator corpus stats"],
            "read",
            "read_only",
            "http",
            {
                "base_url": base,
                "method": "GET",
                "path": "/v1/stats",
                "query": {"namespace": "namespace"},
                "timeout_s": 15,
                "max_response_bytes": 512 * 1024,
                "auth": read_auth,
            },
            _strict_obj(
                {"namespace": _ns_prop()},
                title="scrutator.stats input",
            ),
            {"$schema": SCHEMA_2020_12, "type": "object", "additionalProperties": True},
        ),
        # 10. scrutator.book_package.ingest (POST http_write + reconcile)
        _op(
            "scrutator.book_package.ingest",
            "Ingest bounded book-package/2 batch",
            "Ingest a bounded book-package/2 batch (manifest, document slices, objects, relations) into arcanada-books-kb",
            "Calls POST /v1/book-package/ingest with X-KB-Feeder-Token and declarative GET /v1/chunks reconciliation.",
            ["ingest book-package/2 slice into arcanada-books-kb"],
            "write_reversible",
            "target_key",
            "http_write",
            {
                "base_url": base,
                "method": "POST",
                "path": "/v1/book-package/ingest",
                "body_fields": [
                    "namespace",
                    "package_id",
                    "manifest",
                    "objects_only",
                    "batch_index",
                    "batch_total",
                    "document_slices",
                    "objects",
                    "relations",
                    "project",
                ],
                "forward_idempotency_key": True,
                "timeout_s": 120,
                "max_response_bytes": 512 * 1024,
                "auth": feeder_auth,
                "reconcile": {
                    "method": "GET",
                    "path_template": "/v1/chunks",
                    "query_map": {
                        "namespace": "namespace",
                        "source_path": "document_slices.0.source_path",
                        "package_id": "package_id",
                    },
                    "items_path": "",
                    "match_fields": {"metadata.package_id": "package_id"},
                    "auth": read_auth,
                },
            },
            book_ingest_input,
            book_ingest_output,
            implements="scrutator.book_package.ingest/2",
            required_capabilities=[BOOKS_INGEST_CAPABILITY],
            version="2",
        ),
        # 11. scrutator.index.batch (POST http_write + reconcile)
        _op(
            "scrutator.index.batch",
            "Index bounded batch of documents",
            "Index up to 4 documents (<= 256 KB each) into Scrutator with declarative reconciliation",
            "Calls POST /v1/index/batch with X-KB-Feeder-Token.",
            ["batch index markdown documents"],
            "write_reversible",
            "target_key",
            "http_write",
            {
                "base_url": base,
                "method": "POST",
                "path": "/v1/index/batch",
                "body_fields": ["namespace", "documents"],
                "forward_idempotency_key": True,
                "timeout_s": 120,
                "max_response_bytes": 512 * 1024,
                "auth": feeder_auth,
                "reconcile": {
                    "method": "GET",
                    "path_template": "/v1/chunks",
                    "query_map": {"namespace": "namespace", "source_path": "documents.0.source_path"},
                    "items_path": "",
                    "match_fields": {"source_path": "documents.0.source_path"},
                    "auth": read_auth,
                },
            },
            _strict_obj(
                {
                    "namespace": _ns_prop(books_namespace),
                    "documents": {
                        "type": "array",
                        "minItems": 1,
                        "maxItems": 4,
                        "items": {
                            "type": "object",
                            "additionalProperties": False,
                            "required": ["source_path", "content"],
                            "properties": {
                                "source_path": {"type": "string", "minLength": 1, "maxLength": 512},
                                "content": {"type": "string", "minLength": 1, "maxLength": 262144},
                                "source_type": {"type": "string", "minLength": 1, "maxLength": 64},
                                "project": {"type": "string", "minLength": 1, "maxLength": 128},
                                "metadata": {"type": "object"},
                            },
                        },
                    },
                },
                required=["namespace", "documents"],
                title="scrutator.index.batch input",
            ),
            {"$schema": SCHEMA_2020_12, "type": "object", "additionalProperties": True},
            required_capabilities=[BOOKS_INGEST_CAPABILITY],
        ),
        # 12. scrutator.edges.create (POST http_write + reconcile)
        _op(
            "scrutator.edges.create",
            "Upsert chunk or object graph edges by path",
            "Upsert typed weighted graph edges between chunks or book objects in Scrutator",
            "Calls POST /v1/edges/by-path with X-LTM-Writer-Token.",
            ["create graph edges between indexed chunks"],
            "write_reversible",
            "target_key",
            "http_write",
            {
                "base_url": base,
                "method": "POST",
                "path": "/v1/edges/by-path",
                "body_fields": ["namespace", "source_path", "edges"],
                "forward_idempotency_key": True,
                "timeout_s": 60,
                "max_response_bytes": 512 * 1024,
                "auth": ltm_auth,
                "reconcile": {
                    "method": "GET",
                    "path_template": "/v1/chunks",
                    "query_map": {"namespace": "namespace", "source_path": "source_path"},
                    "items_path": "",
                    "match_fields": {"source_path": "source_path"},
                    "auth": read_auth,
                },
            },
            _strict_obj(
                {
                    "namespace": _ns_prop(books_namespace),
                    "source_path": {"type": "string", "minLength": 1, "maxLength": 512},
                    "edges": {
                        "type": "array",
                        "minItems": 1,
                        "maxItems": 512,
                        "items": {
                            "type": "object",
                            "additionalProperties": False,
                            "required": ["target_path", "edge_type"],
                            "properties": {
                                "target_path": {"type": "string", "minLength": 1, "maxLength": 512},
                                "edge_type": {"type": "string", "minLength": 1, "maxLength": 64},
                                "weight": {"type": "number", "minimum": 0, "maximum": 100},
                                "metadata": {"type": "object"},
                            },
                        },
                    },
                },
                required=["namespace", "source_path", "edges"],
                title="scrutator.edges.create input",
            ),
            {"$schema": SCHEMA_2020_12, "type": "object", "additionalProperties": True},
            required_capabilities=[BOOKS_INGEST_CAPABILITY],
        ),
        # 13. scrutator.index.delete (DELETE http_write + expect_absent reconcile)
        _op(
            "scrutator.index.delete",
            "Delete or tombstone indexed document by source_path",
            "Remove an indexed document from Scrutator by (namespace, source_path) with absent-readback reconciliation",
            "Calls DELETE /v1/index with X-Rollback-Token.",
            ["rollback indexed book slice", "tombstone document"],
            "write_reversible",
            "target_key",
            "http_write",
            {
                "base_url": base,
                "method": "DELETE",
                "path": "/v1/index",
                "query": {"namespace": "namespace", "source_path": "source_path"},
                "forward_idempotency_key": True,
                "timeout_s": 30,
                "max_response_bytes": 512 * 1024,
                "auth": rollback_auth,
                "reconcile": {
                    "method": "GET",
                    "path_template": "/v1/chunks",
                    "query_map": {"namespace": "namespace", "source_path": "source_path"},
                    "items_path": "",
                    "match_fields": {"source_path": "source_path"},
                    "expect_absent": True,
                    "auth": read_auth,
                },
            },
            _strict_obj(
                {
                    "namespace": _ns_prop(books_namespace),
                    "source_path": {"type": "string", "minLength": 1, "maxLength": 512},
                },
                required=["namespace", "source_path"],
                title="scrutator.index.delete input",
            ),
            {"$schema": SCHEMA_2020_12, "type": "object", "additionalProperties": True},
            required_capabilities=[BOOKS_INGEST_CAPABILITY],
        ),
    ]
    book_ingest = next(o for o in ops if o["operation_id"] == "scrutator.book_package.ingest")
    ops.append(_counted_book_ingest_operation(book_ingest))
    return ops


def _nullable(schema: dict[str, Any]) -> dict[str, Any]:
    """The same schema, also accepting null."""
    if "oneOf" in schema:
        return {**schema, "oneOf": [*schema["oneOf"], {"type": "null"}]}
    return {**schema, "type": [schema["type"], "null"]}


def _accept_loader_fields(properties: dict[str, Any]) -> None:
    """Widen the /3 input to the requests the book loader builds.

    Null only where the service's model says Optional. page_end and relation properties are fields of that model.
    text_language, relation_id, generation, kc2_admission and semantic_facets are NOT: the service ignores them.
    """
    manifest = properties["manifest"]["properties"]
    for name in ("repository", "source_commit", "relative_path", "revision_id", "byte_digest",
                 "semantic_content_digest", "generation_id", "semantics_status", "extraction_status",
                 "quality_status", "package_status", "publishable_layers", "integrity_status"):
        manifest[name] = _nullable(manifest[name])
    reserved = {"not": {"enum": ["verified_caller", "ingest_call_key", "supplier_stated_by_sender"]}}
    objects = properties["objects"]["items"]["properties"]
    relations = properties["relations"]["items"]["properties"]
    objects["metadata"] = {**objects["metadata"], "propertyNames": reserved}
    for row, names in ((objects, ("page", "origin", "presented_as_author", "status", "qualifiers", "conditions", "facets")),
                       (relations, ("page", "evidence", "origin", "presented_as_author", "status", "qualifiers",
                                    "conditions", "facets"))):
        for name in names:
            row[name] = _nullable(row[name])
        row["generation"] = {"type": "object", "maxProperties": 16,
                             "additionalProperties": {"type": "string", "maxLength": 256}}
        row["kc2_admission"] = {"type": "string", "maxLength": 128}
    objects["page_end"] = {"type": ["integer", "null"], "minimum": 0}
    objects["text_language"] = {"type": "string", "minLength": 1, "maxLength": 35}
    objects["semantic_facets"] = {"type": "object", "maxProperties": 32}
    relations["relation_id"] = {"type": "string", "minLength": 1, "maxLength": 128}
    relations["properties"] = {"type": "object", "propertyNames": reserved}


def _counted_book_ingest_operation(book_ingest: dict[str, Any]) -> dict[str, Any]:
    """scrutator.book_package.ingest plus chunker, expected_chunks and supplier, as a SECOND operation.

    A program resolves an operation by its exact interface, so a new version of the old operation would leave
    ingest_book_package r4 without one. The old operation stays byte for byte; the new one differs from it only in
    these three inputs, the fields below that the book loader really sends, reserved names, its id, version,
    interface and title.
    """
    op = copy.deepcopy(book_ingest)
    op["operation_id"] = "scrutator.book_package.ingest_counted"
    op["version"] = "1"
    op["doc"]["title"] = "Ingest bounded book-package/2 batch with the sender's chunk count"
    op["doc"]["purpose"] = (
        "Ingest a bounded book-package/2 batch into arcanada-books-kb with the sender's optional chunker, chunk count "
        "and supplier statement"
    )
    ex = op["exec"]
    ex["implements"] = "scrutator.book_package.ingest/3"
    schema = ex["input_schema"]
    schema["properties"]["chunker"] = {"type": "string", "minLength": 1, "maxLength": 128}
    schema["properties"]["expected_chunks"] = {"type": "integer", "minimum": 0}
    schema["properties"]["supplier"] = {
        "type": "string",
        "minLength": 1,
        "maxLength": 128,
        # "not" + search, because an anchored pattern would let a trailing newline past Python's "$".
        "not": {"pattern": "[\\u0000-\\u001f\\u007f-\\u009f]"},
        "description": "The sender's own statement of who supplied the book. Stored as a statement, never verified.",
    }
    schema["dependentRequired"] = {"chunker": ["expected_chunks"], "expected_chunks": ["chunker"]}
    _accept_loader_fields(schema["properties"])
    ex["adapter"]["config"]["body_fields"] += ["chunker", "expected_chunks", "supplier"]
    return op


def _v1_search_input_schema(v2_schema: dict[str, Any]) -> dict[str, Any]:
    """Return the exact v1 scrutator.search/1 input_schema (immutable at catalog_revision=123)."""
    s = copy.deepcopy(v2_schema)
    for k in ("include_damaged", "exclude_restricted_verbatim"):
        s["properties"].pop(k, None)
    return s


def _v1_book_ingest_input_schema(v2_schema: dict[str, Any]) -> dict[str, Any]:
    """Return the exact v1 scrutator.book_package.ingest/1 input_schema (immutable at catalog_revision=123)."""
    s = copy.deepcopy(v2_schema)
    s["properties"].pop("objects_only", None)
    manifest_props = s["properties"]["manifest"]["properties"]
    for k in (
        "repository",
        "source_commit",
        "relative_path",
        "revision_id",
        "byte_digest",
        "semantic_content_digest",
        "generation_id",
        "kc2_admission",
        "semantics_status",
        "extraction_status",
        "quality_status",
        "damage_place_count",
        "package_status",
        "rights_license_class",
        "publishable_layers",
        "integrity_status",
        "objects_only",
    ):
        manifest_props.pop(k, None)
    for coll in ("objects", "relations"):
        item_props = s["properties"][coll]["items"]["properties"]
        for k in ("origin", "presented_as_author", "status", "qualifiers", "conditions", "facets"):
            item_props.pop(k, None)
    return s


def _v2_chunks_list_input_schema(v3_schema: dict[str, Any]) -> dict[str, Any]:
    """Return the exact v2 scrutator.chunks.list/2 input_schema (immutable at catalog_revision=146)."""
    s = copy.deepcopy(v3_schema)
    s["properties"].pop("include_metadata", None)
    s["properties"]["limit"] = {"type": "integer", "minimum": 1, "maximum": 500}
    return s


def _v1_chunks_list_input_schema(v3_schema: dict[str, Any]) -> dict[str, Any]:
    """Return the exact v1 scrutator.chunks.list/1 input_schema (immutable at catalog_revision=123)."""
    s = _v2_chunks_list_input_schema(v3_schema)
    s["properties"].pop("include_content", None)
    return s


def build_scrutator_interfaces(operations: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """Build the Scrutator interface seed documents (immutable /1 preserved + new /2 for KC2 s4 & include_content)."""
    interfaces: dict[str, dict[str, Any]] = {}
    for op in operations:
        iid = op["exec"].get("implements")
        if not iid:
            continue
        op_id = op["operation_id"]
        if iid == "scrutator.search/2":
            interfaces[f"{op_id}.json"] = {
                "interface_id": "scrutator.search/1",
                "title": op["doc"]["title"],
                "purpose": op["doc"]["purpose"],
                "risk_class": op["exec"]["risk_class"],
                "idempotency": op["exec"]["idempotency"],
                "input_schema": _v1_search_input_schema(op["exec"]["input_schema"]),
                "output_schema": op["exec"]["output_schema"],
            }
            interfaces[f"{op_id}.v2.json"] = {
                "interface_id": iid,
                "title": op["doc"]["title"],
                "purpose": op["doc"]["purpose"],
                "risk_class": op["exec"]["risk_class"],
                "idempotency": op["exec"]["idempotency"],
                "input_schema": op["exec"]["input_schema"],
                "output_schema": op["exec"]["output_schema"],
            }
        elif iid == "scrutator.book_package.ingest/2":
            interfaces[f"{op_id}.json"] = {
                "interface_id": "scrutator.book_package.ingest/1",
                "title": op["doc"]["title"],
                "purpose": op["doc"]["purpose"],
                "risk_class": op["exec"]["risk_class"],
                "idempotency": op["exec"]["idempotency"],
                "input_schema": _v1_book_ingest_input_schema(op["exec"]["input_schema"]),
                "output_schema": op["exec"]["output_schema"],
            }
            interfaces[f"{op_id}.v2.json"] = {
                "interface_id": iid,
                "title": op["doc"]["title"],
                "purpose": op["doc"]["purpose"],
                "risk_class": op["exec"]["risk_class"],
                "idempotency": op["exec"]["idempotency"],
                "input_schema": op["exec"]["input_schema"],
                "output_schema": op["exec"]["output_schema"],
            }
        elif iid == "scrutator.book_package.ingest/3":
            interfaces["scrutator.book_package.ingest.v3.json"] = {
                "interface_id": iid,
                "title": op["doc"]["title"],
                "purpose": op["doc"]["purpose"],
                "risk_class": op["exec"]["risk_class"],
                "idempotency": op["exec"]["idempotency"],
                "input_schema": op["exec"]["input_schema"],
                "output_schema": op["exec"]["output_schema"],
            }
        elif iid == "scrutator.chunks.list/3":
            interfaces[f"{op_id}.json"] = {
                "interface_id": "scrutator.chunks.list/1",
                "title": op["doc"]["title"],
                "purpose": op["doc"]["purpose"],
                "risk_class": op["exec"]["risk_class"],
                "idempotency": op["exec"]["idempotency"],
                "input_schema": _v1_chunks_list_input_schema(op["exec"]["input_schema"]),
                "output_schema": op["exec"]["output_schema"],
            }
            interfaces[f"{op_id}.v2.json"] = {
                "interface_id": "scrutator.chunks.list/2",
                "title": op["doc"]["title"],
                "purpose": op["doc"]["purpose"],
                "risk_class": op["exec"]["risk_class"],
                "idempotency": op["exec"]["idempotency"],
                "input_schema": _v2_chunks_list_input_schema(op["exec"]["input_schema"]),
                "output_schema": op["exec"]["output_schema"],
            }
            interfaces[f"{op_id}.v3.json"] = {
                "interface_id": iid,
                "title": op["doc"]["title"],
                "purpose": op["doc"]["purpose"],
                "risk_class": op["exec"]["risk_class"],
                "idempotency": op["exec"]["idempotency"],
                "input_schema": op["exec"]["input_schema"],
                "output_schema": op["exec"]["output_schema"],
            }
        else:
            interfaces[f"{op_id}.json"] = {
                "interface_id": iid,
                "title": op["doc"]["title"],
                "purpose": op["doc"]["purpose"],
                "risk_class": op["exec"]["risk_class"],
                "idempotency": op["exec"]["idempotency"],
                "input_schema": op["exec"]["input_schema"],
                "output_schema": op["exec"]["output_schema"],
            }
    return interfaces


def build_scrutator_policy(
    *,
    readers: tuple[str, ...] = DEFAULT_READER_PRINCIPALS,
    feeders: tuple[str, ...] = DEFAULT_FEEDER_PRINCIPALS,
) -> dict[str, Any]:
    """Build default-deny policy grants for Scrutator operations and programs."""
    actors: dict[str, dict[str, Any]] = {}
    for pr in sorted(readers):
        actors[pr] = {
            "projects": {"scrutator": ["read"]},
            "programs": ["scrutator.hybrid_graph_retrieve"],
        }
    for pr in sorted(feeders):
        actors[pr] = {
            "projects": {"scrutator": ["read", "write_reversible"]},
            "programs": ["scrutator.hybrid_graph_retrieve", "scrutator.ingest_book_package"],
            "capabilities": [BOOKS_INGEST_CAPABILITY],
        }
    return {
        "enforce_capabilities": True,
        "actors": dict(sorted(actors.items())),
    }


def _load_library_program(
    programs_repo: Path,
    rel_dir: str,
    program_id: str,
    *,
    file_stem: str | None = None,
) -> tuple[dict[str, Any], bytes]:
    stem = file_stem or program_id
    pkg_dir = VENDORED_PACKAGES.get(stem, programs_repo / rel_dir)
    m_raw = json.loads((pkg_dir / "manifest.json").read_text(encoding="utf-8"))
    if stem in VENDORED_PACKAGES:
        for entry in m_raw["source_closure"]:
            data = (pkg_dir / entry["path"]).read_bytes()
            if len(data) != entry["bytes"] or _sha256_bytes(data) != entry["sha256"]:
                raise ValueError(f"{pkg_dir / entry['path']} differs from the package's source closure")
    if m_raw.get("program_id") != program_id:
        raise ValueError(f"Expected program_id {program_id!r} in {pkg_dir}, got {m_raw.get('program_id')!r}")
    src_bytes = (pkg_dir / m_raw["entrypoint"]).read_bytes()
    in_schema = json.loads((pkg_dir / m_raw["input_schema"]).read_text(encoding="utf-8"))
    out_schema = json.loads((pkg_dir / m_raw["output_schema"]).read_text(encoding="utf-8"))
    seed_manifest = {
        "program_id": m_raw["program_id"],
        "revision": str(m_raw["revision"]),
        "title": m_raw["title"],
        "purpose": m_raw["purpose"],
        "tags": list(m_raw.get("tags", [])),
        "use_cases": list(m_raw.get("use_cases", [])),
        "source_file": f"{stem}.js",
        "requires": [d["ref"] for d in m_raw["dependencies"]],
        "max_risk_class": m_raw["effects"]["max_risk_class"],
        "limits": dict(m_raw["budgets"]),
        "input_schema": in_schema,
        "output_schema": out_schema,
    }
    return seed_manifest, src_bytes


def generate_scrutator_overlay(
    out_dir: Path,
    *,
    programs_repo: Path,
    scrutator_base_url: str = DEFAULT_SCRUTATOR_BASE_URL,
    books_namespace: str = DEFAULT_BOOKS_NAMESPACE,
    admitted_by: str = DEFAULT_ADMITTED_BY,
) -> dict[str, Any]:
    """Generate the complete Scrutator overlay bundle and return its SHA-256 summary."""
    seed_root = out_dir / "seed"
    iface_dir = seed_root / "interfaces"
    proj_dir = seed_root / "projects"
    prog_dir = seed_root / "programs"
    pol_dir = out_dir / "policy"
    for d in (iface_dir, proj_dir, prog_dir, pol_dir):
        d.mkdir(parents=True, exist_ok=True)

    ops = build_scrutator_operations(scrutator_base_url, books_namespace=books_namespace)
    interfaces = build_scrutator_interfaces(ops)

    manifest_entries: list[dict[str, str]] = []

    def _write_seed(rel_path: str, raw: bytes) -> str:
        target = seed_root / rel_path
        target.write_bytes(raw)
        digest = _sha256_bytes(raw)
        manifest_entries.append({"path": rel_path, "sha256": digest, "admitted_by": admitted_by})
        return digest

    for fname in sorted(interfaces):
        _write_seed(f"interfaces/{fname}", _canonical_json_bytes(interfaces[fname]))

    card = {
        "schema_version": "custodium.project/1",
        "namespace": "arcanada",
        "project_id": "scrutator",
        "title": "Scrutator Knowledge Search & Books KB",
        "purpose": (
            "Single-path governed hybrid vector+sparse+FTS+graph search, graph traversal, "
            "and bounded book-package/2 ingestion for arcanada-books-kb."
        ),
        "owner_route": "arcanada/Custodium-Brain",
        "operations": ops,
    }
    _write_seed("projects/scrutator.json", _canonical_json_bytes(card))

    for prog_id, rel_dir, file_stem in PROGRAM_SPECS:
        prog_manifest, prog_src = _load_library_program(programs_repo, rel_dir, prog_id, file_stem=file_stem)
        _write_seed(f"programs/{file_stem}.json", _canonical_json_bytes(prog_manifest))
        _write_seed(f"programs/{file_stem}.js", prog_src)

    seed_manifest = {
        "schema": "custodium.seed/1",
        "entries": manifest_entries,
    }
    seed_manifest_bytes = _canonical_json_bytes(seed_manifest)
    (seed_root / "SEED-MANIFEST.json").write_bytes(seed_manifest_bytes)

    secrets_bytes = _canonical_json_bytes(dict(sorted(SCRUTATOR_SECRETS_MAP.items())))
    (out_dir / "secrets-map.json").write_bytes(secrets_bytes)

    policy_bytes = _canonical_json_bytes(build_scrutator_policy())
    (pol_dir / "prod-policy.json").write_bytes(policy_bytes)

    summary = {
        "schema": "custodium.scrutator-overlay-preview/1",
        "scrutator_base_url": scrutator_base_url,
        "books_namespace": books_namespace,
        "operations_count": len(ops),
        "interfaces_count": len(interfaces),
        "programs_count": len(PROGRAM_DIRS),
        "overlay_files": {
            "policy/prod-policy.json": _sha256_bytes(policy_bytes),
            "secrets-map.json": _sha256_bytes(secrets_bytes),
            "seed/SEED-MANIFEST.json": _sha256_bytes(seed_manifest_bytes),
        },
        "seed_entries": {e["path"]: e["sha256"] for e in manifest_entries},
    }
    (out_dir / "OVERLAY-DIGESTS.json").write_bytes(_canonical_json_bytes(summary))
    return summary


def main(argv: list[str] | None = None) -> int:
    default_programs_repo = Path(__file__).resolve().parents[2] / "custodium-programs"
    ap = argparse.ArgumentParser(description="Generate deterministic Scrutator Custodium Single-MCP overlay bundle")
    ap.add_argument("--out-dir", required=True, type=Path)
    ap.add_argument("--scrutator-base-url", default=DEFAULT_SCRUTATOR_BASE_URL)
    ap.add_argument("--books-namespace", default=DEFAULT_BOOKS_NAMESPACE)
    ap.add_argument("--programs-repo", default=default_programs_repo, type=Path)
    ap.add_argument("--admitted-by", default=DEFAULT_ADMITTED_BY)
    args = ap.parse_args(argv)
    summary = generate_scrutator_overlay(
        args.out_dir,
        programs_repo=args.programs_repo,
        scrutator_base_url=args.scrutator_base_url,
        books_namespace=args.books_namespace,
        admitted_by=args.admitted_by,
    )
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
