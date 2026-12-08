"""One schema policy for catalog admission and runtime validation (LIB-02, C69/C205).

The same schema_problem() body is in custodium-programs tools/schema_policy.py, and both repositories test it against
byte-identical tests/schema_vectors.json. Keep the two copies equal."""

from __future__ import annotations

import json
import math
from functools import lru_cache
from typing import Any

import jsonschema
from referencing import Registry
from referencing.exceptions import NoSuchResource, Unresolvable
from referencing.jsonschema import DRAFT202012

from .errors import INVALID_REQUEST, CustodiumError

DIALECTS = ("https://json-schema.org/draft/2020-12/schema", "https://json-schema.org/draft/2020-12/schema#")


def strict_loads(raw: bytes):
    """Package JSON as one meaning only (C77): UTF-8, no duplicate member names after unescaping at any depth, no
    NaN/Infinity constants and no number that overflows to a non-finite float. json.loads alone keeps the last
    duplicate and accepts all three, so the same bytes could validate as one document and run as another.
    Raises ValueError (json.JSONDecodeError for text that is not JSON at all). Same body in custodium-arcana
    custodium/schemas.py and custodium-programs tools/schema_policy.py; keep the two copies equal."""
    def members(pairs):
        out = {}
        for name, value in pairs:
            if name in out:
                raise ValueError(f"duplicate member {name!r}")
            out[name] = value
        return out

    def constant(name):
        raise ValueError(f"non-JSON constant {name}")

    def number(text):
        value = float(text)
        if not math.isfinite(value):
            raise ValueError(f"non-finite number {text}")
        return value

    return json.loads(raw.decode("utf-8"), object_pairs_hook=members, parse_constant=constant, parse_float=number)


def _no_retrieval(uri: str):
    raise NoSuchResource(ref=uri)


# Every validator gets this registry: a reference that is not inside the schema itself fails instead of being
# fetched from a file or the network.
CLOSED_REGISTRY = Registry(retrieve=_no_retrieval)


def schema_problem(schema) -> "str | None":
    """Why this schema is not admitted, or None. One policy for source qualification, catalog admission and
    runtime validation: Draft 2020-12 only (an omitted $schema means 2020-12), at the root, in every subschema and
    in every reference target; and every $ref/$dynamicRef resolves inside the schema itself. Only schema positions
    are walked, so "$ref" text inside default, examples, const or enum is data, not a reference."""
    if not isinstance(schema, (dict, bool)):
        return "must be a JSON Schema object or boolean"
    try:
        jsonschema.Draft202012Validator.check_schema(schema)
    except jsonschema.SchemaError as exc:
        return f"is not a valid JSON Schema 2020-12: {exc.message}"
    root = DRAFT202012.create_resource(schema)
    registry = CLOSED_REGISTRY.with_resource(uri=root.id() or "", resource=root).crawl()
    pending, seen = [(schema, registry.resolver(base_uri=root.id() or ""))], set()
    while pending:
        node, resolver = pending.pop()
        if not isinstance(node, dict) or id(node) in seen:
            continue
        seen.add(id(node))
        if "$schema" in node and node["$schema"] not in DIALECTS:
            return f"declares the dialect {node['$schema']!r}; only JSON Schema 2020-12 is admitted"
        if "$id" in node and node is not schema:
            resolver = resolver.in_subresource(DRAFT202012.create_resource(node))
        for keyword in ("$ref", "$dynamicRef"):
            if keyword in node:
                try:
                    target = resolver.lookup(node[keyword])
                except Unresolvable:
                    return f"has a {keyword} {node[keyword]!r} that does not resolve inside the schema"
                # a pointer can reach annotation data (examples, default); the target must itself be a schema
                try:
                    jsonschema.Draft202012Validator.check_schema(target.contents)
                except jsonschema.SchemaError as exc:
                    return f"has a {keyword} {node[keyword]!r} whose target is not a valid JSON Schema 2020-12: {exc.message}"
                pending.append((target.contents, target.resolver))
        pending.extend((sub, resolver) for sub in DRAFT202012.subresources_of(node))
    return None


@lru_cache(maxsize=512)
def _validator_of(canonical: str) -> jsonschema.Draft202012Validator:
    return jsonschema.Draft202012Validator(json.loads(canonical), registry=CLOSED_REGISTRY)


def closed_validator(schema) -> jsonschema.Draft202012Validator:
    try:
        canonical = json.dumps(schema, sort_keys=True)
    except (TypeError, ValueError):
        return jsonschema.Draft202012Validator(schema, registry=CLOSED_REGISTRY)
    return _validator_of(canonical)


@lru_cache(maxsize=512)
def _problem_of(canonical: str) -> "str | None":
    return schema_problem(json.loads(canonical))


def admit(schema: Any, what: str, code: str = INVALID_REQUEST) -> Any:
    """Refuse a schema outside the policy with a CustodiumError; return it unchanged otherwise (never rewritten)."""
    try:
        canonical = json.dumps(schema, sort_keys=True)
    except (TypeError, ValueError):
        raise CustodiumError(code, f"{what} must be a JSON Schema object or boolean") from None
    problem = _problem_of(canonical)
    if problem is not None:
        raise CustodiumError(code, f"{what} {problem}")
    return schema


def admitted_validator(schema: Any, what: str, code: str = INVALID_REQUEST) -> jsonschema.Draft202012Validator:
    """Admit schema under policy and return its cached closed Draft 2020-12 validator in one canonical pass."""
    try:
        canonical = json.dumps(schema, sort_keys=True)
    except (TypeError, ValueError):
        raise CustodiumError(code, f"{what} must be a JSON Schema object or boolean") from None
    problem = _problem_of(canonical)
    if problem is not None:
        raise CustodiumError(code, f"{what} {problem}")
    return _validator_of(canonical)
