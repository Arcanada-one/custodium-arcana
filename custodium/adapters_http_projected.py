"""Bounded HTTP JSON projection read adapter for external Custodium producers.

Implements the Custodium ``Adapter`` protocol (``invoke`` and ``reconcile``) for read-only
HTTP/JSON endpoints whose raw payload must be bounded, parsed, and projected to a strictly
bounded typed output before release (for example ``i10.atlas.get_node`` r2 and
``cubrim.benchmark.get_overall`` v1).

Security and operational invariants:
- Reuses Custodium's registered-origin and route containment guards from ``custodium.adapters``
  (``check_base_url``, ``check_path_template``, ``contained_target``, ``check_fixed_query``,
  ``caller_binding``), plus an IP-literal SSRF guard on ``https://`` targets.
- Read-only enforcement: refuses any operation whose ``risk_class != "read"`` or
  ``idempotency != "read_only"`` before touching the network.
- Zero redirects (``follow_redirects=False`` passed per request even on injected clients;
  3xx responses are refused without reading their body).
- Zero retries (``max_retries == 0``, ``httpx.HTTPTransport(retries=0)``, no retry loop).
- Explicit finite timeout ceiling and streaming upstream byte cap enforced before full buffering
  or JSON parsing (no truncation; oversize upstream fails closed with ``UPSTREAM_ERROR``).
- Explicit UTF-8 serialized output byte cap enforced before release (no truncation; oversize
  output fails closed with ``BUDGET_EXCEEDED`` / ``upstream_code="result_too_large"``).
- Zero secret exposure: optional auth resolves through ``CallContext.secrets`` only after route
  validation, and no secret value ever appears in outputs or error messages.
"""

from __future__ import annotations

import ipaddress
import json
import math
import re
from collections.abc import Mapping
from typing import Any
from urllib.parse import quote, urlsplit

import httpx

from .adapters import (
    MAX_IDENTITY,
    caller_binding,
    check_base_url,
    check_fixed_query,
    check_path_template,
    contained_target,
)
from .digest import digest
from .errors import (
    BUDGET_EXCEEDED,
    INVALID_ARGUMENTS,
    INVALID_REQUEST,
    NOT_FOUND,
    UNAVAILABLE,
    UPSTREAM_ERROR,
    CustodiumError,
)
from .ports import CallContext
from .schemas import strict_loads


HTTP_PROJECTED_ADAPTER_KIND = "http_projected"

DEFAULT_TIMEOUT_S = 15.0
MAX_TIMEOUT_S = 30.0
DEFAULT_MAX_UPSTREAM_BYTES = 8 * 1024 * 1024  # 8 MiB
ABSOLUTE_MAX_UPSTREAM_BYTES = 16 * 1024 * 1024  # 16 MiB
DEFAULT_MAX_OUTPUT_BYTES = 8192
ABSOLUTE_MAX_OUTPUT_BYTES = 262_144  # 256 KiB

I10_NODE_ID_RE = re.compile(r"^d[0-9]{2}(-[a-z0-9]{2,3}){0,4}$")
I10_LOCALES: tuple[str, ...] = ("en", "ru", "zh")
_SUPPORTED_PROJECTIONS: frozenset[str] = frozenset(
    {"i10_atlas_node", "select_fields", "collection_aggregate", "cubrim_overall"}
)
_AGGREGATE_OPS: frozenset[str] = frozenset({"count", "sum", "min", "max", "mean"})

# Pinned C154 15-field OperationDescriptor v1 contract digest profile
# (Custodium-Brain C154-OPERATION-DIGEST-FIXTURE.json, 2026-12-09).
C154_CONTRACT_FIELDS: tuple[str, ...] = (
    "project_id",
    "service_id",
    "operation_id",
    "operation_version",
    "schema_digest",
    "semantic_revision",
    "idempotency",
    "risk_class",
    "data_class",
    "network_class",
    "environment",
    "response_policy_revision",
    "required_capabilities",
    "adapter_digest",
    "target_binding_id",
)

C154_EXCLUDED_FIELDS: tuple[str, ...] = (
    "schema_version",
    "purpose",
    "title",
    "description",
    "tags",
    "status",
    "published_at",
    "operation_epoch",
    "project_epoch",
    "contract_digest",
    "input_schema",
    "output_schema",
    "error_schema",
)


def compute_operation_schema_digest(
    input_schema: Mapping[str, Any],
    output_schema: Mapping[str, Any],
    error_schema: Mapping[str, Any],
) -> str:
    """Compute the C154 OperationDescriptor ``schema_digest`` over canonical input/output/error schemas."""
    return digest({"input": input_schema, "output": output_schema, "error": error_schema})


def compute_operation_contract_digest(descriptor: Mapping[str, Any]) -> str:
    """Compute the pinned C154 15-field OperationDescriptor ``contract_digest``."""
    missing = [field for field in C154_CONTRACT_FIELDS if field not in descriptor]
    if missing:
        raise CustodiumError(
            INVALID_REQUEST,
            f"operation descriptor is missing C154 contract fields: {', '.join(missing)}",
            missing=missing,
        )
    return digest({field: descriptor[field] for field in C154_CONTRACT_FIELDS})


def operation_to_c154_descriptor(
    *,
    project_id: str,
    operation_id: str,
    version: str,
    doc: Mapping[str, Any],
    exec_block: Mapping[str, Any],
) -> dict[str, Any]:
    """Project a ``custodium.project/1`` operation into a canonical 28-field OperationDescriptor v1.

    Presentation/publication/epoch fields come from ``doc``; execution-relevant fields come from
    ``exec_block``. ``schema_digest`` and ``contract_digest`` are independently recomputed under
    the C154 profile so tampering or drift is caught immediately.
    """
    input_schema = exec_block["input_schema"]
    output_schema = exec_block["output_schema"]
    error_schema = exec_block["error_schema"]
    schema_digest = compute_operation_schema_digest(input_schema, output_schema, error_schema)
    descriptor: dict[str, Any] = {
        "schema_version": "1",
        "project_id": project_id,
        "service_id": exec_block["service_id"],
        "operation_id": operation_id,
        "operation_version": str(version),
        "purpose": doc["purpose"],
        "title": doc["title"],
        "description": doc.get("description", ""),
        "tags": list(doc.get("tags", [])),
        "input_schema": input_schema,
        "output_schema": output_schema,
        "error_schema": error_schema,
        "schema_digest": schema_digest,
        "semantic_revision": str(exec_block["semantic_revision"]),
        "operation_epoch": int(doc.get("operation_epoch", 1)),
        "project_epoch": int(doc.get("project_epoch", 1)),
        "adapter_digest": exec_block["adapter_digest"],
        "risk_class": exec_block["risk_class"],
        "data_class": exec_block["data_class"],
        "network_class": exec_block["network_class"],
        "idempotency": exec_block["idempotency"],
        "required_capabilities": list(exec_block["required_capabilities"]),
        "response_policy_revision": str(exec_block["response_policy_revision"]),
        "status": doc.get("status", "candidate"),
        "published_at": doc["published_at"],
        "environment": exec_block["environment"],
        "target_binding_id": exec_block["target_binding_id"],
    }
    descriptor["contract_digest"] = compute_operation_contract_digest(descriptor)
    return dict(sorted(descriptor.items()))


def project_card_to_c154_descriptor(
    card: Mapping[str, Any],
    operation_id: str | None = None,
) -> dict[str, Any]:
    """Reconstruct the OperationDescriptor v1 for an operation inside a ``custodium.project/1`` card."""
    ops = card.get("operations")
    if not isinstance(ops, list) or not ops:
        raise CustodiumError(INVALID_REQUEST, "project card has no operations")
    if operation_id is None:
        if len(ops) != 1:
            raise CustodiumError(INVALID_REQUEST, "operation_id is required when a card has multiple operations")
        op = ops[0]
    else:
        op = next((item for item in ops if item.get("operation_id") == operation_id), None)
        if op is None:
            raise CustodiumError(NOT_FOUND, f"operation {operation_id!r} not found in project card")
    return operation_to_c154_descriptor(
        project_id=card["project_id"],
        operation_id=op["operation_id"],
        version=op["version"],
        doc=op["doc"],
        exec_block=op["exec"],
    )


def catalog_operation_to_c154_descriptor(op: Mapping[str, Any]) -> dict[str, Any]:
    """Reconstruct the OperationDescriptor v1 from a ``Catalog.operation(pid, oid)`` row."""
    return operation_to_c154_descriptor(
        project_id=op["project_id"],
        operation_id=op["operation_id"],
        version=op["version"],
        doc=op["doc"],
        exec_block=op["exec"],
    )


def _check_non_private_https_host(base_url: str, where: str, code: str) -> None:
    """Refuse private/link-local/loopback/reserved IP literals on https:// targets (SSRF guard)."""
    u = urlsplit(base_url)
    if u.scheme != "https" or not u.hostname:
        return
    try:
        ip = ipaddress.ip_address(u.hostname)
    except ValueError:
        return
    if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved or ip.is_unspecified:
        raise CustodiumError(
            code,
            f"{where}: https base_url must not target a private, loopback, link-local, or reserved IP literal",
        )


def _check_positive_int(
    value: Any,
    name: str,
    *,
    maximum: int,
    where: str,
    code: str,
) -> int:
    if type(value) is not int or value < 1 or value > maximum:
        raise CustodiumError(code, f"{where}: {name} must be an integer between 1 and {maximum}")
    return value


def _is_finite_number(value: int | float) -> bool:
    """Return True iff ``value`` is representable as a finite IEEE-754 float (without coercing it)."""
    try:
        return math.isfinite(value)
    except OverflowError:
        return False


def _has_surrogate(text: str) -> bool:
    """Return True if ``text`` contains any isolated UTF-16 surrogate code point (U+D800..U+DFFF)."""
    return any(0xD800 <= ord(ch) <= 0xDFFF for ch in text)


def _check_timeout(value: Any, where: str, code: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise CustodiumError(code, f"{where}: timeout_s must be a positive number <= {MAX_TIMEOUT_S}")
    try:
        val = float(value)
    except OverflowError:
        raise CustodiumError(code, f"{where}: timeout_s must be a finite number in (0, {MAX_TIMEOUT_S}]") from None
    if not math.isfinite(val) or val <= 0.0 or val > MAX_TIMEOUT_S:
        raise CustodiumError(code, f"{where}: timeout_s must be a finite number in (0, {MAX_TIMEOUT_S}]")
    return val


def check_http_projected_config(
    cfg: object,
    where: str,
    code: str = INVALID_REQUEST,
) -> dict[str, Any]:
    """Validate an ``http_projected`` adapter config block; fails closed on any unsafe setting."""
    if not isinstance(cfg, dict):
        raise CustodiumError(code, f"{where}: adapter config must be an object")
    base = check_base_url(cfg.get("base_url"), where, code)
    _check_non_private_https_host(base, where, code)
    path = check_path_template(cfg.get("path", ""), where, code)
    fixed_query = check_fixed_query(cfg, where, code)
    timeout_s = _check_timeout(cfg.get("timeout_s", DEFAULT_TIMEOUT_S), where, code)
    max_retries = cfg.get("max_retries", 0)
    if type(max_retries) is not int or max_retries != 0:
        raise CustodiumError(code, f"{where}: max_retries must be 0")
    max_upstream_bytes = _check_positive_int(
        cfg.get("max_upstream_bytes", DEFAULT_MAX_UPSTREAM_BYTES),
        "max_upstream_bytes",
        maximum=ABSOLUTE_MAX_UPSTREAM_BYTES,
        where=where,
        code=code,
    )
    max_output_bytes = _check_positive_int(
        cfg.get("max_output_bytes", DEFAULT_MAX_OUTPUT_BYTES),
        "max_output_bytes",
        maximum=ABSOLUTE_MAX_OUTPUT_BYTES,
        where=where,
        code=code,
    )
    exact_status_200 = cfg.get("exact_status_200", False)
    if type(exact_status_200) is not bool:
        raise CustodiumError(code, f"{where}: exact_status_200 must be a boolean")
    projection = cfg.get("projection")
    if not isinstance(projection, dict) or projection.get("kind") not in _SUPPORTED_PROJECTIONS:
        raise CustodiumError(
            code,
            f"{where}: projection.kind must be one of {sorted(_SUPPORTED_PROJECTIONS)}",
        )
    kind = projection["kind"]
    if kind == "select_fields":
        fields = projection.get("fields")
        if not isinstance(fields, dict) or not fields:
            raise CustodiumError(code, f"{where}: select_fields projection requires a non-empty fields mapping")
    elif kind == "collection_aggregate":
        metrics = projection.get("metrics")
        if not isinstance(metrics, list) or not metrics:
            raise CustodiumError(code, f"{where}: collection_aggregate projection requires a non-empty metrics list")
        for spec in metrics:
            if not isinstance(spec, dict) or not isinstance(spec.get("as"), str) or not spec["as"]:
                raise CustodiumError(code, f"{where}: each aggregate metric requires a non-empty 'as' name")
            if spec.get("op") not in _AGGREGATE_OPS:
                raise CustodiumError(
                    code,
                    f"{where}: aggregate metric op must be one of {sorted(_AGGREGATE_OPS)}",
                )
            if spec["op"] != "count" and (not isinstance(spec.get("field"), str) or not spec["field"]):
                raise CustodiumError(
                    code,
                    f"{where}: aggregate metric op {spec['op']!r} requires a 'field' path",
                )
    elif kind == "cubrim_overall":
        if not exact_status_200:
            raise CustodiumError(code, f"{where}: cubrim_overall projection requires exact_status_200=true")
        if cfg.get("auth") is not None:
            raise CustodiumError(code, f"{where}: cubrim_overall projection does not permit auth")
        if cfg.get("query"):
            raise CustodiumError(code, f"{where}: cubrim_overall projection does not permit caller query slots")
        if "{" in path or "}" in path:
            raise CustodiumError(code, f"{where}: cubrim_overall projection does not permit caller path slots")
    user_agent = cfg.get("user_agent", "custodium/0.1")
    if not isinstance(user_agent, str) or not 1 <= len(user_agent) <= 128 or "\r" in user_agent or "\n" in user_agent:
        raise CustodiumError(code, f"{where}: user_agent must be a single-line string of 1-128 characters")
    return {
        "base_url": base,
        "path": path,
        "fixed_query": fixed_query,
        "timeout_s": timeout_s,
        "max_retries": 0,
        "max_upstream_bytes": max_upstream_bytes,
        "max_output_bytes": max_output_bytes,
        "exact_status_200": exact_status_200,
        "projection": projection,
        "user_agent": user_agent,
    }


def _lookup_path(obj: Any, path: str | list[str] | None) -> tuple[bool, Any]:
    """Traverse a dotted string or list-of-keys path inside nested JSON dicts."""
    if path is None or path == "" or path == []:
        return True, obj
    parts = path.split(".") if isinstance(path, str) else list(path)
    cur = obj
    for part in parts:
        if not isinstance(cur, Mapping) or part not in cur:
            return False, None
        cur = cur[part]
    return True, cur


def _validate_i10_args(args: Any) -> tuple[str, str]:
    """Defense-in-depth validation matching i10.atlas.get_node r2 input_schema."""
    if not isinstance(args, dict):
        raise CustodiumError(
            INVALID_ARGUMENTS,
            "arguments must be an object",
            upstream_code="invalid_input",
        )
    extra = set(args) - {"node_id", "locale"}
    if extra or "node_id" not in args:
        raise CustodiumError(
            INVALID_ARGUMENTS,
            "allowed keys: node_id (required), locale",
            upstream_code="invalid_input",
        )
    node_id = args["node_id"]
    locale = args.get("locale", "en")
    if not isinstance(node_id, str) or len(node_id) > 32 or not I10_NODE_ID_RE.fullmatch(node_id):
        raise CustodiumError(
            INVALID_ARGUMENTS,
            "node_id does not match the atlas id pattern",
            upstream_code="invalid_input",
        )
    if not isinstance(locale, str) or locale not in I10_LOCALES:
        raise CustodiumError(
            INVALID_ARGUMENTS,
            "locale must be en, ru or zh",
            upstream_code="invalid_input",
        )
    return node_id, locale


def _project_i10_atlas_node(
    payload: Any,
    args: dict[str, Any],
    spec: Mapping[str, Any],
) -> dict[str, Any]:
    """Exact projection for accepted I10-SWE ``i10.atlas.get_node`` r2."""
    node_id, locale = _validate_i10_args(args)
    nodes_key = spec.get("nodes_key", "nodes")
    if not isinstance(payload, Mapping) or not isinstance(payload.get(nodes_key), list):
        raise CustodiumError(
            UPSTREAM_ERROR,
            "seed is not an atlas seed",
            upstream_code="upstream_malformed",
        )
    nodes = payload[nodes_key]
    node = next((n for n in nodes if isinstance(n, Mapping) and n.get("id") == node_id), None)
    if node is None:
        raise CustodiumError(
            NOT_FOUND,
            "no atlas node with this id",
            upstream_code="not_found",
        )
    max_children = int(spec.get("max_children", 10))
    max_sources = int(spec.get("max_sources", 5))
    children = [
        n["id"]
        for n in nodes
        if isinstance(n, Mapping) and n.get("parentId") == node_id and isinstance(n.get("id"), str)
    ][:max_children]
    try:
        title_map = node["title"]
        desc_map = node["description"]
        if not isinstance(title_map, Mapping) or not isinstance(desc_map, Mapping):
            raise TypeError("title/description must be locale maps")
        raw_title = title_map[locale]
        raw_desc = desc_map[locale]
        if not isinstance(raw_title, str) or not isinstance(raw_desc, str):
            raise TypeError("localized title/description must be strings")
        raw_sources = node.get("sources", [])
        if not isinstance(raw_sources, list):
            raise TypeError("sources must be a list")
        sources = []
        for s in raw_sources[:max_sources]:
            if not isinstance(s, Mapping) or not isinstance(s.get("publisher"), str) or not isinstance(s.get("url"), str):
                raise TypeError("source entry malformed")
            sources.append({"publisher": s["publisher"][:200], "url": s["url"][:500]})
        metadata = node.get("metadata")
        if metadata is None:
            metadata = {}
        if not isinstance(metadata, Mapping):
            raise TypeError("metadata must be an object")
        evidence_status = str(metadata.get("evidence_status", "NOT_MEASURED"))[:32]
        out = {
            "id": node["id"],
            "parent_id": node.get("parentId"),
            "depth": node["depth"],
            "domain_id": node["domainId"],
            "locale": locale,
            "title": raw_title[:300],
            "description": raw_desc[:1200],
            "sources": sources,
            "child_ids": children,
            "evidence_status": evidence_status,
        }
    except (KeyError, TypeError, ValueError):
        raise CustodiumError(
            UPSTREAM_ERROR,
            "upstream atlas node is malformed",
            upstream_code="upstream_malformed",
        ) from None
    return out


def _matches_filters(
    item: Any,
    filters: list[Mapping[str, Any]],
    args: Mapping[str, Any],
) -> bool:
    if not isinstance(item, Mapping):
        return False
    for rule in filters:
        arg_name = rule.get("arg")
        if arg_name is not None and (arg_name not in args or args[arg_name] is None):
            if rule.get("required", False):
                return False
            continue
        expected = args[arg_name] if arg_name is not None else rule.get("equals")
        found, actual = _lookup_path(item, rule.get("field"))
        if not found or actual != expected:
            return False
    return True


def _apply_field_spec(target: Any, field_spec: Any) -> Any:
    if isinstance(field_spec, str):
        found, val = _lookup_path(target, field_spec)
        if not found:
            raise CustodiumError(
                UPSTREAM_ERROR,
                f"upstream response is missing projected field {field_spec!r}",
                upstream_code="upstream_malformed",
            )
        return val
    if not isinstance(field_spec, Mapping):
        raise CustodiumError(UPSTREAM_ERROR, "invalid projection field specification")
    found, val = _lookup_path(target, field_spec.get("path"))
    if not found:
        if "default" in field_spec:
            val = field_spec["default"]
        else:
            raise CustodiumError(
                UPSTREAM_ERROR,
                f"upstream response is missing projected field {field_spec.get('path')!r}",
                upstream_code="upstream_malformed",
            )
    max_length = field_spec.get("max_length")
    if max_length is not None and isinstance(val, str):
        val = val[: int(max_length)]
    max_items = field_spec.get("max_items")
    if max_items is not None and isinstance(val, list):
        val = val[: int(max_items)]
    return val


def _project_select_fields(
    payload: Any,
    args: Mapping[str, Any],
    spec: Mapping[str, Any],
) -> dict[str, Any]:
    """Generic bounded field projection over a JSON object or single matched array record."""
    found, root = _lookup_path(payload, spec.get("root_path"))
    if not found:
        raise CustodiumError(
            UPSTREAM_ERROR,
            "upstream response is missing projection root",
            upstream_code="upstream_malformed",
        )
    target = root
    match_rules = spec.get("match")
    if match_rules is not None:
        if not isinstance(root, list):
            raise CustodiumError(
                UPSTREAM_ERROR,
                "upstream projection root must be a list when match rules are configured",
                upstream_code="upstream_malformed",
            )
        target = next((item for item in root if _matches_filters(item, match_rules, args)), None)
        if target is None:
            raise CustodiumError(NOT_FOUND, "no matching record found", upstream_code="not_found")
    if not isinstance(target, Mapping):
        raise CustodiumError(
            UPSTREAM_ERROR,
            "projected upstream target must be an object",
            upstream_code="upstream_malformed",
        )
    return {out_key: _apply_field_spec(target, field_spec) for out_key, field_spec in spec["fields"].items()}


def _project_collection_aggregate(
    payload: Any,
    args: Mapping[str, Any],
    spec: Mapping[str, Any],
) -> dict[str, Any]:
    """Generic bounded collection filter + aggregate projection (e.g. cubrim.benchmark.get_aggregate)."""
    found, rows = _lookup_path(payload, spec.get("collection_path"))
    if not found or not isinstance(rows, list):
        raise CustodiumError(
            UPSTREAM_ERROR,
            "upstream response is missing aggregate collection",
            upstream_code="upstream_malformed",
        )
    filters = spec.get("filters") or []
    matched = [item for item in rows if _matches_filters(item, filters, args)]
    if not matched and spec.get("not_found_on_empty", False):
        raise CustodiumError(NOT_FOUND, "no matching records found", upstream_code="not_found")
    out: dict[str, Any] = {}
    for arg_key, out_key in (spec.get("echo_args") or {}).items():
        if arg_key in args:
            out[out_key] = args[arg_key]
    for meta_out, meta_spec in (spec.get("metadata_fields") or {}).items():
        out[meta_out] = _apply_field_spec(payload, meta_spec)
    for metric in spec["metrics"]:
        name = metric["as"]
        op = metric["op"]
        if op == "count":
            out[name] = len(matched)
            continue
        values: list[float] = []
        for item in matched:
            ok, raw = _lookup_path(item, metric["field"])
            if not ok or raw is None:
                continue
            if isinstance(raw, bool) or not isinstance(raw, (int, float)) or not _is_finite_number(raw):
                raise CustodiumError(
                    UPSTREAM_ERROR,
                    f"non-numeric aggregate value at {metric['field']!r}",
                    upstream_code="upstream_malformed",
                )
            values.append(float(raw))
        if not values:
            out[name] = None
        elif op == "sum":
            out[name] = round(sum(values), int(metric.get("precision", 6)))
        elif op == "min":
            out[name] = min(values)
        elif op == "max":
            out[name] = max(values)
        elif op == "mean":
            out[name] = round(sum(values) / len(values), int(metric.get("precision", 6)))
    return out


def _validate_cubrim_overall_args(args: Any) -> None:
    """Defense-in-depth validation matching cubrim.benchmark.get_overall v1 input_schema."""
    if not isinstance(args, dict) or args:
        raise CustodiumError(
            INVALID_ARGUMENTS,
            "cubrim.benchmark.get_overall accepts no input arguments",
            upstream_code="invalid_input",
        )


def project_cubrim_overall(
    payload: Any,
    args: Mapping[str, Any],
    spec: Mapping[str, Any],
) -> dict[str, Any]:
    """Strict Cubrim-Brain C224 Option A projection for ``cubrim.benchmark.get_overall`` v1.

    Projects ONLY ``aggregate_overall`` as a non-empty mapping of finite nonnegative numeric ratios
    (or ``None`` for missing) with at least one measured numeric value, zero coercion or invented
    values, and keys validated strictly against ``archiver_order`` from the same payload.
    """
    _ = spec
    _validate_cubrim_overall_args(args)
    if not isinstance(payload, Mapping):
        raise CustodiumError(
            UPSTREAM_ERROR,
            "upstream benchmark payload must be a JSON object",
            upstream_code="upstream_malformed",
        )
    raw_order = payload.get("archiver_order")
    if not isinstance(raw_order, list) or not raw_order:
        raise CustodiumError(
            UPSTREAM_ERROR,
            "upstream benchmark payload is missing a non-empty archiver_order list",
            upstream_code="upstream_malformed",
        )
    allowed_order: list[str] = []
    allowed_set: set[str] = set()
    for item in raw_order:
        if (
            not isinstance(item, str)
            or not 1 <= len(item) <= 64
            or item != item.strip()
            or _has_surrogate(item)
            or item in allowed_set
        ):
            raise CustodiumError(
                UPSTREAM_ERROR,
                "upstream archiver_order contains invalid or duplicate archiver names",
                upstream_code="upstream_malformed",
            )
        allowed_set.add(item)
        allowed_order.append(item)

    raw_agg = payload.get("aggregate_overall")
    if not isinstance(raw_agg, Mapping) or not raw_agg:
        raise CustodiumError(
            UPSTREAM_ERROR,
            "upstream benchmark payload is missing a non-empty aggregate_overall object",
            upstream_code="upstream_malformed",
        )
    for key in raw_agg:
        if not isinstance(key, str) or _has_surrogate(key) or key not in allowed_set:
            raise CustodiumError(
                UPSTREAM_ERROR,
                "upstream aggregate_overall contains an archiver key not in archiver_order",
                upstream_code="upstream_malformed",
            )

    projected_agg: dict[str, int | float | None] = {}
    measured_count = 0
    for key in allowed_order:
        if key not in raw_agg:
            continue
        val = raw_agg[key]
        if val is None:
            projected_agg[key] = None
            continue
        if isinstance(val, bool) or not isinstance(val, (int, float)):
            raise CustodiumError(
                UPSTREAM_ERROR,
                f"upstream aggregate_overall value for {key!r} must be a number or null",
                upstream_code="upstream_malformed",
            )
        if not _is_finite_number(val) or val < 0:
            raise CustodiumError(
                UPSTREAM_ERROR,
                f"upstream aggregate_overall value for {key!r} must be finite and nonnegative",
                upstream_code="upstream_malformed",
            )
        projected_agg[key] = val
        measured_count += 1

    if measured_count < 1:
        raise CustodiumError(
            UPSTREAM_ERROR,
            "upstream aggregate_overall contains no measured numeric ratio",
            upstream_code="upstream_malformed",
        )
    return {"aggregate_overall": projected_agg}


class HttpProjectedReadAdapter:
    """Bounded read-only HTTP JSON projection adapter (``kind: "http_projected"``).

    Enforces registered origin/route containment, ``follow_redirects=False``, ``max_retries=0``,
    explicit finite timeout, streaming upstream byte ceiling, declarative JSON projection,
    and strict UTF-8 serialized output byte ceiling before returning any data.
    """

    def __init__(self, client: httpx.Client | None = None) -> None:
        self._client = client or httpx.Client(
            follow_redirects=False,
            transport=httpx.HTTPTransport(retries=0),
        )

    def invoke(self, operation: dict, args: dict, ctx: CallContext) -> Any:
        ex = operation["exec"]
        if ex.get("risk_class") != "read" or ex.get("idempotency") != "read_only":
            raise CustodiumError(
                UPSTREAM_ERROR,
                "the projected HTTP adapter performs read_only reads only",
            )
        raw_cfg = ex["adapter"].get("config")
        cfg = check_http_projected_config(raw_cfg, "registered operation", UPSTREAM_ERROR)
        projection = cfg["projection"]

        # Defense-in-depth argument check before touching any secret or network socket.
        if projection["kind"] == "i10_atlas_node":
            _validate_i10_args(args)
        elif projection["kind"] == "cubrim_overall":
            _validate_cubrim_overall_args(args)

        path = cfg["path"]
        for name in list(args):
            token = "{" + name + "}"
            if token in path:
                value = quote(str(args[name]), safe="")
                if value in (".", "..", ""):
                    raise CustodiumError(UPSTREAM_ERROR, f"argument {name} cannot fill a path segment")
                path = path.replace(token, value)
        if "{" in path:
            raise CustodiumError(UPSTREAM_ERROR, "a path parameter has no argument")
        target = contained_target(cfg["base_url"], path, UPSTREAM_ERROR)

        params: dict[str, str] = {}
        for qname, arg in (raw_cfg.get("query") or {}).items():
            if arg in args and args[arg] is not None:
                v = args[arg]
                params[qname] = (
                    json.dumps(v)
                    if isinstance(v, (dict, list))
                    else (str(v).lower() if isinstance(v, bool) else str(v))
                )
        params.update(cfg["fixed_query"])

        headers = {"Accept": "application/json", "User-Agent": cfg["user_agent"]}
        auth = raw_cfg.get("auth")
        personal = caller_binding(operation, ctx.actor) if auth else None
        if auth:
            try:
                secret = ctx.secrets.resolve(personal["secret_ref"] if personal else auth["secret_ref"])
            except KeyError:
                raise CustodiumError(UNAVAILABLE, "the binding's secret reference could not be resolved") from None
            scheme = auth.get("scheme")
            headers[auth.get("header", "Authorization")] = f"{scheme} {secret}" if scheme else secret

        max_upstream_bytes = cfg["max_upstream_bytes"]
        buf = bytearray()
        try:
            with self._client.stream(
                "GET",
                target,
                params=params,
                headers=headers,
                timeout=cfg["timeout_s"],
                follow_redirects=False,
            ) as resp:
                # Only 2xx is a result (or strictly HTTP 200 when exact_status_200 is enabled);
                # 3xx redirects are never followed and their body is never read.
                status_ok = (
                    resp.status_code == 200
                    if cfg["exact_status_200"]
                    else 200 <= resp.status_code < 300
                )
                if not status_ok:
                    raise CustodiumError(
                        UPSTREAM_ERROR,
                        f"upstream returned HTTP {resp.status_code}",
                        status=resp.status_code,
                        upstream_code="upstream_unavailable",
                    )
                content_length = resp.headers.get("content-length")
                if content_length is not None:
                    try:
                        declared = int(content_length.strip())
                    except ValueError:
                        declared = -1
                    if declared > max_upstream_bytes:
                        raise CustodiumError(
                            UPSTREAM_ERROR,
                            f"upstream response exceeds byte limit ({max_upstream_bytes})",
                            upstream_code="upstream_malformed",
                            max_upstream_bytes=max_upstream_bytes,
                        )
                for chunk in resp.iter_bytes():
                    if not chunk:
                        continue
                    if len(buf) + len(chunk) > max_upstream_bytes:
                        raise CustodiumError(
                            UPSTREAM_ERROR,
                            f"upstream response exceeds byte limit ({max_upstream_bytes})",
                            upstream_code="upstream_malformed",
                            max_upstream_bytes=max_upstream_bytes,
                        )
                    buf.extend(chunk)
        except CustodiumError:
            raise
        except httpx.HTTPError as exc:
            raise CustodiumError(
                UPSTREAM_ERROR,
                f"upstream request failed: {type(exc).__name__}",
                upstream_code="upstream_unavailable",
            ) from None

        try:
            if projection["kind"] == "cubrim_overall":
                payload = strict_loads(bytes(buf))
            else:
                payload = json.loads(buf.decode("utf-8"))
        except (UnicodeDecodeError, ValueError, OverflowError):
            raise CustodiumError(
                UPSTREAM_ERROR,
                "upstream returned malformed JSON",
                upstream_code="upstream_malformed",
            ) from None

        if personal is not None:
            seen = payload.get(personal["identity_field"]) if isinstance(payload, Mapping) else None
            if not isinstance(seen, str) or len(seen) > MAX_IDENTITY or seen != personal["identity"]:
                raise CustodiumError(
                    UPSTREAM_ERROR,
                    "the target answered as a different identity than the one bound to this caller; "
                    "the answer was discarded",
                )

        kind = projection["kind"]
        if kind == "i10_atlas_node":
            projected = _project_i10_atlas_node(payload, args, projection)
        elif kind == "select_fields":
            projected = _project_select_fields(payload, args, projection)
        elif kind == "collection_aggregate":
            projected = _project_collection_aggregate(payload, args, projection)
        elif kind == "cubrim_overall":
            projected = project_cubrim_overall(payload, args, projection)
        else:  # pragma: no cover - guarded by check_http_projected_config
            raise CustodiumError(UPSTREAM_ERROR, f"unsupported projection kind {kind!r}")

        try:
            encoded = json.dumps(projected, ensure_ascii=False, allow_nan=False).encode("utf-8")
        except (TypeError, ValueError, OverflowError, UnicodeEncodeError):
            raise CustodiumError(
                UPSTREAM_ERROR,
                "projected upstream response cannot be encoded as valid UTF-8 JSON",
                upstream_code="upstream_malformed",
            ) from None
        max_output_bytes = cfg["max_output_bytes"]
        if len(encoded) > max_output_bytes:
            raise CustodiumError(
                BUDGET_EXCEEDED,
                f"result is {len(encoded)} UTF-8 bytes, limit {max_output_bytes}",
                upstream_code="result_too_large",
                result_bytes=len(encoded),
                max_output_bytes=max_output_bytes,
            )
        return projected

    def reconcile(self, operation: dict, args: dict, ctx: CallContext) -> tuple[bool, Any]:
        return (False, None)
