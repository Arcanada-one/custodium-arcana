"""Bounded HTTP text/XML/HTML read adapter for external Custodium producers.

Implements the Custodium ``Adapter`` protocol (``invoke`` and ``reconcile``) for read-only
HTTP endpoints serving Atom XML, Sitemap XML, or HTML documents whose raw payload must be
bounded, parsed with pure stdlib parsers, and projected into a strictly bounded typed JSON
object before release:
- ``kc_atom_journal``: ``kc.journal.list_published`` r2 (Atom 1.0 feed)
- ``sitemap_routes``: ``foodammo.catalog.list_routes`` v1/r3 (XML sitemap with greatest-prefix
  compact UTF-8 byte budget)
- ``talomnia_roadmap_stage``: ``talomnia.roadmap.stage.get`` rev 1 (strict HTML stage extractor)

Security and operational invariants:
- Reuses Custodium's registered-origin and route containment guards from ``custodium.adapters``
  and SSRF/limit validators from ``custodium.adapters_http_projected``.
- Read-only enforcement: refuses any operation whose ``risk_class != "read"`` or
  ``idempotency != "read_only"`` before touching the network.
- Pre-fetch input validation: rejects invalid arguments before resolving any secret or opening
  a network socket.
- Zero redirects (``follow_redirects=False`` passed per request even on injected clients;
  3xx responses are refused immediately without reading their body).
- Zero retries (``max_retries == 0``, ``httpx.HTTPTransport(retries=0)``, no retry loop).
- Explicit finite timeout ceiling and streaming upstream byte cap enforced before full buffering
  or XML/HTML parsing (no truncation; oversize upstream fails closed).
- Rejects XML DOCTYPE/ENTITY declarations before ``xml.etree.ElementTree.fromstring``.
- Explicit UTF-8 serialized output byte cap enforced before release.
- Zero secret exposure: optional auth resolves through ``CallContext.secrets`` only after route
  and argument validation, and no secret value ever appears in outputs or error messages.
"""

from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET
from collections.abc import Callable, Mapping
from datetime import datetime, timezone
from html.parser import HTMLParser
from typing import Any
from urllib.parse import quote

import httpx

from .adapters import (
    caller_binding,
    check_base_url,
    check_fixed_query,
    check_path_template,
    contained_target,
)
from .adapters_http_projected import (
    ABSOLUTE_MAX_OUTPUT_BYTES,
    ABSOLUTE_MAX_UPSTREAM_BYTES,
    DEFAULT_MAX_OUTPUT_BYTES,
    DEFAULT_TIMEOUT_S,
    _check_non_private_https_host,
    _check_positive_int,
    _check_timeout,
)
from .errors import (
    BUDGET_EXCEEDED,
    INVALID_ARGUMENTS,
    INVALID_REQUEST,
    UNAVAILABLE,
    UPSTREAM_ERROR,
    CustodiumError,
)
from .ports import CallContext


HTTP_TEXT_ADAPTER_KIND = "http_text"

DEFAULT_MAX_TEXT_UPSTREAM_BYTES = 1 * 1024 * 1024  # 1 MiB

_SUPPORTED_EXTRACTORS: frozenset[str] = frozenset(
    {"kc_atom_journal", "sitemap_routes", "talomnia_roadmap_stage"}
)

_ATOM_NS = "http://www.w3.org/2005/Atom"
_ATOM_NS_MAP = {"a": _ATOM_NS, "m": "http://search.yahoo.com/mrss/"}
_SITEMAP_NS = "http://www.sitemaps.org/schemas/sitemap/0.9"

_KC_DEFAULT_LOCALES: tuple[str, ...] = ("en", "ru", "zh-Hans")
_RFC3339_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})\Z"
)
_XML_FORBIDDEN_DECL_RE = re.compile(rb"<!\s*(?:DOCTYPE|ENTITY)\b", re.IGNORECASE)

_FA_PREFIX_RE = re.compile(r"^/[a-z0-9/-]{0,64}\Z")
_FA_PATH_RE = re.compile(r"^/[a-z0-9/-]{0,127}\Z")

_TALOMNIA_DEFAULT_STAGES: tuple[str, ...] = ("P1", "P2", "P3", "P4", "P5")
_TALOMNIA_INERT_TAGS: frozenset[str] = frozenset(
    "script style template textarea title noscript xmp iframe noembed noframes plaintext".split()
)
_TALOMNIA_VOID_TAGS: frozenset[str] = frozenset(
    "area base br col embed hr img input link meta param source track wbr".split()
)
# Pure-ASCII escape form of the C437 Russian stamp grammar: "Etap <stage_id> [middle-dot] Redaktsiya <rev>"
_TALOMNIA_STAMP_PREFIX = "\u042d\u0442\u0430\u043f "
_TALOMNIA_STAMP_MIDDLE = " \u00b7 \u0420\u0435\u0434\u0430\u043a\u0446\u0438\u044f "

_DEFAULT_ACCEPT_BY_EXTRACTOR: dict[str, str] = {
    "kc_atom_journal": "application/atom+xml, application/xml, text/xml",
    "sitemap_routes": "application/xml, text/xml",
    "talomnia_roadmap_stage": "text/html",
}


def _compact_json_utf8(value: Any) -> bytes:
    """Deterministic compact UTF-8 JSON serializer (sorted keys, no insignificant whitespace)."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _is_rfc3339_datetime(value: str) -> bool:
    if not isinstance(value, str) or not _RFC3339_RE.fullmatch(value):
        return False
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return False
    return parsed.tzinfo is not None and parsed.utcoffset() is not None


def _check_canonical_origin(value: Any, name: str, where: str, code: str) -> str:
    origin = check_base_url(value, f"{where}.{name}", code)
    _check_non_private_https_host(origin, f"{where}.{name}", code)
    if not origin.startswith("https://"):
        raise CustodiumError(code, f"{where}: {name} must be an https origin")
    return origin


def _check_canonical_url(value: Any, name: str, where: str, code: str) -> str:
    if not isinstance(value, str) or not value.startswith("https://") or "?" in value or "#" in value:
        raise CustodiumError(code, f"{where}: {name} must be an https URL without query or fragment")
    _check_non_private_https_host(value, f"{where}.{name}", code)
    return value


def _check_string_list(value: Any, name: str, where: str, code: str) -> tuple[str, ...]:
    if not isinstance(value, list) or not value or not all(isinstance(v, str) and v for v in value):
        raise CustodiumError(code, f"{where}: {name} must be a non-empty list of non-empty strings")
    return tuple(value)


def check_http_text_config(
    cfg: object,
    where: str,
    code: str = INVALID_REQUEST,
) -> dict[str, Any]:
    """Validate an ``http_text`` adapter config block; fails closed on any unsafe setting."""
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
        cfg.get("max_upstream_bytes", DEFAULT_MAX_TEXT_UPSTREAM_BYTES),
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
    extractor = cfg.get("extractor")
    if not isinstance(extractor, dict) or extractor.get("kind") not in _SUPPORTED_EXTRACTORS:
        raise CustodiumError(
            code,
            f"{where}: extractor.kind must be one of {sorted(_SUPPORTED_EXTRACTORS)}",
        )
    kind = extractor["kind"]
    normalized_extractor: dict[str, Any] = {"kind": kind}

    if kind == "kc_atom_journal":
        normalized_extractor["canonical_origin"] = _check_canonical_origin(
            extractor.get("canonical_origin", "https://contract.place"),
            "extractor.canonical_origin",
            where,
            code,
        )
        normalized_extractor["allowed_locales"] = _check_string_list(
            extractor.get("allowed_locales", list(_KC_DEFAULT_LOCALES)),
            "extractor.allowed_locales",
            where,
            code,
        )
        max_limit = _check_positive_int(
            extractor.get("max_limit", 20),
            "extractor.max_limit",
            maximum=100,
            where=where,
            code=code,
        )
        default_limit = _check_positive_int(
            extractor.get("default_limit", 10),
            "extractor.default_limit",
            maximum=max_limit,
            where=where,
            code=code,
        )
        normalized_extractor["max_limit"] = max_limit
        normalized_extractor["default_limit"] = default_limit
    elif kind == "sitemap_routes":
        canonical_origin = _check_canonical_origin(
            extractor.get("canonical_origin", "https://foodamunition.group"),
            "extractor.canonical_origin",
            where,
            code,
        )
        canonical_source_url = _check_canonical_url(
            extractor.get("canonical_source_url", f"{canonical_origin}/sitemap.xml"),
            "extractor.canonical_source_url",
            where,
            code,
        )
        default_prefix = extractor.get("default_prefix", "/")
        if not isinstance(default_prefix, str) or not _FA_PREFIX_RE.fullmatch(default_prefix):
            raise CustodiumError(code, f"{where}: extractor.default_prefix must match {_FA_PREFIX_RE.pattern}")
        max_limit = _check_positive_int(
            extractor.get("max_limit", 50),
            "extractor.max_limit",
            maximum=50,
            where=where,
            code=code,
        )
        default_limit = _check_positive_int(
            extractor.get("default_limit", max_limit),
            "extractor.default_limit",
            maximum=max_limit,
            where=where,
            code=code,
        )
        normalized_extractor["canonical_origin"] = canonical_origin
        normalized_extractor["canonical_source_url"] = canonical_source_url
        normalized_extractor["default_prefix"] = default_prefix
        normalized_extractor["max_limit"] = max_limit
        normalized_extractor["default_limit"] = default_limit
    elif kind == "talomnia_roadmap_stage":
        normalized_extractor["canonical_source_url"] = _check_canonical_url(
            extractor.get("canonical_source_url", "https://talomnia.com/ru/roadmap/"),
            "extractor.canonical_source_url",
            where,
            code,
        )
        normalized_extractor["allowed_stages"] = _check_string_list(
            extractor.get("allowed_stages", list(_TALOMNIA_DEFAULT_STAGES)),
            "extractor.allowed_stages",
            where,
            code,
        )
        normalized_extractor["max_input_bytes"] = _check_positive_int(
            extractor.get("max_input_bytes", 128),
            "extractor.max_input_bytes",
            maximum=4096,
            where=where,
            code=code,
        )

    user_agent = cfg.get("user_agent", "custodium/0.1")
    if not isinstance(user_agent, str) or not 1 <= len(user_agent) <= 128 or "\r" in user_agent or "\n" in user_agent:
        raise CustodiumError(code, f"{where}: user_agent must be a single-line string of 1-128 characters")

    accept = cfg.get("accept", _DEFAULT_ACCEPT_BY_EXTRACTOR[kind])
    if not isinstance(accept, str) or not 1 <= len(accept) <= 128 or "\r" in accept or "\n" in accept:
        raise CustodiumError(code, f"{where}: accept must be a single-line string of 1-128 characters")

    allowed_cts: tuple[str, ...] | None = None
    if "allowed_content_types" in cfg:
        raw_cts = _check_string_list(cfg["allowed_content_types"], "allowed_content_types", where, code)
        allowed_cts = tuple(ct.strip().lower() for ct in raw_cts)

    return {
        "base_url": base,
        "path": path,
        "fixed_query": fixed_query,
        "timeout_s": timeout_s,
        "max_retries": 0,
        "max_upstream_bytes": max_upstream_bytes,
        "max_output_bytes": max_output_bytes,
        "extractor": normalized_extractor,
        "user_agent": user_agent,
        "accept": accept,
        "allowed_content_types": allowed_cts,
    }


def _validate_kc_args(args: Any, spec: Mapping[str, Any]) -> tuple[str, int]:
    """Defense-in-depth argument check for ``kc.journal.list_published`` r2."""
    if not isinstance(args, dict):
        raise CustodiumError(INVALID_ARGUMENTS, "arguments must be an object", upstream_code="invalid_input")
    extra = set(args) - {"locale", "limit"}
    if extra or "locale" not in args:
        raise CustodiumError(
            INVALID_ARGUMENTS,
            "allowed keys: locale (required), limit",
            upstream_code="invalid_input",
        )
    locale = args["locale"]
    allowed_locales = spec["allowed_locales"]
    if not isinstance(locale, str) or locale not in allowed_locales:
        raise CustodiumError(
            INVALID_ARGUMENTS,
            f"locale must be one of {', '.join(allowed_locales)}",
            upstream_code="invalid_input",
        )
    limit = args["limit"] if "limit" in args else spec["default_limit"]
    max_limit = int(spec["max_limit"])
    if type(limit) is not int or not 1 <= limit <= max_limit:
        raise CustodiumError(
            INVALID_ARGUMENTS,
            f"limit must be an integer 1..{max_limit}",
            upstream_code="invalid_input",
        )
    return locale, limit


def _validate_sitemap_args(args: Any, spec: Mapping[str, Any]) -> tuple[str, int]:
    """Defense-in-depth argument check for ``foodammo.catalog.list_routes`` v1/r3."""
    if not isinstance(args, dict):
        raise CustodiumError(INVALID_ARGUMENTS, "arguments must be an object", upstream_code="invalid_input")
    extra = set(args) - {"prefix", "limit"}
    if extra:
        raise CustodiumError(
            INVALID_ARGUMENTS,
            "allowed keys: prefix, limit",
            upstream_code="invalid_input",
        )
    prefix = args["prefix"] if "prefix" in args else spec["default_prefix"]
    if not isinstance(prefix, str) or not _FA_PREFIX_RE.fullmatch(prefix):
        raise CustodiumError(
            INVALID_ARGUMENTS,
            "prefix must match ^/[a-z0-9/-]{0,64}$",
            upstream_code="invalid_input",
        )
    limit = args["limit"] if "limit" in args else spec["default_limit"]
    max_limit = int(spec["max_limit"])
    if type(limit) is not int or not 1 <= limit <= max_limit:
        raise CustodiumError(
            INVALID_ARGUMENTS,
            f"limit must be an integer 1..{max_limit}",
            upstream_code="invalid_input",
        )
    return prefix, limit


def _validate_talomnia_args(args: Any, spec: Mapping[str, Any]) -> str:
    """Defense-in-depth argument check for ``talomnia.roadmap.stage.get`` rev 1."""
    if not isinstance(args, dict):
        raise CustodiumError(INVALID_ARGUMENTS, "arguments must be an object", upstream_code="invalid_input")
    if set(args) != {"stage_id"}:
        raise CustodiumError(
            INVALID_ARGUMENTS,
            "stage_id is the only allowed argument",
            upstream_code="invalid_input",
        )
    try:
        raw_input_bytes = len(_compact_json_utf8(args))
    except (TypeError, ValueError):
        raise CustodiumError(INVALID_ARGUMENTS, "invalid arguments", upstream_code="invalid_input") from None
    if raw_input_bytes > int(spec["max_input_bytes"]):
        raise CustodiumError(
            INVALID_ARGUMENTS,
            f"input exceeds {spec['max_input_bytes']} UTF-8 bytes",
            upstream_code="invalid_input",
        )
    stage_id = args["stage_id"]
    allowed_stages = spec["allowed_stages"]
    if not isinstance(stage_id, str) or stage_id not in allowed_stages:
        raise CustodiumError(
            INVALID_ARGUMENTS,
            f"stage_id must be one of {', '.join(allowed_stages)}",
            upstream_code="invalid_input",
        )
    return stage_id


def _parse_xml_strict(body: bytes, *, what: str) -> ET.Element:
    """Parse strict UTF-8 XML while rejecting DTD/ENTITY declarations."""
    if _XML_FORBIDDEN_DECL_RE.search(body):
        raise CustodiumError(
            UPSTREAM_ERROR,
            f"{what} contains forbidden XML DTD/ENTITY declaration",
            upstream_code="upstream_malformed",
        )
    try:
        text = body.decode("utf-8", errors="strict")
    except UnicodeError:
        raise CustodiumError(
            UPSTREAM_ERROR,
            f"{what} is not valid UTF-8",
            upstream_code="upstream_malformed",
        ) from None
    try:
        return ET.fromstring(text)
    except ET.ParseError:
        raise CustodiumError(
            UPSTREAM_ERROR,
            f"{what} is not well-formed XML",
            upstream_code="upstream_malformed",
        ) from None


def extract_kc_atom_journal(
    body: bytes,
    *,
    locale: str,
    limit: int,
    canonical_origin: str,
    observed_at: datetime,
    max_output_bytes: int = 40960,
) -> dict[str, Any]:
    """Parse a bounded Atom 1.0 feed for ``kc.journal.list_published`` r2."""
    if not isinstance(observed_at, datetime) or observed_at.utcoffset() is None:
        raise CustodiumError(UPSTREAM_ERROR, "missing trusted UTC timestamp", upstream_code="upstream_malformed")
    root = _parse_xml_strict(body, what="Atom feed")
    if root.tag != f"{{{_ATOM_NS}}}feed":
        raise CustodiumError(
            UPSTREAM_ERROR,
            "root element is not an Atom <feed>",
            upstream_code="upstream_malformed",
        )
    url_re = re.compile(
        r"^" + re.escape(canonical_origin) + r"/" + re.escape(locale) + r"/journal/[a-z0-9-]+/\Z"
    )
    cover_re = re.compile(r"^" + re.escape(canonical_origin) + r"/assets/[a-z0-9-]+\.webp\Z")
    items: list[dict[str, str]] = []
    for entry in root.findall("a:entry", _ATOM_NS_MAP)[:limit]:
        link = entry.find("a:link[@rel='alternate']", _ATOM_NS_MAP)
        href = (link.get("href", "") if link is not None else "").strip()
        title = (entry.findtext("a:title", "", _ATOM_NS_MAP) or "").strip()[:300]
        published = (entry.findtext("a:published", "", _ATOM_NS_MAP) or "").strip()
        summary = (entry.findtext("a:summary", "", _ATOM_NS_MAP) or "").strip()[:1200]
        if not href or len(href) > 200 or not url_re.fullmatch(href):
            raise CustodiumError(
                UPSTREAM_ERROR,
                "entry URL outside the requested locale or pattern",
                upstream_code="upstream_malformed",
            )
        if not title or not _is_rfc3339_datetime(published):
            raise CustodiumError(
                UPSTREAM_ERROR,
                "entry lacks a title or an RFC 3339 published timestamp",
                upstream_code="upstream_malformed",
            )
        item: dict[str, str] = {
            "url": href,
            "title": title,
            "published": published,
            "summary": summary,
        }
        thumb = entry.find("m:thumbnail", _ATOM_NS_MAP)
        if thumb is not None:
            cover = (thumb.get("url", "") or "").strip()
            if len(cover) <= 200 and cover_re.fullmatch(cover):
                item["cover_url"] = cover
        items.append(item)

    result = {
        "locale": locale,
        "source_url": f"{canonical_origin}/{locale}/journal/atom.xml",
        "retrieved_at": observed_at.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "order": "feed order, newest published first",
        "complete": False,
        "items": items,
    }
    encoded = json.dumps(result, ensure_ascii=False).encode("utf-8")
    if len(encoded) > max_output_bytes:
        raise CustodiumError(
            BUDGET_EXCEEDED,
            f"result is {len(encoded)} UTF-8 bytes, limit {max_output_bytes}",
            upstream_code="result_too_large",
            result_bytes=len(encoded),
            max_output_bytes=max_output_bytes,
        )
    return result


def extract_sitemap_routes(
    body: bytes,
    *,
    prefix: str,
    limit: int,
    canonical_origin: str,
    canonical_source_url: str,
    max_limit: int = 50,
    max_output_bytes: int = 8192,
) -> dict[str, Any]:
    """Parse a bounded XML sitemap for ``foodammo.catalog.list_routes`` v1/r3.

    Enforces canonical origin containment, deduplication, UTF-8 codepoint lexicographic sorting,
    and the r3 greatest sorted prefix rule under compact sorted UTF-8 JSON <= ``max_output_bytes``.
    """
    root = _parse_xml_strict(body, what="XML sitemap")
    if root.tag != f"{{{_SITEMAP_NS}}}urlset":
        raise CustodiumError(
            UPSTREAM_ERROR,
            "root element is not a sitemap <urlset>",
            upstream_code="upstream_malformed",
        )

    url_tag = f"{{{_SITEMAP_NS}}}url"
    loc_tag = f"{{{_SITEMAP_NS}}}loc"
    dedup: dict[str, str] = {}
    for child in root:
        if child.tag != url_tag:
            raise CustodiumError(
                UPSTREAM_ERROR,
                "unexpected element inside sitemap <urlset>",
                upstream_code="upstream_malformed",
            )
        locs = [el for el in child if el.tag == loc_tag]
        if len(locs) != 1 or not isinstance(locs[0].text, str):
            raise CustodiumError(
                UPSTREAM_ERROR,
                "sitemap <url> entry must contain exactly one <loc>",
                upstream_code="upstream_malformed",
            )
        raw_loc = locs[0].text.strip()
        if not raw_loc.startswith(canonical_origin + "/"):
            raise CustodiumError(
                UPSTREAM_ERROR,
                "sitemap <loc> is non-canonical or foreign-origin",
                upstream_code="upstream_malformed",
            )
        route_path = raw_loc[len(canonical_origin):]
        if not _FA_PATH_RE.fullmatch(route_path) or len(raw_loc) > 256:
            raise CustodiumError(
                UPSTREAM_ERROR,
                "sitemap <loc> path violates canonical route grammar",
                upstream_code="upstream_malformed",
            )
        canonical_url = canonical_origin + route_path
        if canonical_url != raw_loc:
            raise CustodiumError(
                UPSTREAM_ERROR,
                "sitemap <loc> does not equal canonical_origin + path",
                upstream_code="upstream_malformed",
            )
        dedup[route_path] = canonical_url

    matched = [
        {"path": p, "url": dedup[p]}
        for p in sorted(dedup)
        if p.startswith(prefix)
    ]
    total_count = len(matched)
    cap = min(limit, max_limit, total_count)

    def _build(count: int) -> dict[str, Any]:
        return {
            "source_url": canonical_source_url,
            "http_status": 200,
            "total_count": total_count,
            "returned_count": count,
            "truncated": total_count > count,
            "routes": matched[:count],
        }

    # Check empty-overflow condition first: if even n=0 exceeds budget, fail closed with no payload.
    empty_payload = _build(0)
    empty_bytes = len(_compact_json_utf8(empty_payload))
    if empty_bytes > max_output_bytes:
        raise CustodiumError(
            BUDGET_EXCEEDED,
            f"empty result payload is {empty_bytes} UTF-8 bytes, limit {max_output_bytes}",
            upstream_code="result_too_large",
            result_bytes=empty_bytes,
            max_output_bytes=max_output_bytes,
        )

    # Select the greatest sorted prefix n <= min(limit, max_limit, total_count) fitting <= max_output_bytes.
    for count in range(cap, -1, -1):
        candidate = _build(count)
        if len(_compact_json_utf8(candidate)) <= max_output_bytes:
            return candidate

    # Unreachable because count == 0 was checked above.
    raise CustodiumError(
        BUDGET_EXCEEDED,
        f"result exceeds {max_output_bytes} UTF-8 bytes",
        upstream_code="result_too_large",
        max_output_bytes=max_output_bytes,
    )


class _TalomniaSourceMismatch(ValueError):
    """Internal marker for any C437 HTML extraction mismatch."""


class _TalomniaStageParser(HTMLParser):
    """Exact stdlib HTMLParser state machine for Talomnia C437 roadmap stages."""

    def __init__(self, stage_id: str) -> None:
        super().__init__(convert_charrefs=True)
        self.stage = stage_id
        self.count = 0
        self.stack: list[str] = []
        self.headers = 0
        self.fields: dict[str, list[str]] = {}
        self.capture: str | None = None
        self.inert: str | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if self.inert is not None:
            if tag == self.inert:
                raise _TalomniaSourceMismatch("nested inert markup")
            return
        if not self.stack and tag in _TALOMNIA_INERT_TAGS:
            self.inert = tag
            return
        if self.stack and tag in _TALOMNIA_INERT_TAGS:
            raise _TalomniaSourceMismatch("unexpected inert markup in stage")
        ids = [v for k, v in attrs if k == "data-roadmap-stage"]
        if tag == "article" and self.stage in ids:
            self.count += 1
            if len(ids) != 1 or self.count != 1 or self.stack:
                raise _TalomniaSourceMismatch("ambiguous stage")
            self.stack.append(tag)
            return
        if not self.stack:
            return
        if self.capture is not None:
            raise _TalomniaSourceMismatch("unexpected markup in field")
        if tag == "article":
            raise _TalomniaSourceMismatch("nested article")
        if self.stack == ["article"] and tag == "header":
            self.headers += 1
        if self.stack == ["article", "header"]:
            classes = [v for k, v in attrs if k == "class"]
            field = (
                "title"
                if tag == "h2"
                else (
                    "stamp"
                    if tag == "p" and any("stamp" in (v or "").split() for v in classes)
                    else None
                )
            )
            if field is not None:
                if field in self.fields or len(classes) > 1:
                    raise _TalomniaSourceMismatch("ambiguous field")
                self.fields[field] = []
                self.capture = field
        if tag not in _TALOMNIA_VOID_TAGS:
            self.stack.append(tag)

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.handle_starttag(tag, attrs)
        if tag not in _TALOMNIA_VOID_TAGS:
            self.handle_endtag(tag)

    def handle_endtag(self, tag: str) -> None:
        if self.inert is not None:
            if tag == self.inert:
                self.inert = None
            return
        if not self.stack:
            return
        if self.stack[-1] != tag:
            raise _TalomniaSourceMismatch("unbalanced stage markup")
        if self.capture is not None:
            self.capture = None
        self.stack.pop()

    def handle_data(self, data: str) -> None:
        if self.capture is not None:
            self.fields[self.capture].append(data)


def extract_talomnia_roadmap_stage(
    body: bytes,
    *,
    stage_id: str,
    canonical_source_url: str,
    observed_at: datetime,
    allowed_stages: tuple[str, ...] = _TALOMNIA_DEFAULT_STAGES,
    max_upstream_bytes: int = 1_048_576,
    max_output_bytes: int = 2048,
) -> dict[str, Any]:
    """Extract one roadmap stage from strict UTF-8 HTML per Talomnia C437."""
    if not isinstance(stage_id, str) or stage_id not in allowed_stages:
        raise CustodiumError(INVALID_ARGUMENTS, "invalid stage_id", upstream_code="invalid_input")
    if not isinstance(body, bytes) or len(body) > max_upstream_bytes:
        raise CustodiumError(
            UPSTREAM_ERROR,
            f"upstream response exceeds byte limit ({max_upstream_bytes})",
            upstream_code="upstream_oversize",
            max_upstream_bytes=max_upstream_bytes,
        )
    if not isinstance(observed_at, datetime) or observed_at.utcoffset() is None:
        raise CustodiumError(
            UPSTREAM_ERROR,
            "missing trusted UTC observation timestamp",
            upstream_code="upstream_malformed",
        )
    try:
        decoded = body.decode("utf-8", errors="strict")
    except UnicodeError:
        raise CustodiumError(
            UPSTREAM_ERROR,
            "upstream HTML is not valid UTF-8",
            upstream_code="upstream_malformed",
        ) from None

    parser = _TalomniaStageParser(stage_id)
    try:
        parser.feed(decoded)
        parser.close()
    except _TalomniaSourceMismatch as exc:
        raise CustodiumError(
            UPSTREAM_ERROR,
            f"upstream roadmap HTML mismatch: {exc}",
            upstream_code="upstream_malformed",
        ) from None

    if (
        parser.count != 1
        or parser.stack
        or parser.inert is not None
        or parser.headers != 1
        or set(parser.fields) != {"stamp", "title"}
    ):
        raise CustodiumError(
            UPSTREAM_ERROR,
            "missing or ambiguous roadmap stage fields",
            upstream_code="upstream_malformed",
        )

    stamp = " ".join("".join(parser.fields["stamp"]).split())
    title = " ".join("".join(parser.fields["title"]).split())
    pattern = (
        re.escape(_TALOMNIA_STAMP_PREFIX + stage_id + _TALOMNIA_STAMP_MIDDLE)
        + r"([1-9][0-9]{0,9})"
    )
    match = re.fullmatch(pattern, stamp)
    if not match or not 1 <= int(match[1]) <= 2_147_483_647 or not 1 <= len(title) <= 200:
        raise CustodiumError(
            UPSTREAM_ERROR,
            "invalid roadmap stage revision or title",
            upstream_code="upstream_malformed",
        )

    observed_iso = (
        observed_at.astimezone(timezone.utc)
        .isoformat(timespec="seconds")
        .replace("+00:00", "Z")
    )
    result = {
        "stage_id": stage_id,
        "revision": int(match[1]),
        "title_ru": title,
        "source_url": canonical_source_url,
        "observed_at": observed_iso,
    }
    encoded = _compact_json_utf8(result)
    if len(encoded) > max_output_bytes:
        raise CustodiumError(
            BUDGET_EXCEEDED,
            f"result is {len(encoded)} UTF-8 bytes, limit {max_output_bytes}",
            upstream_code="result_too_large",
            result_bytes=len(encoded),
            max_output_bytes=max_output_bytes,
        )
    return result


class HttpTextReadAdapter:
    """Bounded read-only HTTP XML/Atom/Sitemap/HTML extractor adapter (``kind: "http_text"``)."""

    def __init__(
        self,
        client: httpx.Client | None = None,
        now_fn: Callable[[], datetime] | None = None,
    ) -> None:
        self._client = client or httpx.Client(
            follow_redirects=False,
            transport=httpx.HTTPTransport(retries=0),
        )
        self._now_fn = now_fn or (lambda: datetime.now(timezone.utc))

    def invoke(self, operation: dict, args: dict, ctx: CallContext) -> Any:
        ex = operation["exec"]
        if ex.get("risk_class") != "read" or ex.get("idempotency") != "read_only":
            raise CustodiumError(
                UPSTREAM_ERROR,
                "the HTTP text adapter performs read_only reads only",
            )
        raw_cfg = ex["adapter"].get("config")
        cfg = check_http_text_config(raw_cfg, "registered operation", UPSTREAM_ERROR)
        extractor = cfg["extractor"]
        kind = extractor["kind"]

        # Pre-fetch defense-in-depth argument validation before any secret or network call.
        if kind == "kc_atom_journal":
            kc_locale, kc_limit = _validate_kc_args(args, extractor)
            path_args: dict[str, Any] = {"locale": kc_locale}
        elif kind == "sitemap_routes":
            fa_prefix, fa_limit = _validate_sitemap_args(args, extractor)
            path_args = {}
        elif kind == "talomnia_roadmap_stage":
            tal_stage_id = _validate_talomnia_args(args, extractor)
            path_args = {}
        else:  # pragma: no cover - guarded by check_http_text_config
            raise CustodiumError(UPSTREAM_ERROR, f"unsupported extractor kind {kind!r}")

        path = cfg["path"]
        for name, raw_val in path_args.items():
            token = "{" + name + "}"
            if token in path:
                value = quote(str(raw_val), safe="")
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

        headers = {"Accept": cfg["accept"], "User-Agent": cfg["user_agent"]}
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
        allowed_cts = cfg["allowed_content_types"]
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
                if 300 <= resp.status_code < 400:
                    raise CustodiumError(
                        UPSTREAM_ERROR,
                        f"upstream returned HTTP {resp.status_code} redirect",
                        status=resp.status_code,
                        upstream_code="upstream_redirect",
                    )
                if resp.status_code != 200:
                    raise CustodiumError(
                        UPSTREAM_ERROR,
                        f"upstream returned HTTP {resp.status_code}",
                        status=resp.status_code,
                        upstream_code="upstream_unavailable",
                    )
                if allowed_cts is not None:
                    raw_ct = resp.headers.get("content-type", "")
                    media_type = raw_ct.split(";", 1)[0].strip().lower()
                    if media_type not in allowed_cts:
                        raise CustodiumError(
                            UPSTREAM_ERROR,
                            f"unexpected upstream Content-Type {media_type!r}",
                            upstream_code="upstream_malformed",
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
                            upstream_code="upstream_oversize",
                            max_upstream_bytes=max_upstream_bytes,
                        )
                for chunk in resp.iter_bytes():
                    if not chunk:
                        continue
                    if len(buf) + len(chunk) > max_upstream_bytes:
                        raise CustodiumError(
                            UPSTREAM_ERROR,
                            f"upstream response exceeds byte limit ({max_upstream_bytes})",
                            upstream_code="upstream_oversize",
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

        raw_bytes = bytes(buf)
        observed_at = self._now_fn()
        max_output_bytes = cfg["max_output_bytes"]

        if kind == "kc_atom_journal":
            return extract_kc_atom_journal(
                raw_bytes,
                locale=kc_locale,
                limit=kc_limit,
                canonical_origin=extractor["canonical_origin"],
                observed_at=observed_at,
                max_output_bytes=max_output_bytes,
            )
        if kind == "sitemap_routes":
            return extract_sitemap_routes(
                raw_bytes,
                prefix=fa_prefix,
                limit=fa_limit,
                canonical_origin=extractor["canonical_origin"],
                canonical_source_url=extractor["canonical_source_url"],
                max_limit=int(extractor["max_limit"]),
                max_output_bytes=max_output_bytes,
            )
        return extract_talomnia_roadmap_stage(
            raw_bytes,
            stage_id=tal_stage_id,
            canonical_source_url=extractor["canonical_source_url"],
            observed_at=observed_at,
            allowed_stages=extractor["allowed_stages"],
            max_upstream_bytes=max_upstream_bytes,
            max_output_bytes=max_output_bytes,
        )

    def reconcile(self, operation: dict, args: dict, ctx: CallContext) -> tuple[bool, Any]:
        return (False, None)
