"""KB-01: Authorized Registry -> Scrutator/Search Projection & Stale-Index Revocation Safety.

Implements bounded, generation-tracked projection of Custodium catalog entities (projects,
operations, programs) and authorized Talomnia/knowledge references into a pluggable
SearchIndexClient (in-memory or HTTP Scrutator), paired with a fail-closed live authority
guard and kb.projection.search/1 Gateway adapter.

Security invariants:
- Search/projection hits NEVER confer execution rights (admitted_for_execution is always False).
- Every candidate hit from a search index is re-verified against live Catalog, PolicyPort,
  and KnowledgeReferenceStore before release or selection.
- Revoked, archived, invalidated, or incompatible sources are blocked even when a stale or
  lagging index still serves them.
- Index outages and missed outbox events produce either an explicit stale_unavailable state
  or a declared bounded authoritative fallback (still non-authorizing).
- Secrets are never hardcoded, logged, or placed in projection documents or receipts.
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import os
import re
import socket
import tempfile
import threading
import time
import urllib.parse
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Iterable, Mapping, Protocol

import httpx
import uvicorn
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client

from . import PROFILE, TOOL_NAMES, __version__
from .adapters import check_base_url
from .auth_arcana_port import AuthArcanaAuthPort
from .catalog import (
    LIFECYCLE_MANAGE_SCOPE,
    Catalog,
    LifecycleAuthority,
    _check_id,
    now,
    signature,
    verify_lifecycle_authority,
)
from .digest import digest, digest_bytes
from .errors import (
    AUTHZ_DENIED,
    INCOMPATIBLE_OPERATION,
    INVALID_REQUEST,
    NOT_FOUND,
    STALE_CONTRACT,
    UNAVAILABLE,
    CustodiumError,
)
from .gateway import Gateway
from .ports import Actor, CallContext, FilePolicy, MemorySecrets, PolicyPort, SecretsPort
from .server import create_app

KB_PROJECTION_DOC_SCHEMA = "custodium.kb-projection-document/1"
KB_PROJECTION_GEN_SCHEMA = "custodium.kb-projection-generation/1"
KB_QUAL_RECEIPT_SCHEMA = "custodium.kb01-qualification-receipt/1"
KB_SEARCH_INTERFACE_ID = "kb.projection.search/1"
KB_PUBLISH_SCOPE = "custodium.kb.projection:publish"
KB_WORK_ITEM_ID = "f9983804-20a3-4c5b-ad5e-a6fce0ee1790"
NOT_MEASURED = "NOT_MEASURED"
DEFAULT_SCRUTATOR_SOURCE_PREFIX = "custodium/projections"
SCRUTATOR_WRITE_MODES: tuple[str, ...] = ("feeder", "project")
SCRUTATOR_MAX_SEARCH_LIMIT = 50
_SCRUTATOR_DOC_ID_RE = re.compile(r"^[0-9a-f]{16}$")
_SCRUTATOR_SHA256_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_SCRUTATOR_SCORE_KINDS: tuple[str, ...] = ("rrf", "colbert_rerank")
_PROJECTION_JSON_START = "<!-- custodium-projection-json:start -->"
_PROJECTION_JSON_END = "<!-- custodium-projection-json:end -->"

VALID_KINDS: tuple[str, ...] = ("project", "operation", "program", "reference")
VALID_VISIBILITIES: tuple[str, ...] = ("public", "workspace", "scoped")
VALID_FALLBACK_MODES: tuple[str, ...] = ("stale_unavailable", "bounded_authoritative")
REFERENCE_LIFECYCLE_ACTIONS: dict[str, str] = {
    "revoke": "revoked",
    "archive": "archived",
    "restore": "active",
}

MAX_SYNC_EVENTS = 500
MAX_BATCH_DOCS = 200
MAX_BATCH_BYTES = 1_048_576
MAX_FALLBACK_RECORDS = 20
MAX_SEARCH_LIMIT = 20
DEFAULT_HTTP_TIMEOUT_S = 5.0
MAX_HTTP_RESPONSE_BYTES = 1_048_576

_TOKEN_RE = re.compile(r"[a-z0-9]+")


def _tokens(text: str) -> set[str]:
    return set(_TOKEN_RE.findall(text.lower()))


def _canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _check_non_empty_str(value: Any, name: str, max_len: int = 256) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > max_len:
        raise CustodiumError(INVALID_REQUEST, f"{name} must be a non-empty string (max {max_len} chars)")
    return value.strip()


# ---------------------------------------------------------------------------
# Knowledge / Talomnia reference store (authorized source of versioned refs)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class KnowledgeReference:
    """Versioned Talomnia / knowledge reference record."""

    reference_id: str
    namespace: str
    revision: str
    title: str
    purpose: str
    owner: str
    visibility: str
    source_system: str
    source_uri: str
    content_digest: str
    authority_subject: str
    project_id: str | None = None
    tags: tuple[str, ...] = ()
    depends_on_project_id: str | None = None
    depends_on_interface_id: str | None = None
    state: str = "active"
    event_seq: int = 0
    updated_at: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "reference_id": self.reference_id,
            "namespace": self.namespace,
            "project_id": self.project_id,
            "revision": self.revision,
            "title": self.title,
            "purpose": self.purpose,
            "owner": self.owner,
            "visibility": self.visibility,
            "provenance": {
                "source_system": self.source_system,
                "source_uri": self.source_uri,
                "content_digest": self.content_digest,
                "authority_subject": self.authority_subject,
                "depends_on_project_id": self.depends_on_project_id,
                "depends_on_interface_id": self.depends_on_interface_id,
            },
            "tags": list(self.tags),
            "depends_on_project_id": self.depends_on_project_id,
            "depends_on_interface_id": self.depends_on_interface_id,
            "state": self.state,
            "event_seq": self.event_seq,
            "updated_at": self.updated_at,
        }


class KnowledgeReferenceStore:
    """Authorized, monotonic store for versioned Talomnia / knowledge references."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._current: dict[str, KnowledgeReference] = {}
        self._revisions: dict[tuple[str, str], str] = {}
        self._lifecycle_digests: dict[tuple[str, int], str] = {}
        self._events: list[dict[str, Any]] = []
        self._seq = 0

    def publish(
        self,
        *,
        reference_id: str,
        namespace: str,
        revision: str,
        title: str,
        purpose: str,
        owner: str,
        visibility: str,
        source_uri: str,
        content_digest: str,
        authority: LifecycleAuthority | None,
        source_system: str = "talomnia",
        project_id: str | None = None,
        tags: Iterable[str] = (),
        depends_on_project_id: str | None = None,
        depends_on_interface_id: str | None = None,
    ) -> dict[str, Any]:
        """Publish a versioned knowledge reference after verifying publication authority."""
        subject, scope = verify_lifecycle_authority(
            authority,
            required_scope=KB_PUBLISH_SCOPE,
            action="publish_reference",
        )
        rid = _check_id(reference_id, "reference_id")
        ns = _check_id(namespace, "namespace")
        pid = _check_id(project_id, "project_id") if project_id is not None else None
        dep_pid = _check_id(depends_on_project_id, "depends_on_project_id") if depends_on_project_id is not None else None
        dep_iid = _check_id(depends_on_interface_id, "depends_on_interface_id") if depends_on_interface_id is not None else None
        rev = _check_non_empty_str(revision, "revision", 128)
        ttl = _check_non_empty_str(title, "title", 200)
        purp = _check_non_empty_str(purpose, "purpose", 512)
        own = _check_non_empty_str(owner, "owner", 128)
        src_sys = _check_non_empty_str(source_system, "source_system", 64)
        src_uri = _check_non_empty_str(source_uri, "source_uri", 256)
        cdig = _check_non_empty_str(content_digest, "content_digest", 128)
        if visibility not in VALID_VISIBILITIES:
            raise CustodiumError(INVALID_REQUEST, f"visibility must be one of {', '.join(VALID_VISIBILITIES)}")
        norm_tags = tuple(sorted({_check_non_empty_str(t, "tag", 64) for t in tags}))

        payload_digest = digest(
            {
                "reference_id": rid,
                "namespace": ns,
                "project_id": pid,
                "revision": rev,
                "title": ttl,
                "purpose": purp,
                "owner": own,
                "visibility": visibility,
                "source_system": src_sys,
                "source_uri": src_uri,
                "content_digest": cdig,
                "tags": list(norm_tags),
                "depends_on_project_id": dep_pid,
                "depends_on_interface_id": dep_iid,
            }
        )

        with self._lock:
            existing_rev_digest = self._revisions.get((rid, rev))
            cur = self._current.get(rid)
            if existing_rev_digest is not None:
                if existing_rev_digest != payload_digest:
                    raise CustodiumError(
                        INVALID_REQUEST,
                        f"reference {rid} revision {rev} is immutable; publish a new revision",
                        reference_id=rid,
                        revision=rev,
                    )
                if cur is not None and cur.revision == rev and cur.state == "active":
                    return {
                        "reference_id": rid,
                        "revision": rev,
                        "changed": False,
                        "ref_seq": self._seq,
                        "authority_subject": subject,
                        "authority_scope": scope,
                    }
            if cur is not None and cur.namespace != ns:
                raise CustodiumError(
                    INVALID_REQUEST,
                    f"reference {rid} is bound to namespace {cur.namespace}; cannot reassign",
                    reference_id=rid,
                )
            stamp = now()
            ref = KnowledgeReference(
                reference_id=rid,
                namespace=ns,
                project_id=pid,
                revision=rev,
                title=ttl,
                purpose=purp,
                owner=own,
                visibility=visibility,
                source_system=src_sys,
                source_uri=src_uri,
                content_digest=cdig,
                authority_subject=subject,
                tags=norm_tags,
                depends_on_project_id=dep_pid,
                depends_on_interface_id=dep_iid,
                state="active",
                event_seq=cur.event_seq if cur else 0,
                updated_at=stamp,
            )
            self._revisions[(rid, rev)] = payload_digest
            self._current[rid] = ref
            self._seq += 1
            self._events.append(
                {
                    "seq": self._seq,
                    "kind": "reference_published",
                    "reference_id": rid,
                    "namespace": ns,
                    "project_id": pid,
                    "revision": rev,
                    "content_digest": cdig,
                    "authority_subject": subject,
                    "occurred_at": stamp,
                }
            )
            return {
                "reference_id": rid,
                "revision": rev,
                "changed": True,
                "ref_seq": self._seq,
                "authority_subject": subject,
                "authority_scope": scope,
            }

    def apply_lifecycle(
        self,
        reference_id: str,
        *,
        action: str,
        event_seq: int,
        authority: LifecycleAuthority | None,
        reason: str = "",
    ) -> dict[str, Any]:
        """Apply a monotonic revoke/archive/restore event to a knowledge reference."""
        subject, scope = verify_lifecycle_authority(
            authority,
            required_scope=KB_PUBLISH_SCOPE,
            action=f"reference_{action}",
        )
        rid = _check_id(reference_id, "reference_id")
        if action not in REFERENCE_LIFECYCLE_ACTIONS:
            raise CustodiumError(
                INVALID_REQUEST,
                f"action must be one of {', '.join(sorted(REFERENCE_LIFECYCLE_ACTIONS))}",
            )
        if type(event_seq) is not int or event_seq < 1:
            raise CustodiumError(INVALID_REQUEST, "event_seq must be a positive integer")
        if not isinstance(reason, str):
            raise CustodiumError(INVALID_REQUEST, "reason must be a string")

        target_state = REFERENCE_LIFECYCLE_ACTIONS[action]
        ev_digest = digest(
            {
                "reference_id": rid,
                "action": action,
                "event_seq": event_seq,
                "reason": reason,
                "authority_subject": subject,
                "authority_scope": scope,
            }
        )
        with self._lock:
            cur = self._current.get(rid)
            if cur is None:
                raise CustodiumError(NOT_FOUND, f"reference {rid} does not exist", reference_id=rid)
            prev_digest = self._lifecycle_digests.get((rid, event_seq))
            if event_seq == cur.event_seq and prev_digest == ev_digest:
                return {
                    "reference_id": rid,
                    "state": cur.state,
                    "event_seq": cur.event_seq,
                    "changed": False,
                    "duplicate": True,
                    "ref_seq": self._seq,
                }
            if event_seq <= cur.event_seq:
                raise CustodiumError(
                    STALE_CONTRACT,
                    f"stale or conflicting lifecycle event for reference {rid}: seq {event_seq} <= {cur.event_seq}",
                    reference_id=rid,
                    current_event_seq=cur.event_seq,
                    provided_event_seq=event_seq,
                )
            stamp = now()
            updated = KnowledgeReference(
                reference_id=cur.reference_id,
                namespace=cur.namespace,
                project_id=cur.project_id,
                revision=cur.revision,
                title=cur.title,
                purpose=cur.purpose,
                owner=cur.owner,
                visibility=cur.visibility,
                source_system=cur.source_system,
                source_uri=cur.source_uri,
                content_digest=cur.content_digest,
                authority_subject=subject,
                tags=cur.tags,
                depends_on_project_id=cur.depends_on_project_id,
                depends_on_interface_id=cur.depends_on_interface_id,
                state=target_state,
                event_seq=event_seq,
                updated_at=stamp,
            )
            self._current[rid] = updated
            self._lifecycle_digests[(rid, event_seq)] = ev_digest
            self._seq += 1
            outbox_kind = "reference_restored" if action == "restore" else f"reference_{target_state}"
            self._events.append(
                {
                    "seq": self._seq,
                    "kind": outbox_kind,
                    "reference_id": rid,
                    "namespace": cur.namespace,
                    "project_id": cur.project_id,
                    "revision": cur.revision,
                    "state": target_state,
                    "event_seq": event_seq,
                    "reason": reason,
                    "authority_subject": subject,
                    "occurred_at": stamp,
                }
            )
            return {
                "reference_id": rid,
                "state": target_state,
                "event_seq": event_seq,
                "changed": True,
                "duplicate": False,
                "ref_seq": self._seq,
            }

    def get(self, reference_id: str) -> KnowledgeReference | None:
        with self._lock:
            return self._current.get(reference_id)

    def active_references(self, namespace: str | None = None) -> list[KnowledgeReference]:
        with self._lock:
            refs = [
                r
                for r in self._current.values()
                if r.state == "active" and (namespace is None or r.namespace == namespace)
            ]
            return sorted(refs, key=lambda r: r.reference_id)

    def all_references(self, namespace: str | None = None) -> list[KnowledgeReference]:
        with self._lock:
            refs = [r for r in self._current.values() if namespace is None or r.namespace == namespace]
            return sorted(refs, key=lambda r: r.reference_id)

    def current_seq(self) -> int:
        with self._lock:
            return self._seq

    def events_since(self, seq: int = 0, limit: int = MAX_SYNC_EVENTS) -> list[dict[str, Any]]:
        with self._lock:
            return [dict(e) for e in self._events if e["seq"] > seq][:limit]

    def snapshot_digest(self, namespace: str | None = None) -> str:
        with self._lock:
            rows = [
                (
                    r.reference_id,
                    r.namespace,
                    r.project_id,
                    r.revision,
                    r.content_digest,
                    r.state,
                    r.visibility,
                    r.owner,
                )
                for r in sorted(self._current.values(), key=lambda x: x.reference_id)
                if r.state == "active" and (namespace is None or r.namespace == namespace)
            ]
            return digest({"references": rows})


# ---------------------------------------------------------------------------
# SearchIndexClient interface + InMemory and HTTP Scrutator implementations
# ---------------------------------------------------------------------------


class SearchIndexUnavailableError(RuntimeError):
    """Raised when the search index is unreachable, returns 5xx/redirect, or times out."""


@dataclass(frozen=True)
class IndexGenerationState:
    namespace: str
    generation: str
    catalog_seq: int
    ref_seq: int
    snapshot_digest: str
    doc_count: int
    updated_at: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "namespace": self.namespace,
            "generation": self.generation,
            "catalog_seq": self.catalog_seq,
            "ref_seq": self.ref_seq,
            "snapshot_digest": self.snapshot_digest,
            "doc_count": self.doc_count,
            "updated_at": self.updated_at,
        }


@dataclass(frozen=True)
class IndexWriteReceipt:
    namespace: str
    generation: str
    catalog_seq: int
    ref_seq: int
    snapshot_digest: str
    upserted: int
    deleted: int
    batch_bytes: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "namespace": self.namespace,
            "generation": self.generation,
            "catalog_seq": self.catalog_seq,
            "ref_seq": self.ref_seq,
            "snapshot_digest": self.snapshot_digest,
            "upserted": self.upserted,
            "deleted": self.deleted,
            "batch_bytes": self.batch_bytes,
        }


@dataclass(frozen=True)
class IndexSearchResponse:
    namespace: str
    generation: str
    catalog_seq: int
    ref_seq: int
    snapshot_digest: str
    items: list[dict[str, Any]]


class SearchIndexClient(Protocol):
    """Pluggable search index client interface (in-memory or HTTP Scrutator)."""

    def upsert_batch(
        self,
        namespace: str,
        generation: str,
        catalog_seq: int,
        ref_seq: int,
        snapshot_digest: str,
        documents: list[dict[str, Any]],
    ) -> IndexWriteReceipt: ...

    def delete_batch(
        self,
        namespace: str,
        generation: str,
        catalog_seq: int,
        ref_seq: int,
        snapshot_digest: str,
        doc_ids: list[str],
    ) -> IndexWriteReceipt: ...

    def readback_generation(self, namespace: str) -> IndexGenerationState | None: ...

    def search(
        self,
        namespace: str,
        query: str,
        *,
        kind: str | None = None,
        limit: int = 10,
        project_ids: set[str] | None = None,
    ) -> IndexSearchResponse: ...

    def get_document(self, namespace: str, doc_id: str) -> dict[str, Any] | None: ...


class InMemorySearchIndexClient:
    """Deterministic in-memory Scrutator-compatible search index with fault-injection hooks."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._docs: dict[str, dict[str, dict[str, Any]]] = {}
        self._gen: dict[str, IndexGenerationState] = {}
        self._unavailable = False
        self._unavailable_reason = "index unavailable"
        self.counters: dict[str, int] = {"upserts": 0, "deletes": 0, "readbacks": 0, "searches": 0, "gets": 0}

    def set_unavailable(self, unavailable: bool, reason: str = "index unavailable") -> None:
        with self._lock:
            self._unavailable = bool(unavailable)
            self._unavailable_reason = str(reason)

    def inject_stale_document(self, namespace: str, doc: dict[str, Any]) -> None:
        """Test/qualification hook: inject an outdated document without updating live Catalog."""
        with self._lock:
            ns_docs = self._docs.setdefault(namespace, {})
            ns_docs[doc["id"]] = json.loads(_canonical_json(doc))

    def set_reported_generation(
        self,
        namespace: str,
        *,
        generation: str,
        catalog_seq: int,
        ref_seq: int,
        snapshot_digest: str,
    ) -> None:
        """Test/qualification hook: override reported generation (e.g. simulate spoofed/stale header)."""
        with self._lock:
            doc_count = len(self._docs.get(namespace, {}))
            self._gen[namespace] = IndexGenerationState(
                namespace=namespace,
                generation=generation,
                catalog_seq=catalog_seq,
                ref_seq=ref_seq,
                snapshot_digest=snapshot_digest,
                doc_count=doc_count,
                updated_at=now(),
            )

    def _check_available(self) -> None:
        if self._unavailable:
            raise SearchIndexUnavailableError(self._unavailable_reason)

    def upsert_batch(
        self,
        namespace: str,
        generation: str,
        catalog_seq: int,
        ref_seq: int,
        snapshot_digest: str,
        documents: list[dict[str, Any]],
    ) -> IndexWriteReceipt:
        raw = _canonical_json(documents).encode("utf-8")
        if len(raw) > MAX_BATCH_BYTES:
            raise CustodiumError(INVALID_REQUEST, f"projection batch exceeds {MAX_BATCH_BYTES} bytes")
        with self._lock:
            self._check_available()
            self.counters["upserts"] += 1
            ns_docs = self._docs.setdefault(namespace, {})
            for doc in documents:
                _validate_projection_doc(doc)
                ns_docs[doc["id"]] = json.loads(_canonical_json(doc))
            self._gen[namespace] = IndexGenerationState(
                namespace=namespace,
                generation=generation,
                catalog_seq=catalog_seq,
                ref_seq=ref_seq,
                snapshot_digest=snapshot_digest,
                doc_count=len(ns_docs),
                updated_at=now(),
            )
            return IndexWriteReceipt(
                namespace=namespace,
                generation=generation,
                catalog_seq=catalog_seq,
                ref_seq=ref_seq,
                snapshot_digest=snapshot_digest,
                upserted=len(documents),
                deleted=0,
                batch_bytes=len(raw),
            )

    def delete_batch(
        self,
        namespace: str,
        generation: str,
        catalog_seq: int,
        ref_seq: int,
        snapshot_digest: str,
        doc_ids: list[str],
    ) -> IndexWriteReceipt:
        raw = _canonical_json(doc_ids).encode("utf-8")
        with self._lock:
            self._check_available()
            self.counters["deletes"] += 1
            ns_docs = self._docs.setdefault(namespace, {})
            deleted = 0
            for did in doc_ids:
                if did in ns_docs:
                    del ns_docs[did]
                    deleted += 1
            self._gen[namespace] = IndexGenerationState(
                namespace=namespace,
                generation=generation,
                catalog_seq=catalog_seq,
                ref_seq=ref_seq,
                snapshot_digest=snapshot_digest,
                doc_count=len(ns_docs),
                updated_at=now(),
            )
            return IndexWriteReceipt(
                namespace=namespace,
                generation=generation,
                catalog_seq=catalog_seq,
                ref_seq=ref_seq,
                snapshot_digest=snapshot_digest,
                upserted=0,
                deleted=deleted,
                batch_bytes=len(raw),
            )

    def readback_generation(self, namespace: str) -> IndexGenerationState | None:
        with self._lock:
            self._check_available()
            self.counters["readbacks"] += 1
            return self._gen.get(namespace)

    def get_document(self, namespace: str, doc_id: str) -> dict[str, Any] | None:
        with self._lock:
            self._check_available()
            self.counters["gets"] += 1
            doc = self._docs.get(namespace, {}).get(doc_id)
            return None if doc is None else json.loads(_canonical_json(doc))

    def search(
        self,
        namespace: str,
        query: str,
        *,
        kind: str | None = None,
        limit: int = 10,
        project_ids: set[str] | None = None,
    ) -> IndexSearchResponse:
        with self._lock:
            self._check_available()
            self.counters["searches"] += 1
            state = self._gen.get(namespace)
            if state is None:
                return IndexSearchResponse(
                    namespace=namespace,
                    generation="",
                    catalog_seq=0,
                    ref_seq=0,
                    snapshot_digest="",
                    items=[],
                )
            q_stripped = query.strip()
            q_tokens = _tokens(q_stripped)
            lim = max(1, min(int(limit), MAX_SEARCH_LIMIT))
            scored: list[tuple[int, str, dict[str, Any]]] = []
            for doc in self._docs.get(namespace, {}).values():
                if kind is not None and doc.get("kind") != kind:
                    continue
                if project_ids is not None:
                    doc_pid = doc.get("project_id")
                    doc_pids = set(doc.get("project_ids") or [])
                    if doc_pid is not None:
                        if doc_pid not in project_ids:
                            continue
                    elif doc_pids:
                        if not (doc_pids & project_ids):
                            continue
                if doc["id"] == q_stripped:
                    score = 1000
                elif q_stripped == "*":
                    score = 1
                else:
                    haystack = " ".join(
                        [
                            str(doc.get("id", "")),
                            str(doc.get("title", "")),
                            str(doc.get("purpose", "")),
                            str(doc.get("owner", "")),
                            str(doc.get("project_id", "")),
                            " ".join(doc.get("tags") or []),
                            str(doc.get("searchable_text", "")),
                        ]
                    )
                    score = len(q_tokens & _tokens(haystack))
                if score > 0:
                    scored.append((score, doc["id"], json.loads(_canonical_json(doc))))
            scored.sort(key=lambda item: (-item[0], item[1]))
            return IndexSearchResponse(
                namespace=namespace,
                generation=state.generation,
                catalog_seq=state.catalog_seq,
                ref_seq=state.ref_seq,
                snapshot_digest=state.snapshot_digest,
                items=[item[2] for item in scored[:lim]],
            )


def compute_scrutator_doc_id(namespace: str, source_path: str) -> str:
    """Compute Scrutator v0.3.0 opaque 16-hex document ID: sha256(f'{namespace}|{source_path}')[:16]."""
    return hashlib.sha256(f"{namespace}|{source_path}".encode("utf-8")).hexdigest()[:16]


def compute_scrutator_content_hash(content: str) -> str:
    """Compute Scrutator v0.3.0 whole-document ingest content hash: 'sha256:<64-hex>'."""
    return "sha256:" + hashlib.sha256(content.encode("utf-8")).hexdigest()


def compute_scrutator_index_snapshot_id(doc_key: str, indexed_at: str) -> str:
    """Compute Scrutator v0.3.0 index_snapshot_id: sha256(f'{doc_key}|{indexed_at}')[:16]."""
    return hashlib.sha256(f"{doc_key}|{indexed_at}".encode("utf-8")).hexdigest()[:16]


def _check_scrutator_namespace(namespace: str) -> str:
    if (
        not isinstance(namespace, str)
        or not namespace.strip()
        or len(namespace) > 128
        or "/" in namespace
        or "\\" in namespace
        or ".." in namespace
        or "?" in namespace
        or "#" in namespace
    ):
        raise CustodiumError(INVALID_REQUEST, "invalid scrutator namespace")
    return namespace.strip()


def _normalize_source_prefix(prefix: str) -> str:
    if not isinstance(prefix, str) or not prefix.strip():
        raise ValueError("source_prefix must be a non-empty string")
    cleaned = prefix.strip().strip("/")
    if not cleaned or ".." in cleaned or "\\" in cleaned:
        raise ValueError("source_prefix must be a clean relative path")
    return cleaned


def projection_doc_source_path(
    namespace: str,
    doc_id: str,
    *,
    prefix: str = DEFAULT_SCRUTATOR_SOURCE_PREFIX,
) -> str:
    """Deterministic Scrutator source_path for a Custodium projection document."""
    ns = _check_scrutator_namespace(namespace)
    pref = _normalize_source_prefix(prefix)
    did = _check_non_empty_str(doc_id, "doc_id", 256)
    safe_id = urllib.parse.quote(did, safe="._-@")
    return f"{pref}/{ns}/docs/{safe_id}.md"


def projection_generation_source_path(
    namespace: str,
    *,
    prefix: str = DEFAULT_SCRUTATOR_SOURCE_PREFIX,
) -> str:
    """Deterministic Scrutator source_path for a namespace's generation manifest."""
    ns = _check_scrutator_namespace(namespace)
    pref = _normalize_source_prefix(prefix)
    return f"{pref}/{ns}/_generation.md"


def _sanitize_prose(value: str) -> str:
    return (
        str(value)
        .replace(_PROJECTION_JSON_START, "")
        .replace(_PROJECTION_JSON_END, "")
        .replace("\r", " ")
        .strip()
    )


def _render_projection_markdown(doc: Mapping[str, Any]) -> str:
    """Render a Custodium projection doc as a Scrutator markdown document with heading + canonical JSON."""
    _validate_projection_doc(doc)
    doc_id = _sanitize_prose(str(doc["id"]))
    title = _sanitize_prose(str(doc.get("title", "")))
    purpose = _sanitize_prose(str(doc.get("purpose", "")))
    tags = " ".join(_sanitize_prose(str(t)) for t in (doc.get("tags") or []))
    searchable = _sanitize_prose(str(doc.get("searchable_text", "")))
    lines = [
        f"# {doc_id}",
        "",
        f"{title} -- {purpose}".strip(),
        (
            f"namespace: {doc['namespace']} kind: {doc['kind']} revision: {doc['revision']} "
            f"owner: {doc['owner']} visibility: {doc['visibility']}"
        ),
    ]
    if tags:
        lines.append(f"tags: {tags}")
    if searchable:
        lines.append(searchable)
    lines.extend(
        [
            "",
            _PROJECTION_JSON_START,
            "```json",
            _canonical_json(doc),
            "```",
            _PROJECTION_JSON_END,
            "",
        ]
    )
    return "\n".join(lines)


def _render_generation_markdown(state: IndexGenerationState) -> str:
    """Render namespace generation state as a Scrutator markdown manifest document."""
    payload = {
        "schema": KB_PROJECTION_GEN_SCHEMA,
        "namespace": state.namespace,
        "generation": state.generation,
        "catalog_seq": int(state.catalog_seq),
        "ref_seq": int(state.ref_seq),
        "snapshot_digest": state.snapshot_digest,
        "doc_count": int(state.doc_count),
        "updated_at": state.updated_at,
        "admitted_for_execution": False,
    }
    return "\n".join(
        [
            f"# custodium-generation:{state.namespace}",
            "",
            f"generation: {state.generation}",
            "",
            _PROJECTION_JSON_START,
            "```json",
            _canonical_json(payload),
            "```",
            _PROJECTION_JSON_END,
            "",
        ]
    )


def _extract_embedded_json(content: str) -> dict[str, Any] | None:
    """Extract the canonical JSON object embedded inside a Custodium Scrutator markdown document."""
    if not isinstance(content, str):
        return None
    start_idx = content.rfind(_PROJECTION_JSON_START)
    if start_idx == -1:
        return None
    end_idx = content.find(_PROJECTION_JSON_END, start_idx + len(_PROJECTION_JSON_START))
    if end_idx == -1:
        return None
    block = content[start_idx + len(_PROJECTION_JSON_START) : end_idx].strip()
    if block.startswith("```json"):
        block = block[len("```json") :].strip()
    elif block.startswith("```"):
        block = block[3:].strip()
    if block.endswith("```"):
        block = block[:-3].strip()
    try:
        parsed = json.loads(block)
    except json.JSONDecodeError:
        return None
    return parsed if isinstance(parsed, dict) else None


@dataclass(frozen=True)
class ScrutatorIndexReceipt:
    """Typed response for Scrutator POST /v1/index or POST /v1/project/index."""

    chunks_indexed: int
    source_path: str
    namespace: str
    strategy_used: str
    source_id: str
    content_hash: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "chunks_indexed": self.chunks_indexed,
            "source_path": self.source_path,
            "namespace": self.namespace,
            "strategy_used": self.strategy_used,
            "source_id": self.source_id,
            "content_hash": self.content_hash,
        }


@dataclass(frozen=True)
class ScrutatorDeleteReceipt:
    """Typed response for Scrutator DELETE /v1/index or DELETE /v1/project/index."""

    namespace: str
    source_path: str
    chunks_deleted: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "namespace": self.namespace,
            "source_path": self.source_path,
            "chunks_deleted": self.chunks_deleted,
        }


@dataclass(frozen=True)
class ScrutatorSearchHit:
    """Typed hit from Scrutator POST /v1/search (non-authorizing by construction)."""

    chunk_id: str
    source_path: str
    source_type: str
    chunk_index: int
    score: float
    namespace: str
    source_id: str
    content_hash: str
    content: str = ""
    project: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)
    heading_hierarchy: list[str] = field(default_factory=list)
    citation: dict[str, Any] | None = None
    trust_tier: str = "curated"
    admitted_for_execution: bool = False

    def __post_init__(self) -> None:
        if self.admitted_for_execution is not False:
            raise ValueError("ScrutatorSearchHit must never set admitted_for_execution=True")


@dataclass(frozen=True)
class ScrutatorSearchResponse:
    """Typed response for Scrutator POST /v1/search."""

    results: list[ScrutatorSearchHit]
    total: int
    query: str
    search_time_ms: float


@dataclass(frozen=True)
class ScrutatorFetchResult:
    """Typed verified response for Scrutator POST /v1/fetch (non-authorizing by construction)."""

    source_id: str
    path: str
    content: str
    content_len_tokens: int
    content_hash: str
    index_snapshot_id: str
    indexed_at: str
    embedding_model_id: str
    namespace: str
    trust_class: str
    content_exact: bool
    stale: bool = False
    trust_tier: str = "curated"
    chunk_manifest: list[dict[str, Any]] = field(default_factory=list)
    admitted_for_execution: bool = False

    def __post_init__(self) -> None:
        if self.admitted_for_execution is not False:
            raise ValueError("ScrutatorFetchResult must never set admitted_for_execution=True")


class ScrutatorV03Client:
    """Fail-closed HTTP client speaking the exact live Arcanada-one/scrutator v0.3.0 wire API.

    Real Scrutator v0.3.0 routes (zero mock-only routes):
    - Write/ingest: POST /v1/index (X-KB-Feeder-Token) when write_mode='feeder',
      or POST /v1/project/index (Authorization: Bearer) when write_mode='project'.
    - Delete: DELETE /v1/index (X-KB-Rollback-Token) when write_mode='feeder',
      or DELETE /v1/project/index (Authorization: Bearer) when write_mode='project'.
    - Search: POST /v1/search (Authorization: Bearer).
    - Fetch/readback: POST /v1/fetch (Authorization: Bearer).
    - Chunks: GET /v1/chunks (Authorization: Bearer).

    Security invariants:
    - Validates base_url via custodium.adapters.check_base_url (https:// or loopback http:// only)
      at construction and again before every secret resolution.
    - Enforces follow_redirects=False and transport retries=0 (3xx refused fail-closed).
    - Resolves every credential strictly via SecretsPort at request time; missing or empty
      secrets raise CustodiumError(UNAVAILABLE) with zero HTTP requests sent.
    - Strictly enforces admitted_for_execution=False on every search/fetch hit and projection doc.
    """

    def __init__(
        self,
        base_url: str,
        *,
        secrets: SecretsPort,
        bearer_secret_ref: str | None = None,
        api_key_secret_ref: str | None = None,
        feeder_secret_ref: str | None = None,
        rollback_secret_ref: str | None = None,
        write_mode: str | None = None,
        auth_header: str = "Authorization",
        auth_scheme: str | None = "Bearer",
        source_prefix: str = DEFAULT_SCRUTATOR_SOURCE_PREFIX,
        timeout_s: float = DEFAULT_HTTP_TIMEOUT_S,
        http_client: httpx.Client | None = None,
    ) -> None:
        self._base_url = check_base_url(base_url, "scrutator_base_url")
        self._secrets = secrets

        effective_bearer = bearer_secret_ref if bearer_secret_ref is not None else api_key_secret_ref
        if effective_bearer is not None:
            if not isinstance(effective_bearer, str) or not effective_bearer.strip():
                raise ValueError("api_key_secret_ref / bearer_secret_ref must be a non-empty string")
            effective_bearer = effective_bearer.strip()
        if feeder_secret_ref is not None:
            if not isinstance(feeder_secret_ref, str) or not feeder_secret_ref.strip():
                raise ValueError("feeder_secret_ref must be a non-empty string")
            feeder_secret_ref = feeder_secret_ref.strip()
        if rollback_secret_ref is not None:
            if not isinstance(rollback_secret_ref, str) or not rollback_secret_ref.strip():
                raise ValueError("rollback_secret_ref must be a non-empty string")
            rollback_secret_ref = rollback_secret_ref.strip()

        if effective_bearer is None and feeder_secret_ref is None and rollback_secret_ref is None:
            raise ValueError("at least one secret reference must be configured")

        if write_mode is None:
            write_mode = "feeder" if (feeder_secret_ref is not None or rollback_secret_ref is not None) else "project"
        if write_mode not in SCRUTATOR_WRITE_MODES:
            raise ValueError(f"write_mode must be one of {SCRUTATOR_WRITE_MODES}")

        self._bearer_secret_ref = effective_bearer
        self._feeder_secret_ref = feeder_secret_ref
        self._rollback_secret_ref = rollback_secret_ref
        self._write_mode = write_mode
        self._auth_header = auth_header
        self._auth_scheme = auth_scheme
        self._source_prefix = _normalize_source_prefix(source_prefix)
        self._timeout_s = float(timeout_s)
        self._owns_client = http_client is None
        self._client = http_client or httpx.Client(
            follow_redirects=False,
            timeout=self._timeout_s,
            transport=httpx.HTTPTransport(retries=0),
        )
        self._tracked_doc_ids: dict[str, set[str]] = {}

    def close(self) -> None:
        if self._owns_client:
            self._client.close()

    def __enter__(self) -> "ScrutatorV03Client":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def _resolve_secret(self, secret_ref: str | None, purpose: str) -> str:
        # Re-verify base_url before resolving any credential.
        check_base_url(self._base_url, "scrutator_base_url")
        if not secret_ref:
            raise CustodiumError(UNAVAILABLE, f"scrutator {purpose} secret reference is not configured")
        try:
            secret = self._secrets.resolve(secret_ref)
        except KeyError:
            raise CustodiumError(
                UNAVAILABLE,
                f"scrutator {purpose} secret reference {secret_ref!r} is not mapped",
            ) from None
        if not isinstance(secret, str) or not secret:
            raise CustodiumError(UNAVAILABLE, f"scrutator {purpose} secret resolved to an empty value")
        return secret

    def _auth_headers(self, kind: str) -> dict[str, str]:
        headers: dict[str, str] = {
            "Accept": "application/json",
            "User-Agent": f"custodium-kb-projector/{__version__}",
        }
        if kind == "bearer":
            secret = self._resolve_secret(self._bearer_secret_ref, "bearer")
            headers[self._auth_header] = f"{self._auth_scheme} {secret}" if self._auth_scheme else secret
        elif kind == "feeder":
            secret = self._resolve_secret(self._feeder_secret_ref, "feeder")
            headers["X-KB-Feeder-Token"] = secret
        elif kind == "rollback":
            secret = self._resolve_secret(self._rollback_secret_ref, "rollback")
            headers["X-KB-Rollback-Token"] = secret
        else:
            raise ValueError(f"unsupported scrutator auth kind: {kind!r}")
        return headers

    def _request_json(
        self,
        method: str,
        path: str,
        *,
        auth_kind: str,
        payload: dict[str, Any] | None = None,
        params: dict[str, str] | None = None,
        allow_404: bool = False,
        expect_list: bool = False,
    ) -> Any:
        headers = self._auth_headers(auth_kind)
        body_bytes: bytes | None = None
        if payload is not None:
            headers["Content-Type"] = "application/json"
            body_bytes = _canonical_json(payload).encode("utf-8")
            if len(body_bytes) > MAX_BATCH_BYTES:
                raise CustodiumError(INVALID_REQUEST, f"scrutator request exceeds {MAX_BATCH_BYTES} bytes")
        url = f"{self._base_url}{path}"
        try:
            resp = self._client.request(
                method,
                url,
                headers=headers,
                content=body_bytes,
                params=params,
                follow_redirects=False,
                timeout=self._timeout_s,
            )
        except httpx.HTTPError as exc:
            raise SearchIndexUnavailableError(f"scrutator transport error: {type(exc).__name__}") from None
        if 300 <= resp.status_code < 400:
            raise SearchIndexUnavailableError(f"scrutator redirect refused: HTTP {resp.status_code}")
        if resp.status_code == 404 and allow_404:
            return None
        if resp.status_code < 200 or resp.status_code >= 300:
            raise SearchIndexUnavailableError(f"scrutator HTTP error: {resp.status_code}")
        raw = resp.content
        if len(raw) > MAX_HTTP_RESPONSE_BYTES:
            raise SearchIndexUnavailableError(f"scrutator response exceeds {MAX_HTTP_RESPONSE_BYTES} bytes")
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise SearchIndexUnavailableError("scrutator returned malformed JSON") from None
        if expect_list:
            if not isinstance(data, list):
                raise SearchIndexUnavailableError("scrutator returned non-list JSON")
        elif not isinstance(data, dict):
            raise SearchIndexUnavailableError("scrutator returned non-object JSON")
        return data

    # ------------------------------------------------------------------
    # Native Scrutator v0.3.0 HTTP API methods
    # ------------------------------------------------------------------

    def index_document(
        self,
        *,
        content: str,
        source_path: str,
        namespace: str,
        project: str | None = None,
        source_type: str | None = None,
        max_tokens: int = 512,
        overlap_tokens: int = 50,
    ) -> ScrutatorIndexReceipt:
        """Index one document via POST /v1/index (feeder) or POST /v1/project/index (project)."""
        ns = _check_scrutator_namespace(namespace)
        sp = _check_non_empty_str(source_path, "source_path", 512)
        if not isinstance(content, str) or not content.strip():
            raise CustodiumError(INVALID_REQUEST, "scrutator index content must be non-empty")

        payload: dict[str, Any] = {
            "content": content,
            "source_path": sp,
            "namespace": ns,
            "max_tokens": int(max_tokens),
            "overlap_tokens": int(overlap_tokens),
        }
        if source_type is not None:
            payload["source_type"] = source_type
        if self._write_mode == "project":
            # Scrutator POST /v1/project/index refuses project != namespace with 403.
            payload["project"] = ns
            path = "/v1/project/index"
            auth_kind = "bearer"
        else:
            if project is not None:
                payload["project"] = project
            path = "/v1/index"
            auth_kind = "feeder"

        data = self._request_json("POST", path, auth_kind=auth_kind, payload=payload)
        resp_sp = str(data.get("source_path") or "")
        resp_ns = str(data.get("namespace") or "")
        if resp_sp != sp or resp_ns != ns:
            raise SearchIndexUnavailableError("scrutator index response scope mismatch")
        if "chunks_indexed" not in data or not isinstance(data["chunks_indexed"], int):
            raise SearchIndexUnavailableError("scrutator index response missing integer chunks_indexed")
        strategy = str(data.get("strategy_used") or "")
        if not strategy:
            raise SearchIndexUnavailableError("scrutator index response missing strategy_used")
        return ScrutatorIndexReceipt(
            chunks_indexed=int(data["chunks_indexed"]),
            source_path=resp_sp,
            namespace=resp_ns,
            strategy_used=strategy,
            source_id=compute_scrutator_doc_id(resp_ns, resp_sp),
            content_hash=compute_scrutator_content_hash(content),
        )

    def delete_source(self, *, namespace: str, source_path: str) -> ScrutatorDeleteReceipt:
        """Delete one indexed source via DELETE /v1/index (rollback) or DELETE /v1/project/index (project)."""
        ns = _check_scrutator_namespace(namespace)
        sp = _check_non_empty_str(source_path, "source_path", 512)
        payload = {"namespace": ns, "source_path": sp}
        if self._write_mode == "project":
            path = "/v1/project/index"
            auth_kind = "bearer"
        else:
            path = "/v1/index"
            auth_kind = "rollback"

        data = self._request_json("DELETE", path, auth_kind=auth_kind, payload=payload)
        resp_sp = str(data.get("source_path") or "")
        resp_ns = str(data.get("namespace") or "")
        if resp_sp != sp or resp_ns != ns:
            raise SearchIndexUnavailableError("scrutator delete response scope mismatch")
        if "chunks_deleted" not in data or not isinstance(data["chunks_deleted"], int):
            raise SearchIndexUnavailableError("scrutator delete response missing integer chunks_deleted")
        return ScrutatorDeleteReceipt(
            namespace=resp_ns,
            source_path=resp_sp,
            chunks_deleted=int(data["chunks_deleted"]),
        )

    def search_raw(
        self,
        *,
        query: str,
        namespace: str | None = None,
        project: str | None = None,
        source_type: str | None = None,
        limit: int = 10,
        min_score: float = 0.0,
        include_content: bool = True,
    ) -> ScrutatorSearchResponse:
        """Run hybrid retrieval via POST /v1/search and parse exact Scrutator v0.3.0 hits."""
        if not isinstance(query, str) or not query.strip():
            raise CustodiumError(INVALID_REQUEST, "scrutator search query must be a non-empty string")
        payload: dict[str, Any] = {
            "query": query.strip(),
            "limit": max(1, min(int(limit), SCRUTATOR_MAX_SEARCH_LIMIT)),
            "min_score": float(min_score),
            "include_content": bool(include_content),
        }
        if namespace is not None:
            payload["namespace"] = _check_scrutator_namespace(namespace)
        if project is not None:
            payload["project"] = project
        if source_type is not None:
            payload["source_type"] = source_type

        data = self._request_json("POST", "/v1/search", auth_kind="bearer", payload=payload)
        raw_results = data.get("results")
        if not isinstance(raw_results, list):
            raise SearchIndexUnavailableError("scrutator search response missing results list")

        hits: list[ScrutatorSearchHit] = []
        for entry in raw_results:
            if not isinstance(entry, dict):
                raise SearchIndexUnavailableError("scrutator search result entry is not an object")
            if "admitted_for_execution" in entry and entry["admitted_for_execution"] is not False:
                raise SearchIndexUnavailableError("scrutator search hit attempted execution admission")
            source_id = str(entry.get("source_id") or "")
            if source_id and not _SCRUTATOR_DOC_ID_RE.fullmatch(source_id):
                raise SearchIndexUnavailableError("scrutator search hit has malformed source_id")
            content_hash = str(entry.get("content_hash") or "")
            if content_hash and not _SCRUTATOR_SHA256_RE.fullmatch(content_hash):
                raise SearchIndexUnavailableError("scrutator search hit has malformed content_hash")
            citation = entry.get("citation")
            parsed_citation: dict[str, Any] | None = None
            if citation is not None:
                if not isinstance(citation, dict):
                    raise SearchIndexUnavailableError("scrutator search hit citation must be an object")
                score_kind = citation.get("score_kind")
                rel_score = citation.get("relevance_score")
                if score_kind not in _SCRUTATOR_SCORE_KINDS:
                    raise SearchIndexUnavailableError("scrutator search citation has unsupported score_kind")
                if not isinstance(rel_score, (int, float)) or isinstance(rel_score, bool):
                    raise SearchIndexUnavailableError("scrutator search citation missing numeric relevance_score")
                parsed_citation = dict(citation)
                parsed_citation["relevance_score"] = float(rel_score)
            raw_meta = entry.get("metadata")
            metadata = dict(raw_meta) if isinstance(raw_meta, dict) else {}
            raw_headings = entry.get("heading_hierarchy")
            headings = [str(h) for h in raw_headings] if isinstance(raw_headings, list) else []
            hits.append(
                ScrutatorSearchHit(
                    chunk_id=str(entry.get("chunk_id") or ""),
                    source_path=str(entry.get("source_path") or ""),
                    source_type=str(entry.get("source_type") or ""),
                    chunk_index=int(entry.get("chunk_index", 0)),
                    score=float(entry.get("score", 0.0)),
                    namespace=str(entry.get("namespace") or ""),
                    source_id=source_id,
                    content_hash=content_hash,
                    content=str(entry.get("content") or ""),
                    project=entry.get("project") if isinstance(entry.get("project"), str) else None,
                    metadata=metadata,
                    heading_hierarchy=headings,
                    citation=parsed_citation,
                    trust_tier=str(entry.get("trust_tier") or "curated"),
                    admitted_for_execution=False,
                )
            )
        return ScrutatorSearchResponse(
            results=hits,
            total=int(data.get("total", len(hits))),
            query=str(data.get("query", query)),
            search_time_ms=float(data.get("search_time_ms", 0.0)),
        )

    def fetch_document(
        self,
        *,
        doc_id: str,
        by: str = "source_id",
        range_spec: str | dict[str, Any] = "full",
        include: list[str] | None = None,
        expected_namespace: str | None = None,
        expected_path: str | None = None,
    ) -> ScrutatorFetchResult | None:
        """Fetch and verify one document via POST /v1/fetch."""
        if by not in ("source_id", "document_id", "chunk_id"):
            raise CustodiumError(INVALID_REQUEST, "scrutator fetch 'by' must be source_id, document_id, or chunk_id")
        if by in ("source_id", "document_id"):
            if not isinstance(doc_id, str) or not _SCRUTATOR_DOC_ID_RE.fullmatch(doc_id):
                raise CustodiumError(INVALID_REQUEST, "scrutator fetch id must be a 16-hex opaque doc id")
        else:
            try:
                uuid.UUID(str(doc_id))
            except (ValueError, AttributeError, TypeError):
                raise CustodiumError(INVALID_REQUEST, "scrutator fetch chunk_id must be a valid UUID") from None

        payload: dict[str, Any] = {
            "by": by,
            "id": doc_id,
            "range": range_spec,
        }
        if include is not None:
            payload["include"] = list(include)

        data = self._request_json("POST", "/v1/fetch", auth_kind="bearer", payload=payload, allow_404=True)
        if data is None:
            return None
        if "admitted_for_execution" in data and data["admitted_for_execution"] is not False:
            raise SearchIndexUnavailableError("scrutator fetch response attempted execution admission")

        source_id = data.get("source_id")
        path = data.get("path")
        content = data.get("content")
        content_hash = data.get("content_hash")
        index_snapshot_id = data.get("index_snapshot_id")
        indexed_at = data.get("indexed_at")
        namespace = data.get("namespace")
        content_exact = data.get("content_exact")

        if not isinstance(source_id, str) or not _SCRUTATOR_DOC_ID_RE.fullmatch(source_id):
            raise SearchIndexUnavailableError("scrutator fetch response has invalid source_id")
        if by in ("source_id", "document_id") and source_id != doc_id:
            raise SearchIndexUnavailableError("scrutator fetch response source_id mismatch")
        if not isinstance(path, str) or not path:
            raise SearchIndexUnavailableError("scrutator fetch response missing path")
        if expected_path is not None and path != expected_path:
            raise SearchIndexUnavailableError("scrutator fetch response path mismatch")
        if not isinstance(namespace, str) or not namespace:
            raise SearchIndexUnavailableError("scrutator fetch response missing namespace")
        if expected_namespace is not None and namespace != expected_namespace:
            raise SearchIndexUnavailableError("scrutator fetch response namespace mismatch")
        if not isinstance(content, str):
            raise SearchIndexUnavailableError("scrutator fetch response missing content string")
        if not isinstance(content_hash, str) or (content_hash and not _SCRUTATOR_SHA256_RE.fullmatch(content_hash)):
            raise SearchIndexUnavailableError("scrutator fetch response has invalid content_hash")
        if not isinstance(index_snapshot_id, str) or not index_snapshot_id:
            raise SearchIndexUnavailableError("scrutator fetch response missing index_snapshot_id")
        if not isinstance(indexed_at, str):
            raise SearchIndexUnavailableError("scrutator fetch response missing indexed_at")
        if not isinstance(content_exact, bool):
            raise SearchIndexUnavailableError("scrutator fetch response missing boolean content_exact")
        if content_exact and range_spec == "full":
            if compute_scrutator_content_hash(content) != content_hash:
                raise SearchIndexUnavailableError("scrutator fetch content_hash mismatch on content_exact=True")

        raw_manifest = data.get("chunk_manifest")
        manifest = [dict(e) for e in raw_manifest if isinstance(e, dict)] if isinstance(raw_manifest, list) else []
        return ScrutatorFetchResult(
            source_id=source_id,
            path=path,
            content=content,
            content_len_tokens=int(data.get("content_len_tokens", 0)),
            content_hash=content_hash,
            index_snapshot_id=index_snapshot_id,
            indexed_at=indexed_at,
            embedding_model_id=str(data.get("embedding_model_id") or ""),
            namespace=namespace,
            trust_class=str(data.get("trust_class") or "evidence"),
            content_exact=content_exact,
            stale=bool(data.get("stale", False)),
            trust_tier=str(data.get("trust_tier") or "curated"),
            chunk_manifest=manifest,
            admitted_for_execution=False,
        )

    def get_chunks(self, *, source_path: str, namespace: str | None = None) -> list[dict[str, Any]]:
        """Look up chunks by source_path via GET /v1/chunks."""
        sp = _check_non_empty_str(source_path, "source_path", 512)
        params: dict[str, str] = {"source_path": sp}
        if namespace is not None:
            params["namespace"] = _check_scrutator_namespace(namespace)
        data = self._request_json(
            "GET",
            "/v1/chunks",
            auth_kind="bearer",
            params=params,
            expect_list=True,
        )
        chunks: list[dict[str, Any]] = []
        for entry in data:
            if not isinstance(entry, dict):
                raise SearchIndexUnavailableError("scrutator chunks response entry is not an object")
            if "admitted_for_execution" in entry and entry["admitted_for_execution"] is not False:
                raise SearchIndexUnavailableError("scrutator chunk entry attempted execution admission")
            normalized = dict(entry)
            normalized["admitted_for_execution"] = False
            chunks.append(normalized)
        return chunks

    # ------------------------------------------------------------------
    # SearchIndexClient protocol built purely on real Scrutator v0.3.0
    # ------------------------------------------------------------------

    def _write_generation_marker(
        self,
        namespace: str,
        generation: str,
        catalog_seq: int,
        ref_seq: int,
        snapshot_digest: str,
    ) -> None:
        state = IndexGenerationState(
            namespace=namespace,
            generation=generation,
            catalog_seq=int(catalog_seq),
            ref_seq=int(ref_seq),
            snapshot_digest=snapshot_digest,
            doc_count=len(self._tracked_doc_ids.get(namespace, set())),
            updated_at=now(),
        )
        gen_path = projection_generation_source_path(namespace, prefix=self._source_prefix)
        self.index_document(
            content=_render_generation_markdown(state),
            source_path=gen_path,
            namespace=namespace,
            project=namespace if self._write_mode == "project" else None,
            source_type="markdown",
        )

    def upsert_batch(
        self,
        namespace: str,
        generation: str,
        catalog_seq: int,
        ref_seq: int,
        snapshot_digest: str,
        documents: list[dict[str, Any]],
    ) -> IndexWriteReceipt:
        ns = _check_scrutator_namespace(namespace)
        raw_bytes = _canonical_json(documents).encode("utf-8")
        if len(raw_bytes) > MAX_BATCH_BYTES:
            raise CustodiumError(INVALID_REQUEST, f"projection batch exceeds {MAX_BATCH_BYTES} bytes")
        tracked = self._tracked_doc_ids.setdefault(ns, set())
        for doc in documents:
            _validate_projection_doc(doc)
            sp = projection_doc_source_path(ns, doc["id"], prefix=self._source_prefix)
            md = _render_projection_markdown(doc)
            self.index_document(
                content=md,
                source_path=sp,
                namespace=ns,
                project=ns if self._write_mode == "project" else doc.get("project_id"),
                source_type="markdown",
            )
            tracked.add(doc["id"])
        self._write_generation_marker(ns, generation, catalog_seq, ref_seq, snapshot_digest)
        return IndexWriteReceipt(
            namespace=ns,
            generation=generation,
            catalog_seq=int(catalog_seq),
            ref_seq=int(ref_seq),
            snapshot_digest=snapshot_digest,
            upserted=len(documents),
            deleted=0,
            batch_bytes=len(raw_bytes),
        )

    def delete_batch(
        self,
        namespace: str,
        generation: str,
        catalog_seq: int,
        ref_seq: int,
        snapshot_digest: str,
        doc_ids: list[str],
    ) -> IndexWriteReceipt:
        ns = _check_scrutator_namespace(namespace)
        raw_bytes = _canonical_json(doc_ids).encode("utf-8")
        tracked = self._tracked_doc_ids.setdefault(ns, set())
        deleted = 0
        for did in doc_ids:
            sp = projection_doc_source_path(ns, did, prefix=self._source_prefix)
            rcpt = self.delete_source(namespace=ns, source_path=sp)
            if rcpt.chunks_deleted > 0:
                deleted += 1
            tracked.discard(did)
        self._write_generation_marker(ns, generation, catalog_seq, ref_seq, snapshot_digest)
        return IndexWriteReceipt(
            namespace=ns,
            generation=generation,
            catalog_seq=int(catalog_seq),
            ref_seq=int(ref_seq),
            snapshot_digest=snapshot_digest,
            upserted=0,
            deleted=deleted,
            batch_bytes=len(raw_bytes),
        )

    def readback_generation(self, namespace: str) -> IndexGenerationState | None:
        ns = _check_scrutator_namespace(namespace)
        gen_path = projection_generation_source_path(ns, prefix=self._source_prefix)
        gen_doc_id = compute_scrutator_doc_id(ns, gen_path)
        fetched = self.fetch_document(
            by="source_id",
            doc_id=gen_doc_id,
            range_spec="full",
            expected_namespace=ns,
            expected_path=gen_path,
        )
        if fetched is None:
            return None
        payload = _extract_embedded_json(fetched.content)
        if payload is None or payload.get("schema") != KB_PROJECTION_GEN_SCHEMA:
            raise SearchIndexUnavailableError("scrutator generation manifest is malformed")
        if payload.get("admitted_for_execution") is not False or payload.get("namespace") != ns:
            raise SearchIndexUnavailableError("scrutator generation manifest failed integrity check")
        return IndexGenerationState(
            namespace=ns,
            generation=str(payload["generation"]),
            catalog_seq=int(payload["catalog_seq"]),
            ref_seq=int(payload["ref_seq"]),
            snapshot_digest=str(payload["snapshot_digest"]),
            doc_count=int(payload.get("doc_count", 0)),
            updated_at=str(payload.get("updated_at") or fetched.indexed_at),
        )

    def get_document(self, namespace: str, doc_id: str) -> dict[str, Any] | None:
        ns = _check_scrutator_namespace(namespace)
        sp = projection_doc_source_path(ns, doc_id, prefix=self._source_prefix)
        scrutator_id = compute_scrutator_doc_id(ns, sp)
        fetched = self.fetch_document(
            by="source_id",
            doc_id=scrutator_id,
            range_spec="full",
            expected_namespace=ns,
            expected_path=sp,
        )
        if fetched is None:
            return None
        doc = _extract_embedded_json(fetched.content)
        if doc is None:
            raise SearchIndexUnavailableError("scrutator projection document missing canonical JSON payload")
        try:
            _validate_projection_doc(doc)
        except ValueError as exc:
            raise SearchIndexUnavailableError(f"scrutator projection document invalid: {exc}") from None
        if doc["id"] != doc_id or doc["namespace"] != ns:
            raise SearchIndexUnavailableError("scrutator projection document identity mismatch")
        doc["admitted_for_execution"] = False
        return doc

    def search(
        self,
        namespace: str,
        query: str,
        *,
        kind: str | None = None,
        limit: int = 10,
        project_ids: set[str] | None = None,
    ) -> IndexSearchResponse:
        ns = _check_scrutator_namespace(namespace)
        state = self.readback_generation(ns)
        if state is None:
            return IndexSearchResponse(
                namespace=ns,
                generation="",
                catalog_seq=0,
                ref_seq=0,
                snapshot_digest="",
                items=[],
            )
        lim = max(1, min(int(limit), MAX_SEARCH_LIMIT))
        raw_resp = self.search_raw(
            query=query,
            namespace=ns,
            limit=min(SCRUTATOR_MAX_SEARCH_LIMIT, max(lim * 4, 20)),
            include_content=True,
        )
        gen_path = projection_generation_source_path(ns, prefix=self._source_prefix)
        items: list[dict[str, Any]] = []
        seen_ids: set[str] = set()
        for hit in raw_resp.results:
            if hit.source_path == gen_path:
                continue
            doc = _extract_embedded_json(hit.content)
            if doc is None and hit.source_id:
                fetched = self.fetch_document(
                    by="source_id",
                    doc_id=hit.source_id,
                    range_spec="full",
                    expected_namespace=ns,
                )
                if fetched is not None:
                    doc = _extract_embedded_json(fetched.content)
            if doc is None:
                continue
            if doc.get("admitted_for_execution") is not False:
                raise SearchIndexUnavailableError("scrutator search returned document attempting execution admission")
            try:
                _validate_projection_doc(doc)
            except ValueError:
                continue
            if doc["namespace"] != ns:
                continue
            if kind is not None and doc.get("kind") != kind:
                continue
            if project_ids is not None:
                doc_pid = doc.get("project_id")
                doc_pids = set(doc.get("project_ids") or [])
                if doc_pid is not None:
                    if doc_pid not in project_ids:
                        continue
                elif doc_pids:
                    if not (doc_pids & project_ids):
                        continue
            did = doc["id"]
            if did in seen_ids:
                continue
            seen_ids.add(did)
            doc["admitted_for_execution"] = False
            items.append(doc)
            if len(items) >= lim:
                break
        return IndexSearchResponse(
            namespace=ns,
            generation=state.generation,
            catalog_seq=state.catalog_seq,
            ref_seq=state.ref_seq,
            snapshot_digest=state.snapshot_digest,
            items=items,
        )


class HttpScrutatorIndexClient(ScrutatorV03Client):
    """Fail-closed HTTP SearchIndexClient speaking the exact live Scrutator v0.3.0 wire API."""



# ---------------------------------------------------------------------------
# Projection document builder & compatibility helpers
# ---------------------------------------------------------------------------


def _validate_projection_doc(doc: Mapping[str, Any]) -> None:
    if doc.get("schema") != KB_PROJECTION_DOC_SCHEMA:
        raise ValueError(f"projection document schema must be {KB_PROJECTION_DOC_SCHEMA}")
    if doc.get("admitted_for_execution") is not False:
        raise ValueError("projection documents must NEVER set admitted_for_execution to True")
    if doc.get("kind") not in VALID_KINDS:
        raise ValueError(f"invalid projection kind: {doc.get('kind')!r}")
    if doc.get("visibility") not in VALID_VISIBILITIES:
        raise ValueError(f"invalid projection visibility: {doc.get('visibility')!r}")
    for key in ("id", "namespace", "revision", "owner", "catalog_generation"):
        if not isinstance(doc.get(key), str) or not doc[key]:
            raise ValueError(f"projection document missing required string field {key!r}")
    if not isinstance(doc.get("provenance"), dict):
        raise ValueError("projection document missing provenance object")


def build_projection_document(
    *,
    doc_id: str,
    kind: str,
    namespace: str,
    revision: str,
    owner: str,
    visibility: str,
    catalog_generation: str,
    catalog_seq: int,
    ref_seq: int,
    snapshot_digest: str,
    provenance: dict[str, Any],
    title: str,
    purpose: str,
    project_id: str | None = None,
    project_ids: list[str] | None = None,
    tags: Iterable[str] = (),
    searchable_text: str = "",
    state: str = "active",
    revoked: bool = False,
    archived: bool = False,
    incompatible: bool = False,
    admitted_for_execution: bool = False,
) -> dict[str, Any]:
    """Build and validate a canonical non-authorizing KB projection document."""
    if admitted_for_execution is not False:
        raise ValueError("search/projection document cannot confer execution rights (admitted_for_execution must be False)")
    doc: dict[str, Any] = {
        "schema": KB_PROJECTION_DOC_SCHEMA,
        "id": doc_id,
        "kind": kind,
        "namespace": namespace,
        "project_id": project_id,
        "project_ids": sorted(set(project_ids)) if project_ids else ([project_id] if project_id else []),
        "revision": revision,
        "owner": owner,
        "visibility": visibility,
        "provenance": provenance,
        "catalog_generation": catalog_generation,
        "catalog_seq": int(catalog_seq),
        "ref_seq": int(ref_seq),
        "snapshot_digest": snapshot_digest,
        "title": title,
        "purpose": purpose,
        "tags": sorted(set(tags)),
        "searchable_text": searchable_text,
        "state": state,
        "revoked": bool(revoked),
        "archived": bool(archived),
        "incompatible": bool(incompatible),
        "admitted_for_execution": False,
    }
    _validate_projection_doc(doc)
    return doc


def _operation_is_compatible(catalog: Catalog, op: dict[str, Any]) -> bool:
    iid = op["exec"].get("implements")
    if not iid:
        return True
    iface = catalog.interface(iid)
    if iface is None:
        return False
    return digest(signature(op["exec"])) == iface["signature_digest"]


def _program_compatible_projects(
    catalog: Catalog,
    program: dict[str, Any],
    *,
    namespace: str | None = None,
    allowed_project_ids: set[str] | None = None,
) -> tuple[bool, list[str]]:
    """Return (interfaces_valid_and_has_compatible_project, matching_project_ids)."""
    manifest = program["manifest"]
    requires = manifest.get("requires") or []
    sigs = manifest.get("interface_signatures") or {}
    for iid in requires:
        iface = catalog.interface(iid)
        if iface is None or iface["signature_digest"] != sigs.get(iid):
            return False, []
    by_project: dict[str, set[str]] = {}
    for op in catalog.operations(allowed_project_ids):
        if namespace is not None and op["namespace"] != namespace:
            continue
        iid = op["exec"].get("implements")
        if iid in sigs and digest(signature(op["exec"])) == sigs[iid]:
            by_project.setdefault(op["project_id"], set()).add(iid)
    req_set = set(requires)
    matched = sorted(pid for pid, impls in by_project.items() if req_set.issubset(impls))
    return bool(matched), matched


def _reference_dependency_compatible(catalog: Catalog, ref: KnowledgeReference) -> bool:
    if ref.depends_on_project_id is not None:
        proj = catalog.project(ref.depends_on_project_id)
        if proj is None or proj["state"] != "active":
            return False
    if ref.depends_on_interface_id is not None:
        iface = catalog.interface(ref.depends_on_interface_id)
        if iface is None:
            return False
        if ref.depends_on_project_id is not None:
            ops = catalog.operations([ref.depends_on_project_id])
            found = any(
                op["exec"].get("implements") == ref.depends_on_interface_id
                and digest(signature(op["exec"])) == iface["signature_digest"]
                for op in ops
            )
            if not found:
                return False
    return True


def compute_generation(
    catalog: Catalog,
    references: KnowledgeReferenceStore | None = None,
    *,
    namespace: str | None = None,
) -> dict[str, Any]:
    """Compute exact deterministic generation tuple from live Catalog + KnowledgeReferenceStore."""
    cat_seq = int(catalog.catalog_revision())
    ref_seq = references.current_seq() if references is not None else 0
    cat_snap = catalog.snapshot_digest()
    ref_snap = references.snapshot_digest(namespace) if references is not None else digest({"references": []})
    combined_snap = digest({"catalog_snapshot": cat_snap, "references_snapshot": ref_snap})
    short_hash = combined_snap.split(":", 1)[1][:16]
    generation = f"kb-gen-{cat_seq}-{ref_seq}-{short_hash}"
    return {
        "generation": generation,
        "catalog_seq": cat_seq,
        "ref_seq": ref_seq,
        "snapshot_digest": combined_snap,
        "catalog_snapshot_digest": cat_snap,
        "references_snapshot_digest": ref_snap,
    }


# ---------------------------------------------------------------------------
# KBProjector: bounded incremental sync with exact generation readback
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class SyncReceipt:
    namespace: str
    generation: str
    catalog_seq: int
    ref_seq: int
    snapshot_digest: str
    events_processed: int
    catalog_events_processed: int
    reference_events_processed: int
    docs_upserted: int
    docs_deleted: int
    dependency_refreshes: int
    readback_verified: bool
    readback_doc_checks: int
    duration_ms: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "namespace": self.namespace,
            "generation": self.generation,
            "catalog_seq": self.catalog_seq,
            "ref_seq": self.ref_seq,
            "snapshot_digest": self.snapshot_digest,
            "events_processed": self.events_processed,
            "catalog_events_processed": self.catalog_events_processed,
            "reference_events_processed": self.reference_events_processed,
            "docs_upserted": self.docs_upserted,
            "docs_deleted": self.docs_deleted,
            "dependency_refreshes": self.dependency_refreshes,
            "readback_verified": self.readback_verified,
            "readback_doc_checks": self.readback_doc_checks,
            "duration_ms": self.duration_ms,
        }


class KBProjector:
    """Bounded incremental projection sync from Catalog + KnowledgeReferenceStore to SearchIndexClient."""

    def __init__(
        self,
        catalog: Catalog,
        index: SearchIndexClient,
        *,
        namespace: str,
        references: KnowledgeReferenceStore | None = None,
        visibility_by_project: Mapping[str, str] | None = None,
        owner_by_project: Mapping[str, str] | None = None,
        default_visibility: str = "workspace",
        default_owner: str | None = None,
        max_events_per_sync: int = MAX_SYNC_EVENTS,
        max_docs_per_batch: int = MAX_BATCH_DOCS,
    ) -> None:
        self.catalog = catalog
        self.index = index
        self.namespace = _check_id(namespace, "namespace")
        self.references = references or KnowledgeReferenceStore()
        self.visibility_by_project = dict(visibility_by_project or {})
        self.owner_by_project = dict(owner_by_project or {})
        if default_visibility not in VALID_VISIBILITIES:
            raise ValueError(f"default_visibility must be one of {VALID_VISIBILITIES}")
        self.default_visibility = default_visibility
        self.default_owner = default_owner or self.namespace
        self.max_events_per_sync = max(1, min(int(max_events_per_sync), MAX_SYNC_EVENTS))
        self.max_docs_per_batch = max(1, min(int(max_docs_per_batch), MAX_BATCH_DOCS))

        self._lock = threading.RLock()
        self._last_catalog_seq = 0
        self._last_ref_seq = 0
        self._synced_once = False
        self._known_doc_ids: set[str] = set()
        self._last_incompatible_ids: set[str] = set()

    def current_generation(self) -> dict[str, Any]:
        return compute_generation(self.catalog, self.references, namespace=self.namespace)

    def _project_owner(self, pid: str, card: dict[str, Any]) -> str:
        if pid in self.owner_by_project:
            return self.owner_by_project[pid]
        for key in ("owner", "owner_route"):
            val = card.get(key)
            if isinstance(val, str) and val.strip():
                return val.strip()
        return self.default_owner

    def _project_visibility(self, pid: str, card: dict[str, Any]) -> str:
        vis = self.visibility_by_project.get(pid) or card.get("visibility") or self.default_visibility
        return vis if vis in VALID_VISIBILITIES else self.default_visibility

    def build_current_documents(self, gen_info: dict[str, Any]) -> tuple[list[dict[str, Any]], set[str]]:
        """Build all current projection documents for this namespace.

        Returns (documents_to_upsert, incompatible_doc_ids).
        Active projects, active operations, approved programs (including those whose dependencies
        became incompatible, marked incompatible=True), and active references (including those
        whose dependencies became incompatible, marked incompatible=True) are emitted.
        """
        generation = gen_info["generation"]
        cat_seq = gen_info["catalog_seq"]
        ref_seq = gen_info["ref_seq"]
        snap = gen_info["snapshot_digest"]

        docs: list[dict[str, Any]] = []
        incompatible_ids: set[str] = set()

        all_ops = [op for op in self.catalog.operations() if op["namespace"] == self.namespace]
        project_ids = sorted({op["project_id"] for op in all_ops})
        projects_by_id: dict[str, dict[str, Any]] = {}
        for pid in project_ids:
            card = self.catalog.project(pid)
            if card is None or card.get("state") != "active":
                continue
            projects_by_id[pid] = card
            owner = self._project_owner(pid, card)
            vis = self._project_visibility(pid, card)
            title = str(card.get("title") or pid)
            purpose = str(card.get("purpose") or f"Project {pid}")
            docs.append(
                build_projection_document(
                    doc_id=f"project:{pid}",
                    kind="project",
                    namespace=self.namespace,
                    project_id=pid,
                    revision=str(card["project_epoch"]),
                    owner=owner,
                    visibility=vis,
                    catalog_generation=generation,
                    catalog_seq=cat_seq,
                    ref_seq=ref_seq,
                    snapshot_digest=snap,
                    provenance={
                        "source_kind": "custodium.catalog.project",
                        "project_id": pid,
                        "project_epoch": card["project_epoch"],
                        "card_digest": card["card_digest"],
                        "owner_route": card.get("owner_route"),
                    },
                    title=title,
                    purpose=purpose,
                    tags=card.get("tags") or [],
                    searchable_text=" ".join([pid, title, purpose, owner]),
                    state="active",
                    admitted_for_execution=False,
                )
            )

        for op in all_ops:
            pid = op["project_id"]
            card = projects_by_id.get(pid)
            if card is None:
                continue
            oid = op["operation_id"]
            doc_meta = op["doc"]
            ex = op["exec"]
            owner = str(doc_meta.get("owner") or doc_meta.get("owner_route") or self._project_owner(pid, card))
            vis = str(doc_meta.get("visibility") or self._project_visibility(pid, card))
            if vis not in VALID_VISIBILITIES:
                vis = self.default_visibility
            compat = _operation_is_compatible(self.catalog, op)
            doc_id = f"operation:{pid}:{oid}"
            if not compat:
                incompatible_ids.add(doc_id)
            docs.append(
                build_projection_document(
                    doc_id=doc_id,
                    kind="operation",
                    namespace=self.namespace,
                    project_id=pid,
                    revision=str(op["version"]),
                    owner=owner,
                    visibility=vis,
                    catalog_generation=generation,
                    catalog_seq=cat_seq,
                    ref_seq=ref_seq,
                    snapshot_digest=snap,
                    provenance={
                        "source_kind": "custodium.catalog.operation",
                        "project_id": pid,
                        "operation_id": oid,
                        "version": op["version"],
                        "contract_digest": op["contract_digest"],
                        "doc_digest": op["doc_digest"],
                        "implements": ex.get("implements"),
                        "risk_class": ex["risk_class"],
                        "idempotency": ex["idempotency"],
                        "project_epoch": op["project_epoch"],
                    },
                    title=str(doc_meta.get("title") or oid),
                    purpose=str(doc_meta.get("purpose") or ""),
                    tags=doc_meta.get("tags") or [],
                    searchable_text=" ".join(
                        [
                            pid,
                            oid,
                            str(doc_meta.get("title") or ""),
                            str(doc_meta.get("purpose") or ""),
                            str(doc_meta.get("description") or ""),
                            str(ex.get("implements") or ""),
                            " ".join(doc_meta.get("use_cases") or []),
                        ]
                    ),
                    state="active" if compat else "incompatible",
                    incompatible=not compat,
                    admitted_for_execution=False,
                )
            )

        for prog in self.catalog.programs():
            fam = prog["program_id"]
            rev = prog["revision"]
            manifest = prog["manifest"]
            imp = self.catalog.program_import(fam, rev)
            lc = self.catalog.program_lifecycle(fam, rev)
            owner = str(
                (imp["owner"] if imp else None)
                or manifest.get("owner")
                or self.default_owner
            )
            vis = str(manifest.get("visibility") or self.default_visibility)
            if vis not in VALID_VISIBILITIES:
                vis = self.default_visibility
            compat, matched_pids = _program_compatible_projects(self.catalog, prog, namespace=self.namespace)
            doc_id = f"program:{fam}@{rev}"
            if not compat:
                incompatible_ids.add(doc_id)
            prov: dict[str, Any] = {
                "source_kind": "custodium.catalog.program",
                "program_id": fam,
                "revision": rev,
                "contract_digest": prog["contract_digest"],
                "code_digest": prog["code_digest"],
                "requires": list(manifest.get("requires") or []),
                "max_risk_class": manifest.get("max_risk_class"),
                "lifecycle_state": lc["state"] if lc else "approved",
                "lifecycle_event_seq": lc["event_seq"] if lc else 0,
            }
            if imp is not None:
                prov["import_owner"] = imp["owner"]
                prov["source_commit"] = imp["source_commit"]
                prov["package_path"] = imp["package_path"]
                prov["manifest_sha256"] = imp["manifest_sha256"]
            docs.append(
                build_projection_document(
                    doc_id=doc_id,
                    kind="program",
                    namespace=self.namespace,
                    project_id=matched_pids[0] if len(matched_pids) == 1 else None,
                    project_ids=matched_pids,
                    revision=str(rev),
                    owner=owner,
                    visibility=vis,
                    catalog_generation=generation,
                    catalog_seq=cat_seq,
                    ref_seq=ref_seq,
                    snapshot_digest=snap,
                    provenance=prov,
                    title=str(manifest.get("title") or fam),
                    purpose=str(manifest.get("purpose") or ""),
                    tags=manifest.get("tags") or [],
                    searchable_text=" ".join(
                        [
                            fam,
                            str(manifest.get("title") or ""),
                            str(manifest.get("purpose") or ""),
                            str(manifest.get("description") or ""),
                            " ".join(manifest.get("requires") or []),
                            " ".join(manifest.get("use_cases") or []),
                        ]
                    ),
                    state="active" if compat else "incompatible",
                    incompatible=not compat,
                    admitted_for_execution=False,
                )
            )

        for ref in self.references.active_references(self.namespace):
            compat = _reference_dependency_compatible(self.catalog, ref)
            doc_id = f"reference:{ref.reference_id}"
            if not compat:
                incompatible_ids.add(doc_id)
            docs.append(
                build_projection_document(
                    doc_id=doc_id,
                    kind="reference",
                    namespace=self.namespace,
                    project_id=ref.project_id,
                    revision=ref.revision,
                    owner=ref.owner,
                    visibility=ref.visibility,
                    catalog_generation=generation,
                    catalog_seq=cat_seq,
                    ref_seq=ref_seq,
                    snapshot_digest=snap,
                    provenance={
                        "source_kind": f"{ref.source_system}.knowledge_reference",
                        "source_system": ref.source_system,
                        "reference_id": ref.reference_id,
                        "revision": ref.revision,
                        "source_uri": ref.source_uri,
                        "content_digest": ref.content_digest,
                        "authority_subject": ref.authority_subject,
                        "depends_on_project_id": ref.depends_on_project_id,
                        "depends_on_interface_id": ref.depends_on_interface_id,
                    },
                    title=ref.title,
                    purpose=ref.purpose,
                    tags=ref.tags,
                    searchable_text=" ".join(
                        [
                            ref.reference_id,
                            ref.title,
                            ref.purpose,
                            ref.owner,
                            ref.source_system,
                            ref.source_uri,
                        ]
                    ),
                    state="active" if compat else "incompatible",
                    incompatible=not compat,
                    admitted_for_execution=False,
                )
            )

        return docs, incompatible_ids

    def sync(self, *, full: bool = False) -> SyncReceipt:
        """Consume bounded outbox/reference events, sync projections, and verify exact generation readback."""
        started = time.monotonic()
        with self._lock:
            cat_events = self.catalog.events_since(self._last_catalog_seq, limit=self.max_events_per_sync)
            ref_events = self.references.events_since(self._last_ref_seq, limit=self.max_events_per_sync)
            gen_info = self.current_generation()
            generation = gen_info["generation"]
            cat_seq = gen_info["catalog_seq"]
            ref_seq = gen_info["ref_seq"]
            snap = gen_info["snapshot_digest"]

            need_sync = full or (not self._synced_once) or bool(cat_events) or bool(ref_events)
            docs_upserted = 0
            docs_deleted = 0
            dep_refreshes = 0
            readback_doc_checks = 0

            if need_sync:
                current_docs, incompatible_ids = self.build_current_documents(gen_info)
                current_ids = {d["id"] for d in current_docs}
                stale_ids = sorted(self._known_doc_ids - current_ids)
                # Also capture explicitly revoked/archived/invalidated IDs seen in events
                for ev in cat_events:
                    ek = ev.get("kind")
                    if ek == "revoked":
                        pid = ev.get("project_id")
                        oid = ev.get("operation_id")
                        if pid and oid:
                            stale_ids.append(f"operation:{pid}:{oid}")
                        elif pid:
                            stale_ids.append(f"project:{pid}")
                    elif ek in ("program_archived", "program_invalidated"):
                        fam, rev = ev.get("program_id"), ev.get("revision")
                        if fam and rev:
                            stale_ids.append(f"program:{fam}@{rev}")
                for ev in ref_events:
                    if ev.get("kind") in ("reference_revoked", "reference_archived"):
                        rid = ev.get("reference_id")
                        if rid:
                            stale_ids.append(f"reference:{rid}")
                stale_ids = sorted(set(stale_ids) - current_ids)

                # Dependency refreshes: items newly marked incompatible or recovered from incompatibility
                dep_refreshes = len(incompatible_ids ^ self._last_incompatible_ids)

                # Batch upsert within max_docs_per_batch
                if current_docs:
                    for i in range(0, len(current_docs), self.max_docs_per_batch):
                        chunk = current_docs[i : i + self.max_docs_per_batch]
                        self.index.upsert_batch(
                            self.namespace,
                            generation,
                            cat_seq,
                            ref_seq,
                            snap,
                            chunk,
                        )
                        docs_upserted += len(chunk)
                else:
                    self.index.upsert_batch(self.namespace, generation, cat_seq, ref_seq, snap, [])

                if stale_ids:
                    for i in range(0, len(stale_ids), self.max_docs_per_batch):
                        chunk_ids = stale_ids[i : i + self.max_docs_per_batch]
                        self.index.delete_batch(
                            self.namespace,
                            generation,
                            cat_seq,
                            ref_seq,
                            snap,
                            chunk_ids,
                        )
                        docs_deleted += len(chunk_ids)

                # Exact generation readback verification
                rb = self.index.readback_generation(self.namespace)
                readback_ok = (
                    rb is not None
                    and rb.generation == generation
                    and rb.catalog_seq == cat_seq
                    and rb.ref_seq == ref_seq
                    and rb.snapshot_digest == snap
                )
                if readback_ok:
                    # Spot-check upserted docs (up to 16) to verify exact revision, generation, and non-auth flag
                    for doc in current_docs[:16]:
                        got = self.index.get_document(self.namespace, doc["id"])
                        if (
                            got is None
                            or got.get("catalog_generation") != generation
                            or got.get("revision") != doc["revision"]
                            or got.get("admitted_for_execution") is not False
                        ):
                            readback_ok = False
                            break
                        readback_doc_checks += 1

                if not readback_ok:
                    raise SearchIndexUnavailableError(
                        f"projection readback verification failed for namespace {self.namespace} at {generation}"
                    )

                self._known_doc_ids = current_ids
                self._last_incompatible_ids = set(incompatible_ids)
                self._last_catalog_seq = max(
                    self._last_catalog_seq,
                    cat_seq if full or not cat_events else cat_events[-1]["seq"],
                )
                self._last_ref_seq = max(
                    self._last_ref_seq,
                    ref_seq if full or not ref_events else ref_events[-1]["seq"],
                )
                self._synced_once = True
            else:
                rb = self.index.readback_generation(self.namespace)
                readback_ok = (
                    rb is not None
                    and rb.generation == generation
                    and rb.catalog_seq == cat_seq
                    and rb.ref_seq == ref_seq
                    and rb.snapshot_digest == snap
                )

            elapsed_ms = round((time.monotonic() - started) * 1000.0, 3)
            return SyncReceipt(
                namespace=self.namespace,
                generation=generation,
                catalog_seq=cat_seq,
                ref_seq=ref_seq,
                snapshot_digest=snap,
                events_processed=len(cat_events) + len(ref_events),
                catalog_events_processed=len(cat_events),
                reference_events_processed=len(ref_events),
                docs_upserted=docs_upserted,
                docs_deleted=docs_deleted,
                dependency_refreshes=dep_refreshes,
                readback_verified=readback_ok,
                readback_doc_checks=readback_doc_checks,
                duration_ms=elapsed_ms,
            )


# ---------------------------------------------------------------------------
# Live Authority Guard & Gateway Adapter for kb.projection.search/1
# ---------------------------------------------------------------------------


class KBAuthorityGuard:
    """Fail-closed live registry/policy verifier for search hits and selection attempts.

    Even when a stale or poisoned index returns a revoked, archived, invalidated, or
    incompatible record, live Catalog + PolicyPort + KnowledgeReferenceStore authority
    rejects disclosure and selection, while unaffected peer records remain usable.
    """

    def __init__(
        self,
        catalog: Catalog,
        policy: PolicyPort,
        references: KnowledgeReferenceStore | None = None,
    ) -> None:
        self.catalog = catalog
        self.policy = policy
        self.references = references or KnowledgeReferenceStore()

    def _visibility_allows(
        self,
        actor: Actor,
        *,
        visibility: str,
        doc_namespace: str,
        project_id: str | None,
        visible_projects: set[str],
    ) -> bool:
        if visibility not in VALID_VISIBILITIES:
            return False
        if visibility == "scoped":
            return project_id is not None and project_id in visible_projects
        if visibility == "workspace":
            if actor.namespace != doc_namespace:
                return False
            if project_id is not None and project_id not in visible_projects:
                return False
            return True
        # public: still scoped to actor namespace or explicitly visible project
        return actor.namespace == doc_namespace or (project_id is not None and project_id in visible_projects)

    def verify_hit(
        self,
        actor: Actor,
        hit: Mapping[str, Any],
        *,
        visible_projects: set[str] | None = None,
    ) -> tuple[bool, str | None, dict[str, Any] | None]:
        """Verify a single index hit against live authority.

        Returns (ok, error_code_if_rejected, normalized_non_authorizing_item).
        """
        if not isinstance(hit, Mapping):
            return False, INVALID_REQUEST, None
        doc_id = hit.get("id")
        kind = hit.get("kind")
        if not isinstance(doc_id, str) or not doc_id or kind not in VALID_KINDS:
            return False, INVALID_REQUEST, None
        if hit.get("revoked") or hit.get("archived") or hit.get("incompatible"):
            code = INCOMPATIBLE_OPERATION if hit.get("incompatible") else NOT_FOUND
            return False, code, None

        vis_projects = self.policy.visible_projects(actor) if visible_projects is None else visible_projects
        hit_vis = str(hit.get("visibility") or "scoped")
        if hit_vis not in VALID_VISIBILITIES:
            return False, INVALID_REQUEST, None

        if kind == "project":
            pid = doc_id.split(":", 1)[1] if doc_id.startswith("project:") else str(hit.get("project_id") or "")
            card = self.catalog.project(pid)
            if card is None or card.get("state") != "active" or pid not in vis_projects:
                return False, NOT_FOUND, None
            ns = str(card.get("namespace") or "")
            if not self._visibility_allows(actor, visibility=hit_vis, doc_namespace=ns, project_id=pid, visible_projects=vis_projects):
                return False, NOT_FOUND, None
            return True, None, {
                "id": f"project:{pid}",
                "kind": "project",
                "revision": str(card["project_epoch"]),
                "owner": str(hit.get("owner") or card.get("owner") or ns),
                "visibility": hit_vis,
                "admitted_for_execution": False,
            }

        if kind == "operation":
            if doc_id.startswith("operation:"):
                rest = doc_id[len("operation:") :]
                if ":" not in rest:
                    return False, INVALID_REQUEST, None
                pid, oid = rest.split(":", 1)
            else:
                pid = str(hit.get("project_id") or "")
                oid = str(hit.get("operation_id") or "")
            if pid not in vis_projects:
                return False, NOT_FOUND, None
            op = self.catalog.operation(pid, oid)
            if op is None:
                return False, NOT_FOUND, None
            if not _operation_is_compatible(self.catalog, op):
                return False, INCOMPATIBLE_OPERATION, None
            if not self._visibility_allows(
                actor, visibility=hit_vis, doc_namespace=op["namespace"], project_id=pid, visible_projects=vis_projects
            ):
                return False, NOT_FOUND, None
            return True, None, {
                "id": f"operation:{pid}:{oid}",
                "kind": "operation",
                "revision": str(op["version"]),
                "owner": str(hit.get("owner") or op["doc"].get("owner") or op["namespace"]),
                "visibility": hit_vis,
                "admitted_for_execution": False,
            }

        if kind == "program":
            if doc_id.startswith("program:") and "@" in doc_id:
                fam, rev = doc_id[len("program:") :].rsplit("@", 1)
            else:
                fam = str(hit.get("program_id") or doc_id)
                rev = str(hit.get("revision") or "")
            if not fam or not rev:
                return False, INVALID_REQUEST, None
            if not self.policy.allows_program(actor, fam):
                return False, NOT_FOUND, None
            prog = self.catalog.program(fam, rev)
            if prog is None:
                # Missing, archived, or invalidated in live Catalog
                return False, NOT_FOUND, None
            compat, matched_pids = _program_compatible_projects(
                self.catalog,
                prog,
                namespace=actor.namespace,
                allowed_project_ids=vis_projects,
            )
            if not compat:
                return False, INCOMPATIBLE_OPERATION, None
            imp = self.catalog.program_import(fam, rev)
            owner = str((imp["owner"] if imp else None) or hit.get("owner") or actor.namespace)
            return True, None, {
                "id": f"program:{fam}@{rev}",
                "kind": "program",
                "revision": str(prog["revision"]),
                "owner": owner,
                "visibility": hit_vis,
                "admitted_for_execution": False,
            }

        # kind == "reference"
        rid = doc_id.split(":", 1)[1] if doc_id.startswith("reference:") else str(hit.get("reference_id") or "")
        ref = self.references.get(rid)
        if ref is None or ref.state != "active":
            return False, NOT_FOUND, None
        if not self._visibility_allows(
            actor,
            visibility=ref.visibility,
            doc_namespace=ref.namespace,
            project_id=ref.project_id,
            visible_projects=vis_projects,
        ):
            return False, NOT_FOUND, None
        if not _reference_dependency_compatible(self.catalog, ref):
            return False, INCOMPATIBLE_OPERATION, None
        return True, None, {
            "id": f"reference:{ref.reference_id}",
            "kind": "reference",
            "revision": ref.revision,
            "owner": ref.owner,
            "visibility": ref.visibility,
            "admitted_for_execution": False,
        }

    def assert_selectable(self, actor: Actor, hit: Mapping[str, Any]) -> dict[str, Any]:
        """Fail-closed selection gate for a candidate hit from any search index.

        Raises CustodiumError(NOT_FOUND | AUTHZ_DENIED | INCOMPATIBLE_OPERATION) when the
        live registry/policy rejects selection. Never grants execution rights.
        """
        ok, code, item = self.verify_hit(actor, hit)
        if not ok or item is None:
            err_code = code or NOT_FOUND
            if err_code == INCOMPATIBLE_OPERATION:
                raise CustodiumError(
                    INCOMPATIBLE_OPERATION,
                    "stale projection hit refers to an incompatible operation, program, or dependency",
                    doc_id=hit.get("id"),
                )
            if err_code == AUTHZ_DENIED:
                raise CustodiumError(AUTHZ_DENIED, "caller is not authorized to select this record", doc_id=hit.get("id"))
            raise CustodiumError(
                NOT_FOUND,
                "record is revoked, archived, or not visible under live authority",
                doc_id=hit.get("id"),
            )
        return item


class KBProjectionSearchAdapter:
    """Custodium Gateway Adapter implementing kb.projection.search/1.

    Supports two explicit, declared modes on index outage or missed-event lag:
    - ``stale_unavailable`` (default): surfaces explicit stale/unavailable flags so
      ``kb.projection.lookup`` returns ``status="stale_unavailable"`` and ``records=[]``.
    - ``bounded_authoritative``: performs a bounded authoritative live read from
      Catalog + KnowledgeReferenceStore (capped at ``fallback_max_records``), still
      enforcing live policy and ``admitted_for_execution=False``.

    In ALL modes, every index hit is re-verified against live ``KBAuthorityGuard``
    before release, blocking revoked/archived/incompatible records even from a stale
    or spoofed index.
    """

    def __init__(
        self,
        *,
        catalog: Catalog,
        policy: PolicyPort,
        index: SearchIndexClient,
        projector: KBProjector,
        references: KnowledgeReferenceStore | None = None,
        fallback_mode: str = "stale_unavailable",
        fallback_max_records: int = MAX_FALLBACK_RECORDS,
    ) -> None:
        if fallback_mode not in VALID_FALLBACK_MODES:
            raise ValueError(f"fallback_mode must be one of {VALID_FALLBACK_MODES}")
        self.catalog = catalog
        self.policy = policy
        self.index = index
        self.projector = projector
        self.references = references or projector.references
        self.guard = KBAuthorityGuard(catalog, policy, self.references)
        self.fallback_mode = fallback_mode
        self.fallback_max_records = max(1, min(int(fallback_max_records), MAX_FALLBACK_RECORDS))
        self.telemetry: dict[str, int] = {
            "calls": 0,
            "denied": 0,
            "unavailable": 0,
            "stale_detections": 0,
            "fallback_invocations": 0,
            "blocked_stale_hits": 0,
        }

    def _bounded_authoritative_read(
        self,
        actor: Actor,
        *,
        namespace: str,
        query: str,
        kind: str | None,
        limit: int,
        gen_info: dict[str, Any],
    ) -> list[dict[str, Any]]:
        """Bounded live authoritative scan when index is unavailable or missed an event."""
        docs, _ = self.projector.build_current_documents(gen_info)
        vis_projects = self.policy.visible_projects(actor)
        q_stripped = query.strip()
        q_tokens = _tokens(q_stripped)
        cap = min(limit, self.fallback_max_records)
        scored: list[tuple[int, str, dict[str, Any]]] = []
        for doc in docs:
            if doc.get("namespace") != namespace:
                continue
            if kind is not None and doc.get("kind") != kind:
                continue
            ok, _, verified = self.guard.verify_hit(actor, doc, visible_projects=vis_projects)
            if not ok or verified is None:
                continue
            if doc["id"] == q_stripped:
                score = 1000
            elif q_stripped == "*":
                score = 1
            else:
                haystack = " ".join(
                    [
                        doc["id"],
                        str(doc.get("title", "")),
                        str(doc.get("purpose", "")),
                        str(doc.get("owner", "")),
                        str(doc.get("project_id", "")),
                        " ".join(doc.get("tags") or []),
                        str(doc.get("searchable_text", "")),
                    ]
                )
                score = len(q_tokens & _tokens(haystack))
            if score > 0:
                scored.append((score, verified["id"], verified))
        scored.sort(key=lambda x: (-x[0], x[1]))
        return [x[2] for x in scored[:cap]]

    def invoke(self, operation: dict[str, Any], args: dict[str, Any], ctx: CallContext) -> dict[str, Any]:
        self.telemetry["calls"] += 1
        cfg = (operation.get("exec", {}).get("adapter", {}) or {}).get("config") or {}
        mode = str(cfg.get("fallback_mode") or self.fallback_mode)
        if mode not in VALID_FALLBACK_MODES:
            mode = "stale_unavailable"
        fb_cap = max(1, min(int(cfg.get("fallback_max_records", self.fallback_max_records)), MAX_FALLBACK_RECORDS))

        req_ns = str(args.get("namespace") or "")
        query = str(args.get("query") or "")
        kind = args.get("kind")
        limit = max(1, min(int(args.get("limit") or 10), MAX_SEARCH_LIMIT))

        # Strict namespace boundary: cross-namespace reads fail closed without disclosure
        if not req_ns or req_ns != ctx.actor.namespace:
            self.telemetry["denied"] += 1
            return {"denied": True, "reason": "cross-namespace projection read denied"}

        gen_info = self.projector.current_generation()
        live_gen = gen_info["generation"]
        live_cat_seq = gen_info["catalog_seq"]
        live_ref_seq = gen_info["ref_seq"]
        live_snap = gen_info["snapshot_digest"]

        try:
            resp = self.index.search(req_ns, query, kind=kind, limit=limit)
        except SearchIndexUnavailableError as exc:
            self.telemetry["unavailable"] += 1
            if mode == "bounded_authoritative":
                self.telemetry["fallback_invocations"] += 1
                items = self._bounded_authoritative_read(
                    ctx.actor,
                    namespace=req_ns,
                    query=query,
                    kind=kind,
                    limit=min(limit, fb_cap),
                    gen_info=gen_info,
                )
                return {
                    "generation": live_gen,
                    "items": items,
                    "fallback_used": True,
                    "fallback_reason": f"index_unavailable: {exc}",
                }
            return {
                "unavailable": True,
                "generation": "",
                "items": [],
                "reason": f"projection index unavailable: {exc}",
            }

        is_stale = (
            not resp.generation
            or resp.generation != live_gen
            or resp.catalog_seq != live_cat_seq
            or resp.ref_seq != live_ref_seq
            or resp.snapshot_digest != live_snap
        )
        if is_stale:
            self.telemetry["stale_detections"] += 1
            if mode == "bounded_authoritative":
                self.telemetry["fallback_invocations"] += 1
                items = self._bounded_authoritative_read(
                    ctx.actor,
                    namespace=req_ns,
                    query=query,
                    kind=kind,
                    limit=min(limit, fb_cap),
                    gen_info=gen_info,
                )
                return {
                    "generation": live_gen,
                    "items": items,
                    "fallback_used": True,
                    "fallback_reason": f"missed_event_stale_index: {resp.generation}",
                }
            return {
                "stale": True,
                "generation": resp.generation,
                "items": [],
                "reason": f"projection index stale (index={resp.generation or 'none'} live={live_gen})",
            }

        # Live authority re-verification: blocks revoked, archived, invalidated, or incompatible
        # records even if a stale/poisoned index served them at the current generation header.
        vis_projects = self.policy.visible_projects(ctx.actor)
        verified_items: list[dict[str, Any]] = []
        for raw_hit in resp.items:
            ok, _, item = self.guard.verify_hit(ctx.actor, raw_hit, visible_projects=vis_projects)
            if not ok or item is None:
                self.telemetry["blocked_stale_hits"] += 1
                continue
            verified_items.append(item)
            if len(verified_items) >= limit:
                break

        return {
            "generation": live_gen,
            "items": verified_items,
        }

    def reconcile(self, operation: dict[str, Any], args: dict[str, Any], ctx: CallContext) -> tuple[bool, Any]:
        return (False, None)


# ---------------------------------------------------------------------------
# kb.projection.lookup r2 loader (reads custodium-programs when present,
# verifies closure sha256, with byte-identical embedded fallback)
# ---------------------------------------------------------------------------

_KB_LOOKUP_R2_INPUT_SCHEMA: dict[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "type": "object",
    "additionalProperties": False,
    "required": ["project_id", "namespace", "query"],
    "properties": {
        "project_id": {
            "type": "string",
            "minLength": 1,
            "maxLength": 64,
            "pattern": "^[a-z0-9][a-z0-9._-]{0,63}$",
        },
        "namespace": {
            "type": "string",
            "minLength": 1,
            "maxLength": 64,
            "pattern": "^[a-z0-9][a-z0-9._-]{0,63}$",
        },
        "query": {"type": "string", "minLength": 1, "maxLength": 200},
        "kind": {"type": "string", "enum": ["project", "operation", "program", "reference"]},
        "limit": {"type": "integer", "minimum": 1, "maximum": 20, "default": 10},
        "requireFreshGeneration": {"type": "boolean", "default": True},
    },
}

_KB_LOOKUP_R2_OUTPUT_SCHEMA: dict[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "type": "object",
    "additionalProperties": False,
    "required": ["status", "project_id", "records"],
    "properties": {
        "status": {"type": "string", "enum": ["ok", "stale_unavailable", "denied", "failed"]},
        "project_id": {"type": "string", "minLength": 1, "maxLength": 64},
        "generation": {"type": "string", "maxLength": 128},
        "records": {
            "type": "array",
            "maxItems": 20,
            "items": {
                "type": "object",
                "additionalProperties": False,
                "required": ["id", "kind", "revision", "owner", "visibility", "admitted_for_execution"],
                "properties": {
                    "id": {"type": "string", "minLength": 1, "maxLength": 160},
                    "kind": {"type": "string", "enum": ["project", "operation", "program", "reference"]},
                    "revision": {"type": "string", "minLength": 1, "maxLength": 128},
                    "owner": {"type": "string", "minLength": 1, "maxLength": 128},
                    "visibility": {"type": "string", "enum": ["public", "workspace", "scoped"]},
                    "admitted_for_execution": {"const": False},
                },
            },
        },
        "reason": {"type": "string", "maxLength": 240},
    },
}

_KB_LOOKUP_R2_STEP_JS = """// Custodium pure-step/1 program: kb.projection.lookup r2 (QuickJS host ABI)
// Bounded read-only lookup over authorized KB projections (KB-01) with explicit project_id
// on planned calls for served Gateway.execute dispatch.
// Fails closed on malformed host results, invalid enums, and non-boolean revocation flags.

function isFlagSet(val) {
  return val !== undefined && val !== null && val !== false;
}

function isPlainObj(val) {
  return val !== null && typeof val === "object" && !Array.isArray(val);
}

var VALID_KINDS = { project: true, operation: true, program: true, reference: true };
var VALID_VISIBILITY = { public: true, workspace: true, scoped: true };

function step(input, state) {
  var limit = input.limit || 10;
  var requireFresh = input.requireFreshGeneration !== false;

  if (!state || state.round === 0) {
    return {
      calls: [
        {
          interface: "kb.projection.search/1",
          project_id: input.project_id,
          args: {
            namespace: input.namespace,
            query: input.query,
            kind: input.kind || null,
            limit: limit
          }
        }
      ],
      memo: { requireFresh: requireFresh, limit: limit }
    };
  }

  var res = state.results && Array.isArray(state.results) ? state.results[0] : null;
  if (!isPlainObj(res)) {
    return {
      result: {
        status: "failed",
        project_id: input.project_id,
        records: [],
        reason: "malformed host result"
      }
    };
  }
  if (isFlagSet(res.denied) || isFlagSet(res.revoked)) {
    return {
      result: {
        status: "denied",
        project_id: input.project_id,
        records: [],
        reason: String(res.reason || "projection read denied")
      }
    };
  }
  if (isFlagSet(res.unavailable)) {
    return {
      result: {
        status: "stale_unavailable",
        project_id: input.project_id,
        generation: typeof res.generation === "string" ? res.generation : "",
        records: [],
        reason: String(res.reason || "projection index unavailable")
      }
    };
  }
  if (requireFresh && isFlagSet(res.stale)) {
    return {
      result: {
        status: "stale_unavailable",
        project_id: input.project_id,
        generation: typeof res.generation === "string" ? res.generation : "",
        records: [],
        reason: String(res.reason || "projection index stale")
      }
    };
  }
  if (!Array.isArray(res.items) || typeof res.generation !== "string" || res.generation.length === 0) {
    return {
      result: {
        status: "failed",
        project_id: input.project_id,
        records: [],
        reason: "malformed host result: items array and generation required"
      }
    };
  }

  var active = [];
  for (var i = 0; i < res.items.length && active.length < limit; i++) {
    var h = res.items[i];
    if (!isPlainObj(h)) {
      return {
        result: {
          status: "failed",
          project_id: input.project_id,
          records: [],
          reason: "malformed projection record"
        }
      };
    }
    if (isFlagSet(h.revoked) || isFlagSet(h.archived) || isFlagSet(h.incompatible)) {
      continue;
    }
    if (typeof h.id !== "string" || !h.id || typeof h.revision !== "string" || !h.revision || typeof h.owner !== "string" || !h.owner) {
      return {
        result: {
          status: "failed",
          project_id: input.project_id,
          records: [],
          reason: "malformed projection record fields"
        }
      };
    }
    var kind = h.kind === undefined ? "reference" : h.kind;
    var vis = h.visibility === undefined ? "scoped" : h.visibility;
    if (typeof kind !== "string" || !VALID_KINDS[kind] || typeof vis !== "string" || !VALID_VISIBILITY[vis]) {
      return {
        result: {
          status: "failed",
          project_id: input.project_id,
          records: [],
          reason: "unsupported projection record kind or visibility"
        }
      };
    }
    active.push({
      id: h.id,
      kind: kind,
      revision: h.revision,
      owner: h.owner,
      visibility: vis,
      admitted_for_execution: false
    });
  }

  return {
    result: {
      status: "ok",
      project_id: input.project_id,
      generation: res.generation,
      records: active
    }
  };
}
"""


def load_kb_projection_lookup_r2(programs_repo: Path | None = None) -> tuple[dict[str, Any], str, str]:
    """Load kb.projection.lookup revision 2 from custodium-programs (verifying closure sha256) or embedded fallback."""
    candidates: list[Path] = []
    if programs_repo is not None:
        candidates.append(programs_repo / "programs/kb/kb.projection.lookup/revisions/2")
    sibling = Path(__file__).resolve().parent.parent.parent / "custodium-programs/programs/kb/kb.projection.lookup/revisions/2"
    candidates.append(sibling)

    for pkg_dir in candidates:
        manifest_path = pkg_dir / "manifest.json"
        if manifest_path.is_file():
            raw_m = json.loads(manifest_path.read_text(encoding="utf-8"))
            for member in raw_m.get("source_closure") or []:
                m_bytes = (pkg_dir / member["path"]).read_bytes()
                if hashlib.sha256(m_bytes).hexdigest() != member["sha256"]:
                    raise ValueError(f"source_closure sha256 mismatch for {member['path']}")
            source = (pkg_dir / raw_m["entrypoint"]).read_text(encoding="utf-8")
            in_schema = json.loads((pkg_dir / raw_m["input_schema"]).read_text(encoding="utf-8"))
            out_schema = json.loads((pkg_dir / raw_m["output_schema"]).read_text(encoding="utf-8"))
            manifest = {
                "program_id": raw_m["program_id"],
                "revision": raw_m["revision"],
                "title": raw_m["title"],
                "purpose": raw_m["purpose"],
                "tags": raw_m.get("tags", []),
                "use_cases": raw_m.get("use_cases", []),
                "requires": [d["ref"] for d in raw_m["dependencies"]],
                "max_risk_class": raw_m["effects"]["max_risk_class"],
                "limits": raw_m["budgets"],
                "input_schema": in_schema,
                "output_schema": out_schema,
                "owner": "custodium-programs",
                "visibility": "workspace",
            }
            return manifest, source, "custodium-programs"

    manifest = {
        "program_id": "kb.projection.lookup",
        "revision": "2",
        "title": "Authorized KB projection lookup with project binding (KB-01)",
        "purpose": (
            "Query authorized versioned KB projections by project_id, namespace, and kind for served "
            "Gateway.execute dispatch, filtering out revoked, archived, or incompatible entries while "
            "preserving explicit stale-unavailable handling and never conferring execution rights."
        ),
        "tags": ["kb", "projection", "search", "read-only", "kb-01"],
        "use_cases": [
            "Look up versioned project, operation, program, or knowledge reference projections via Gateway.execute",
            "Verify stale-unavailable fallback when projection index is behind or unavailable",
            "Exclude revoked, archived, or incompatible records from consumer reads",
        ],
        "requires": [KB_SEARCH_INTERFACE_ID],
        "max_risk_class": "read",
        "limits": {"max_calls": 2, "wall_time_ms": 5000, "memory_mib": 32, "max_output_bytes": 65536},
        "input_schema": _KB_LOOKUP_R2_INPUT_SCHEMA,
        "output_schema": _KB_LOOKUP_R2_OUTPUT_SCHEMA,
        "owner": "custodium-programs",
        "visibility": "workspace",
    }
    return manifest, _KB_LOOKUP_R2_STEP_JS, "embedded-fallback"


# ---------------------------------------------------------------------------
# End-to-end KB-01 Qualification Harness over Served 3-Tool MCP (/mcp)
# ---------------------------------------------------------------------------


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class _ServedMcpFixture:
    def __init__(self, gateway: Gateway, auth: AuthArcanaAuthPort) -> None:
        self._app = create_app(gateway, auth)
        self.port = _free_port()
        self.base_url = f"http://127.0.0.1:{self.port}"
        self._server = uvicorn.Server(
            uvicorn.Config(self._app, host="127.0.0.1", port=self.port, log_level="warning")
        )
        self._thread = threading.Thread(target=self._server.run, daemon=True)

    def __enter__(self) -> "_ServedMcpFixture":
        self._thread.start()
        for _ in range(150):
            if self._server.started:
                return self
            time.sleep(0.02)
        raise RuntimeError("uvicorn test server did not start in time")

    def __exit__(self, exc_type, exc, tb) -> None:
        self._server.should_exit = True
        self._thread.join(timeout=5.0)

    def call_tool(self, bearer: str, tool_name: str, arguments: dict[str, Any]) -> tuple[bool, dict[str, Any]]:
        async def _go() -> tuple[bool, dict[str, Any]]:
            async with httpx.AsyncClient(headers={"Authorization": f"Bearer {bearer}"}, timeout=15.0) as hc:
                async with streamable_http_client(f"{self.base_url}/mcp", http_client=hc) as (r, w, _):
                    async with ClientSession(r, w) as session:
                        await session.initialize()
                        res = await session.call_tool(tool_name, arguments)
                        raw_text = res.content[0].text if res.content else "{}"
                        try:
                            parsed = json.loads(raw_text)
                        except json.JSONDecodeError:
                            brace = raw_text.find("{")
                            parsed = json.loads(raw_text[brace:]) if brace != -1 else {"raw_error": raw_text}
                        return bool(res.isError), parsed

        return asyncio.run(_go())

    def list_tools(self, bearer: str) -> list[str]:
        async def _go() -> list[str]:
            async with httpx.AsyncClient(headers={"Authorization": f"Bearer {bearer}"}, timeout=15.0) as hc:
                async with streamable_http_client(f"{self.base_url}/mcp", http_client=hc) as (r, w, _):
                    async with ClientSession(r, w) as session:
                        await session.initialize()
                        tools = (await session.list_tools()).tools
                        return sorted(t.name for t in tools)

        return asyncio.run(_go())


class _LoopbackScrutatorServer:
    """Faithful loopback Scrutator v0.3.0 HTTP server speaking ONLY real Scrutator routes.

    Implements:
    - GET /health
    - POST /v1/index (X-KB-Feeder-Token)
    - DELETE /v1/index (X-KB-Rollback-Token)
    - POST /v1/project/index (Authorization: Bearer)
    - DELETE /v1/project/index (Authorization: Bearer)
    - POST /v1/search (Authorization: Bearer)
    - POST /v1/fetch (Authorization: Bearer)
    - GET /v1/chunks (Authorization: Bearer)
    """

    def __init__(
        self,
        expected_token: str,
        *,
        feeder_token: str | None = None,
        rollback_token: str | None = None,
        content_exact: bool = True,
        source_prefix: str = DEFAULT_SCRUTATOR_SOURCE_PREFIX,
    ) -> None:
        self.expected_token = expected_token
        self.feeder_token = feeder_token
        self.rollback_token = rollback_token
        self.content_exact = bool(content_exact)
        self.source_prefix = _normalize_source_prefix(source_prefix)
        self.requests_seen: list[tuple[str, str]] = []
        self.headers_seen: list[tuple[str, str, dict[str, str]]] = []
        self._lock = threading.RLock()
        self._by_key: dict[tuple[str, str], dict[str, Any]] = {}
        self._by_source_id: dict[str, tuple[str, str]] = {}
        self._by_chunk_id: dict[str, tuple[str, str]] = {}
        self._tick = 0
        self._tamper_hash_ids: set[str] = set()
        self._inject_admitted_ids: set[str] = set()
        self._redirect_doc_id = compute_scrutator_doc_id(
            "redirect-test",
            projection_generation_source_path("redirect-test", prefix=self.source_prefix),
        )
        self._srv: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.base_url = ""

    def _next_indexed_at(self) -> str:
        self._tick += 1
        base = datetime.now(timezone.utc)
        # Ensure strict monotonic progression even within the same microsecond.
        micro = (base.microsecond + self._tick) % 1_000_000
        return base.replace(microsecond=micro).strftime("%Y-%m-%dT%H:%M:%S.%fZ")

    def _upsert_doc(
        self,
        *,
        namespace: str,
        source_path: str,
        content: str,
        project: str | None = None,
        source_type: str | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            source_id = compute_scrutator_doc_id(namespace, source_path)
            content_hash = compute_scrutator_content_hash(content)
            indexed_at = self._next_indexed_at()
            snapshot_id = compute_scrutator_index_snapshot_id(source_id, indexed_at)
            key = (namespace, source_path)
            prev = self._by_key.get(key)
            if prev is not None:
                self._by_chunk_id.pop(prev["chunk_id"], None)
            chunk_id = str(uuid.uuid4())
            headings = [line.strip() for line in content.splitlines() if line.startswith("#")][:4]
            rec = {
                "source_id": source_id,
                "source_path": source_path,
                "namespace": namespace,
                "project": project,
                "source_type": source_type or ("markdown" if source_path.endswith(".md") else "text"),
                "content": content,
                "content_hash": content_hash,
                "indexed_at": indexed_at,
                "index_snapshot_id": snapshot_id,
                "chunk_id": chunk_id,
                "heading_hierarchy": headings,
            }
            self._by_key[key] = rec
            self._by_source_id[source_id] = key
            self._by_chunk_id[chunk_id] = key
            return rec

    def _delete_doc(self, *, namespace: str, source_path: str) -> int:
        with self._lock:
            key = (namespace, source_path)
            rec = self._by_key.pop(key, None)
            if rec is None:
                return 0
            self._by_source_id.pop(rec["source_id"], None)
            self._by_chunk_id.pop(rec["chunk_id"], None)
            return 1

    def inject_stale_projection_document(self, namespace: str, doc: Mapping[str, Any]) -> str:
        """Test hook: inject a stale projection document directly into the loopback index."""
        sp = projection_doc_source_path(namespace, str(doc["id"]), prefix=self.source_prefix)
        rec = self._upsert_doc(
            namespace=namespace,
            source_path=sp,
            content=_render_projection_markdown(doc),
            project=doc.get("project_id") if isinstance(doc.get("project_id"), str) else None,
            source_type="markdown",
        )
        return str(rec["source_id"])

    def set_tampered_content_hash(self, source_id: str, enabled: bool = True) -> None:
        with self._lock:
            if enabled:
                self._tamper_hash_ids.add(source_id)
            else:
                self._tamper_hash_ids.discard(source_id)

    def set_injected_admitted_flag(self, source_id: str, enabled: bool = True) -> None:
        with self._lock:
            if enabled:
                self._inject_admitted_ids.add(source_id)
            else:
                self._inject_admitted_ids.discard(source_id)

    def __enter__(self) -> "_LoopbackScrutatorServer":
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def _record(self, method: str) -> None:
                outer.requests_seen.append((method, self.path))
                hdrs = {k.lower(): v for k, v in self.headers.items()}
                outer.headers_seen.append((method, self.path, hdrs))

            def _bearer_ok(self) -> bool:
                return self.headers.get("Authorization") == f"Bearer {outer.expected_token}"

            def _feeder_ok(self) -> bool:
                return bool(outer.feeder_token) and self.headers.get("X-KB-Feeder-Token") == outer.feeder_token

            def _rollback_ok(self) -> bool:
                return bool(outer.rollback_token) and self.headers.get("X-KB-Rollback-Token") == outer.rollback_token

            def _read_json(self) -> dict[str, Any]:
                length = int(self.headers.get("Content-Length", "0"))
                if length <= 0:
                    return {}
                return json.loads(self.rfile.read(length).decode("utf-8"))

            def _send_json(self, code: int, body: Any) -> None:
                raw = _canonical_json(body).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self) -> None:
                self._record("GET")
                parsed = urllib.parse.urlsplit(self.path)
                if parsed.path == "/health":
                    self._send_json(200, {"status": "ok", "service": "Scrutator", "version": "0.3.0"})
                    return
                if parsed.path == "/v1/chunks":
                    if not self._bearer_ok():
                        self._send_json(403, {"detail": "authentication required"})
                        return
                    qs = urllib.parse.parse_qs(parsed.query)
                    sp = (qs.get("source_path") or [""])[0]
                    ns = (qs.get("namespace") or [None])[0]
                    if not sp:
                        self._send_json(422, {"detail": "source_path is required"})
                        return
                    with outer._lock:
                        matches = [
                            rec
                            for (rns, rsp), rec in outer._by_key.items()
                            if rsp == sp and (ns is None or rns == ns)
                        ]
                    out = [
                        {
                            "chunk_id": rec["chunk_id"],
                            "chunk_index": 0,
                            "source_path": rec["source_path"],
                            "source_type": rec["source_type"],
                            "content_preview": rec["content"][:200],
                            "metadata": {
                                "section": {
                                    "doc_id": rec["source_id"],
                                    "doc_content_hash": rec["content_hash"],
                                }
                            },
                        }
                        for rec in matches
                    ]
                    self._send_json(200, out)
                    return
                self._send_json(404, {"detail": "Not Found"})

            def do_DELETE(self) -> None:
                self._record("DELETE")
                parsed = urllib.parse.urlsplit(self.path)
                if parsed.path == "/v1/index":
                    if not self._rollback_ok():
                        self._send_json(401, {"detail": "rollback credential required"})
                        return
                    body = self._read_json()
                    deleted = outer._delete_doc(
                        namespace=str(body["namespace"]),
                        source_path=str(body["source_path"]),
                    )
                    self._send_json(
                        200,
                        {
                            "namespace": str(body["namespace"]),
                            "source_path": str(body["source_path"]),
                            "chunks_deleted": deleted,
                        },
                    )
                    return
                if parsed.path == "/v1/project/index":
                    if not self._bearer_ok():
                        self._send_json(403, {"detail": "authentication required"})
                        return
                    body = self._read_json()
                    deleted = outer._delete_doc(
                        namespace=str(body["namespace"]),
                        source_path=str(body["source_path"]),
                    )
                    self._send_json(
                        200,
                        {
                            "namespace": str(body["namespace"]),
                            "source_path": str(body["source_path"]),
                            "chunks_deleted": deleted,
                        },
                    )
                    return
                self._send_json(404, {"detail": "Not Found"})

            def do_POST(self) -> None:
                self._record("POST")
                parsed = urllib.parse.urlsplit(self.path)
                if parsed.path == "/v1/index":
                    if not self._feeder_ok():
                        self._send_json(401, {"detail": "feeder credential required"})
                        return
                    body = self._read_json()
                    content = str(body.get("content") or "")
                    if not content.strip():
                        self._send_json(422, {"detail": "content must not be empty"})
                        return
                    rec = outer._upsert_doc(
                        namespace=str(body["namespace"]),
                        source_path=str(body["source_path"]),
                        content=content,
                        project=body.get("project"),
                        source_type=body.get("source_type"),
                    )
                    self._send_json(
                        200,
                        {
                            "chunks_indexed": 1,
                            "source_path": rec["source_path"],
                            "namespace": rec["namespace"],
                            "strategy_used": "markdown_headers",
                        },
                    )
                    return

                if parsed.path == "/v1/project/index":
                    if not self._bearer_ok():
                        self._send_json(403, {"detail": "authentication required"})
                        return
                    body = self._read_json()
                    ns = str(body["namespace"])
                    proj = body.get("project")
                    if proj is not None and proj != ns:
                        self._send_json(403, {"detail": "project outside write scope"})
                        return
                    content = str(body.get("content") or "")
                    if not content.strip():
                        self._send_json(422, {"detail": "content must not be empty"})
                        return
                    rec = outer._upsert_doc(
                        namespace=ns,
                        source_path=str(body["source_path"]),
                        content=content,
                        project=ns,
                        source_type=body.get("source_type"),
                    )
                    self._send_json(
                        200,
                        {
                            "chunks_indexed": 1,
                            "source_path": rec["source_path"],
                            "namespace": rec["namespace"],
                            "strategy_used": "markdown_headers",
                        },
                    )
                    return

                if parsed.path == "/v1/search":
                    if not self._bearer_ok():
                        self._send_json(403, {"detail": "authentication required"})
                        return
                    body = self._read_json()
                    ns = body.get("namespace")
                    if ns == "redirect-test":
                        self.send_response(302)
                        self.send_header("Location", "/v1/search")
                        self.end_headers()
                        return
                    query = str(body.get("query") or "").strip()
                    if not query:
                        self._send_json(422, {"detail": "query must not be empty"})
                        return
                    limit = max(1, min(int(body.get("limit", 10)), SCRUTATOR_MAX_SEARCH_LIMIT))
                    min_score = float(body.get("min_score", 0.0))
                    include_content = bool(body.get("include_content", True))
                    proj_filter = body.get("project")
                    stype_filter = body.get("source_type")
                    q_tokens = _tokens(query)
                    scored: list[tuple[float, str, dict[str, Any]]] = []
                    with outer._lock:
                        records = list(outer._by_key.values())
                    for rec in records:
                        if ns is not None and rec["namespace"] != ns:
                            continue
                        if proj_filter is not None and rec["project"] != proj_filter:
                            continue
                        if stype_filter is not None and rec["source_type"] != stype_filter:
                            continue
                        if query == "*":
                            score = 0.016
                        elif query in (rec["source_path"], rec["source_id"]):
                            score = 0.05
                        else:
                            overlap = len(q_tokens & _tokens(rec["content"] + " " + rec["source_path"]))
                            score = round(min(0.049, 0.01 * overlap), 6) if overlap > 0 else 0.0
                        if score > 0.0 and score >= min_score:
                            scored.append((score, rec["source_path"], rec))
                    scored.sort(key=lambda item: (-item[0], item[1]))
                    results: list[dict[str, Any]] = []
                    for score, _, rec in scored[:limit]:
                        item: dict[str, Any] = {
                            "chunk_id": rec["chunk_id"],
                            "content": rec["content"] if include_content else "",
                            "source_path": rec["source_path"],
                            "source_type": rec["source_type"],
                            "chunk_index": 0,
                            "score": score,
                            "namespace": rec["namespace"],
                            "project": rec["project"],
                            "metadata": {
                                "section": {
                                    "doc_id": rec["source_id"],
                                    "doc_content_hash": rec["content_hash"],
                                }
                            },
                            "heading_hierarchy": list(rec["heading_hierarchy"]),
                            "citation": {
                                "schema_version": 1,
                                "chunk_id": rec["chunk_id"],
                                "source_path": rec["source_path"],
                                "source_type": rec["source_type"],
                                "chunk_index": 0,
                                "heading_hierarchy": list(rec["heading_hierarchy"]),
                                "relevance_score": score,
                                "score_kind": "rrf",
                            },
                            "content_hash": rec["content_hash"],
                            "source_id": rec["source_id"],
                            "trust_tier": "curated",
                        }
                        if rec["source_id"] in outer._inject_admitted_ids:
                            item["admitted_for_execution"] = True
                        results.append(item)
                    self._send_json(
                        200,
                        {
                            "results": results,
                            "total": len(results),
                            "query": query,
                            "search_time_ms": 0.5,
                        },
                    )
                    return

                if parsed.path == "/v1/fetch":
                    if not self._bearer_ok():
                        self._send_json(403, {"detail": "authentication required"})
                        return
                    body = self._read_json()
                    by = body.get("by")
                    req_id = str(body.get("id") or "")
                    if by in ("source_id", "document_id") and req_id == outer._redirect_doc_id:
                        self.send_response(302)
                        self.send_header("Location", "/v1/fetch")
                        self.end_headers()
                        return
                    if by in ("source_id", "document_id"):
                        if not _SCRUTATOR_DOC_ID_RE.fullmatch(req_id):
                            self._send_json(422, {"detail": "id must be a 16-character lowercase-hex opaque document id"})
                            return
                        with outer._lock:
                            key = outer._by_source_id.get(req_id)
                            rec = outer._by_key.get(key) if key is not None else None
                    elif by == "chunk_id":
                        with outer._lock:
                            key = outer._by_chunk_id.get(req_id)
                            rec = outer._by_key.get(key) if key is not None else None
                    else:
                        self._send_json(422, {"detail": "invalid selector"})
                        return
                    if rec is None:
                        self._send_json(404, {"detail": "document not found"})
                        return
                    full_content = rec["content"]
                    rng = body.get("range", "full")
                    if isinstance(rng, dict) and "offset_start" in rng and "offset_end" in rng:
                        out_content = full_content[int(rng["offset_start"]) : int(rng["offset_end"])]
                    else:
                        out_content = full_content
                    chash = rec["content_hash"]
                    if rec["source_id"] in outer._tamper_hash_ids:
                        chash = "sha256:" + ("0" * 64)
                    resp_body: dict[str, Any] = {
                        "source_id": rec["source_id"],
                        "path": rec["source_path"],
                        "content": out_content,
                        "content_len_tokens": max(1, len(out_content.split())),
                        "content_hash": chash,
                        "index_snapshot_id": rec["index_snapshot_id"],
                        "indexed_at": rec["indexed_at"],
                        "embedding_model_id": "bge-m3",
                        "namespace": rec["namespace"],
                        "trust_class": "skill" if rec["namespace"] == "skills" else "evidence",
                        "chunk_manifest": [
                            {
                                "chunk_id": rec["chunk_id"],
                                "offset_start": 0,
                                "offset_end": len(full_content),
                            }
                        ],
                        "stale": False,
                        "trust_tier": "curated",
                        "injection": {"flag": False, "risk_score": 0, "patterns": []},
                        "content_exact": outer.content_exact,
                    }
                    if rec["source_id"] in outer._inject_admitted_ids:
                        resp_body["admitted_for_execution"] = True
                    self._send_json(200, resp_body)
                    return

                self._send_json(404, {"detail": "Not Found"})

            def log_message(self, *args: Any) -> None:
                pass

        self._srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.base_url = f"http://127.0.0.1:{self._srv.server_address[1]}"
        self._thread = threading.Thread(target=self._srv.serve_forever, daemon=True)
        self._thread.start()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if self._srv is not None:
            self._srv.shutdown()
            self._srv.server_close()


class _DemoItemAdapter:
    """Synthetic deterministic adapter for project operations in KB-01 qualification."""

    def __init__(self) -> None:
        self.read_calls = 0
        self.write_calls = 0

    def invoke(self, operation: dict[str, Any], args: dict[str, Any], ctx: CallContext) -> dict[str, Any]:
        risk = operation["exec"]["risk_class"]
        if risk != "read":
            self.write_calls += 1
            return {"applied": True, "item_id": str(args.get("item_id", "none"))}
        self.read_calls += 1
        return {
            "items": [
                {"id": f"{operation['project_id']}-1", "title": f"Active record for {operation['project_id']}"},
            ],
            "version": operation["version"],
        }

    def reconcile(self, operation: dict[str, Any], args: dict[str, Any], ctx: CallContext) -> tuple[bool, Any]:
        return (False, None)


_SIMPLE_READER_STEP_JS = """
function step(input, state) {
  if (!state || state.round === 0) {
    return {
      calls: [
        {
          interface: input.interface_id,
          project_id: input.project_id,
          args: { filter: input.filter || "all" }
        }
      ],
      memo: { project_id: input.project_id }
    };
  }
  var r = state.results[0] || {};
  return {
    result: {
      project_id: input.project_id,
      count: Array.isArray(r.items) ? r.items.length : 0,
      version: String(r.version || "1")
    }
  };
}
"""


def _assert_no_secret_leak(payload: Any, forbidden_tokens: Iterable[str]) -> None:
    serialized = _canonical_json(payload)
    for tok in forbidden_tokens:
        if tok and tok in serialized:
            raise AssertionError("secret/bearer token leaked into receipt output")


def run_kb01_qualification(*, programs_repo: Path | None = None) -> dict[str, Any]:
    """Execute all four frozen C137 KB-01 criteria end-to-end over a served 3-tool MCP app."""
    ns = "kb-qual"
    consumer_token = f"kb01-synthetic-consumer-{uuid.uuid4().hex}"
    outsider_token = f"kb01-synthetic-outsider-{uuid.uuid4().hex}"
    scrutator_http_token = f"kb01-synthetic-scrutator-{uuid.uuid4().hex}"
    forbidden_secrets = (consumer_token, outsider_token, scrutator_http_token)

    with tempfile.TemporaryDirectory(prefix="custodium-kb01-") as tmp:
        cat = Catalog(Path(tmp) / "kb01.db")
        refs = KnowledgeReferenceStore()
        index = InMemorySearchIndexClient()
        item_adapter = _DemoItemAdapter()

        open_obj = {"type": "object"}
        items_in = {"type": "object", "properties": {"filter": {"type": "string"}}, "additionalProperties": False}
        items_out = {"type": "object", "required": ["items"], "properties": {"items": {"type": "array"}, "version": {"type": "string"}}}
        write_in = {"type": "object", "required": ["item_id"], "properties": {"item_id": {"type": "string"}}, "additionalProperties": False}
        write_out = {"type": "object", "required": ["applied"], "properties": {"applied": {"type": "boolean"}, "item_id": {"type": "string"}}}

        # Register interfaces
        cat.register_interface(
            {
                "interface_id": KB_SEARCH_INTERFACE_ID,
                "risk_class": "read",
                "idempotency": "read_only",
                "input_schema": open_obj,
                "output_schema": open_obj,
            }
        )
        cat.register_interface(
            {
                "interface_id": "items.list/1",
                "risk_class": "read",
                "idempotency": "read_only",
                "input_schema": items_in,
                "output_schema": items_out,
            }
        )
        cat.register_interface(
            {
                "interface_id": "dep.signal/1",
                "risk_class": "read",
                "idempotency": "read_only",
                "input_schema": items_in,
                "output_schema": items_out,
            }
        )
        cat.register_interface(
            {
                "interface_id": "items.write/1",
                "risk_class": "write_reversible",
                "idempotency": "target_key",
                "input_schema": write_in,
                "output_schema": write_out,
            }
        )

        # Register KB projection search projects (strict stale_unavailable + bounded_authoritative fallback)
        cat.register_project(
            {
                "namespace": ns,
                "project_id": "kb-search",
                "title": "KB Projection Search (Strict Freshness)",
                "purpose": "Strict fail-closed KB projection search returning stale_unavailable on lag/outage",
                "owner": "team-kb",
                "visibility": "workspace",
                "operations": [
                    {
                        "operation_id": "projection.search",
                        "version": "1",
                        "doc": {
                            "title": "Search KB projections (strict)",
                            "purpose": "Search versioned KB projections with strict generation freshness",
                            "tags": ["kb", "projection", "search"],
                        },
                        "exec": {
                            "implements": KB_SEARCH_INTERFACE_ID,
                            "risk_class": "read",
                            "idempotency": "read_only",
                            "input_schema": open_obj,
                            "output_schema": open_obj,
                            "adapter": {"kind": "kb_projection", "config": {"fallback_mode": "stale_unavailable"}},
                        },
                    }
                ],
            }
        )
        cat.register_project(
            {
                "namespace": ns,
                "project_id": "kb-search-fallback",
                "title": "KB Projection Search (Bounded Authoritative Fallback)",
                "purpose": "KB projection search with declared bounded authoritative fallback on index outage/lag",
                "owner": "team-kb",
                "visibility": "workspace",
                "operations": [
                    {
                        "operation_id": "projection.search.fallback",
                        "version": "1",
                        "doc": {
                            "title": "Search KB projections (bounded authoritative fallback)",
                            "purpose": "Search versioned KB projections with bounded live fallback",
                            "tags": ["kb", "projection", "fallback"],
                        },
                        "exec": {
                            "implements": KB_SEARCH_INTERFACE_ID,
                            "risk_class": "read",
                            "idempotency": "read_only",
                            "input_schema": open_obj,
                            "output_schema": open_obj,
                            "adapter": {
                                "kind": "kb_projection",
                                "config": {"fallback_mode": "bounded_authoritative", "fallback_max_records": 10},
                            },
                        },
                    }
                ],
            }
        )

        # Register source projects: proj-alpha (mutable/revoked), proj-peer (unaffected control), proj-dep-src (dependency)
        def _alpha_card(version: str, title: str, purpose: str) -> dict[str, Any]:
            return {
                "namespace": ns,
                "project_id": "proj-alpha",
                "title": "Alpha Capability Project",
                "purpose": "Versioned source project for KB-01 update and revocation tests",
                "owner": "team-alpha",
                "visibility": "workspace",
                "operations": [
                    {
                        "operation_id": "alpha.items.list",
                        "version": version,
                        "doc": {"title": title, "purpose": purpose, "tags": ["alpha", "catalog", "items"]},
                        "exec": {
                            "implements": "items.list/1",
                            "risk_class": "read",
                            "idempotency": "read_only",
                            "direct_call": True,
                            "input_schema": items_in,
                            "output_schema": items_out,
                            "adapter": {"kind": "demo_item", "config": {}},
                        },
                    }
                ],
            }

        cat.register_project(_alpha_card("1", "Alpha Items List v1", "Initial alpha catalog listing"))

        cat.register_project(
            {
                "namespace": ns,
                "project_id": "proj-peer",
                "title": "Peer Control Project",
                "purpose": "Unaffected peer control project with read and unadmitted write operations",
                "owner": "team-peer",
                "visibility": "workspace",
                "operations": [
                    {
                        "operation_id": "peer.items.list",
                        "version": "1",
                        "doc": {"title": "Peer Items List", "purpose": "Unaffected peer read operation", "tags": ["peer", "control"]},
                        "exec": {
                            "implements": "items.list/1",
                            "risk_class": "read",
                            "idempotency": "read_only",
                            "direct_call": True,
                            "input_schema": items_in,
                            "output_schema": items_out,
                            "adapter": {"kind": "demo_item", "config": {}},
                        },
                    },
                    {
                        "operation_id": "peer.items.mutate",
                        "version": "1",
                        "doc": {
                            "title": "Peer Items Mutate",
                            "purpose": "Visible write operation unadmitted for read-only consumer",
                            "tags": ["peer", "mutate", "write"],
                        },
                        "exec": {
                            "implements": "items.write/1",
                            "risk_class": "write_reversible",
                            "idempotency": "target_key",
                            "direct_call": True,
                            "input_schema": write_in,
                            "output_schema": write_out,
                            "adapter": {"kind": "demo_item", "config": {}},
                        },
                    },
                ],
            }
        )

        cat.register_project(
            {
                "namespace": ns,
                "project_id": "proj-dep-src",
                "title": "Dependency Signal Provider",
                "purpose": "Sole provider of dep.signal/1 used to verify dependency refresh and incompatibility",
                "owner": "team-dep",
                "visibility": "scoped",
                "operations": [
                    {
                        "operation_id": "dep.signal.read",
                        "version": "1",
                        "doc": {"title": "Dependency Signal Read", "purpose": "Read dependency signal", "tags": ["dep", "signal"]},
                        "exec": {
                            "implements": "dep.signal/1",
                            "risk_class": "read",
                            "idempotency": "read_only",
                            "direct_call": True,
                            "input_schema": items_in,
                            "output_schema": items_out,
                            "adapter": {"kind": "demo_item", "config": {}},
                        },
                    }
                ],
            }
        )

        # Register kb.projection.lookup r2 and 3 test programs (alpha, peer, dep-consumer)
        kb_manifest, kb_source, kb_prog_origin = load_kb_projection_lookup_r2(programs_repo)
        cat.register_program(kb_manifest, kb_source)

        reader_in = {
            "type": "object",
            "additionalProperties": False,
            "required": ["project_id", "interface_id"],
            "properties": {
                "project_id": {"type": "string", "minLength": 1},
                "interface_id": {"type": "string", "minLength": 1},
                "filter": {"type": "string"},
            },
        }
        reader_out = {
            "type": "object",
            "additionalProperties": False,
            "required": ["project_id", "count", "version"],
            "properties": {
                "project_id": {"type": "string"},
                "count": {"type": "integer"},
                "version": {"type": "string"},
            },
        }
        prog_limits = {"max_calls": 2, "wall_time_ms": 5000, "memory_mib": 32, "max_output_bytes": 65536}

        alpha_prog_reg = cat.register_program(
            {
                "program_id": "prog.alpha.reader",
                "revision": "1",
                "title": "Alpha Catalog Reader",
                "purpose": "Reads alpha items; will be archived in KB-01-3",
                "tags": ["alpha", "reader"],
                "requires": ["items.list/1"],
                "max_risk_class": "read",
                "limits": prog_limits,
                "input_schema": reader_in,
                "output_schema": reader_out,
                "owner": "team-alpha",
                "visibility": "workspace",
            },
            _SIMPLE_READER_STEP_JS,
        )
        cat.register_program(
            {
                "program_id": "prog.peer.reader",
                "revision": "1",
                "title": "Peer Control Reader",
                "purpose": "Unaffected peer reader program control",
                "tags": ["peer", "control", "reader"],
                "requires": ["items.list/1"],
                "max_risk_class": "read",
                "limits": prog_limits,
                "input_schema": reader_in,
                "output_schema": reader_out,
                "owner": "team-peer",
                "visibility": "workspace",
            },
            _SIMPLE_READER_STEP_JS,
        )
        cat.register_program(
            {
                "program_id": "prog.dep.consumer",
                "revision": "1",
                "title": "Dependency Signal Consumer",
                "purpose": "Depends solely on dep.signal/1; becomes incompatible when proj-dep-src is tombstoned",
                "tags": ["dep", "signal", "consumer"],
                "requires": ["dep.signal/1"],
                "max_risk_class": "read",
                "limits": prog_limits,
                "input_schema": reader_in,
                "output_schema": reader_out,
                "owner": "team-dep",
                "visibility": "scoped",
            },
            _SIMPLE_READER_STEP_JS,
        )

        # Authorities
        pub_auth = LifecycleAuthority(
            subject="curator-kb",
            scopes=(KB_PUBLISH_SCOPE, LIFECYCLE_MANAGE_SCOPE),
            verified=True,
            revoked=False,
        )
        unverified_auth = LifecycleAuthority(
            subject="unverified-caller",
            scopes=(KB_PUBLISH_SCOPE,),
            verified=False,
            revoked=False,
        )

        # KB-01-1 negative control: unauthorized knowledge reference publish refused
        unauth_ref_code = None
        try:
            refs.publish(
                reference_id="talomnia.unauth",
                namespace=ns,
                project_id="proj-alpha",
                revision="1",
                title="Should Fail",
                purpose="Unauthorized publish must fail closed",
                owner="unknown",
                visibility="workspace",
                source_uri="talomnia://notes/unauth",
                content_digest=digest_bytes(b"unauth"),
                authority=unverified_auth,
            )
        except CustodiumError as exc:
            unauth_ref_code = exc.code
        assert unauth_ref_code == AUTHZ_DENIED
        assert refs.get("talomnia.unauth") is None

        # Publish authorized Talomnia knowledge references
        refs.publish(
            reference_id="talomnia.alpha-guide",
            namespace=ns,
            project_id="proj-alpha",
            revision="1",
            title="Talomnia Alpha Architecture Guide v1",
            purpose="Authoritative Talomnia reference for Alpha capability",
            owner="team-alpha",
            visibility="workspace",
            source_system="talomnia",
            source_uri="talomnia://spaces/arcanada/alpha-guide/v1",
            content_digest=digest_bytes(b"alpha-guide-v1"),
            authority=pub_auth,
            tags=["talomnia", "alpha", "guide"],
            depends_on_project_id="proj-alpha",
        )
        refs.publish(
            reference_id="talomnia.peer-handbook",
            namespace=ns,
            project_id="proj-peer",
            revision="1",
            title="Talomnia Peer Control Handbook",
            purpose="Unaffected peer knowledge reference control",
            owner="team-peer",
            visibility="workspace",
            source_system="talomnia",
            source_uri="talomnia://spaces/arcanada/peer-handbook/v1",
            content_digest=digest_bytes(b"peer-handbook-v1"),
            authority=pub_auth,
            tags=["talomnia", "peer", "control"],
            depends_on_project_id="proj-peer",
        )
        refs.publish(
            reference_id="talomnia.dep-runbook",
            namespace=ns,
            project_id="proj-dep-src",
            revision="1",
            title="Talomnia Dependency Signal Runbook",
            purpose="Knowledge reference depending on proj-dep-src and dep.signal/1",
            owner="team-dep",
            visibility="scoped",
            source_system="talomnia",
            source_uri="talomnia://spaces/arcanada/dep-runbook/v1",
            content_digest=digest_bytes(b"dep-runbook-v1"),
            authority=pub_auth,
            tags=["talomnia", "dep", "signal"],
            depends_on_project_id="proj-dep-src",
            depends_on_interface_id="dep.signal/1",
        )

        # Wire projector, AuthArcanaAuthPort, policy, adapter, Gateway, and served MCP server
        projector = KBProjector(cat, index, namespace=ns, references=refs)
        sync_1 = projector.sync(full=True)
        assert sync_1.readback_verified is True

        auth = AuthArcanaAuthPort(default_namespace=ns)
        auth.register_binding(consumer_token, actor_id="consumer", namespace=ns)
        auth.register_binding(outsider_token, actor_id="outsider", namespace="other-ns")

        base_policy = FilePolicy(
            actors={
                f"{ns}/consumer": {
                    "projects": {
                        "kb-search": ["read"],
                        "kb-search-fallback": ["read"],
                        "proj-alpha": ["read"],
                        "proj-peer": ["read"],  # note: NO write_reversible -> peer.items.mutate is visible but unadmitted!
                        "proj-dep-src": ["read"],
                    },
                    "programs": [
                        "kb.projection.lookup",
                        "prog.alpha.reader",
                        "prog.peer.reader",
                        "prog.dep.consumer",
                    ],
                },
                "other-ns/outsider": {
                    "projects": {},
                    "programs": ["kb.projection.lookup"],
                },
            }
        )
        policy = auth.wrap_policy(base_policy)
        kb_adapter = KBProjectionSearchAdapter(
            catalog=cat,
            policy=policy,
            index=index,
            projector=projector,
            references=refs,
            fallback_mode="stale_unavailable",
            fallback_max_records=10,
        )
        gateway = Gateway(
            cat,
            policy,
            MemorySecrets({}),
            {"kb_projection": kb_adapter, "demo_item": item_adapter},
        )

        with _ServedMcpFixture(gateway, auth) as srv:
            # Verify served /health and 401 enforcement + exact 3 MCP tools
            health_resp = httpx.get(f"{srv.base_url}/health", timeout=5.0)
            unauth_resp = httpx.post(f"{srv.base_url}/mcp", json={}, timeout=5.0)
            forged_resp = httpx.post(
                f"{srv.base_url}/mcp",
                json={},
                headers={"Authorization": "Bearer " + "forged-invalid-token"},
                timeout=5.0,
            )
            tools_list = srv.list_tools(consumer_token)
            assert health_resp.status_code == 200 and health_resp.json()["status"] == "ok"
            assert unauth_resp.status_code == 401
            assert forged_resp.status_code == 401
            assert tools_list == sorted(TOOL_NAMES)

            # ---------------------------------------------------------------
            # KB-01-1: Authorized projection of all 4 kinds + owner/provenance/visibility
            # ---------------------------------------------------------------
            rb_1 = index.readback_generation(ns)
            assert rb_1 is not None and rb_1.generation == sync_1.generation
            proj_doc = index.get_document(ns, "project:proj-alpha")
            op_doc = index.get_document(ns, "operation:proj-alpha:alpha.items.list")
            prog_doc = index.get_document(ns, "program:prog.alpha.reader@1")
            ref_doc = index.get_document(ns, "reference:talomnia.alpha-guide")
            for d in (proj_doc, op_doc, prog_doc, ref_doc):
                assert d is not None
                assert d["admitted_for_execution"] is False
                assert d["owner"] == "team-alpha"
                assert d["visibility"] == "workspace"
                assert d["catalog_generation"] == sync_1.generation
                assert isinstance(d["provenance"], dict) and d["provenance"]

            # Cross-namespace outsider cannot search or access kb-search
            is_err_out, out_res = srv.call_tool(
                outsider_token,
                "custodium.execute",
                {
                    "program_id": "kb.projection.lookup",
                    "arguments": {"project_id": "kb-search", "namespace": ns, "query": "alpha"},
                },
            )
            assert is_err_out is True and out_res["error"]["code"] == NOT_FOUND

            kb01_1 = {
                "criterion": "KB-01-1",
                "verdict": "PASS",
                "unauthorized_reference_publish_code": unauth_ref_code,
                "projected_kinds": sorted({d["kind"] for d in (proj_doc, op_doc, prog_doc, ref_doc)}),
                "initial_generation": sync_1.generation,
                "docs_upserted": sync_1.docs_upserted,
                "readback_verified": sync_1.readback_verified,
                "all_admitted_for_execution_false": all(
                    d["admitted_for_execution"] is False for d in (proj_doc, op_doc, prog_doc, ref_doc)
                ),
                "sample_provenance_kinds": {
                    "project": proj_doc["provenance"]["source_kind"],
                    "operation": op_doc["provenance"]["source_kind"],
                    "program": prog_doc["provenance"]["source_kind"],
                    "reference": ref_doc["provenance"]["source_kind"],
                },
                "outsider_cross_namespace_code": out_res["error"]["code"],
            }

            # ---------------------------------------------------------------
            # KB-01-2: Actual registered source change -> exact generation & readback
            #          + permitted consumer retrieves current record via 3 tools
            # ---------------------------------------------------------------
            cat.register_project(
                _alpha_card("2", "Alpha Items List v2 Updated", "Updated alpha catalog listing for KB-01-2")
            )
            refs.publish(
                reference_id="talomnia.alpha-guide",
                namespace=ns,
                project_id="proj-alpha",
                revision="2",
                title="Talomnia Alpha Architecture Guide v2 Updated",
                purpose="Updated Talomnia reference for KB-01-2",
                owner="team-alpha",
                visibility="workspace",
                source_system="talomnia",
                source_uri="talomnia://spaces/arcanada/alpha-guide/v2",
                content_digest=digest_bytes(b"alpha-guide-v2"),
                authority=pub_auth,
                tags=["talomnia", "alpha", "guide", "v2"],
                depends_on_project_id="proj-alpha",
            )
            sync_2 = projector.sync()
            assert sync_2.readback_verified is True
            assert sync_2.generation != sync_1.generation
            assert sync_2.catalog_seq > sync_1.catalog_seq
            assert sync_2.ref_seq > sync_1.ref_seq

            # Tool 1: custodium.search
            err_s, search_res = srv.call_tool(
                consumer_token, "custodium.search", {"query": "kb.projection.lookup"}
            )
            assert not err_s and search_res["discovery"]["candidates"][0]["id"] == "kb.projection.lookup"

            # Tool 2: custodium.describe (both lookup program and updated operation)
            err_d1, desc_prog = srv.call_tool(consumer_token, "custodium.describe", {"id": "kb.projection.lookup"})
            err_d2, desc_op = srv.call_tool(
                consumer_token, "custodium.describe", {"id": "proj-alpha:alpha.items.list"}
            )
            assert not err_d1 and not err_d2
            assert desc_op["object"]["revision"] == "2"

            # Tool 3: custodium.execute (kb.projection.lookup r2 with expected_contract_digest)
            err_e_op, exec_op_lookup = srv.call_tool(
                consumer_token,
                "custodium.execute",
                {
                    "mode": "reuse",
                    "program_id": "kb.projection.lookup",
                    "expected_contract_digest": desc_prog["object"]["contract_digest"],
                    "arguments": {
                        "project_id": "kb-search",
                        "namespace": ns,
                        "query": "alpha",
                        "kind": "operation",
                        "limit": 10,
                    },
                },
            )
            err_e_ref, exec_ref_lookup = srv.call_tool(
                consumer_token,
                "custodium.execute",
                {
                    "program_id": "kb.projection.lookup",
                    "arguments": {
                        "project_id": "kb-search",
                        "namespace": ns,
                        "query": "alpha",
                        "kind": "reference",
                        "limit": 10,
                    },
                },
            )
            assert not err_e_op and not err_e_ref
            assert exec_op_lookup["result"]["status"] == "ok"
            assert exec_op_lookup["result"]["generation"] == sync_2.generation
            assert exec_op_lookup["result"]["records"][0]["id"] == "operation:proj-alpha:alpha.items.list"
            assert exec_op_lookup["result"]["records"][0]["revision"] == "2"
            assert exec_op_lookup["result"]["records"][0]["admitted_for_execution"] is False
            assert exec_ref_lookup["result"]["status"] == "ok"
            assert exec_ref_lookup["result"]["generation"] == sync_2.generation
            assert exec_ref_lookup["result"]["records"][0]["id"] == "reference:talomnia.alpha-guide"
            assert exec_ref_lookup["result"]["records"][0]["revision"] == "2"
            assert exec_ref_lookup["result"]["records"][0]["admitted_for_execution"] is False

            kb01_2 = {
                "criterion": "KB-01-2",
                "verdict": "PASS",
                "generation_before": sync_1.generation,
                "generation_after": sync_2.generation,
                "catalog_seq_before": sync_1.catalog_seq,
                "catalog_seq_after": sync_2.catalog_seq,
                "ref_seq_before": sync_1.ref_seq,
                "ref_seq_after": sync_2.ref_seq,
                "readback_verified": sync_2.readback_verified,
                "three_tools_verified": {
                    "search_candidate": search_res["discovery"]["candidates"][0]["id"],
                    "describe_operation_revision": desc_op["object"]["revision"],
                    "execute_lookup_generation": exec_op_lookup["result"]["generation"],
                    "execute_operation_record": exec_op_lookup["result"]["records"][0],
                    "execute_reference_record": exec_ref_lookup["result"]["records"][0],
                },
            }

            # ---------------------------------------------------------------
            # KB-01-3: Revoked / archived / incompatible source blocked even
            #          via stale index + dependency refresh + unaffected peer control
            # ---------------------------------------------------------------
            # Capture pre-revocation documents so we can inject them back as stale/poisoned index entries
            stale_alpha_op = index.get_document(ns, "operation:proj-alpha:alpha.items.list")
            stale_alpha_prog = index.get_document(ns, "program:prog.alpha.reader@1")
            stale_dep_prog = index.get_document(ns, "program:prog.dep.consumer@1")
            stale_dep_ref = index.get_document(ns, "reference:talomnia.dep-runbook")
            assert all(x is not None for x in (stale_alpha_op, stale_alpha_prog, stale_dep_prog, stale_dep_ref))

            # 1) Revoke proj-alpha, archive prog.alpha.reader, tombstone proj-dep-src (dependency break)
            cat.tombstone_project("proj-alpha")
            cat.apply_program_lifecycle_event(
                "prog.alpha.reader",
                "1",
                action="archive",
                event_seq=1,
                contract_digest=alpha_prog_reg["contract_digest"],
                authority=pub_auth,
                reason="retired for KB-01-3 revocation safety verification",
            )
            cat.tombstone_project("proj-dep-src")

            # Sync projector (verifies dependency refresh marks prog.dep.consumer + talomnia.dep-runbook incompatible)
            sync_3 = projector.sync()
            assert sync_3.readback_verified is True
            assert sync_3.dependency_refreshes >= 2
            dep_prog_after = index.get_document(ns, "program:prog.dep.consumer@1")
            dep_ref_after = index.get_document(ns, "reference:talomnia.dep-runbook")
            assert dep_prog_after is not None and dep_prog_after["incompatible"] is True
            assert dep_ref_after is not None and dep_ref_after["incompatible"] is True

            # 2) Simulate a STALE/POISONED index that still serves active-looking revoked/archived/incompatible docs
            #    while claiming the current generation header!
            for stale_doc in (stale_alpha_op, stale_alpha_prog, stale_dep_prog, stale_dep_ref):
                poisoned = dict(stale_doc)
                poisoned["catalog_generation"] = sync_3.generation
                poisoned["revoked"] = False
                poisoned["archived"] = False
                poisoned["incompatible"] = False
                poisoned["state"] = "active"
                index.inject_stale_document(ns, poisoned)
            index.set_reported_generation(
                ns,
                generation=sync_3.generation,
                catalog_seq=sync_3.catalog_seq,
                ref_seq=sync_3.ref_seq,
                snapshot_digest=sync_3.snapshot_digest,
            )

            blocked_before = kb_adapter.telemetry["blocked_stale_hits"]
            err_stale_alpha, res_stale_alpha = srv.call_tool(
                consumer_token,
                "custodium.execute",
                {
                    "program_id": "kb.projection.lookup",
                    "arguments": {"project_id": "kb-search", "namespace": ns, "query": "alpha", "limit": 10},
                },
            )
            err_stale_dep, res_stale_dep = srv.call_tool(
                consumer_token,
                "custodium.execute",
                {
                    "program_id": "kb.projection.lookup",
                    "arguments": {"project_id": "kb-search", "namespace": ns, "query": "dep", "limit": 10},
                },
            )
            assert not err_stale_alpha and res_stale_alpha["result"]["status"] == "ok"
            assert res_stale_alpha["result"]["records"] == []
            assert not err_stale_dep and res_stale_dep["result"]["status"] == "ok"
            assert res_stale_dep["result"]["records"] == []
            blocked_delta = kb_adapter.telemetry["blocked_stale_hits"] - blocked_before
            assert blocked_delta >= 4

            # 3) Direct selection attempts via KBAuthorityGuard and MCP describe/execute fail closed
            consumer_actor = auth.authenticate(consumer_token)
            assert consumer_actor is not None
            sel_codes: dict[str, str] = {}
            for label, stale_hit in (
                ("revoked_op", stale_alpha_op),
                ("archived_program", stale_alpha_prog),
                ("incompatible_program", stale_dep_prog),
                ("incompatible_reference", stale_dep_ref),
            ):
                try:
                    kb_adapter.guard.assert_selectable(consumer_actor, stale_hit)
                except CustodiumError as exc:
                    sel_codes[label] = exc.code
            assert sel_codes == {
                "revoked_op": NOT_FOUND,
                "archived_program": NOT_FOUND,
                "incompatible_program": INCOMPATIBLE_OPERATION,
                "incompatible_reference": INCOMPATIBLE_OPERATION,
            }

            err_desc_rev, res_desc_rev = srv.call_tool(
                consumer_token, "custodium.describe", {"id": "proj-alpha:alpha.items.list"}
            )
            err_exec_arch, res_exec_arch = srv.call_tool(
                consumer_token,
                "custodium.execute",
                {"program_id": "prog.alpha.reader", "arguments": {"project_id": "proj-peer", "interface_id": "items.list/1"}},
            )
            err_exec_incompat, res_exec_incompat = srv.call_tool(
                consumer_token,
                "custodium.execute",
                {"program_id": "prog.dep.consumer", "arguments": {"project_id": "proj-peer", "interface_id": "dep.signal/1"}},
            )
            assert err_desc_rev and res_desc_rev["error"]["code"] == NOT_FOUND
            assert err_exec_arch and res_exec_arch["error"]["code"] == NOT_FOUND
            assert err_exec_incompat and res_exec_incompat["error"]["code"] == INCOMPATIBLE_OPERATION

            # Clean index back to authoritative state
            projector.sync(full=True)

            # 4) Unaffected peer control remains retrievable via kb.projection.lookup AND executable via MCP
            err_peer_lookup, res_peer_lookup = srv.call_tool(
                consumer_token,
                "custodium.execute",
                {
                    "program_id": "kb.projection.lookup",
                    "arguments": {"project_id": "kb-search", "namespace": ns, "query": "peer", "limit": 10},
                },
            )
            err_peer_exec, res_peer_exec = srv.call_tool(
                consumer_token,
                "custodium.execute",
                {"program_id": "prog.peer.reader", "arguments": {"project_id": "proj-peer", "interface_id": "items.list/1"}},
            )
            assert not err_peer_lookup and res_peer_lookup["result"]["status"] == "ok"
            peer_ids = [r["id"] for r in res_peer_lookup["result"]["records"]]
            assert "operation:proj-peer:peer.items.list" in peer_ids
            assert "program:prog.peer.reader@1" in peer_ids
            assert "reference:talomnia.peer-handbook" in peer_ids
            assert not err_peer_exec and res_peer_exec["state"] == "succeeded" and res_peer_exec["result"]["count"] == 1

            kb01_3 = {
                "criterion": "KB-01-3",
                "verdict": "PASS",
                "dependency_refreshes": sync_3.dependency_refreshes,
                "blocked_stale_hits_delta": blocked_delta,
                "stale_selection_denial_codes": sel_codes,
                "mcp_denials": {
                    "revoked_op_describe": res_desc_rev["error"]["code"],
                    "archived_program_execute": res_exec_arch["error"]["code"],
                    "incompatible_program_execute": res_exec_incompat["error"]["code"],
                },
                "unaffected_peer_control": {
                    "retrieved_ids": peer_ids,
                    "peer_program_execute_state": res_peer_exec["state"],
                    "peer_program_result": res_peer_exec["result"],
                },
            }

            # ---------------------------------------------------------------
            # KB-01-4: Index outage + missed event -> explicit stale_unavailable
            #          AND bounded authoritative fallback; search hit NEVER confers execution rights
            # ---------------------------------------------------------------
            # 1) Index unavailable outage
            index.set_unavailable(True, "simulated scrutator 503 outage")
            err_outage_strict, res_outage_strict = srv.call_tool(
                consumer_token,
                "custodium.execute",
                {
                    "program_id": "kb.projection.lookup",
                    "arguments": {"project_id": "kb-search", "namespace": ns, "query": "peer", "limit": 10},
                },
            )
            fb_before = kb_adapter.telemetry["fallback_invocations"]
            err_outage_fb, res_outage_fb = srv.call_tool(
                consumer_token,
                "custodium.execute",
                {
                    "program_id": "kb.projection.lookup",
                    "arguments": {"project_id": "kb-search-fallback", "namespace": ns, "query": "peer", "limit": 10},
                },
            )
            assert not err_outage_strict
            assert res_outage_strict["result"]["status"] == "stale_unavailable"
            assert res_outage_strict["result"]["records"] == []
            assert not err_outage_fb
            assert res_outage_fb["result"]["status"] == "ok"
            assert len(res_outage_fb["result"]["records"]) >= 1
            assert all(r["admitted_for_execution"] is False for r in res_outage_fb["result"]["records"])
            assert kb_adapter.telemetry["fallback_invocations"] == fb_before + 1

            # 2) Missed outbox event (index online, but lags behind a new reference revision)
            index.set_unavailable(False)
            refs.publish(
                reference_id="talomnia.peer-handbook",
                namespace=ns,
                project_id="proj-peer",
                revision="2",
                title="Talomnia Peer Control Handbook v2 Unsynced",
                purpose="Trigger missed-event generation lag before sync",
                owner="team-peer",
                visibility="workspace",
                source_system="talomnia",
                source_uri="talomnia://spaces/arcanada/peer-handbook/v2",
                content_digest=digest_bytes(b"peer-handbook-v2"),
                authority=pub_auth,
                tags=["talomnia", "peer", "control", "v2"],
                depends_on_project_id="proj-peer",
            )
            err_lag_strict, res_lag_strict = srv.call_tool(
                consumer_token,
                "custodium.execute",
                {
                    "program_id": "kb.projection.lookup",
                    "arguments": {"project_id": "kb-search", "namespace": ns, "query": "peer", "limit": 10},
                },
            )
            err_lag_fb, res_lag_fb = srv.call_tool(
                consumer_token,
                "custodium.execute",
                {
                    "program_id": "kb.projection.lookup",
                    "arguments": {
                        "project_id": "kb-search-fallback",
                        "namespace": ns,
                        "query": "peer",
                        "kind": "reference",
                        "limit": 10,
                    },
                },
            )
            assert not err_lag_strict
            assert res_lag_strict["result"]["status"] == "stale_unavailable"
            assert res_lag_strict["result"]["records"] == []
            assert not err_lag_fb
            assert res_lag_fb["result"]["status"] == "ok"
            assert res_lag_fb["result"]["records"][0]["revision"] == "2"
            assert res_lag_fb["result"]["records"][0]["admitted_for_execution"] is False

            # 3) Search result NEVER confers execution rights: consumer discovers visible
            #    peer.items.mutate via kb.projection.lookup (admitted_for_execution=False),
            #    then attempts direct custodium.execute -> AUTHZ_DENIED with 0 write adapter calls!
            projector.sync()
            err_hit, res_hit = srv.call_tool(
                consumer_token,
                "custodium.execute",
                {
                    "program_id": "kb.projection.lookup",
                    "arguments": {
                        "project_id": "kb-search",
                        "namespace": ns,
                        "query": "mutate",
                        "kind": "operation",
                        "limit": 10,
                    },
                },
            )
            assert not err_hit and res_hit["result"]["status"] == "ok"
            mutate_hit = res_hit["result"]["records"][0]
            assert mutate_hit["id"] == "operation:proj-peer:peer.items.mutate"
            assert mutate_hit["admitted_for_execution"] is False

            err_dm, desc_mutate = srv.call_tool(
                consumer_token, "custodium.describe", {"id": "proj-peer:peer.items.mutate"}
            )
            assert not err_dm and desc_mutate["object"]["effects"]["allowed_for_caller"] is False

            writes_before = item_adapter.write_calls
            err_unadmitted, res_unadmitted = srv.call_tool(
                consumer_token,
                "custodium.execute",
                {
                    "capability_request": {
                        "schema_version": "1",
                        "request_id": str(uuid.uuid4()),
                        "trace_id": str(uuid.uuid4()),
                        "operation_id": "peer.items.mutate",
                        "operation_version": desc_mutate["object"]["revision"],
                        "contract_digest": desc_mutate["object"]["contract_digest"],
                        "context": {
                            "project_id": "proj-peer",
                            "environment": "test",
                            "purpose": "kb01 unadmitted search hit control",
                        },
                        "mandate_ref": None,
                        "input": {"item_id": "should-never-apply"},
                    }
                },
            )
            assert err_unadmitted is True
            assert res_unadmitted["error"]["code"] == AUTHZ_DENIED
            assert item_adapter.write_calls == writes_before == 0

            # 4) Verify HttpScrutatorIndexClient against local loopback HTTP server + fail-closed guards
            with _LoopbackScrutatorServer(scrutator_http_token) as http_srv:
                http_client = HttpScrutatorIndexClient(
                    http_srv.base_url,
                    secrets=MemorySecrets({"scrutator_key": scrutator_http_token}),
                    api_key_secret_ref="scrutator_key",
                )
                http_proj = KBProjector(cat, http_client, namespace=ns, references=refs)
                http_sync = http_proj.sync(full=True)
                assert http_sync.readback_verified is True
                http_search = http_client.search(ns, "peer", kind="operation", limit=5)
                assert http_search.generation == http_sync.generation
                assert any(d["id"] == "operation:proj-peer:peer.items.list" for d in http_search.items)

                # Redirect refused fail-closed
                redirect_err = False
                try:
                    http_client.readback_generation("redirect-test")
                except SearchIndexUnavailableError:
                    redirect_err = True
                assert redirect_err is True

                # Missing secret refused fail-closed with UNAVAILABLE and zero HTTP calls
                req_before = len(http_srv.requests_seen)
                missing_sec_client = HttpScrutatorIndexClient(
                    http_srv.base_url,
                    secrets=MemorySecrets({}),
                    api_key_secret_ref="unmapped_scrutator_key",
                )
                missing_sec_code = None
                try:
                    missing_sec_client.readback_generation(ns)
                except CustodiumError as exc:
                    missing_sec_code = exc.code
                assert missing_sec_code == UNAVAILABLE
                assert len(http_srv.requests_seen) == req_before

            kb01_4 = {
                "criterion": "KB-01-4",
                "verdict": "PASS",
                "outage_strict_status": res_outage_strict["result"]["status"],
                "outage_fallback_status": res_outage_fb["result"]["status"],
                "outage_fallback_record_count": len(res_outage_fb["result"]["records"]),
                "missed_event_strict_status": res_lag_strict["result"]["status"],
                "missed_event_fallback_status": res_lag_fb["result"]["status"],
                "missed_event_fallback_revision": res_lag_fb["result"]["records"][0]["revision"],
                "search_hit_admitted_for_execution": mutate_hit["admitted_for_execution"],
                "unadmitted_hit_execute_code": res_unadmitted["error"]["code"],
                "unadmitted_hit_write_adapter_calls": item_adapter.write_calls,
                "http_scrutator_client": {
                    "loopback_sync_readback_verified": http_sync.readback_verified,
                    "loopback_generation": http_sync.generation,
                    "redirect_refused": redirect_err,
                    "missing_secret_error_code": missing_sec_code,
                },
            }

            report: dict[str, Any] = {
                "schema": KB_QUAL_RECEIPT_SCHEMA,
                "capability": "KB-01",
                "work_item_id": KB_WORK_ITEM_ID,
                "profile": PROFILE,
                "version": __version__,
                "generated_at": now(),
                "source_class": "local_served_mcp_qualification",
                "kb_lookup_program_origin": kb_prog_origin,
                "overall_verdict": "PASS",
                "passed_count": 4,
                "total_criteria": 4,
                "served_mcp": {
                    "health_status": health_resp.json()["status"],
                    "unauthenticated_status": unauth_resp.status_code,
                    "forged_bearer_status": forged_resp.status_code,
                    "tools": tools_list,
                },
                "criteria": {
                    "kb01_1": kb01_1,
                    "kb01_2": kb01_2,
                    "kb01_3": kb01_3,
                    "kb01_4": kb01_4,
                },
                "adapter_telemetry": dict(kb_adapter.telemetry),
                "honest_boundaries": {
                    "live_arcana_prd_scrutator_ingestion": NOT_MEASURED,
                    "live_arcana_prd_scrutator_reason": (
                        "Live arcana-prd Scrutator HTTP endpoint wiring and production credentials "
                        "are pending production integration and excluded from local qualification."
                    ),
                    "live_talomnia_upstream_connector": NOT_MEASURED,
                    "live_talomnia_reason": (
                        "Local qualification exercises authorized synthetic Talomnia knowledge references "
                        "without external vendor credentials."
                    ),
                    "secrets_present": False,
                },
            }
            report["report_digest"] = digest(report)
            _assert_no_secret_leak(report, forbidden_secrets)
            return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m custodium.kb_projector",
        description="Run KB-01 (Registry -> Scrutator/Search Projection & Stale-Index Safety) qualification.",
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=None,
        help="Optional path to write the JSON qualification receipt (0644).",
    )
    parser.add_argument(
        "--programs-repo",
        type=Path,
        default=None,
        help="Optional path to custodium-programs repository for kb.projection.lookup r2.",
    )
    args = parser.parse_args(argv)
    report = run_kb01_qualification(programs_repo=args.programs_repo)
    rendered = json.dumps(report, indent=2, sort_keys=True, ensure_ascii=True) + "\n"
    if args.out is not None:
        out_path = args.out.resolve()
        out_path.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = out_path.with_suffix(out_path.suffix + ".tmp")
        tmp_path.write_text(rendered, encoding="utf-8")
        os.chmod(tmp_path, 0o644)
        os.replace(tmp_path, out_path)
    print(rendered, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
