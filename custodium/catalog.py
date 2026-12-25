"""SQLite catalog: interfaces, project/operation contracts, programs, outbox and invocation ledger.

Every published object is an immutable revision row. A current-pointer row names the live
revision. Publishing a revision, moving the pointer and appending the outbox event happen in
one SQLite transaction, so a consumer either sees all three or none.
"""

from __future__ import annotations

import json
import os
import re
import sqlite3
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

import jsonschema

from .digest import canonical, digest, digest_bytes
from .schemas import admit as admit_schema
from .doc_sanitize import (
    doc_digest as sanitized_doc_digest,
    sanitize_interface_body,
    sanitize_program_manifest,
    sanitize_project_card,
)
from .errors import (
    AUTHZ_DENIED, INCOMPATIBLE_OPERATION, INVALID_REQUEST, INVOCATION_CLAIMED, NOT_FOUND, STALE_CONTRACT,
    UNAVAILABLE, CustodiumError,
)

ID_RE = re.compile(r"^[a-z0-9][a-z0-9._/-]{0,127}$")
RISK_ORDER = {"read": 0, "write_reversible": 1, "write_irreversible": 2, "privileged": 3}
IDEMPOTENCY = {"read_only", "target_key", "reconcile_only", "unsupported"}
PROGRAM_LIFECYCLE_ACTIONS = {"archive": "archived", "invalidate": "invalidated", "restore": "approved"}
LIFECYCLE_MANAGE_SCOPE = "custodium.lifecycle:manage"
_RFC3339_AWARE_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}[Tt]\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:[Zz]|[+-](?:[01]\d|2[0-3]):[0-5]\d)\Z",
    re.ASCII,
)


def utc_now() -> datetime:
    """Return current wall-clock instant as a timezone-aware UTC datetime with microsecond precision."""
    return datetime.now(timezone.utc)


def _parse_utc_instant(value: Any, *, details: dict[str, Any]) -> datetime:
    """Parse a finite strict RFC 3339 aware timestamp into a normalized UTC datetime.

    Requires an explicit timezone designator (Z, z, or +/-HH:MM with HH in 00..23 and MM in 00..59)
    and at most 6 fractional-second digits (microsecond precision; >=7 digits are rejected without truncation).
    Rejects naive timestamps, malformed strings, non-strings, and non-finite or out-of-range values with AUTHZ_DENIED.
    """
    if not isinstance(value, str) or not _RFC3339_AWARE_RE.match(value):
        raise CustodiumError(AUTHZ_DENIED, "lifecycle authority expires_at is invalid", **details)
    try:
        parsed = datetime.fromisoformat(value.upper())
    except ValueError:
        raise CustodiumError(AUTHZ_DENIED, "lifecycle authority expires_at is invalid", **details) from None
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise CustodiumError(AUTHZ_DENIED, "lifecycle authority expires_at is missing timezone", **details)
    try:
        return parsed.astimezone(timezone.utc)
    except (ValueError, OverflowError):
        raise CustodiumError(AUTHZ_DENIED, "lifecycle authority expires_at is out of range", **details) from None


@dataclass(frozen=True)
class LifecycleAuthority:
    """Verified principal/authority required for mutating program lifecycle state."""

    subject: str
    scopes: tuple[str, ...] = ()
    verified: bool = False
    revoked: bool = False
    expires_at: str | None = None


def verify_lifecycle_authority(
    authority: LifecycleAuthority | None,
    *,
    required_scope: str = LIFECYCLE_MANAGE_SCOPE,
    program_id: str | None = None,
    revision: str | None = None,
    action: str | None = None,
    now_utc: datetime | None = None,
    allow_no_expiry: bool = True,
) -> tuple[str, str]:
    """Fail-closed verifier for program lifecycle authority.

    Returns (authority_subject, authority_scope) when verified, not revoked, not expired, and holding required_scope.
    Finite ``expires_at`` values are parsed strictly as RFC 3339 / ISO-8601 aware timestamps with an explicit timezone
    designator (``Z``, ``z``, ``+HH:MM``, ``-HH:MM``), normalized to aware UTC ``datetime`` with microsecond precision,
    and denied at or after equality (``expires_utc <= current_utc``).
    ``expires_at=None`` is permitted only when authorized by the issuer profile (``allow_no_expiry=True`` by default).
    Raises CustodiumError(AUTHZ_DENIED) otherwise.
    """
    details: dict[str, Any] = {}
    if program_id is not None:
        details["program_id"] = program_id
    if revision is not None:
        details["revision"] = revision
    if action is not None:
        details["action"] = action
    if authority is None or not isinstance(authority, LifecycleAuthority):
        raise CustodiumError(AUTHZ_DENIED, "verified lifecycle authority is required", **details)
    if not isinstance(authority.subject, str) or not authority.subject.strip():
        raise CustodiumError(AUTHZ_DENIED, "lifecycle authority subject is missing", **details)
    if authority.verified is not True:
        raise CustodiumError(AUTHZ_DENIED, "lifecycle authority principal is not verified", **details)
    if authority.revoked is not False:
        raise CustodiumError(AUTHZ_DENIED, "lifecycle authority has been revoked", **details)
    if not isinstance(allow_no_expiry, bool):
        raise CustodiumError(AUTHZ_DENIED, "lifecycle authority expiry policy is invalid", **details)
    if authority.expires_at is None:
        if not allow_no_expiry:
            raise CustodiumError(AUTHZ_DENIED, "lifecycle authority requires expires_at", **details)
    else:
        expires_utc = _parse_utc_instant(authority.expires_at, details=details)
        current = utc_now() if now_utc is None else now_utc
        if not isinstance(current, datetime) or current.tzinfo is None or current.utcoffset() is None:
            raise CustodiumError(AUTHZ_DENIED, "lifecycle authority verification clock is invalid", **details)
        current_utc = current.astimezone(timezone.utc)
        if expires_utc <= current_utc:
            raise CustodiumError(AUTHZ_DENIED, "lifecycle authority has expired", **details)
    if not isinstance(authority.scopes, (tuple, list, set, frozenset)) or not all(
        isinstance(s, str) for s in authority.scopes
    ):
        raise CustodiumError(AUTHZ_DENIED, "lifecycle authority scopes are invalid", **details)
    if required_scope not in authority.scopes:
        raise CustodiumError(
            AUTHZ_DENIED,
            f"lifecycle authority lacks required scope {required_scope}",
            required_scope=required_scope,
            **details,
        )
    return authority.subject.strip(), required_scope

SCHEMA = """
CREATE TABLE IF NOT EXISTS interfaces (
  interface_id TEXT PRIMARY KEY, body TEXT NOT NULL, signature_digest TEXT NOT NULL, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS projects (
  project_id TEXT PRIMARY KEY, namespace TEXT NOT NULL, card TEXT NOT NULL, card_digest TEXT NOT NULL,
  state TEXT NOT NULL, epoch INTEGER NOT NULL, updated_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS operation_revisions (
  rev_id INTEGER PRIMARY KEY AUTOINCREMENT, project_id TEXT NOT NULL, operation_id TEXT NOT NULL,
  version TEXT NOT NULL, doc TEXT NOT NULL, doc_digest TEXT NOT NULL, exec TEXT NOT NULL,
  exec_digest TEXT NOT NULL, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS operation_current (
  project_id TEXT NOT NULL, operation_id TEXT NOT NULL, rev_id INTEGER, state TEXT NOT NULL,
  PRIMARY KEY (project_id, operation_id));
CREATE TABLE IF NOT EXISTS programs (
  program_id TEXT NOT NULL, revision TEXT NOT NULL, manifest TEXT NOT NULL, source TEXT NOT NULL,
  code_digest TEXT NOT NULL, contract_digest TEXT NOT NULL, state TEXT NOT NULL, created_at TEXT NOT NULL,
  PRIMARY KEY (program_id, revision));
CREATE TABLE IF NOT EXISTS program_imports (
  program_id TEXT NOT NULL, revision TEXT NOT NULL, owner TEXT NOT NULL, source_commit TEXT NOT NULL,
  package_path TEXT NOT NULL, manifest_sha256 TEXT NOT NULL, package_record TEXT NOT NULL,
  contract_digest TEXT NOT NULL, imported_at TEXT NOT NULL, PRIMARY KEY (program_id, revision));
CREATE TABLE IF NOT EXISTS program_lifecycle (
  program_id TEXT NOT NULL, revision TEXT NOT NULL, state TEXT NOT NULL, event_seq INTEGER NOT NULL,
  contract_digest TEXT NOT NULL, event_digest TEXT NOT NULL, reason TEXT NOT NULL,
  authority_subject TEXT NOT NULL DEFAULT '', authority_scope TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL,
  PRIMARY KEY (program_id, revision));
CREATE TABLE IF NOT EXISTS outbox (
  seq INTEGER PRIMARY KEY AUTOINCREMENT, event TEXT NOT NULL, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS invocations (
  invocation_id TEXT PRIMARY KEY, actor TEXT NOT NULL, idempotency_key TEXT, request_digest TEXT NOT NULL,
  request TEXT NOT NULL, state TEXT NOT NULL, steps TEXT NOT NULL, result TEXT, error TEXT,
  created_at TEXT NOT NULL, updated_at TEXT NOT NULL, generation INTEGER NOT NULL DEFAULT 1);
CREATE UNIQUE INDEX IF NOT EXISTS invocations_idem ON invocations(actor, idempotency_key)
  WHERE idempotency_key IS NOT NULL;
CREATE TABLE IF NOT EXISTS invocation_observations (
  seq INTEGER PRIMARY KEY AUTOINCREMENT, invocation_id TEXT NOT NULL, generation INTEGER NOT NULL,
  kind TEXT NOT NULL, fact TEXT NOT NULL, created_at TEXT NOT NULL);
"""

# OBS-01 increment 1 (C79/C214/C217): one observation per committed ledger transition, written in the same transaction.
# It is a separate table, never the catalog outbox, whose MAX(seq) is catalog_revision: invocation activity must not
# move the catalog revision or its event stream. Facts are value-free (digests, states, counts); usage, cost and
# elapsed resources are not observed here and stay absent, not zero.
# /2 (C201/C85): the child-call view is named logical_steps. It is a snapshot of the stored steps at that transition:
# one entry per call key, replaced on a retry. It is not a count of adapter dispatches or reconciliations, and
# snapshots of one invocation are cumulative, never additive. /1 facts (written by 1d5d880b only) carried the same
# summary under "steps"; the reader returns them under the /2 name and keeps their schema id.
OBSERVATION_SCHEMA = "custodium.invocation-observation/2"
OBSERVATION_SCHEMA_1 = "custodium.invocation-observation/1"
# What a /2 fact never contains, stated in every fact so that absence is not read as zero.
NOT_OBSERVED = ("adapter_dispatch_attempts", "reconcile_calls", "usage", "cost", "elapsed", "refusals_before_ledger")

_META_SCHEMA = jsonschema.Draft202012Validator.META_SCHEMA


LEDGER_REDACTED = "[REDACTED]"
LEDGER_UNREAD = "[REDACTED: text not read]"  # stored for a string too costly to search
_JSON_OPENING = re.compile(r"[\{\[]")


class _Unread(Exception):
    pass


def ledger_scrub(value: Any) -> Any:
    """Copy of value for storage: a non-empty string, list or object under a webhook* key becomes a placeholder,
    also in JSON held as a string (the whole string, or objects and arrays inside free text). No recursion over
    objects and lists: any depth that json.loads accepts is walked."""
    return _scrub(value)[0]


def _scrub(value: Any) -> tuple[Any, bool]:
    """The copy, and whether it differs from value (comparing deep values would recurse)."""
    out, changed = [None], False
    todo = [(value, out, 0)]
    while todo:
        item, holder, key = todo.pop()
        if isinstance(item, dict):
            copy = holder[key] = dict.fromkeys(item)  # keeps the order of the keys
            for k, v in item.items():
                if str(k).casefold().startswith("webhook") and isinstance(v, (str, list, dict)) and v:
                    copy[k], changed = LEDGER_REDACTED, True
                else:
                    todo.append((v, copy, k))
        elif isinstance(item, list):
            copy = holder[key] = [None] * len(item)
            todo.extend((v, copy, i) for i, v in enumerate(item))
        elif isinstance(item, str) and "webhook" in item.casefold():
            try:
                holder[key] = _scrub_text(item)
            except (_Unread, RecursionError):
                holder[key] = LEDGER_UNREAD
            changed = changed or holder[key] != item
        else:
            holder[key] = item
    return out[0], changed


def _json_in(text: str):
    """(start, end, parsed) of each JSON object or array in text. Failed attempts are bounded by the length of
    text: whoever wrote a mail body must not be able to hold the ledger's write lock for minutes."""
    decoder, at, left = json.JSONDecoder(), 0, 4 * len(text) + 65536
    while (found := _JSON_OPENING.search(text, at)) is not None:
        start = found.start()
        try:
            inner, at = decoder.raw_decode(text, start)
        except (ValueError, RecursionError) as exc:
            left -= getattr(exc, "pos", len(text)) - start + (start >> 6) + 64
            if left < 0:
                raise _Unread from None
            at = start + 1
            continue
        yield start, at, inner


def _whole_json(text: str) -> list:
    if text.lstrip()[:1] in ("{", "[", '"'):
        try:
            return [json.loads(text)]
        except ValueError:
            pass
    return []


def _scrub_text(text: str) -> str:
    for inner in _whole_json(text):
        new, changed = _scrub(inner)
        return json.dumps(new, ensure_ascii=False) if changed else text
    out, done = [], 0
    for start, end, inner in _json_in(text):
        new, changed = _scrub(inner)
        if changed:
            out += [text[done:start], json.dumps(new, ensure_ascii=False)]
            done = end
    return "".join(out) + text[done:] if out else text


def ledger_holds_placeholder(value: Any, in_text: bool = True) -> bool:
    """True when a webhook* key holds the placeholder, at any depth, also inside JSON held as a string, or where a
    string was not read. A caller's input is checked with in_text=False: a letter may quote a stored row."""
    todo = [(value, False)]
    while todo:
        item, under = todo.pop()
        if isinstance(item, dict):
            todo.extend((v, under or str(k).casefold().startswith("webhook")) for k, v in item.items())
        elif isinstance(item, list):
            todo.extend((v, under) for v in item)
        elif under and item == LEDGER_REDACTED:
            return True
        elif in_text and isinstance(item, str):
            if item == LEDGER_UNREAD:
                return True
            if LEDGER_UNREAD not in item and (LEDGER_REDACTED not in item or "webhook" not in item.casefold()):
                continue
            try:
                held = _whole_json(item) or [inner for _, _, inner in _json_in(item)]
            except (_Unread, RecursionError):
                return True
            todo.extend((v, under) for v in held)
    return False


def now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _check_id(value: Any, what: str) -> str:
    if not isinstance(value, str) or not ID_RE.match(value):
        raise CustodiumError(INVALID_REQUEST, f"{what} must match {ID_RE.pattern}")
    return value


def _check_schema(value: Any, what: str) -> dict:
    if not isinstance(value, dict) or value.get("type") != "object":
        raise CustodiumError(INVALID_REQUEST, f"{what} must be a JSON Schema with type object")
    return admit_schema(value, what)


def signature(body: dict) -> dict:
    """The executable signature an operation must share with the interface it implements."""
    return {k: body[k] for k in ("input_schema", "output_schema", "risk_class", "idempotency")}


SQLITE_SYNCHRONOUS_MODES = ("FULL", "NORMAL")


class Catalog:
    def __init__(self, path: str | Path, *, synchronous: str | None = "FULL") -> None:
        sync_raw = "FULL" if synchronous is None else synchronous
        if not isinstance(sync_raw, str):
            raise ValueError(f"synchronous must be one of {', '.join(SQLITE_SYNCHRONOUS_MODES)}")
        sync_mode = sync_raw.strip().upper()
        if sync_mode not in SQLITE_SYNCHRONOUS_MODES:
            raise ValueError(f"synchronous must be one of {', '.join(SQLITE_SYNCHRONOUS_MODES)}")
        self.path = str(path)
        self._lock = threading.RLock()
        self.db = sqlite3.connect(self.path, check_same_thread=False, isolation_level=None)
        self.db.row_factory = sqlite3.Row
        # WAL is requested, not assumed: an in-memory catalog answers "memory", and a file whose mode cannot change
        # keeps its rollback journal. Transaction recovery below is qualified for all three (C85).
        self.journal_mode = self.db.execute("PRAGMA journal_mode=WAL").fetchone()[0]
        # Effect/intent ledgers default to power-loss-durable synchronous=FULL (2) even in WAL mode.
        # Explicit opt-in synchronous="NORMAL" (1) is restricted to explicitly reconstructible read-only/fixture stores.
        self.db.execute(f"PRAGMA synchronous={sync_mode}")
        self.synchronous = int(self.db.execute("PRAGMA synchronous").fetchone()[0])
        self._quarantined: str | None = None
        self.db.execute("PRAGMA foreign_keys=ON")
        self.db.executescript(SCHEMA)
        self._ensure_invocation_role_columns()
        cols = {r["name"] for r in self.db.execute("PRAGMA table_info(invocations)")}
        if "generation" not in cols:  # catalogs created by 0.1.0
            self.db.execute("ALTER TABLE invocations ADD COLUMN generation INTEGER NOT NULL DEFAULT 1")
        lc_cols = {r["name"] for r in self.db.execute("PRAGMA table_info(program_lifecycle)")}
        if "authority_subject" not in lc_cols:
            self.db.execute("ALTER TABLE program_lifecycle ADD COLUMN authority_subject TEXT NOT NULL DEFAULT ''")
        if "authority_scope" not in lc_cols:
            self.db.execute("ALTER TABLE program_lifecycle ADD COLUMN authority_scope TEXT NOT NULL DEFAULT ''")

    def _q(self, sql: str, params: tuple = ()) -> "_Rows":
        """Reads take the same lock as write transactions, so a reader never sees half a publication."""
        with self._lock:
            self._usable()
            return _Rows(self.db.execute(sql, params).fetchall())

    def _usable(self) -> None:
        if self._quarantined is not None:
            raise CustodiumError(UNAVAILABLE, "the catalog connection is quarantined: " + self._quarantined)

    def _resolve_owned_tx(self) -> str:
        """After a failed COMMIT or a failed body: leave no transaction of ours on the shared connection (C85).

        A COMMIT refused as busy (a rollback-journal catalog with a reader) keeps the transaction open. Left so,
        every read on this connection would see the uncommitted rows and the next BEGIN would fail. Never raises:
        the caller's original error stays the one reported. A rollback that itself fails cannot be resolved here,
        so the connection is quarantined and refuses reads and writes until the process reopens the catalog."""
        try:
            if not self.db.in_transaction:
                return "none_active"  # SQLite already ended it; which way is for the next read to establish
            self.db.execute("ROLLBACK")
            if not self.db.in_transaction:
                return "rolled_back"
            why = "a transaction is still open after ROLLBACK"
        except BaseException as exc:  # noqa: BLE001 - nothing may replace the original error
            why = f"ROLLBACK failed with {type(exc).__name__}"
        self._quarantined = why + "; restart the service to reopen the catalog"
        return "quarantined"

    # ---------------------------------------------------------------- transactions
    def _tx(self):
        catalog = self

        class _Tx:
            def __enter__(self_inner):
                catalog._lock.acquire()
                try:
                    catalog._usable()
                    catalog.db.execute("BEGIN IMMEDIATE")
                except BaseException:
                    # __exit__ never runs when entry fails: release here and keep the original error (C217)
                    catalog._lock.release()
                    raise
                return catalog.db

            def __exit__(self_inner, exc_type, exc, tb):
                try:
                    if exc_type is not None:
                        catalog._resolve_owned_tx()  # the body's error propagates unchanged
                    else:
                        try:
                            catalog.db.execute("COMMIT")
                        except BaseException as failed:
                            # The original error is re-raised with the resolution attached. "none_active" is an
                            # ambiguous commit: the caller must read the row again before acting on either outcome.
                            failed.add_note("custodium: owned transaction after failed COMMIT: "
                                            + catalog._resolve_owned_tx())
                            raise
                finally:
                    catalog._lock.release()
                return False

        return _Tx()

    def _emit(self, db: sqlite3.Connection, event: dict) -> None:
        event = {"schema_version": "1", "occurred_at": now(), **event}
        db.execute("INSERT INTO outbox(event, created_at) VALUES (?, ?)", (json.dumps(event, sort_keys=True), now()))

    # ---------------------------------------------------------------- interfaces
    def register_interface(self, body: dict) -> dict:
        sanitize_interface_body(body)
        iid = _check_id(body.get("interface_id"), "interface_id")
        _check_schema(body.get("input_schema"), "input_schema")
        if not isinstance(body.get("output_schema"), dict):
            raise CustodiumError(INVALID_REQUEST, "output_schema must be a JSON Schema")
        admit_schema(body["output_schema"], "output_schema")
        if body.get("risk_class") not in RISK_ORDER or body.get("idempotency") not in IDEMPOTENCY:
            raise CustodiumError(INVALID_REQUEST, "risk_class or idempotency is not a declared value")
        sig = digest(signature(body))
        with self._tx() as db:
            row = db.execute("SELECT signature_digest FROM interfaces WHERE interface_id=?", (iid,)).fetchone()
            if row is not None:
                if row["signature_digest"] != sig:
                    raise CustodiumError(INVALID_REQUEST, f"interface {iid} is immutable; publish a new interface id")
                return {"interface_id": iid, "signature_digest": sig, "changed": False}
            db.execute("INSERT INTO interfaces VALUES (?,?,?,?)", (iid, json.dumps(body, sort_keys=True), sig, now()))
            self._emit(db, {"kind": "interface_published", "interface_id": iid, "signature_digest": sig})
        return {"interface_id": iid, "signature_digest": sig, "changed": True}

    def interface(self, iid: str) -> dict | None:
        row = self._q("SELECT body, signature_digest FROM interfaces WHERE interface_id=?", (iid,)).fetchone()
        if row is None:
            return None
        return {**json.loads(row["body"]), "signature_digest": row["signature_digest"]}

    # ---------------------------------------------------------------- projects
    def register_project(self, card: dict) -> dict:
        sanitize_project_card(card)
        """Publish a project card and its operations. Idempotent for unchanged content."""
        pid = _check_id(card.get("project_id"), "project_id")
        ns = _check_id(card.get("namespace"), "namespace")
        ops = card.get("operations")
        if not isinstance(ops, list) or not ops:
            raise CustodiumError(INVALID_REQUEST, "a project card needs at least one operation")
        prepared = []
        seen = set()
        for op in ops:
            oid = _check_id(op.get("operation_id"), "operation_id")
            if oid in seen:
                raise CustodiumError(INVALID_REQUEST, f"duplicate operation_id {oid}")
            seen.add(oid)
            version = str(op.get("version", ""))
            if not version:
                raise CustodiumError(INVALID_REQUEST, f"{oid}: version is required")
            doc, ex = op.get("doc"), op.get("exec")
            if not isinstance(doc, dict) or not isinstance(ex, dict):
                raise CustodiumError(INVALID_REQUEST, f"{oid}: doc and exec sections are required")
            for key in ("title", "purpose"):
                if not isinstance(doc.get(key), str) or not doc[key]:
                    raise CustodiumError(INVALID_REQUEST, f"{oid}: doc.{key} is required")
            _check_schema(ex.get("input_schema"), f"{oid}: exec.input_schema")
            admit_schema(ex.get("output_schema", {}), f"{oid}: exec.output_schema")
            if ex.get("risk_class") not in RISK_ORDER or ex.get("idempotency") not in IDEMPOTENCY:
                raise CustodiumError(INVALID_REQUEST, f"{oid}: risk_class or idempotency is not a declared value")
            if "ledger_arguments" in ex and (ex["ledger_arguments"] != "digest" or ex.get("direct_call") is not True):
                raise CustodiumError(INVALID_REQUEST, f'{oid}: exec.ledger_arguments may only be "digest", on a direct call')
            adapter = ex.get("adapter")
            if not isinstance(adapter, dict) or not isinstance(adapter.get("kind"), str):
                raise CustodiumError(INVALID_REQUEST, f"{oid}: exec.adapter.kind is required")
            if adapter["kind"] in ("http", "http_write"):
                from .adapters import (  # local: adapters -> ports -> catalog at import time
                    check_base_url,
                    check_fixed_query,
                    check_http_write_config,
                    check_max_response_bytes,
                    check_path_template,
                )
                cfg_ = adapter.get("config") if isinstance(adapter.get("config"), dict) else {}
                check_base_url(cfg_.get("base_url"), f"{oid}: exec.adapter.config")
                check_path_template(cfg_.get("path", ""), f"{oid}: exec.adapter.config")
                check_fixed_query(cfg_, f"{oid}: exec.adapter.config")
                check_max_response_bytes(cfg_, f"{oid}: exec.adapter.config")
                if adapter["kind"] == "http_write":
                    check_http_write_config(cfg_, f"{oid}: exec.adapter.config")
            auth = (adapter.get("config") or {}).get("auth") if isinstance(adapter.get("config"), dict) else None
            if isinstance(auth, dict):
                from .adapters import check_personal_auth  # local: adapters -> ports -> catalog at import time
                check_personal_auth(auth, oid)
            ddig = sanitized_doc_digest(doc, require_title_purpose=True, context=f"{oid}.doc")
            prepared.append((oid, version, doc, ex, ddig, digest(ex)))

        card_body = {k: v for k, v in card.items() if k != "operations"}
        card_digest = digest(card)
        changes: list[dict] = []
        with self._tx() as db:
            prow = db.execute("SELECT namespace, card, card_digest, epoch, state FROM projects WHERE project_id=?", (pid,)).fetchone()
            if prow is not None and prow["card_digest"] == card_digest and prow["state"] == "active":
                return {"project_id": pid, "changed": False, "changes": []}
            # a project id stays bound to its namespace, also after a tombstone: grants are keyed by project id, so a
            # card must not move them to another owner. A transfer is a separate, authorized transition.
            if prow is not None and prow["namespace"] != ns:
                raise CustodiumError(
                    INVALID_REQUEST,
                    f"project {pid} is bound to namespace {prow['namespace']}; a card cannot reassign it",
                    project_id=pid, bound_namespace=prow["namespace"], requested_namespace=ns,
                )
            # every (project, operation, version) is bound to one executable contract across all retained history.
            # Documentation-only updates keep that digest. While an operation is active at another version, an
            # earlier version is not re-published (a delayed or replayed publication); reactivating a version after a
            # tombstone, with its recorded digest, is allowed.
            for oid, version, doc, ex, ddig, xdig in prepared:
                bound = {row["exec_digest"] for row in db.execute(
                    "SELECT DISTINCT exec_digest FROM operation_revisions WHERE project_id=? AND operation_id=? AND version=?",
                    (pid, oid, version)).fetchall()}
                if bound and bound != {xdig}:
                    raise CustodiumError(
                        INVALID_REQUEST,
                        f"{oid}: version {version} already has a different executable contract; bump the version",
                        operation_id=oid, version=version,
                    )
                cur = db.execute(
                    "SELECT r.version, c.state FROM operation_current c LEFT JOIN operation_revisions r ON r.rev_id=c.rev_id "
                    "WHERE c.project_id=? AND c.operation_id=?", (pid, oid)).fetchone()
                if bound and cur is not None and cur["state"] == "active" and prow["state"] == "active" and cur["version"] != version:
                    raise CustodiumError(
                        INVALID_REQUEST,
                        f"{oid}: version {version} was already published and {cur['version']} is active; "
                        "publish a new version, or tombstone the operation before reactivating an earlier one",
                        operation_id=oid, version=version, active_version=cur["version"],
                    )
            epoch = (prow["epoch"] + 1) if prow else 1
            db.execute(
                "INSERT INTO projects VALUES (?,?,?,?,?,?,?) ON CONFLICT(project_id) DO UPDATE SET "
                "namespace=excluded.namespace, card=excluded.card, card_digest=excluded.card_digest, "
                "state=excluded.state, epoch=excluded.epoch, updated_at=excluded.updated_at",
                (pid, ns, json.dumps(card_body, sort_keys=True), card_digest, "active", epoch, now()),
            )
            for oid, version, doc, ex, ddig, xdig in prepared:
                cur = db.execute(
                    "SELECT r.version, r.doc_digest, r.exec_digest, c.state FROM operation_current c "
                    "LEFT JOIN operation_revisions r ON r.rev_id=c.rev_id WHERE c.project_id=? AND c.operation_id=?",
                    (pid, oid),
                ).fetchone()
                if cur is not None and cur["state"] == "active" and cur["doc_digest"] == ddig and cur["exec_digest"] == xdig and cur["version"] == version:
                    continue
                rev = db.execute(
                    "INSERT INTO operation_revisions(project_id, operation_id, version, doc, doc_digest, exec, exec_digest, created_at) "
                    "VALUES (?,?,?,?,?,?,?,?)",
                    (pid, oid, version, json.dumps(doc, sort_keys=True), ddig, json.dumps(ex, sort_keys=True), xdig, now()),
                ).lastrowid
                db.execute(
                    "INSERT INTO operation_current VALUES (?,?,?,'active') ON CONFLICT(project_id, operation_id) "
                    "DO UPDATE SET rev_id=excluded.rev_id, state='active'",
                    (pid, oid, rev),
                )
                exec_changed = cur is None or cur["exec_digest"] != xdig or cur["state"] != "active"
                kind = "contract_changed" if exec_changed else "documentation_changed"
                change = {"kind": kind, "project_id": pid, "operation_id": oid, "version": version,
                          "contract_digest": xdig, "doc_digest": ddig, "project_epoch": epoch}
                changes.append(change)
                self._emit(db, change)
            # operations missing from the new card are tombstoned, never deleted
            for row in db.execute(
                "SELECT operation_id FROM operation_current WHERE project_id=? AND state='active'", (pid,)
            ).fetchall():
                if row["operation_id"] not in seen:
                    db.execute("UPDATE operation_current SET state='tombstoned' WHERE project_id=? AND operation_id=?",
                               (pid, row["operation_id"]))
                    change = {"kind": "revoked", "project_id": pid, "operation_id": row["operation_id"], "project_epoch": epoch}
                    changes.append(change)
                    self._emit(db, change)
            if prow is not None and (json.loads(prow["card"]) != card_body
                                     or (not changes and prow["card_digest"] != card_digest)):
                # a project metadata change (title, purpose, owner route) is observable to derived indexes, also when
                # the same card changes operations
                change = {"kind": "project_changed", "project_id": pid, "card_digest": card_digest, "project_epoch": epoch}
                changes.append(change)
                self._emit(db, change)
        return {"project_id": pid, "changed": True, "changes": changes, "project_epoch": epoch}

    def tombstone_project(self, pid: str) -> dict:
        with self._tx() as db:
            row = db.execute("SELECT epoch, state FROM projects WHERE project_id=?", (pid,)).fetchone()
            if row is None or row["state"] != "active":
                return {"project_id": pid, "changed": False}
            db.execute("UPDATE projects SET state='tombstoned', epoch=epoch+1, updated_at=? WHERE project_id=?", (now(), pid))
            db.execute("UPDATE operation_current SET state='tombstoned' WHERE project_id=?", (pid,))
            self._emit(db, {"kind": "revoked", "project_id": pid, "project_epoch": row["epoch"] + 1})
        return {"project_id": pid, "changed": True}

    def project(self, pid: str) -> dict | None:
        row = self._q("SELECT * FROM projects WHERE project_id=?", (pid,)).fetchone()
        if row is None:
            return None
        return {**json.loads(row["card"]), "state": row["state"], "project_epoch": row["epoch"], "card_digest": row["card_digest"]}

    @staticmethod
    def _operation_row(r: sqlite3.Row) -> dict:
        return {
            "project_id": r["project_id"], "namespace": r["namespace"], "operation_id": r["operation_id"],
            "version": r["version"], "doc": json.loads(r["doc"]), "doc_digest": r["doc_digest"],
            "exec": json.loads(r["exec"]), "contract_digest": r["exec_digest"], "project_epoch": r["epoch"],
        }

    def operations(self, project_ids: Iterable[str] | None = None) -> list[dict]:
        base_sql = (
            "SELECT c.project_id, c.operation_id, c.state, r.version, r.doc, r.doc_digest, r.exec, r.exec_digest, "
            "p.namespace, p.epoch "
            "FROM operation_current c JOIN operation_revisions r ON r.rev_id=c.rev_id "
            "JOIN projects p ON p.project_id=c.project_id WHERE c.state='active' AND p.state='active'"
        )
        if project_ids is None:
            rows = self._q(base_sql + " ORDER BY c.project_id, c.operation_id").fetchall()
        else:
            wanted = sorted(set(project_ids))
            if not wanted:
                return []
            placeholders = ",".join("?" * len(wanted))
            rows = self._q(
                f"{base_sql} AND c.project_id IN ({placeholders}) ORDER BY c.project_id, c.operation_id",
                tuple(wanted),
            ).fetchall()
        return [self._operation_row(r) for r in rows]

    def operation(self, pid: str, oid: str) -> dict | None:
        row = self._q(
            "SELECT c.project_id, c.operation_id, c.state, r.version, r.doc, r.doc_digest, r.exec, r.exec_digest, "
            "p.namespace, p.epoch "
            "FROM operation_current c JOIN operation_revisions r ON r.rev_id=c.rev_id "
            "JOIN projects p ON p.project_id=c.project_id "
            "WHERE c.project_id=? AND c.operation_id=? AND c.state='active' AND p.state='active'",
            (pid, oid),
        ).fetchone()
        return self._operation_row(row) if row is not None else None

    # ---------------------------------------------------------------- programs
    def register_program(self, manifest: dict, source: str) -> dict:
        sanitize_program_manifest(manifest)
        fam, rev, body, code_digest, contract = self._program_contract(manifest, source)
        with self._tx() as db:
            row = db.execute("SELECT contract_digest FROM programs WHERE program_id=? AND revision=?", (fam, rev)).fetchone()
            if row is not None:
                if row["contract_digest"] != contract:
                    raise CustodiumError(INVALID_REQUEST, f"program {fam} revision {rev} is immutable; publish a new revision")
                return {"program_id": fam, "revision": rev, "contract_digest": contract, "changed": False}
            self._insert_program(db, fam, rev, body, source, code_digest, contract)
        return {"program_id": fam, "revision": rev, "contract_digest": contract, "changed": True}

    def import_program(self, manifest: dict, source: str, provenance: dict) -> dict:
        """Publish a projected library package and its import provenance in one transaction.

        An identity that already exists is a no-op only when it came from an import by the same owner with the same
        package record and contract; anything else, including a row registered outside the import, is a conflict and
        changes nothing."""
        fam, rev, body, code_digest, contract = self._program_contract(manifest, source)
        keep = ("owner", "package_path", "manifest_sha256")
        with self._tx() as db:
            row = db.execute("SELECT contract_digest FROM programs WHERE program_id=? AND revision=?", (fam, rev)).fetchone()
            prior = db.execute("SELECT * FROM program_imports WHERE program_id=? AND revision=?", (fam, rev)).fetchone()
            if row is not None or prior is not None:
                if row is None or prior is None:
                    raise CustodiumError(INVALID_REQUEST, f"program {fam} revision {rev} exists outside the library import; "
                                         "it is immutable and is not adopted")
                same = row["contract_digest"] == contract == prior["contract_digest"] and all(
                    prior[k] == provenance[k] for k in keep)
                if not same:
                    raise CustodiumError(INVALID_REQUEST, f"program {fam} revision {rev} is immutable and was imported "
                                         "with a different owner, package record or contract; publish a new revision")
                return {"program_id": fam, "revision": rev, "contract_digest": contract, "changed": False,
                        "source_commit": prior["source_commit"]}
            self._insert_program(db, fam, rev, body, source, code_digest, contract)
            db.execute("INSERT INTO program_imports VALUES (?,?,?,?,?,?,?,?,?)",
                       (fam, rev, provenance["owner"], provenance["source_commit"], provenance["package_path"],
                        provenance["manifest_sha256"], provenance["package_record"], contract, now()))
        return {"program_id": fam, "revision": rev, "contract_digest": contract, "changed": True,
                "source_commit": provenance["source_commit"]}

    def program_import(self, fam: str, rev: str) -> dict | None:
        r = self._q("SELECT * FROM program_imports WHERE program_id=? AND revision=?", (fam, rev)).fetchone()
        return None if r is None else dict(r)

    def program_lifecycle(self, fam: str, rev: str) -> dict | None:
        row = self._q("SELECT state, contract_digest FROM programs WHERE program_id=? AND revision=?", (fam, rev)).fetchone()
        if row is None:
            return None
        lc = self._q("SELECT * FROM program_lifecycle WHERE program_id=? AND revision=?", (fam, rev)).fetchone()
        if lc is None:
            return {
                "program_id": fam, "revision": rev, "state": row["state"], "event_seq": 0,
                "contract_digest": row["contract_digest"], "event_digest": None, "reason": "",
                "authority_subject": None, "authority_scope": None, "updated_at": None,
            }
        return dict(lc)

    def apply_program_lifecycle_event(
        self,
        program_id: str,
        revision: str,
        *,
        action: str,
        event_seq: int,
        contract_digest: str,
        authority: LifecycleAuthority | None = None,
        reason: str = "",
        dependency_ref: str | None = None,
    ) -> dict:
        """Apply a monotonic lifecycle event (archive, invalidate, restore) to one immutable program revision.

        Requires an explicit verified LifecycleAuthority with the custodium.lifecycle:manage scope (fails closed
        with AUTHZ_DENIED when missing, unverified, revoked, expired, or missing the required scope).
        Duplicate events (same event_seq and canonical event_digest) converge idempotently with changed=False.
        Stale or conflicting events (lower/equal event_seq with different payload, or mismatched contract_digest)
        are refused without mutating state. Restoration requires verified authority, a strictly higher event_seq,
        and current compatible dependencies in the catalog.
        """
        fam = _check_id(program_id, "program_id")
        rev = str(revision or "")
        if not rev:
            raise CustodiumError(INVALID_REQUEST, "revision is required")
        if action not in PROGRAM_LIFECYCLE_ACTIONS:
            raise CustodiumError(INVALID_REQUEST, f"action must be one of {', '.join(sorted(PROGRAM_LIFECYCLE_ACTIONS))}")
        if type(event_seq) is not int or event_seq < 1:
            raise CustodiumError(INVALID_REQUEST, "event_seq must be a positive integer")
        if not isinstance(contract_digest, str) or not contract_digest:
            raise CustodiumError(INVALID_REQUEST, "contract_digest is required")
        if not isinstance(reason, str):
            raise CustodiumError(INVALID_REQUEST, "reason must be a string")
        if dependency_ref is not None and not isinstance(dependency_ref, str):
            raise CustodiumError(INVALID_REQUEST, "dependency_ref must be a string or None")
        authority_subject, authority_scope = verify_lifecycle_authority(
            authority,
            required_scope=LIFECYCLE_MANAGE_SCOPE,
            program_id=fam,
            revision=rev,
            action=action,
        )

        target_state = PROGRAM_LIFECYCLE_ACTIONS[action]
        ev_digest = digest({
            "program_id": fam, "revision": rev, "action": action, "event_seq": event_seq,
            "contract_digest": contract_digest, "reason": reason, "dependency_ref": dependency_ref,
            "authority_subject": authority_subject, "authority_scope": authority_scope,
        })
        with self._tx() as db:
            # Re-verify authority inside BEGIN IMMEDIATE so a request queued before expiry that acquires the
            # SQLite write lock at/after expiry is refused cleanly with zero state/outbox/catalog_revision mutation.
            verify_lifecycle_authority(
                authority,
                required_scope=LIFECYCLE_MANAGE_SCOPE,
                program_id=fam,
                revision=rev,
                action=action,
            )
            row = db.execute(
                "SELECT manifest, contract_digest, state FROM programs WHERE program_id=? AND revision=?",
                (fam, rev),
            ).fetchone()
            if row is None:
                raise CustodiumError(NOT_FOUND, f"program {fam} revision {rev} does not exist",
                                     program_id=fam, revision=rev)
            if row["contract_digest"] != contract_digest:
                raise CustodiumError(
                    STALE_CONTRACT,
                    f"lifecycle event contract_digest does not match {fam}@{rev}",
                    program_id=fam, revision=rev,
                    expected_contract_digest=row["contract_digest"], provided_contract_digest=contract_digest,
                )
            lc = db.execute(
                "SELECT state, event_seq, event_digest, authority_subject, authority_scope "
                "FROM program_lifecycle WHERE program_id=? AND revision=?",
                (fam, rev),
            ).fetchone()
            if lc is not None:
                if event_seq == lc["event_seq"] and ev_digest == lc["event_digest"]:
                    return {
                        "program_id": fam, "revision": rev, "state": lc["state"], "event_seq": lc["event_seq"],
                        "contract_digest": row["contract_digest"], "event_digest": lc["event_digest"],
                        "authority_subject": lc["authority_subject"], "authority_scope": lc["authority_scope"],
                        "changed": False, "duplicate": True,
                    }
                if event_seq <= lc["event_seq"]:
                    raise CustodiumError(
                        STALE_CONTRACT,
                        f"stale or conflicting lifecycle event for {fam}@{rev}: seq {event_seq} <= current {lc['event_seq']}",
                        program_id=fam, revision=rev, current_event_seq=lc["event_seq"],
                        provided_event_seq=event_seq, current_state=lc["state"],
                    )
            if action == "restore":
                manifest = json.loads(row["manifest"])
                sigs = manifest.get("interface_signatures") or {}
                requires = manifest.get("requires") or []
                for iid in requires:
                    irow = db.execute("SELECT signature_digest FROM interfaces WHERE interface_id=?", (iid,)).fetchone()
                    if irow is None or irow["signature_digest"] != sigs.get(iid):
                        raise CustodiumError(
                            INCOMPATIBLE_OPERATION,
                            f"cannot restore {fam}@{rev}: required interface {iid} is missing or changed",
                            program_id=fam, revision=rev, interface_id=iid,
                        )
                op_rows = db.execute(
                    "SELECT c.project_id, r.exec FROM operation_current c "
                    "JOIN operation_revisions r ON r.rev_id=c.rev_id "
                    "JOIN projects p ON p.project_id=c.project_id "
                    "WHERE c.state='active' AND p.state='active'"
                ).fetchall()
                by_project: dict[str, set[str]] = {}
                for op_r in op_rows:
                    ex = json.loads(op_r["exec"])
                    impl = ex.get("implements")
                    if impl in sigs and digest(signature(ex)) == sigs[impl]:
                        by_project.setdefault(op_r["project_id"], set()).add(impl)
                req_set = set(requires)
                if not any(req_set.issubset(impls) for impls in by_project.values()):
                    raise CustodiumError(
                        INCOMPATIBLE_OPERATION,
                        f"cannot restore {fam}@{rev}: no active project provides compatible operations for {sorted(req_set)}",
                        program_id=fam, revision=rev, requires=sorted(req_set),
                    )
            stamp = now()
            db.execute("UPDATE programs SET state=? WHERE program_id=? AND revision=?", (target_state, fam, rev))
            db.execute(
                "INSERT INTO program_lifecycle (program_id, revision, state, event_seq, contract_digest, "
                "event_digest, reason, authority_subject, authority_scope, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?) "
                "ON CONFLICT(program_id, revision) DO UPDATE SET state=excluded.state, "
                "event_seq=excluded.event_seq, contract_digest=excluded.contract_digest, "
                "event_digest=excluded.event_digest, reason=excluded.reason, "
                "authority_subject=excluded.authority_subject, authority_scope=excluded.authority_scope, "
                "updated_at=excluded.updated_at",
                (fam, rev, target_state, event_seq, contract_digest, ev_digest, reason,
                 authority_subject, authority_scope, stamp),
            )
            outbox_kind = "program_restored" if action == "restore" else f"program_{target_state}"
            event = {
                "kind": outbox_kind, "program_id": fam, "revision": rev, "action": action,
                "state": target_state, "event_seq": event_seq, "contract_digest": contract_digest,
                "reason": reason, "authority_subject": authority_subject, "authority_scope": authority_scope,
            }
            if dependency_ref is not None:
                event["dependency_ref"] = dependency_ref
            self._emit(db, event)
        return {
            "program_id": fam, "revision": rev, "state": target_state, "event_seq": event_seq,
            "contract_digest": contract_digest, "event_digest": ev_digest,
            "authority_subject": authority_subject, "authority_scope": authority_scope,
            "changed": True, "duplicate": False,
        }

    def _program_contract(self, manifest: dict, source: str):
        fam = _check_id(manifest.get("program_id"), "program_id")
        rev = str(manifest.get("revision", ""))
        if not rev:
            raise CustodiumError(INVALID_REQUEST, "revision is required")
        _check_schema(manifest.get("input_schema"), "program input_schema")
        admit_schema(manifest.get("output_schema", {}), "program output_schema")
        requires = manifest.get("requires")
        if not isinstance(requires, list) or not requires:
            raise CustodiumError(INVALID_REQUEST, "requires must list at least one interface")
        sigs = {}
        for iid in requires:
            iface = self.interface(iid)
            if iface is None:
                raise CustodiumError(INVALID_REQUEST, f"required interface {iid} is not registered")
            sigs[iid] = iface["signature_digest"]
        max_risk = max(RISK_ORDER[self.interface(i)["risk_class"]] for i in requires)
        declared = manifest.get("max_risk_class")
        if declared not in RISK_ORDER or RISK_ORDER[declared] < max_risk:
            raise CustodiumError(INVALID_REQUEST, "max_risk_class must cover every required interface")
        limits = manifest.get("limits") or {}
        for key in ("max_calls", "wall_time_ms", "memory_mib", "max_output_bytes"):
            if not isinstance(limits.get(key), int) or limits[key] <= 0:
                raise CustodiumError(INVALID_REQUEST, f"limits.{key} must be a positive integer")
        code_digest = digest_bytes(source.encode("utf-8"))
        body = {k: v for k, v in manifest.items() if k not in ("source_file",)}
        body["code_digest"] = code_digest
        body["interface_signatures"] = sigs
        return fam, rev, body, code_digest, digest(body)

    def _insert_program(self, db, fam, rev, body, source, code_digest, contract) -> None:
        db.execute("INSERT INTO programs VALUES (?,?,?,?,?,?,?,?)",
                   (fam, rev, json.dumps(body, sort_keys=True), source, code_digest, contract, "approved", now()))
        self._emit(db, {"kind": "program_published", "program_id": fam, "revision": rev, "contract_digest": contract})

    def programs(self) -> list[dict]:
        rows = self._q("SELECT * FROM programs WHERE state='approved' ORDER BY program_id, revision").fetchall()
        return [self._program_row(r) for r in rows]

    def program(self, fam: str, rev: str | None = None) -> dict | None:
        if rev is None:
            rows = self._q("SELECT * FROM programs WHERE program_id=? AND state='approved'", (fam,)).fetchall()
            if not rows:
                return None
            best = max(rows, key=lambda r: _rev_key(r["revision"]))
            return self._program_row(best)
        row = self._q("SELECT * FROM programs WHERE program_id=? AND revision=? AND state='approved'", (fam, rev)).fetchone()
        return self._program_row(row) if row else None

    @staticmethod
    def _program_row(r: sqlite3.Row) -> dict:
        return {"program_id": r["program_id"], "revision": r["revision"], "manifest": json.loads(r["manifest"]),
                "source": r["source"], "code_digest": r["code_digest"], "contract_digest": r["contract_digest"]}

    # ---------------------------------------------------------------- outbox
    def events_since(self, seq: int = 0, limit: int = 500) -> list[dict]:
        rows = self._q("SELECT seq, event FROM outbox WHERE seq>? ORDER BY seq LIMIT ?", (seq, limit)).fetchall()
        return [{"seq": r["seq"], **json.loads(r["event"])} for r in rows]

    def catalog_revision(self) -> str:
        row = self._q("SELECT COALESCE(MAX(seq),0) AS s FROM outbox").fetchone()
        return str(row["s"])

    def snapshot_digest(self) -> str:
        """Digest of every live pointer; a consumer that missed events compares this to reconcile."""
        ops = [(o["project_id"], o["operation_id"], o["contract_digest"], o["doc_digest"]) for o in self.operations()]
        progs = [(p["program_id"], p["revision"], p["contract_digest"]) for p in self.programs()]
        return digest({"operations": ops, "programs": progs})

    # ---------------------------------------------------------------- invocation observations (OBS-01)
    def _observe(self, db: sqlite3.Connection, kind: str, invocation_id: str, generation: int, **fact: Any) -> None:
        fact = {"schema": OBSERVATION_SCHEMA, "kind": kind, "invocation_id": invocation_id, "generation": generation,
                "not_observed": list(NOT_OBSERVED), **fact}
        db.execute("INSERT INTO invocation_observations (invocation_id, generation, kind, fact, created_at) "
                   "VALUES (?,?,?,?,?)", (invocation_id, generation, kind, json.dumps(fact, sort_keys=True), now()))

    def observations_since(self, seq: int = 0, limit: int = 500) -> list[dict]:
        _read_bounds(seq, limit)
        started = time.monotonic()
        # The wait for a writer in this process is inside the budget (C91): an untimed acquire would let a long
        # write transaction stretch the read past its deadline.
        if not self._lock.acquire(timeout=max(OBSERVATION_READ_SECONDS, 0.0)):
            raise ObservationReadAborted(
                "locked", f"the catalog stayed in use by this process for {OBSERVATION_READ_SECONDS} seconds")
        try:
            self._usable()
            # The shared connection waits five seconds on a busy file by default; for this read it may wait only for
            # what is left of the budget. The connection's own value is put back afterwards.
            wait = self.db.execute("PRAGMA busy_timeout").fetchone()[0]
            left = OBSERVATION_READ_SECONDS - (time.monotonic() - started)
            self.db.execute(f"PRAGMA busy_timeout={max(int(left * 1000) - 200, 0)}")
            try:
                return _read_page(self.db, seq, limit, started)[0]
            finally:
                if self.db.in_transaction:       # the read transaction did not end: never leave it on the shared connection
                    self._resolve_owned_tx()
                self.db.execute(f"PRAGMA busy_timeout={int(wait)}")
        finally:
            self._lock.release()

    # ---------------------------------------------------------------- ledger

    def _ensure_invocation_role_columns(self) -> None:
        cols = {row["name"] for row in self.db.execute("PRAGMA table_info(invocations)").fetchall()}
        if "parent_actor" not in cols:
            self.db.execute("ALTER TABLE invocations ADD COLUMN parent_actor TEXT")
        if "role_proof" not in cols:
            self.db.execute("ALTER TABLE invocations ADD COLUMN role_proof TEXT")

    def ledger_get(self, invocation_id: str) -> dict | None:
        row = self._q("SELECT * FROM invocations WHERE invocation_id=?", (invocation_id,)).fetchone()
        return _inv_row(row) if row else None

    def ledger_by_key(self, actor: str, key: str) -> dict | None:
        row = self._q("SELECT * FROM invocations WHERE actor=? AND idempotency_key=?", (actor, key)).fetchone()
        return _inv_row(row) if row else None

    def ledger_create(self, inv: dict) -> None:
        stored = ledger_scrub(inv["request"])
        if inv.get("digest_only"):  # the operation says that the ledger never holds its arguments
            stored = {k: v for k, v in stored.items() if k != "arguments"}
            stored["arguments_digest"] = digest(inv["request"]["arguments"])
            stored["arguments_bytes"] = len(canonical(inv["request"]["arguments"]))
        with self._tx() as db:
            db.execute(
                "INSERT INTO invocations (invocation_id, actor, parent_actor, role_proof, idempotency_key, request_digest, request, state, steps,"
                " result, error, created_at, updated_at, generation) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,1)",
                (inv["invocation_id"], inv["actor"], inv.get("parent_actor"), inv.get("role_proof"),
                 inv.get("idempotency_key"), inv["request_digest"],
                 json.dumps(stored, sort_keys=True), inv["state"], json.dumps(inv["steps"]),
                 None, None, now(), now()),
            )
            # The request digest stays in the ledger row only. It covers the arguments, and the fact shows every
            # other hashed field, so a reader could test a small candidate argument domain against it (C584).
            obs_extra: dict[str, Any] = {}
            if inv.get("parent_actor") is not None:
                obs_extra["parent_actor"] = inv["parent_actor"]
            if inv.get("role_proof") is not None:
                obs_extra["role_proof"] = inv["role_proof"]
            self._observe(db, "ledger_create", inv["invocation_id"], 1, state=inv["state"],
                          request=_request_binding(inv["request"]), logical_steps=_step_summary(inv["steps"]), **obs_extra)
        inv["generation"] = 1

    def ledger_claim(self, invocation_id: str, generation: int, from_states: tuple[str, ...], state: str,
                     unknown_dispatched: bool = False, error: dict | None = None) -> int | None:
        """Take an invocation over: succeeds only if nobody changed it since `generation` was read.

        Returns the new generation, or None when another call claimed or finished it first. Every
        later write by the previous holder fails, so at most one holder can dispatch or finish it.
        """
        marks = ",".join("?" * len(from_states))
        sets, params = ["state=?", "generation=generation+1", "updated_at=?"], [state, now()]
        if error is not None:
            sets.append("error=?")
            params.append(json.dumps(ledger_scrub(error)))
        with self._tx() as db:
            if unknown_dispatched:
                # Read the steps inside this transaction. The holder writes steps without changing the
                # generation, so a copy read before the claim could drop a step it dispatched meanwhile,
                # and a later resume would then call that operation again without its idempotency guard.
                row = db.execute("SELECT steps FROM invocations WHERE invocation_id=?", (invocation_id,)).fetchone()
                if row is not None:
                    steps = [dict(s, state="outcome_unknown") if s["state"] == "dispatched" else s
                             for s in json.loads(row["steps"])]
                    sets.append("steps=?")
                    params.append(json.dumps(steps))
            cur = db.execute(f"UPDATE invocations SET {', '.join(sets)} WHERE invocation_id=? AND generation=? "
                             f"AND state IN ({marks})", (*params, invocation_id, generation, *from_states))
            if cur.rowcount != 1:
                return None  # a stale claim changes nothing and is not observed
            row = db.execute("SELECT steps FROM invocations WHERE invocation_id=?", (invocation_id,)).fetchone()
            self._observe(db, "ledger_claim", invocation_id, generation + 1, state=state,
                          from_states=sorted(from_states), logical_steps=_step_summary(json.loads(row["steps"])),
                          error_code=None if error is None else error.get("code"))
            return generation + 1

    def ledger_update(self, invocation_id: str, generation: int, *, state: str, steps: list, result: Any = None,
                      error: dict | None = None) -> None:
        """Write by the current holder only: a running invocation at the generation it claimed."""
        with self._tx() as db:
            cur = db.execute(
                "UPDATE invocations SET state=?, steps=?, result=?, error=?, updated_at=? "
                "WHERE invocation_id=? AND generation=? AND state='running'",
                (state, json.dumps(ledger_scrub(steps)), None if result is None else json.dumps(ledger_scrub(result)),
                 None if error is None else json.dumps(ledger_scrub(error)), now(), invocation_id, generation),
            )
            if cur.rowcount != 1:
                raise CustodiumError(INVOCATION_CLAIMED, "another call took this invocation over; this one stopped",
                                     invocation_id=invocation_id)
            self._observe(db, "ledger_update", invocation_id, generation, state=state,
                          logical_steps=_step_summary(steps), result_present=result is not None,
                          result_declares_complete=_declared_complete(result),
                          error_code=None if error is None else error.get("code"))


def _step_summary(steps: list) -> dict:
    """Value-free view of the stored child steps: counts and one item per call key, no arguments or results.

    A stored step is a logical child call. The gateway replaces the step of a call key on a retry and may then
    reconcile instead of invoking, so neither the count nor the items state how many requests left an adapter.
    An item names the position (round:index of the call key), the operation and the executable contract it was
    bound to, whether a personal credential binding was used, and its state. Argument and result digests stay in
    the ledger: a digest of a small argument set can be guessed, so it is not copied into an exported fact."""
    by_state, by_operation, items = {}, {}, []
    for s in steps:
        by_state[s.get("state")] = by_state.get(s.get("state"), 0) + 1
        op = f'{s.get("project_id")}/{s.get("operation_id")}'
        by_operation[op] = by_operation.get(op, 0) + 1
        items.append({"call": ":".join(str(s.get("call_key", "")).split(":")[-2:]), "project_id": s.get("project_id"),
                      "operation_id": s.get("operation_id"), "contract_digest": s.get("contract_digest"),
                      "risk_class": s.get("risk_class"), "state": s.get("state"),
                      "personal_binding": s.get("_binding") is not None, "reconciled": bool(s.get("reconciled"))})
    return {"count": len(steps), "by_state": dict(sorted(by_state.items())),
            "by_operation": dict(sorted(by_operation.items())), "items": items}


def _request_binding(request: dict) -> dict:
    """What the invocation was admitted against: identities and the contract digest, never the arguments."""
    keys = ("kind", "program_id", "project_id", "operation_id", "revision", "contract_digest")
    return {k: request[k] for k in keys if k in request}


def _declared_complete(result: Any) -> bool | None:
    """The result's own top-level boolean "complete", or None when it declares none.

    Invocation success, result data-exhaustion complete, and independent goal acceptance are separate. A bounded
    first-N goal can be accepted with complete=false when its frozen rubric, correctness and freshness checks pass;
    an exhaustive goal cannot be accepted from that partial result. Without independent assessment, episode
    acceptance is unknown (C219). This only copies the boolean; it judges nothing."""
    if isinstance(result, dict) and isinstance(result.get("complete"), bool):
        return result["complete"]
    return None


INT64_MAX = 2**63 - 1

# Local fixture reader budgets (Custodium-Brain C91, 2026-12-04). Conservative safety defaults for the local fixture,
# not measured performance targets and not a production SLA. A page returns at most OBSERVATION_PAGE_MAX facts; a
# caller that wants to know whether more exist fetches one sentinel row, hence OBSERVATION_FETCH_MAX.
OBSERVATION_PAGE_MAX = 500
OBSERVATION_FETCH_MAX = OBSERVATION_PAGE_MAX + 1
OBSERVATION_INPUT_BYTES_MAX = 8 * 1024 * 1024    # cumulative UTF-8 bytes of stored facts, before any JSON decode
OBSERVATION_OUTPUT_BYTES_MAX = 8 * 1024 * 1024   # cumulative bytes of the serialized projected facts
OBSERVATION_READ_SECONDS = 2.0                   # monotonic, end to end: lock wait, SQL, fetch, projection, sizing


class ObservationReadAborted(RuntimeError):
    """A reader budget was exhausted. Nothing was returned: there is no partial page and no cursor to advance."""

    def __init__(self, reason: str, message: str):
        super().__init__(message)
        self.reason = reason

    def to_dict(self) -> dict:
        return {"error": "OBSERVATION_READ_ABORTED", "reason": self.reason, "message": str(self)}


def _read_bounds(seq: int, limit: int, most_rows: int = OBSERVATION_FETCH_MAX) -> None:
    """Refuse a request outside the bounds before the database is touched; nothing is clamped (C89, C91).
    seq must be representable in SQLite. limit ends at OBSERVATION_FETCH_MAX: the page cap plus the one sentinel
    row a caller reads to learn whether more facts exist."""
    for name, value, most in (("seq", seq, INT64_MAX), ("limit", limit, most_rows)):
        if type(value) is not int or not 0 <= value <= most:
            raise ValueError(f"observation read bound {name} must be an integer from 0 to {most}: {value!r}")


def _read_page(con: sqlite3.Connection, seq: int, limit: int, started: float,
               sentinel: bool = False) -> tuple[list[dict], bool]:
    """One page under the C91 budgets and whether more facts exist, or ObservationReadAborted. Sizes are read first,
    so a fact over the input budget is refused before its text is fetched. Facts are append-only, and the second
    statement is bounded by the last seq the first one saw, so both describe the same rows; the bytes are checked
    again on the fetched text. With sentinel, a full page asks one more statement whether a row exists after it. That
    statement selects seq only, so SQLite answers it from the rowid and never evaluates the next fact's payload: an
    oversized next fact neither makes the page before it unreadable nor is measured (Custodium-Brain C93).

    Fixed H (C117, C219/C225): every statement runs in one read transaction, and its first read fixes H, the highest
    seq. Sizes, sentinel and payloads are all bounded by H, so a fact appended, or a row deleted, by a writer during
    the read is not seen: the page and the "more" flag describe the snapshot at H. The transaction is ended here."""
    deadline = started + OBSERVATION_READ_SECONDS

    def late() -> bool:
        return time.monotonic() >= deadline

    def check_time() -> None:
        if late():
            raise ObservationReadAborted("deadline", f"observation read passed {OBSERVATION_READ_SECONDS} seconds")

    def add_input(total: int, size: int, at: int) -> int:
        total += size
        if total > OBSERVATION_INPUT_BYTES_MAX:
            raise ObservationReadAborted(
                "input_bytes", f"stored facts pass {OBSERVATION_INPUT_BYTES_MAX} bytes at seq {at}; read a smaller page")
        return total

    con.set_progress_handler(lambda: 1 if late() else 0, 1000)
    owned = False
    try:
        check_time()
        # A deferred BEGIN takes no snapshot by itself; the max(seq) read below does, and fixes H inside it.
        con.execute("BEGIN")
        owned = True
        high = con.execute("SELECT coalesce(max(seq), 0) FROM invocation_observations").fetchone()[0]
        check_time()
        total, last, seen, more = 0, None, 0, False
        for row_seq, size in con.execute(
                "SELECT seq, length(CAST(fact AS BLOB)) FROM invocation_observations WHERE seq>? AND seq<=? "
                "ORDER BY seq LIMIT ?", (seq, high, limit)):
            seen += 1
            total, last = add_input(total, size, row_seq), row_seq
            check_time()
        if sentinel and seen == limit:             # a full page (zero included): does any row follow it?
            more = con.execute("SELECT seq FROM invocation_observations WHERE seq>? AND seq<=? ORDER BY seq LIMIT 1",
                               (seq if last is None else last, high)).fetchone() is not None
            check_time()
        if last is None:
            check_time()
            return [], more
        out, total, written = [], 0, 0
        for row_seq, text, created_at in con.execute(
                "SELECT seq, fact, created_at FROM invocation_observations WHERE seq>? AND seq<=? ORDER BY seq LIMIT ?",
                (seq, last, limit)):
            total = add_input(total, len(text.encode()), row_seq)
            item = {"seq": row_seq, "observed_at": created_at, **_read_fact(json.loads(text))}
            written += len(json.dumps(item, sort_keys=True)) + 1
            if written > OBSERVATION_OUTPUT_BYTES_MAX:
                raise ObservationReadAborted(
                    "output_bytes",
                    f"projected facts pass {OBSERVATION_OUTPUT_BYTES_MAX} bytes at seq {row_seq}; read a smaller page")
            out.append(item)
            check_time()
        return out, more
    except sqlite3.OperationalError as exc:
        if late() or "interrupted" in str(exc):
            raise ObservationReadAborted("deadline", f"observation read passed {OBSERVATION_READ_SECONDS} seconds") from exc
        if "locked" in str(exc) or "busy" in str(exc):
            raise ObservationReadAborted("locked", f"the catalog stayed locked: {exc}") from exc
        raise
    finally:
        con.set_progress_handler(None, 0)
        if owned and con.in_transaction:
            try:
                con.execute("ROLLBACK")             # read only: nothing to keep; the caller checks the connection
            except BaseException:                   # noqa: BLE001 - the original error stays the one reported
                pass


def _read_fact(fact: dict) -> dict:
    """The returned view of a stored fact; the stored row is never rewritten.

    /1 facts keep their schema id; their "steps" summary is the same logical view and is returned under its /2 name.
    Facts stored before C584 carry request_digest on ledger_create. It is argument-derived, so no reader returns it."""
    fact = dict(fact)
    fact.pop("request_digest", None)
    if fact.get("schema") == OBSERVATION_SCHEMA_1 and "steps" in fact and "logical_steps" not in fact:
        fact["logical_steps"] = fact.pop("steps")
    return fact


def read_observations(path: str | Path, seq: int = 0, limit: int = 500) -> list[dict]:
    """Observations of a catalog file opened read-only: no schema statement, no journal-mode change, no write lock.
    This is the reader for a catalog that another process is serving."""
    # as_uri() percent-encodes the path. Interpolating it raw let a literal %, ? or # in a file name select another
    # file, and a # moved mode=ro into the fragment, so a missing path was created (C87).
    _read_bounds(seq, limit)
    started = time.monotonic()
    # The lock wait is part of the budget: a little under it, so a locked catalog is reported inside the deadline.
    con = sqlite3.connect(Path(path).resolve().as_uri() + "?mode=ro", uri=True,
                          timeout=max(OBSERVATION_READ_SECONDS - 0.2, 0.0))
    try:
        return _read_page(con, seq, limit, started)[0]
    finally:
        con.close()


def read_observations_page(path: str | Path, seq: int = 0, limit: int = OBSERVATION_PAGE_MAX) -> tuple[list[dict], bool]:
    """read_observations plus whether more facts exist after the page. limit ends at OBSERVATION_PAGE_MAX; the
    sentinel row is checked for existence only."""
    _read_bounds(seq, limit, OBSERVATION_PAGE_MAX)
    started = time.monotonic()
    con = sqlite3.connect(Path(path).resolve().as_uri() + "?mode=ro", uri=True,
                          timeout=max(OBSERVATION_READ_SECONDS - 0.2, 0.0))
    try:
        return _read_page(con, seq, limit, started, sentinel=True)
    finally:
        con.close()


def summarize_observations(obs: list[dict]) -> dict:
    """Counts only. final_logical_steps adds the last snapshot of each invocation, never every snapshot; it is a
    count of logical child steps, not of adapter dispatches."""
    by_schema, by_transition, last = {}, {}, {}
    for o in obs:
        by_schema[o.get("schema")] = by_schema.get(o.get("schema"), 0) + 1
        key = f'{o.get("kind")}/{o.get("state")}'
        by_transition[key] = by_transition.get(key, 0) + 1
        last[o.get("invocation_id")] = o
    return {"readable": True, "count": len(obs), "max_seq": max((o["seq"] for o in obs), default=0),
            "invocations": len(last), "by_schema": dict(sorted(by_schema.items())),
            "by_transition": dict(sorted(by_transition.items())),
            "final_states": dict(sorted(_count(o.get("state") for o in last.values()).items())),
            "final_logical_steps": sum((o.get("logical_steps") or {}).get("count", 0) for o in last.values())}


def _count(values) -> dict:
    out: dict = {}
    for v in values:
        out[v] = out.get(v, 0) + 1
    return out


def _inv_row(r: sqlite3.Row) -> dict:
    keys = r.keys()
    return {
        "invocation_id": r["invocation_id"], "actor": r["actor"],
        "parent_actor": r["parent_actor"] if "parent_actor" in keys else None,
        "role_proof": r["role_proof"] if "role_proof" in keys else None,
        "idempotency_key": r["idempotency_key"],
        "request_digest": r["request_digest"], "request": json.loads(r["request"]), "state": r["state"],
        "steps": json.loads(r["steps"]), "result": json.loads(r["result"]) if r["result"] else None,
        "error": json.loads(r["error"]) if r["error"] else None, "created_at": r["created_at"], "updated_at": r["updated_at"],
        "generation": r["generation"],
    }


def _rev_key(rev: str):
    return tuple(int(p) if p.isdigit() else p for p in re.split(r"[.]", rev))


class _Rows(list):
    def fetchone(self):
        return self[0] if self else None

    def fetchall(self):
        return list(self)
