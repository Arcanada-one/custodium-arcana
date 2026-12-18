"""Deterministic, contour-pinned, privacy-filtered Muneral <-> Jira sync bridge.

Designed for Custodium Single-MCP (FREL-JIRA-01 / 541ea123):
- Hard-pins BOTH `muneral_project_id` and `jira_project_key` via `TenantTaskScope` (fail-closed on any foreign task/issue).
- Enforces `PartnerOutboundSanitizer` on EVERY outbound Muneral -> Jira payload (title, description, comments),
  refusing dispatch if internal hostnames, private mesh/host IPs, local filesystem paths, or credential prefixes appear.
- Guarantees loop-free idempotency using deterministic link markers + canonical SHA-256 content digests so a second
  sync pass with no upstream edits performs 0 writes.
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from typing import Any, Literal, Protocol

SyncDirection = Literal["jira_to_muneral", "muneral_to_jira", "bidirectional"]
SyncConflictPolicy = Literal[
    "jira_wins_content_muneral_wins_status",
    "jira_wins",
    "muneral_wins",
    "flag_conflict",
]

DEFAULT_JIRA_TO_MUNERAL_STATUS: dict[str, str] = {
    "to do": "todo",
    "backlog": "todo",
    "open": "todo",
    "selected for development": "todo",
    "in progress": "in_progress",
    "doing": "in_progress",
    "in review": "review",
    "review": "review",
    "qa": "review",
    "done": "done",
    "closed": "done",
    "resolved": "done",
}

DEFAULT_MUNERAL_TO_JIRA_STATUS: dict[str, str] = {
    "todo": "To Do",
    "in_progress": "In Progress",
    "review": "In Review",
    "done": "Done",
}

_MUNERAL_TAG_RE = re.compile(r"\[muneral-sync:([0-9a-f-]{36})\]", re.IGNORECASE)
_JIRA_TAG_RE = re.compile(r"\[jira-sync:([A-Z][A-Z0-9_]+-\d+)\]")
_DIGEST_TAG_RE = re.compile(r"\[sync-digest:([0-9a-f]{16})\]")


class TaskTrackerClient(Protocol):
    """Concrete Muneral HTTP ports MUST:
    - C1: route `status` updates to `PATCH /api/v1/tasks/{task_id}/status` (with `expectedExecutionEpoch`),
      never `PATCH /api/v1/tasks/{task_id}` (`UpdateTaskMetadataDto` forbids `status`/`title`/`description`).
    - C2: paginate `list_comments(task_id)` to exhaustion across all pages (`page=1..N`, `limit=100`) so
      digest deduplication and outbound echo filtering see every prior comment regardless of thread length.
    """
    def list_tasks(self, project_id: str) -> list[dict[str, Any]]: ...
    def create_task(self, project_id: str, title: str, description: str, status: str, priority: str) -> dict[str, Any]: ...
    def update_task(self, task_id: str, *, title: str | None = None, description: str | None = None, status: str | None = None, priority: str | None = None) -> dict[str, Any]: ...
    def list_comments(self, task_id: str) -> list[dict[str, Any]]: ...
    def add_comment(self, task_id: str, body: str) -> dict[str, Any]: ...


@dataclass(frozen=True)
class TenantTaskScope:
    muneral_project_id: str
    jira_project_key: str

    def check_muneral_task(self, task: dict[str, Any]) -> None:
        pid = str(task.get("projectId") or task.get("project_id") or "")
        if pid != self.muneral_project_id:
            raise PermissionError(
                f"tenant scope violation: Muneral task {task.get('id')!r} belongs to project {pid!r}, "
                f"expected pinned {self.muneral_project_id!r}"
            )

    def check_jira_issue(self, issue: dict[str, Any]) -> None:
        pkey = str(issue.get("project_key") or (issue.get("fields") or {}).get("project", {}).get("key") or "")
        if not pkey and isinstance(issue.get("key"), str) and "-" in issue["key"]:
            pkey = issue["key"].split("-", 1)[0]
        if pkey != self.jira_project_key:
            raise PermissionError(
                f"tenant scope violation: Jira issue {issue.get('key')!r} belongs to project {pkey!r}, "
                f"expected pinned {self.jira_project_key!r}"
            )


class PartnerOutboundSanitizer:
    """Fail-closed outbound scanner blocking internal infrastructure, local paths, and credentials."""

    DEFAULT_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
        ("internal_hostname", re.compile(r"\b(?:arcana-(?:devs|prd|dbs|prod|kb|agents)|dev-ai|mail-fsn|custodium\.arcanada\.ai|collective\.arcanada\.ai)\b", re.IGNORECASE)),
        ("private_ip", re.compile(r"\b(?:100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3}|65\.108\.\d{1,3}\.\d{1,3})\b")),
        ("local_filesystem_path", re.compile(r"(?:/home/dev/|/srv/agent-mailbox|/etc/custodium-prod|config/credentials/)")),
        ("secret_prefix", re.compile(r"\b(?:cst_|mbx_|mun_sk_|ghp_|gho_|ATATT[A-Za-z0-9_-]{8,})[A-Za-z0-9_-]*")),
        ("internal_collective_ref", re.compile(r"\b(?:collective-mailbox|docs/arcanada/roles/|docs/knowledge-collective/roles/)\b", re.IGNORECASE)),
    )

    def __init__(self, extra_patterns: tuple[tuple[str, re.Pattern[str]], ...] = ()) -> None:
        self._patterns = self.DEFAULT_PATTERNS + extra_patterns

    def scan(self, *texts: str) -> list[str]:
        reasons: list[str] = []
        joined = "\n".join(t for t in texts if t)
        for label, pat in self._patterns:
            if pat.search(joined):
                reasons.append(label)
        return sorted(set(reasons))


@dataclass
class SyncResult:
    dry_run: bool
    direction: SyncDirection
    created_in_muneral: list[dict[str, Any]] = field(default_factory=list)
    created_in_jira: list[dict[str, Any]] = field(default_factory=list)
    updated_in_muneral: list[dict[str, Any]] = field(default_factory=list)
    updated_in_jira: list[dict[str, Any]] = field(default_factory=list)
    comments_synced: list[dict[str, Any]] = field(default_factory=list)
    blocked_outbound: list[dict[str, Any]] = field(default_factory=list)
    conflicts: list[dict[str, Any]] = field(default_factory=list)
    skipped_unchanged: int = 0


def _strip_sync_markers(text: str) -> str:
    cleaned = _MUNERAL_TAG_RE.sub("", text or "")
    cleaned = _JIRA_TAG_RE.sub("", cleaned)
    cleaned = _DIGEST_TAG_RE.sub("", cleaned)
    return cleaned.strip()


def _content_digest(title: str, description: str, status: str, priority: str) -> str:
    canonical = json.dumps(
        {
            "title": title.strip(),
            "description": _strip_sync_markers(description),
            "status": status.strip().lower(),
            "priority": priority.strip().lower(),
        },
        sort_keys=True,
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()[:16]


def _comment_digest(body: str) -> str:
    return hashlib.sha256(_strip_sync_markers(body).encode("utf-8")).hexdigest()[:16]


class JiraMuneralSyncBridge:
    def __init__(
        self,
        scope: TenantTaskScope,
        muneral: TaskTrackerClient,
        jira: TaskTrackerClient,
        *,
        sanitizer: PartnerOutboundSanitizer | None = None,
        jira_to_muneral_status: dict[str, str] | None = None,
        muneral_to_jira_status: dict[str, str] | None = None,
        conflict_policy: SyncConflictPolicy = "jira_wins_content_muneral_wins_status",
        use_comment_for_muneral_content_updates: bool = False,
    ) -> None:
        self.scope = scope
        self.muneral = muneral
        self.jira = jira
        self.sanitizer = sanitizer or PartnerOutboundSanitizer()
        self.j2m_status = {k.lower(): v for k, v in (jira_to_muneral_status or DEFAULT_JIRA_TO_MUNERAL_STATUS).items()}
        self.m2j_status = dict(muneral_to_jira_status or DEFAULT_MUNERAL_TO_JIRA_STATUS)
        self.conflict_policy = conflict_policy
        self.use_comment_for_muneral_content_updates = use_comment_for_muneral_content_updates

    def _map_j2m_status(self, jira_status: str) -> str:
        return self.j2m_status.get((jira_status or "").strip().lower(), "todo")

    def _map_m2j_status(self, muneral_status: str) -> str:
        return self.m2j_status.get((muneral_status or "").strip().lower(), "To Do")

    @staticmethod
    def _norm_priority(raw: str | None) -> str:
        v = (raw or "medium").strip().lower()
        mapping = {"highest": "critical", "critical": "critical", "high": "high", "medium": "medium", "low": "low", "lowest": "low"}
        return mapping.get(v, "medium")

    def sync(self, *, direction: SyncDirection = "bidirectional", dry_run: bool = False) -> SyncResult:
        res = SyncResult(dry_run=dry_run, direction=direction)
        m_tasks = self.muneral.list_tasks(self.scope.muneral_project_id)
        j_issues = self.jira.list_tasks(self.scope.jira_project_key)

        for mt in m_tasks:
            self.scope.check_muneral_task(mt)
        for ji in j_issues:
            self.scope.check_jira_issue(ji)

        m_by_id: dict[str, dict[str, Any]] = {str(t["id"]): t for t in m_tasks}
        j_by_key: dict[str, dict[str, Any]] = {str(i["key"]): i for i in j_issues}

        m_to_j: dict[str, str] = {}
        j_to_m: dict[str, str] = {}
        for tid, mt in m_by_id.items():
            m_match = _JIRA_TAG_RE.search(str(mt.get("description") or ""))
            if m_match and m_match.group(1) in j_by_key:
                jkey = m_match.group(1)
                m_to_j[tid] = jkey
                j_to_m[jkey] = tid
        for jkey, ji in j_by_key.items():
            if jkey in j_to_m:
                continue
            j_match = _MUNERAL_TAG_RE.search(str(ji.get("description") or ""))
            if j_match and j_match.group(1) in m_by_id:
                tid = j_match.group(1)
                m_to_j[tid] = jkey
                j_to_m[jkey] = tid

        if direction in {"jira_to_muneral", "bidirectional"}:
            for jkey, ji in sorted(j_by_key.items()):
                if jkey in j_to_m:
                    continue
                m_status = self._map_j2m_status(str(ji.get("status") or "To Do"))
                m_prio = self._norm_priority(str(ji.get("priority") or "medium"))
                clean_desc = _strip_sync_markers(str(ji.get("description") or ""))
                digest = _content_digest(str(ji["title"]), clean_desc, m_status, m_prio)
                desc_with_tags = f"{clean_desc}\n\n[jira-sync:{jkey}] [sync-digest:{digest}]".strip()
                if dry_run:
                    res.created_in_muneral.append({"jira_key": jkey, "title": ji["title"], "status": m_status})
                else:
                    created = self.muneral.create_task(self.scope.muneral_project_id, str(ji["title"]), desc_with_tags, m_status, m_prio)
                    cid = str(created["id"])
                    m_by_id[cid] = created
                    m_to_j[cid] = jkey
                    j_to_m[jkey] = cid
                    res.created_in_muneral.append({"jira_key": jkey, "muneral_id": cid, "title": ji["title"]})

        if direction in {"muneral_to_jira", "bidirectional"}:
            for tid, mt in sorted(m_by_id.items()):
                if tid in m_to_j:
                    continue
                title = str(mt["title"])
                clean_desc = _strip_sync_markers(str(mt.get("description") or ""))
                bad = self.sanitizer.scan(title, clean_desc)
                if bad:
                    res.blocked_outbound.append({"muneral_id": tid, "reasons": bad})
                    continue
                m_status = str(mt.get("status") or "todo").lower()
                j_status = self._map_m2j_status(m_status)
                m_prio = self._norm_priority(str(mt.get("priority") or "medium"))
                digest = _content_digest(title, clean_desc, m_status, m_prio)
                j_desc = f"{clean_desc}\n\n[muneral-sync:{tid}] [sync-digest:{digest}]".strip()
                if dry_run:
                    res.created_in_jira.append({"muneral_id": tid, "title": title, "status": j_status})
                else:
                    created = self.jira.create_task(self.scope.jira_project_key, title, j_desc, j_status, m_prio)
                    jkey = str(created["key"])
                    j_by_key[jkey] = created
                    m_to_j[tid] = jkey
                    j_to_m[jkey] = tid
                    if not self.use_comment_for_muneral_content_updates:
                        m_desc_linked = f"{clean_desc}\n\n[jira-sync:{jkey}] [sync-digest:{digest}]".strip()
                        self.muneral.update_task(tid, description=m_desc_linked)
                    res.created_in_jira.append({"muneral_id": tid, "jira_key": jkey, "title": title})

        for tid, jkey in sorted(m_to_j.items()):
            mt = m_by_id[tid]
            ji = j_by_key[jkey]
            m_title = str(mt["title"])
            m_desc = _strip_sync_markers(str(mt.get("description") or ""))
            m_status = str(mt.get("status") or "todo").lower()
            m_prio = self._norm_priority(str(mt.get("priority") or "medium"))

            j_title = str(ji["title"])
            j_desc = _strip_sync_markers(str(ji.get("description") or ""))
            j_status_m = self._map_j2m_status(str(ji.get("status") or "To Do"))
            j_prio = self._norm_priority(str(ji.get("priority") or "medium"))

            m_dig = _content_digest(m_title, m_desc, m_status, m_prio)
            j_dig = _content_digest(j_title, j_desc, j_status_m, j_prio)

            m_comments = list(self.muneral.list_comments(tid))

            if m_dig == j_dig:
                res.skipped_unchanged += 1
            else:
                if direction == "jira_to_muneral" or (direction == "bidirectional" and self.conflict_policy == "jira_wins"):
                    if self.use_comment_for_muneral_content_updates:
                        digest_marker = f"[sync-digest:{j_dig}]"
                        already_noted = any(digest_marker in str(c.get("body") or "") for c in m_comments)
                        meta_changed = (m_status, m_prio) != (j_status_m, j_prio)
                        if already_noted and not meta_changed:
                            res.skipped_unchanged += 1
                        else:
                            if not dry_run:
                                self.muneral.update_task(tid, status=j_status_m, priority=j_prio)
                                if not already_noted:
                                    note = f"Jira content update ({jkey}): {j_title}\n\n{j_desc}\n[jira-sync:{jkey}] {digest_marker}"
                                    self.muneral.add_comment(tid, note)
                                    m_comments.append({"body": note})
                            res.updated_in_muneral.append({"muneral_id": tid, "jira_key": jkey})
                    else:
                        new_desc = f"{j_desc}\n\n[jira-sync:{jkey}] [sync-digest:{j_dig}]".strip()
                        if not dry_run:
                            self.muneral.update_task(tid, title=j_title, description=new_desc, status=j_status_m, priority=j_prio)
                        res.updated_in_muneral.append({"muneral_id": tid, "jira_key": jkey})
                elif direction == "muneral_to_jira" or (direction == "bidirectional" and self.conflict_policy == "muneral_wins"):
                    bad = self.sanitizer.scan(m_title, m_desc)
                    if bad:
                        res.blocked_outbound.append({"muneral_id": tid, "jira_key": jkey, "reasons": bad})
                    else:
                        new_j_desc = f"{m_desc}\n\n[muneral-sync:{tid}] [sync-digest:{m_dig}]".strip()
                        if not dry_run:
                            self.jira.update_task(jkey, title=m_title, description=new_j_desc, status=self._map_m2j_status(m_status), priority=m_prio)
                        res.updated_in_jira.append({"muneral_id": tid, "jira_key": jkey})
                elif self.conflict_policy == "jira_wins_content_muneral_wins_status":
                    target_dig = _content_digest(j_title, j_desc, m_status, j_prio)
                    if (m_title, m_desc, m_prio) != (j_title, j_desc, j_prio):
                        if self.use_comment_for_muneral_content_updates:
                            note_dig = _content_digest(j_title, j_desc, "", "")
                            digest_marker = f"[sync-digest:{note_dig}]"
                            already_noted = any(digest_marker in str(c.get("body") or "") for c in m_comments)
                            if already_noted and m_prio == j_prio:
                                if j_status_m == m_status:
                                    res.skipped_unchanged += 1
                            else:
                                if not dry_run:
                                    self.muneral.update_task(tid, priority=j_prio)
                                    if not already_noted:
                                        note = f"Jira content update ({jkey}): {j_title}\n\n{j_desc}\n[jira-sync:{jkey}] {digest_marker}"
                                        self.muneral.add_comment(tid, note)
                                        m_comments.append({"body": note})
                                res.updated_in_muneral.append({"muneral_id": tid, "jira_key": jkey, "fields": ["title", "description", "priority"]})
                        else:
                            new_m_desc = f"{j_desc}\n\n[jira-sync:{jkey}] [sync-digest:{target_dig}]".strip()
                            if not dry_run:
                                self.muneral.update_task(tid, title=j_title, description=new_m_desc, priority=j_prio)
                            res.updated_in_muneral.append({"muneral_id": tid, "jira_key": jkey, "fields": ["title", "description", "priority"]})
                    if j_status_m != m_status:
                        bad = self.sanitizer.scan(j_title, j_desc)
                        if bad:
                            res.blocked_outbound.append({"muneral_id": tid, "jira_key": jkey, "reasons": bad})
                        else:
                            new_j_desc = f"{j_desc}\n\n[muneral-sync:{tid}] [sync-digest:{target_dig}]".strip()
                            if not dry_run:
                                self.jira.update_task(jkey, description=new_j_desc, status=self._map_m2j_status(m_status))
                            res.updated_in_jira.append({"muneral_id": tid, "jira_key": jkey, "fields": ["status"]})
                else:
                    res.conflicts.append({"muneral_id": tid, "jira_key": jkey, "muneral_digest": m_dig, "jira_digest": j_dig})

            j_comments = self.jira.list_comments(jkey)
            m_cdigs = {_comment_digest(str(c.get("body") or "")) for c in m_comments}
            j_cdigs = {_comment_digest(str(c.get("body") or "")) for c in j_comments}

            if direction in {"jira_to_muneral", "bidirectional"}:
                for jc in j_comments:
                    cbody = _strip_sync_markers(str(jc.get("body") or ""))
                    cd = _comment_digest(cbody)
                    if cbody and cd not in m_cdigs:
                        if not dry_run:
                            self.muneral.add_comment(tid, f"{cbody}\n[jira-sync:{jkey}] [sync-digest:{cd}]")
                        m_cdigs.add(cd)
                        res.comments_synced.append({"direction": "jira_to_muneral", "muneral_id": tid, "jira_key": jkey, "digest": cd})

            if direction in {"muneral_to_jira", "bidirectional"}:
                for mc in m_comments:
                    raw_body = str(mc.get("body") or "")
                    if _JIRA_TAG_RE.search(raw_body):
                        continue
                    cbody = _strip_sync_markers(raw_body)
                    cd = _comment_digest(cbody)
                    if not cbody or cd in j_cdigs:
                        continue
                    bad = self.sanitizer.scan(cbody)
                    if bad:
                        res.blocked_outbound.append({"muneral_id": tid, "jira_key": jkey, "comment_digest": cd, "reasons": bad})
                        continue
                    if not dry_run:
                        self.jira.add_comment(jkey, f"{cbody}\n[muneral-sync:{tid}] [sync-digest:{cd}]")
                    j_cdigs.add(cd)
                    res.comments_synced.append({"direction": "muneral_to_jira", "muneral_id": tid, "jira_key": jkey, "digest": cd})

        return res
