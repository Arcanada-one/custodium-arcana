"""Tests for deterministic, contour-pinned, privacy-filtered Muneral <-> Jira sync bridge."""
from __future__ import annotations

import uuid
from typing import Any

import pytest

from custodium.sync.jira_muneral_bridge import (
    JiraMuneralSyncBridge,
    TenantTaskScope,
)

PINNED_MUN_PROJ = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
FOREIGN_MUN_PROJ = "08a50f9a-a735-4605-91ce-ce4a41193fbb"
PINNED_JIRA_KEY = "FREL"


class InMemoryMuneral:
    def __init__(self, tasks: list[dict[str, Any]] | None = None) -> None:
        self.tasks: dict[str, dict[str, Any]] = {t["id"]: dict(t) for t in (tasks or [])}
        self.comments: dict[str, list[dict[str, Any]]] = {}

    def list_tasks(self, project_id: str) -> list[dict[str, Any]]:
        return list(self.tasks.values())

    def create_task(self, project_id: str, title: str, description: str, status: str, priority: str) -> dict[str, Any]:
        tid = str(uuid.uuid4())
        rec = {"id": tid, "projectId": project_id, "title": title, "description": description, "status": status, "priority": priority}
        self.tasks[tid] = rec
        return dict(rec)

    def update_task(self, task_id: str, *, title: str | None = None, description: str | None = None, status: str | None = None, priority: str | None = None) -> dict[str, Any]:
        rec = self.tasks[task_id]
        if title is not None:
            rec["title"] = title
        if description is not None:
            rec["description"] = description
        if status is not None:
            rec["status"] = status
        if priority is not None:
            rec["priority"] = priority
        return dict(rec)

    def list_comments(self, task_id: str) -> list[dict[str, Any]]:
        return list(self.comments.get(task_id, []))

    def add_comment(self, task_id: str, body: str) -> dict[str, Any]:
        row = {"id": str(uuid.uuid4()), "body": body}
        self.comments.setdefault(task_id, []).append(row)
        return row


class InMemoryJira:
    def __init__(self, issues: list[dict[str, Any]] | None = None) -> None:
        self.issues: dict[str, dict[str, Any]] = {i["key"]: dict(i) for i in (issues or [])}
        self.comments: dict[str, list[dict[str, Any]]] = {}
        self._seq = len(self.issues)

    def list_tasks(self, project_id: str) -> list[dict[str, Any]]:
        return list(self.issues.values())

    def create_task(self, project_id: str, title: str, description: str, status: str, priority: str) -> dict[str, Any]:
        self._seq += 1
        key = f"{project_id}-{self._seq}"
        rec = {"key": key, "project_key": project_id, "title": title, "description": description, "status": status, "priority": priority}
        self.issues[key] = rec
        return dict(rec)

    def update_task(self, task_id: str, *, title: str | None = None, description: str | None = None, status: str | None = None, priority: str | None = None) -> dict[str, Any]:
        rec = self.issues[task_id]
        if title is not None:
            rec["title"] = title
        if description is not None:
            rec["description"] = description
        if status is not None:
            rec["status"] = status
        if priority is not None:
            rec["priority"] = priority
        return dict(rec)

    def list_comments(self, task_id: str) -> list[dict[str, Any]]:
        return list(self.comments.get(task_id, []))

    def add_comment(self, task_id: str, body: str) -> dict[str, Any]:
        row = {"id": str(uuid.uuid4()), "body": body}
        self.comments.setdefault(task_id, []).append(row)
        return row


def test_bidirectional_sync_is_loop_free_and_deduplicates_comments():
    m_id = "11111111-2222-4333-8444-555555555555"
    mun = InMemoryMuneral([
        {"id": m_id, "projectId": PINNED_MUN_PROJ, "title": "Build mobile cart drawer", "description": "Slide-out cart with drop timer", "status": "in_progress", "priority": "high"}
    ])
    mun.add_comment(m_id, "Engineering started CSS layout.")
    jira = InMemoryJira([
        {"key": "FREL-1", "project_key": PINNED_JIRA_KEY, "title": "Design vinyl hero section", "description": "Full-bleed vinyl cover hero", "status": "To Do", "priority": "High"}
    ])
    jira.add_comment("FREL-1", "Founder note: keep album art sharp.")

    bridge = JiraMuneralSyncBridge(TenantTaskScope(PINNED_MUN_PROJ, PINNED_JIRA_KEY), mun, jira)
    r1 = bridge.sync(direction="bidirectional")
    assert len(r1.created_in_muneral) == 1
    assert len(r1.created_in_jira) == 1
    assert "[jira-sync:" in mun.tasks[m_id]["description"]
    assert len(r1.comments_synced) == 2
    assert r1.blocked_outbound == []

    r2 = bridge.sync(direction="bidirectional")
    assert r2.created_in_muneral == []
    assert r2.created_in_jira == []
    assert r2.updated_in_muneral == []
    assert r2.updated_in_jira == []
    assert r2.comments_synced == []
    assert r2.skipped_unchanged == 2


def test_scope_refuses_foreign_muneral_and_jira_projects():
    mun_bad = InMemoryMuneral([{"id": "11111111-2222-4333-8444-555555555555", "projectId": FOREIGN_MUN_PROJ, "title": "Arcanada Secret", "description": "Internal", "status": "todo", "priority": "high"}])
    jira_ok = InMemoryJira([])
    bridge = JiraMuneralSyncBridge(TenantTaskScope(PINNED_MUN_PROJ, PINNED_JIRA_KEY), mun_bad, jira_ok)
    with pytest.raises(PermissionError, match="tenant scope violation"):
        bridge.sync()

    mun_ok = InMemoryMuneral([])
    jira_bad = InMemoryJira([{"key": "OTHER-9", "project_key": "OTHER", "title": "Foreign", "description": "", "status": "To Do", "priority": "Low"}])
    bridge2 = JiraMuneralSyncBridge(TenantTaskScope(PINNED_MUN_PROJ, PINNED_JIRA_KEY), mun_ok, jira_bad)
    with pytest.raises(PermissionError, match="tenant scope violation"):
        bridge2.sync()


def test_outbound_sanitizer_blocks_internal_hosts_paths_and_secrets():
    m1 = "11111111-2222-4333-8444-000000000001"
    m2 = "11111111-2222-4333-8444-000000000002"
    mun = InMemoryMuneral([
        {"id": m1, "projectId": PINNED_MUN_PROJ, "title": "Deploy on arcana-prd", "description": "See /home/dev/arcanada and 100.106.230.125", "status": "todo", "priority": "high"},
        {"id": m2, "projectId": PINNED_MUN_PROJ, "title": "Clean storefront task", "description": "Safe partner description", "status": "todo", "priority": "medium"},
    ])
    mun.add_comment(m2, "Debug token leak cst_secret123456789")
    jira = InMemoryJira([])

    bridge = JiraMuneralSyncBridge(TenantTaskScope(PINNED_MUN_PROJ, PINNED_JIRA_KEY), mun, jira)
    res = bridge.sync(direction="muneral_to_jira")
    assert len(res.created_in_jira) == 1
    assert res.created_in_jira[0]["muneral_id"] == m2
    assert len(res.blocked_outbound) == 2
    assert set(res.blocked_outbound[0]["reasons"]) >= {"internal_hostname", "local_filesystem_path", "private_ip"}
    assert "secret_prefix" in res.blocked_outbound[1]["reasons"]
    jkey = res.created_in_jira[0]["jira_key"]
    assert jira.list_comments(jkey) == []


def test_dry_run_makes_zero_mutations():
    mun = InMemoryMuneral([])
    jira = InMemoryJira([{"key": "FREL-5", "project_key": PINNED_JIRA_KEY, "title": "Dry run item", "description": "Test", "status": "To Do", "priority": "Low"}])
    bridge = JiraMuneralSyncBridge(TenantTaskScope(PINNED_MUN_PROJ, PINNED_JIRA_KEY), mun, jira)
    res = bridge.sync(direction="bidirectional", dry_run=True)
    assert len(res.created_in_muneral) == 1
    assert mun.tasks == {}


def test_conflict_policy_jira_wins_content_muneral_wins_status():
    m_id = "11111111-2222-4333-8444-555555555599"
    mun = InMemoryMuneral([
        {"id": m_id, "projectId": PINNED_MUN_PROJ, "title": "Old title", "description": "Old desc\n[jira-sync:FREL-10]", "status": "review", "priority": "medium"}
    ])
    jira = InMemoryJira([
        {"key": "FREL-10", "project_key": PINNED_JIRA_KEY, "title": "New founder title", "description": "Updated spec\n[muneral-sync:" + m_id + "]", "status": "In Progress", "priority": "High"}
    ])
    bridge = JiraMuneralSyncBridge(TenantTaskScope(PINNED_MUN_PROJ, PINNED_JIRA_KEY), mun, jira)
    res = bridge.sync(direction="bidirectional")
    assert mun.tasks[m_id]["title"] == "New founder title"
    assert mun.tasks[m_id]["status"] == "review"
    assert jira.issues["FREL-10"]["status"] == "In Review"
    assert len(res.updated_in_muneral) == 1
    assert len(res.updated_in_jira) == 1


def test_outbound_sanitizer_blocks_dirty_updates_on_both_update_paths():
    # Kills L280 (`if bad:` in muneral_to_jira update)
    m_id = "11111111-2222-4333-8444-555555555111"
    mun = InMemoryMuneral([
        {"id": m_id, "projectId": PINNED_MUN_PROJ, "title": "Leak arcana-prd", "description": "Path /home/dev/secret\n[jira-sync:FREL-20]", "status": "done", "priority": "high"}
    ])
    jira = InMemoryJira([
        {"key": "FREL-20", "project_key": PINNED_JIRA_KEY, "title": "Clean title", "description": "Clean desc\n[muneral-sync:" + m_id + "]", "status": "To Do", "priority": "Medium"}
    ])
    b1 = JiraMuneralSyncBridge(TenantTaskScope(PINNED_MUN_PROJ, PINNED_JIRA_KEY), mun, jira, conflict_policy="muneral_wins")
    r1 = b1.sync(direction="muneral_to_jira")
    assert len(r1.blocked_outbound) == 1
    assert r1.updated_in_jira == []
    assert jira.issues["FREL-20"]["title"] == "Clean title"

    # Kills L296 (`if bad:` in jira_wins_content_muneral_wins_status status push)
    mun2 = InMemoryMuneral([
        {"id": m_id, "projectId": PINNED_MUN_PROJ, "title": "Old", "description": "Old\n[jira-sync:FREL-21]", "status": "done", "priority": "high"}
    ])
    jira2 = InMemoryJira([
        {"key": "FREL-21", "project_key": PINNED_JIRA_KEY, "title": "Dirty 100.106.230.125", "description": "See /srv/agent-mailbox", "status": "To Do", "priority": "High"}
    ])
    b2 = JiraMuneralSyncBridge(TenantTaskScope(PINNED_MUN_PROJ, PINNED_JIRA_KEY), mun2, jira2, conflict_policy="jira_wins_content_muneral_wins_status")
    r2 = b2.sync(direction="bidirectional")
    assert len(r2.blocked_outbound) == 1
    assert r2.updated_in_jira == []
    assert jira2.issues["FREL-21"]["status"] == "To Do"


def test_dry_run_blocks_all_write_paths_and_all_conflict_policies_and_key_extractors():
    # Test Jira key prefix fallback (no project_key / fields) + link matching via muneral-sync tag ONLY
    m_id = "11111111-2222-4333-8444-555555555222"
    m_new = "11111111-2222-4333-8444-555555555223"
    mun = InMemoryMuneral([
        {"id": m_id, "projectId": PINNED_MUN_PROJ, "title": "Mun title", "description": "Mun desc", "status": "review", "priority": "high"},
        {"id": m_new, "projectId": PINNED_MUN_PROJ, "title": "Unlinked mun", "description": "Clean", "status": "todo", "priority": "low"},
    ])
    mun.add_comment(m_id, "Muneral comment")
    jira = InMemoryJira([
        {"key": "FREL-30", "title": "Jira title", "description": "Jira desc\n[muneral-sync:" + m_id + "]", "status": "To Do", "priority": "Medium"},
    ])
    jira.add_comment("FREL-30", "Jira comment")

    # dry_run on bidirectional (create in jira + update muneral + update jira + comments) -> ZERO mutations!
    b_dry = JiraMuneralSyncBridge(TenantTaskScope(PINNED_MUN_PROJ, PINNED_JIRA_KEY), mun, jira)
    rd = b_dry.sync(direction="bidirectional", dry_run=True)
    assert len(rd.created_in_jira) == 1
    assert len(rd.updated_in_muneral) == 1
    assert len(rd.updated_in_jira) == 1
    assert len(rd.comments_synced) == 2
    assert len(jira.issues) == 1
    assert mun.tasks[m_id]["title"] == "Mun title"
    assert jira.issues["FREL-30"]["status"] == "To Do"
    assert len(mun.list_comments(m_id)) == 1
    assert len(jira.list_comments("FREL-30")) == 1

    # dry_run on jira_wins and muneral_wins -> ZERO mutations
    b_jw = JiraMuneralSyncBridge(TenantTaskScope(PINNED_MUN_PROJ, PINNED_JIRA_KEY), mun, jira, conflict_policy="jira_wins")
    r_jw_dry = b_jw.sync(direction="jira_to_muneral", dry_run=True)
    assert len(r_jw_dry.updated_in_muneral) == 1
    assert mun.tasks[m_id]["title"] == "Mun title"

    b_mw = JiraMuneralSyncBridge(TenantTaskScope(PINNED_MUN_PROJ, PINNED_JIRA_KEY), mun, jira, conflict_policy="muneral_wins")
    r_mw_dry = b_mw.sync(direction="muneral_to_jira", dry_run=True)
    assert len(r_mw_dry.updated_in_jira) == 1
    assert jira.issues["FREL-30"]["title"] == "Jira title"

    # Non-dry-run jira_wins, muneral_wins, flag_conflict, and MUN-0077 comment update mode
    r_mw = b_mw.sync(direction="muneral_to_jira", dry_run=False)
    assert len(r_mw.updated_in_jira) == 1
    assert jira.issues["FREL-30"]["title"] == "Mun title"

    jira.update_task("FREL-30", title="Founder edit")
    b_fc = JiraMuneralSyncBridge(TenantTaskScope(PINNED_MUN_PROJ, PINNED_JIRA_KEY), mun, jira, conflict_policy="flag_conflict")
    r_fc = b_fc.sync(direction="bidirectional")
    assert len(r_fc.conflicts) == 1

    r_jw = b_jw.sync(direction="jira_to_muneral", dry_run=False)
    assert len(r_jw.updated_in_muneral) == 1
    assert mun.tasks[m_id]["title"] == "Founder edit"

    # MUN-0077 comment-mode content sync (no description sent to PATCH /tasks/{id})
    jira.update_task("FREL-30", title="Second founder edit", description="Updated spec")
    b_cmt = JiraMuneralSyncBridge(TenantTaskScope(PINNED_MUN_PROJ, PINNED_JIRA_KEY), mun, jira, use_comment_for_muneral_content_updates=True)
    r_cmt = b_cmt.sync(direction="bidirectional", dry_run=False)
    assert len(r_cmt.updated_in_muneral) == 1
    assert any("Jira content update (FREL-30): Second founder edit" in c["body"] for c in mun.list_comments(m_id))


def test_reverse_tag_pairing_precedence_and_j2m_create() -> None:
    # 1. Reverse pairing via [muneral-sync:<tid>] on Jira when Muneral lacks [jira-sync:<key>]
    mun = InMemoryMuneral()
    jira = InMemoryJira()
    m_rev = mun.create_task(PINNED_MUN_PROJ, "Hero layout", "Clean spec", "open", "high")
    j_rev = jira.create_task(
        PINNED_JIRA_KEY,
        "Hero layout",
        f"Clean spec\n\n[muneral-sync:{m_rev["id"]}]",
        "To Do",
        "High",
    )
    # 2. Muneral-side [jira-sync:<key>] takes precedence over conflicting [muneral-sync:<other>] on Jira
    m_pri = mun.create_task(PINNED_MUN_PROJ, "Primary", "Body [jira-sync:FREL-2]", "open", "medium")
    m_other = mun.create_task(PINNED_MUN_PROJ, "Other", "Unlinked body", "open", "medium")
    jira.create_task(
        PINNED_JIRA_KEY,
        "Primary",
        f"Body [muneral-sync:{m_other["id"]}]",
        "To Do",
        "Medium",
    )
    # 3. Unlinked Jira issue must be created in Muneral under jira_to_muneral
    j_new = jira.create_task(PINNED_JIRA_KEY, "Brand new from Jira", "Add footer links", "In Progress", "Low")

    bridge = JiraMuneralSyncBridge(TenantTaskScope(PINNED_MUN_PROJ, PINNED_JIRA_KEY), mun, jira)
    res = bridge.sync(direction="jira_to_muneral", dry_run=False)
    assert len(res.created_in_muneral) == 1
    assert res.created_in_muneral[0]["jira_key"] == j_new["key"]
    assert len(res.created_in_jira) == 0

    # Because FREL-2 stayed paired with m_pri (not stolen by m_other), muneral_to_jira creates a Jira issue for m_other
    res2 = bridge.sync(direction="muneral_to_jira", dry_run=False)
    assert len(res2.created_in_jira) == 1
    assert res2.created_in_jira[0]["muneral_id"] == m_other["id"]
    assert j_rev["key"] in jira.issues


class StrictMuneralV046(InMemoryMuneral):
    """Mirrors live Muneral API v0.4.6 UpdateTaskMetadataDto (forbids title/description with HTTP 400)."""

    def update_task(
        self,
        task_id: str,
        *,
        title: str | None = None,
        description: str | None = None,
        status: str | None = None,
        priority: str | None = None,
    ) -> dict[str, Any]:
        if title is not None or description is not None:
            raise ValueError("HTTP 400 forbidNonWhitelisted: title/description not allowed on PATCH /tasks/:id")
        return super().update_task(task_id, status=status, priority=priority)


def test_comment_mode_strict_muneral_v046_no_crash_and_no_infinite_comment_loop() -> None:
    """Regressions for Muneral-Brain #15262 P0 catches (L253/L278 crash & L291-340 comment loop)."""
    # 1. muneral_to_jira create MUST NOT call update_task(description=...) when comment mode is active, and pass 2 creates 0 duplicates
    m_unlinked = "11111111-2222-4333-8444-555555555701"
    m_linked = "11111111-2222-4333-8444-555555555702"
    mun = StrictMuneralV046([
        {"id": m_unlinked, "projectId": PINNED_MUN_PROJ, "title": "New Muneral task", "description": "Safe details", "status": "todo", "priority": "medium"},
        {"id": m_linked, "projectId": PINNED_MUN_PROJ, "title": "Old title", "description": "Old body\n[jira-sync:FREL-70]", "status": "review", "priority": "medium"},
    ])
    jira = InMemoryJira([
        {"key": "FREL-70", "project_key": PINNED_JIRA_KEY, "title": "Updated founder title", "description": "New body\n[muneral-sync:" + m_linked + "]", "status": "In Review", "priority": "High"},
    ])
    bridge = JiraMuneralSyncBridge(
        TenantTaskScope(PINNED_MUN_PROJ, PINNED_JIRA_KEY),
        mun,
        jira,
        conflict_policy="jira_wins_content_muneral_wins_status",
        use_comment_for_muneral_content_updates=True,
    )

    # dry_run under comment mode makes zero mutations
    rd = bridge.sync(direction="bidirectional", dry_run=True)
    assert len(rd.created_in_jira) == 1
    assert len(rd.updated_in_muneral) == 1
    assert len(jira.issues) == 1
    assert mun.list_comments(m_linked) == []

    # Pass 1: creates FREL-2 without touching Muneral description; posts ONE content-update comment; echoes ZERO comments back to Jira
    r1 = bridge.sync(direction="bidirectional", dry_run=False)
    assert len(r1.created_in_jira) == 1
    assert len(r1.updated_in_muneral) == 1
    assert r1.comments_synced == []
    assert len(mun.list_comments(m_linked)) == 1
    assert jira.list_comments("FREL-70") == []
    assert mun.tasks[m_linked]["priority"] == "high"

    # Pass 2: ZERO duplicates, ZERO extra comments, ZERO Jira writes, skipped_unchanged == 2
    r2 = bridge.sync(direction="bidirectional", dry_run=False)
    assert r2.created_in_jira == []
    assert r2.updated_in_muneral == []
    assert r2.updated_in_jira == []
    assert r2.comments_synced == []
    assert r2.skipped_unchanged == 2
    assert len(mun.list_comments(m_linked)) == 1
    assert jira.list_comments("FREL-70") == []

    # If only priority changes on Muneral while digest comment is already present, priority is reconciled without posting a duplicate comment
    mun.tasks[m_linked]["priority"] = "low"
    r2b = bridge.sync(direction="bidirectional", dry_run=False)
    assert len(r2b.updated_in_muneral) == 1
    assert mun.tasks[m_linked]["priority"] == "high"
    assert len(mun.list_comments(m_linked)) == 1

    # 2. jira_wins / jira_to_muneral under StrictMuneralV046 comment mode: no 400 crash, no comment echo, idempotent pass 2
    m_jw = "11111111-2222-4333-8444-555555555703"
    mun_jw = StrictMuneralV046([
        {"id": m_jw, "projectId": PINNED_MUN_PROJ, "title": "Old jw", "description": "Old jw\n[jira-sync:FREL-71]", "status": "todo", "priority": "low"},
    ])
    jira_jw = InMemoryJira([
        {"key": "FREL-71", "project_key": PINNED_JIRA_KEY, "title": "New jw", "description": "New jw\n[muneral-sync:" + m_jw + "]", "status": "In Progress", "priority": "High"},
    ])
    b_jw = JiraMuneralSyncBridge(
        TenantTaskScope(PINNED_MUN_PROJ, PINNED_JIRA_KEY),
        mun_jw,
        jira_jw,
        conflict_policy="jira_wins",
        use_comment_for_muneral_content_updates=True,
    )
    r_jw_dry = b_jw.sync(direction="jira_to_muneral", dry_run=True)
    assert len(r_jw_dry.updated_in_muneral) == 1
    assert mun_jw.tasks[m_jw]["status"] == "todo"
    assert mun_jw.list_comments(m_jw) == []

    r_jw1 = b_jw.sync(direction="jira_to_muneral", dry_run=False)
    assert len(r_jw1.updated_in_muneral) == 1
    assert mun_jw.tasks[m_jw]["status"] == "in_progress"
    assert mun_jw.tasks[m_jw]["priority"] == "high"
    assert len(mun_jw.list_comments(m_jw)) == 1
    assert jira_jw.list_comments("FREL-71") == []

    r_jw2 = b_jw.sync(direction="bidirectional", dry_run=False)
    assert r_jw2.updated_in_muneral == []
    assert r_jw2.comments_synced == []
    assert r_jw2.skipped_unchanged == 1
    assert len(mun_jw.list_comments(m_jw)) == 1
    assert jira_jw.list_comments("FREL-71") == []

    # Meta-only change when digest comment already exists updates status without duplicating comment
    mun_jw.tasks[m_jw]["status"] = "todo"
    r_jw3 = b_jw.sync(direction="jira_to_muneral", dry_run=False)
    assert len(r_jw3.updated_in_muneral) == 1
    assert mun_jw.tasks[m_jw]["status"] == "in_progress"
    assert len(mun_jw.list_comments(m_jw)) == 1
