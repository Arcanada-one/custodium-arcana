#!/usr/bin/env python3
"""Fail-closed CI guard enforcing separation of auth/port code and overlay admission commits.

DEVIL H-c367 (Custodium-Brain #17046):
A single commit must NOT modify both:
  - auth/port implementation (`custodium/ports.py` or `custodium/adapters.py`), AND
  - the admitted overlay manifest (`deploy/ADMITTED-OVERLAY.json`).

Exits 0 on pass, non-zero on violation or on any git/inspection error (fail-closed).
"""
from __future__ import annotations

import argparse
import pathlib
import subprocess
import sys
from typing import Iterable, Sequence

AUTH_CODE_FILES: frozenset[str] = frozenset(
    {
        "custodium/ports.py",
        "custodium/adapters.py",
    }
)
OVERLAY_MANIFEST_FILES: frozenset[str] = frozenset(
    {
        "deploy/ADMITTED-OVERLAY.json",
    }
)


def _normalize_path(raw_path: str) -> str:
    normalized = raw_path.replace("\\", "/").strip()
    while normalized.startswith("./"):
        normalized = normalized[2:]
    return normalized


def check_changed_files(changed_files: Iterable[str]) -> tuple[bool, list[str], list[str]]:
    """Return (is_ok, matched_auth_files, matched_overlay_files)."""
    normalized = {_normalize_path(p) for p in changed_files if p and p.strip()}
    auth_hits = sorted(normalized & AUTH_CODE_FILES)
    overlay_hits = sorted(normalized & OVERLAY_MANIFEST_FILES)
    return not (auth_hits and overlay_hits), auth_hits, overlay_hits


def _git_commit_files(root: pathlib.Path, commit: str) -> list[str]:
    res = subprocess.run(
        [
            "git",
            "-C",
            str(root),
            "diff-tree",
            "-z",
            "--no-commit-id",
            "--name-only",
            "-r",
            "--root",
            "-m",
            commit,
        ],
        capture_output=True,
        check=False,
    )
    if res.returncode != 0:
        err = res.stderr.decode("utf-8", errors="replace").strip()
        raise RuntimeError(f"git diff-tree failed for commit {commit!r}: {err or f'exit {res.returncode}'}")
    return [
        raw.decode("utf-8", errors="surrogateescape")
        for raw in res.stdout.split(b"\0")
        if raw
    ]


def _git_rev_list(root: pathlib.Path, rev_range: str) -> list[str]:
    res = subprocess.run(
        ["git", "-C", str(root), "rev-list", rev_range],
        capture_output=True,
        check=False,
    )
    if res.returncode != 0:
        err = res.stderr.decode("utf-8", errors="replace").strip()
        raise RuntimeError(f"git rev-list failed for range {rev_range!r}: {err or f'exit {res.returncode}'}")
    commits = [line.strip() for line in res.stdout.decode("utf-8", errors="replace").splitlines() if line.strip()]
    if not commits:
        raise RuntimeError(f"git rev-list returned 0 commits for range {rev_range!r}")
    return commits


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Fail closed if any inspected commit modifies both auth/port code "
            "(custodium/ports.py or custodium/adapters.py) and deploy/ADMITTED-OVERLAY.json."
        )
    )
    parser.add_argument(
        "--root",
        type=pathlib.Path,
        default=pathlib.Path("."),
        help="Git repository root (default: current directory).",
    )
    group = parser.add_mutually_exclusive_group()
    group.add_argument(
        "--commit",
        default="HEAD",
        help="Single commit ref to inspect (default: HEAD).",
    )
    group.add_argument(
        "--range",
        dest="rev_range",
        help="Git revision range (e.g. origin/main..HEAD) whose commits are each checked individually.",
    )
    args = parser.parse_args(argv)

    try:
        commits = _git_rev_list(args.root, args.rev_range) if args.rev_range else [args.commit]
        violations: list[tuple[str, list[str], list[str]]] = []
        for commit in commits:
            changed = _git_commit_files(args.root, commit)
            ok, auth_hits, overlay_hits = check_changed_files(changed)
            if not ok:
                violations.append((commit, auth_hits, overlay_hits))
    except Exception as exc:
        print(f"OVERLAY_AUTH_SEPARATION_ERROR: {exc}", file=sys.stderr)
        return 2

    if violations:
        for commit, auth_hits, overlay_hits in violations:
            print(
                "OVERLAY_AUTH_SEPARATION_VIOLATION (DEVIL H-c367): "
                f"commit {commit} modifies both auth/port code ({', '.join(auth_hits)}) "
                f"and admitted overlay manifest ({', '.join(overlay_hits)}). "
                "Split auth/port changes and overlay admission into separate commits.",
                file=sys.stderr,
            )
        return 1

    print(
        f"check_overlay_auth_separation: PASS ({len(commits)} commit(s) checked; "
        "no combined auth/port + overlay manifest commit)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
