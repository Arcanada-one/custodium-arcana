#!/usr/bin/env python3
"""Fail-closed CI guard against confidential identifiers in public repositories.

Compares SHA-256 digests of normalized tokens extracted from tracked text files
against a set of forbidden SHA-256 digests. The confidential strings themselves
never appear in this script or any other public file.
"""
from __future__ import annotations

import argparse
import hashlib
import pathlib
import re
import subprocess
import sys
from typing import Iterable, Sequence

# SHA-256 digests of lowercase normalized confidential tokens/domains.
DEFAULT_FORBIDDEN_SHA256: frozenset[str] = frozenset(
    {
        "1063854bbf5155bcf9fe8cf9b578d0e33f20823f6703aee5463bc88a41f8f9a4",
        "ee2dc75de758a862e8154f63bf600a367028ad4cc85e4ff191650815de4f81da",
        "72f161af3c5087d81a2bc3529734ab9e2f0ddc74ca762d2e9c2fd014fbfce199",
    }
)

_WORD_RE = re.compile(r"[a-z0-9]+")
_HYPHEN_RE = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)+")
_COMPOUND_RE = re.compile(r"[a-z0-9]+(?:[-_.][a-z0-9]+)+")


def iter_normalized_tokens(text: str) -> Iterable[str]:
    """Yield lowercase alphanumeric words, hyphenated tokens, and compounds."""
    lowered = text.lower()
    for m in _WORD_RE.finditer(lowered):
        yield m.group(0)
    for m in _HYPHEN_RE.finditer(lowered):
        yield m.group(0)
    for m in _COMPOUND_RE.finditer(lowered):
        yield m.group(0)


def scan_text(
    text: str,
    forbidden_sha256: frozenset[str] = DEFAULT_FORBIDDEN_SHA256,
) -> list[tuple[int, str]]:
    """Return a list of (1-based line_number, matched_sha256) findings."""
    findings: list[tuple[int, str]] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        seen_on_line: set[str] = set()
        for tok in iter_normalized_tokens(line):
            digest = hashlib.sha256(tok.encode("utf-8")).hexdigest()
            if digest in forbidden_sha256 and digest not in seen_on_line:
                seen_on_line.add(digest)
                findings.append((lineno, digest))
    return findings


def _git_tracked_files(root: pathlib.Path) -> list[pathlib.Path]:
    res = subprocess.run(
        ["git", "-C", str(root), "ls-files", "-z"],
        capture_output=True,
        check=True,
    )
    paths: list[pathlib.Path] = []
    for raw in res.stdout.split(b"\0"):
        if not raw:
            continue
        p = root / raw.decode("utf-8", errors="surrogateescape")
        if p.is_file():
            paths.append(p)
    return paths


def scan_repository(
    root: pathlib.Path,
    forbidden_sha256: frozenset[str] = DEFAULT_FORBIDDEN_SHA256,
    files: Sequence[pathlib.Path] | None = None,
) -> list[tuple[str, int, str]]:
    """Scan tracked (or explicit) files and return (rel_path, line, digest)."""
    targets = list(files) if files is not None else _git_tracked_files(root)
    violations: list[tuple[str, int, str]] = []
    for path in targets:
        try:
            raw = path.read_bytes()
        except OSError:
            continue
        if b"\x00" in raw:
            continue  # binary file
        text = raw.decode("utf-8", errors="replace")
        for lineno, digest in scan_text(text, forbidden_sha256):
            try:
                rel = str(path.resolve().relative_to(root.resolve()))
            except ValueError:
                rel = str(path)
            violations.append((rel, lineno, digest))
    return violations


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verify no forbidden confidential identifiers exist in public files."
    )
    parser.add_argument(
        "--root",
        type=pathlib.Path,
        default=pathlib.Path("."),
        help="Repository root to scan (default: current directory).",
    )
    args = parser.parse_args(argv)
    violations = scan_repository(args.root)
    if violations:
        for rel, lineno, digest in violations:
            print(
                f"CONFIDENTIAL_IDENTIFIER_BLOCKED: {rel}:{lineno} (sha256={digest[:12]}...)",
                file=sys.stderr,
            )
        return 1
    print("public_confidentiality_guard: PASS (0 forbidden digests matched)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
