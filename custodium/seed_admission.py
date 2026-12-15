"""Admission of the deployment seed: the declarative catalog content a production container publishes at start.

Until catalog Phase 1 the seed is admission, not convenience (DEVIL-Arcana item-6 review, condition A3):

- ``SEED-MANIFEST.json`` lists every seed file with its sha256 and the review that admitted it.
- A file that is missing, unlisted or whose bytes differ from the listed digest refuses the whole seed: nothing
  is registered, and the catalog keeps what it already holds.
- A project that the catalog holds in any state other than active (tombstoned, archived) is never registered
  again from the seed. Bringing it back is a separate, reviewed step, not a container restart.
- A program revision that the catalog holds in any state other than approved (archived, invalidated) is never
  registered again from the seed. Restoration requires an explicit lifecycle event, not a container restart.
- Registration is idempotent for unchanged content (``Catalog.register_project``), so a restart with the same
  seed changes nothing.

Run before ``custodium serve``::

    python -m custodium.seed_admission --catalog /data/catalog.db /srv/seed

Exit codes: 0 applied (or nothing to do), 3 refused (nothing registered), 2 usage error.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

from .catalog import Catalog
from .doc_sanitize import (
    DocSanitizationError,
    sanitize_interface_body,
    sanitize_program_manifest,
    sanitize_project_card,
)
from .schemas import strict_loads

MANIFEST = "SEED-MANIFEST.json"
SCHEMA = "custodium.seed/1"
KINDS = ("interfaces", "projects", "programs")


class SeedRefused(Exception):
    """The seed does not match its manifest; nothing was registered."""


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _strict_load_json(path: Path, label: str):
    """Parse UTF-8 JSON strictly, refusing duplicate keys at any depth and non-finite constants (DEVIL N-6)."""
    try:
        return strict_loads(path.read_bytes())
    except UnicodeDecodeError:
        raise SeedRefused(f"{label} is not UTF-8") from None
    except ValueError as exc:
        raise SeedRefused(f"{label} is not strict JSON: {exc}") from None


def verify(root: str | Path) -> list[dict]:
    """Check the seed tree against its manifest and return the admitted entries in registration order."""
    root = Path(root)
    mpath = root / MANIFEST
    if not mpath.is_file():
        raise SeedRefused(f"{MANIFEST} is missing")
    manifest = _strict_load_json(mpath, MANIFEST)
    if not isinstance(manifest, dict) or manifest.get("schema") != SCHEMA or not isinstance(manifest.get("entries"), list):
        raise SeedRefused(f"{MANIFEST} is not a {SCHEMA} document")
    listed: dict[str, dict] = {}
    for e in manifest["entries"]:
        if not (isinstance(e, dict) and set(e) == {"path", "sha256", "admitted_by"}
                and isinstance(e["path"], str) and isinstance(e["sha256"], str) and len(e["sha256"]) == 64
                and isinstance(e["admitted_by"], str) and e["admitted_by"]):
            raise SeedRefused("every manifest entry needs exactly path, sha256 (64 hex) and admitted_by")
        rel = Path(e["path"])
        if rel.is_absolute() or ".." in rel.parts or len(rel.parts) != 2 or rel.parts[0] not in KINDS:
            raise SeedRefused(f"manifest path {e['path']!r} is not <interfaces|projects|programs>/<file>")
        if e["path"] in listed:
            raise SeedRefused(f"manifest lists {e['path']!r} twice")
        listed[e["path"]] = e
    present = {str(p.relative_to(root)) for p in root.rglob("*") if p.is_file() and p.name != MANIFEST}
    unlisted = sorted(present - set(listed))
    missing = sorted(set(listed) - present)
    if unlisted or missing:
        raise SeedRefused(f"seed tree and manifest differ: unlisted={unlisted} missing={missing}")
    for rel, e in listed.items():
        if _sha256(root / rel) != e["sha256"]:
            raise SeedRefused(f"{rel}: bytes differ from the admitted digest")
    order = {k: i for i, k in enumerate(KINDS)}
    return sorted(listed.values(), key=lambda e: (order[e["path"].split("/")[0]], e["path"]))


def apply(catalog: Catalog, root: str | Path) -> dict:
    """Verify, then register. Refusal registers nothing."""
    root = Path(root)
    entries = verify(root)
    entry_paths = {x["path"] for x in entries}
    for e in entries:
        kind = e["path"].split("/")[0]
        if kind == "interfaces":
            iface_body = _strict_load_json(root / e["path"], e["path"])
            try:
                sanitize_interface_body(iface_body)
            except DocSanitizationError as exc:
                raise SeedRefused(f"{e['path']}: {exc.message}") from None
        elif kind == "projects":
            card = _strict_load_json(root / e["path"], e["path"])
            try:
                sanitize_project_card(card)
            except DocSanitizationError as exc:
                raise SeedRefused(f"{e['path']}: {exc.message}") from None
            held = catalog.project(card.get("project_id", ""))
            if held is not None and held.get("state") != "active":
                raise SeedRefused(f"project {card.get('project_id')!r} is {held.get('state')} in the catalog; "
                                  "the seed never brings it back")
        elif kind == "programs" and e["path"].endswith(".json"):
            body = _strict_load_json(root / e["path"], e["path"])
            try:
                sanitize_program_manifest(body)
            except DocSanitizationError as exc:
                raise SeedRefused(f"{e['path']}: {exc.message}") from None
            src_name = body.get("source_file")
            if not isinstance(src_name, str) or not src_name:
                raise SeedRefused(f"{e['path']}: missing source_file")
            src = root / "programs" / src_name
            try:
                src_rel = str(src.resolve().relative_to(root.resolve()))
            except ValueError:
                raise SeedRefused(f"{e['path']}: its source file leaves the seed root") from None
            if src_rel not in entry_paths:
                raise SeedRefused(f"{e['path']}: its source file is not in the manifest")
            prog_id = body.get("program_id", "")
            rev = str(body.get("revision", ""))
            held = catalog.program_lifecycle(prog_id, rev)
            if held is not None and held.get("state") != "approved":
                raise SeedRefused(f"program {prog_id!r} revision {rev!r} is {held.get('state')} in the catalog; "
                                  "the seed never brings it back")
    report = []
    for e in entries:
        kind = e["path"].split("/")[0]
        if kind == "programs" and not e["path"].endswith(".json"):
            continue  # a program source file; registered with its manifest
        body = _strict_load_json(root / e["path"], e["path"])
        if kind == "interfaces":
            out = catalog.register_interface(body)
        elif kind == "projects":
            out = catalog.register_project(body)
        else:
            src = root / "programs" / body["source_file"]
            out = catalog.register_program(body, src.read_text())
        report.append({"path": e["path"], "changed": bool(out.get("changed", True)) if isinstance(out, dict) else True})
    return {"status": "applied", "entries": report}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="custodium.seed_admission", description="admit and register the deployment seed")
    ap.add_argument("--catalog", required=True)
    ap.add_argument("root")
    args = ap.parse_args(argv)
    try:
        out = apply(Catalog(args.catalog), args.root)
    except SeedRefused as exc:
        print(json.dumps({"status": "refused", "reason": str(exc)}), file=sys.stderr)
        return 3
    print(json.dumps(out))
    return 0


if __name__ == "__main__":
    sys.exit(main())
