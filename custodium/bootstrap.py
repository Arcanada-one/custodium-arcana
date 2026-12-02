"""Load registrations from a directory tree into a catalog (interfaces, projects, programs)."""

from __future__ import annotations

import json
from importlib import resources
from pathlib import Path

from .catalog import Catalog


def fixtures_dir() -> Path:
    return Path(str(resources.files("custodium").joinpath("fixtures")))


def load_tree(catalog: Catalog, root: str | Path) -> list[dict]:
    root = Path(root)
    results = []
    for f in sorted((root / "interfaces").glob("*.json")):
        results.append(catalog.register_interface(json.loads(f.read_text())))
    for f in sorted((root / "projects").glob("*.json")):
        results.append(catalog.register_project(json.loads(f.read_text())))
    for f in sorted((root / "programs").glob("*.json")):
        manifest = json.loads(f.read_text())
        source = (f.parent / manifest["source_file"]).read_text()
        results.append(catalog.register_program(manifest, source))
    return results
