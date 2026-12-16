"""Fail-closed admission of the mounted runtime overlay (DEVIL #13865 R1 + R3).

``deploy/ADMITTED-OVERLAY.json`` is committed to this repository and baked into
the container image at ``/srv/app/ADMITTED-OVERLAY.json``. It contains ONLY
SHA-256 digests of the private host overlay files (never confidential literals),
along with ``announced_in`` and ``acked_by`` (requiring both ``DEVIL-Arcana``
and ``Custodium-Brain``).

Before ``custodium serve`` starts, ``deploy/entrypoint.sh`` runs this module to
verify:
1. The baked admission manifest is valid and has both required acks.
2. The mounted overlay directory and every file inside it are owned by uid 0
   and neither group- nor world-writable (R3).
3. Every file listed in ``files`` exists under the overlay directory and its
   bytes match the admitted SHA-256 digest (R1).

Kept standalone-runnable under ``python3 -I -B custodium/overlay_admission.py``
so CI can validate ``deploy/ADMITTED-OVERLAY.json`` without installing the
package.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import stat
import sys
from pathlib import Path

SCHEMA = "custodium.admitted-overlay/1"
REQUIRED_ACKS = frozenset({"DEVIL-Arcana", "Custodium-Brain"})
REQUIRED_FILES = frozenset(
    {
        "policy/prod-policy.json",
        "policy/POLICY-ADMISSION.json",
        "oauth_pairs.json",
        "secrets-map.json",
        "seed/SEED-MANIFEST.json",
    }
)
_HEX = frozenset("0123456789abcdef")


class OverlayAdmissionRefused(Exception):
    """Raised when the overlay admission manifest or mounted overlay fails verification."""


def _is_sha256(v: object) -> bool:
    return isinstance(v, str) and len(v) == 64 and set(v) <= _HEX


def _check_entry_perms(path: Path) -> None:
    try:
        st = os.lstat(path)
    except OSError as exc:
        raise OverlayAdmissionRefused(
            f"overlay path unreadable: {path} ({exc.__class__.__name__})"
        ) from None
    if stat.S_ISLNK(st.st_mode):
        raise OverlayAdmissionRefused(f"overlay path must not be a symlink: {path}")
    if st.st_uid != 0:
        raise OverlayAdmissionRefused(
            f"overlay path must be owned by uid 0 (root), got uid {st.st_uid}: {path}"
        )
    if st.st_mode & 0o022:
        raise OverlayAdmissionRefused(
            f"overlay path must not be group- or world-writable (mode {stat.S_IMODE(st.st_mode):04o}): {path}"
        )


def _verify_dir_perms(overlay_dir: Path) -> None:
    if not overlay_dir.exists():
        raise OverlayAdmissionRefused(f"overlay directory does not exist: {overlay_dir}")
    _check_entry_perms(overlay_dir)
    if not overlay_dir.is_dir():
        raise OverlayAdmissionRefused(f"overlay path is not a directory: {overlay_dir}")
    for root, dirs, files in os.walk(overlay_dir, followlinks=False):
        root_path = Path(root)
        for name in dirs:
            _check_entry_perms(root_path / name)
        for name in files:
            _check_entry_perms(root_path / name)


def verify_manifest(manifest_path: str | Path) -> dict:
    """Validate an ``ADMITTED-OVERLAY.json`` file and return its parsed dict."""
    p = Path(manifest_path)
    try:
        raw = p.read_bytes()
    except OSError as exc:
        raise OverlayAdmissionRefused(
            f"overlay admission manifest unreadable: {p} ({exc.__class__.__name__})"
        ) from None
    try:
        doc = json.loads(raw)
    except ValueError:
        raise OverlayAdmissionRefused(f"overlay admission manifest is not valid JSON: {p}") from None

    expected_keys = {"schema", "announced_in", "acked_by", "files"}
    if not isinstance(doc, dict) or set(doc) != expected_keys:
        raise OverlayAdmissionRefused(
            f"overlay admission manifest must have exactly keys {sorted(expected_keys)}"
        )
    if doc["schema"] != SCHEMA:
        raise OverlayAdmissionRefused(
            f"overlay admission manifest schema must be {SCHEMA!r}, got {doc['schema']!r}"
        )
    if not (isinstance(doc["announced_in"], str) and doc["announced_in"].strip()):
        raise OverlayAdmissionRefused("overlay admission announced_in is empty")
    acked = doc["acked_by"]
    if not (isinstance(acked, list) and all(isinstance(a, str) and a.strip() for a in acked)):
        raise OverlayAdmissionRefused("overlay admission acked_by must be a list of role names")
    missing_acks = sorted(REQUIRED_ACKS - set(acked))
    if missing_acks:
        raise OverlayAdmissionRefused(
            f"overlay admission not acknowledged by: {', '.join(missing_acks)}"
        )
    files = doc["files"]
    if not isinstance(files, dict) or not files:
        raise OverlayAdmissionRefused("overlay admission files must be a non-empty object")
    missing_files = sorted(REQUIRED_FILES - set(files))
    if missing_files:
        raise OverlayAdmissionRefused(
            f"overlay admission missing required files: {', '.join(missing_files)}"
        )
    for rel, digest in files.items():
        if not isinstance(rel, str) or not rel.strip() or rel.startswith("/") or ".." in Path(rel).parts:
            raise OverlayAdmissionRefused(f"overlay admission invalid relative path: {rel!r}")
        if not _is_sha256(digest):
            raise OverlayAdmissionRefused(
                f"overlay admission digest for {rel} must be 64 lowercase hex characters"
            )
    return doc


def verify_overlay(manifest_path: str | Path, overlay_dir: str | Path) -> dict[str, str]:
    """Verify *overlay_dir* permissions (R3) and SHA-256 digests against *manifest_path* (R1)."""
    doc = verify_manifest(manifest_path)
    base = Path(overlay_dir)
    _verify_dir_perms(base)
    verified: dict[str, str] = {}
    for rel, expected_sha in sorted(doc["files"].items()):
        target = base / rel
        if not target.is_file():
            raise OverlayAdmissionRefused(f"admitted overlay file missing: {rel}")
        try:
            actual = hashlib.sha256(target.read_bytes()).hexdigest()
        except OSError as exc:
            raise OverlayAdmissionRefused(
                f"admitted overlay file unreadable: {rel} ({exc.__class__.__name__})"
            ) from None
        if actual != expected_sha:
            raise OverlayAdmissionRefused(
                f"overlay file {rel} sha256 {actual} does not match admitted {expected_sha}"
            )
        verified[rel] = actual
    return verified


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="custodium.overlay_admission")
    ap.add_argument(
        "--check-manifest",
        action="store_true",
        help="validate only the ADMITTED-OVERLAY.json manifest (for CI)",
    )
    ap.add_argument("manifest", help="path to ADMITTED-OVERLAY.json")
    ap.add_argument("overlay_dir", nargs="?", help="path to mounted overlay directory")
    args = ap.parse_args(argv)
    try:
        if args.check_manifest:
            doc = verify_manifest(args.manifest)
            print(
                f"overlay admission manifest OK: schema={doc['schema']} "
                f"announced_in={doc['announced_in']} files={len(doc['files'])}"
            )
            return 0
        if not args.overlay_dir:
            raise OverlayAdmissionRefused("overlay_dir is required unless --check-manifest is set")
        verified = verify_overlay(args.manifest, args.overlay_dir)
    except OverlayAdmissionRefused as exc:
        print(f"overlay admission REFUSED: {exc}", file=sys.stderr)
        return 1
    print(f"overlay admitted: {len(verified)} files verified")
    for rel, sha in sorted(verified.items()):
        print(f"  {rel}: {sha}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
