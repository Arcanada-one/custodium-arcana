"""Fail-closed overlay directory validation (DEVIL #13865 R3).

Enforces that a configured runtime overlay directory and every subdirectory/file
inside it are owned by root (uid 0), are not symlinks, and are neither group-
nor world-writable.
"""
from __future__ import annotations

import os
import stat
from pathlib import Path

OVERLAY_ENV_VAR = "CUSTODIUM_OVERLAY_DIR"


class OverlayPermissionError(ValueError):
    """Raised when the overlay directory or any file in it violates ownership/mode rules."""


def _check_entry(path: Path) -> None:
    try:
        st = os.lstat(path)
    except OSError as exc:
        raise OverlayPermissionError(
            f"overlay path cannot be stat'd: {path} ({exc.__class__.__name__})"
        ) from None
    if stat.S_ISLNK(st.st_mode):
        raise OverlayPermissionError(f"overlay path must not be a symlink: {path}")
    if st.st_uid != 0:
        raise OverlayPermissionError(
            f"overlay path must be owned by uid 0 (root), got uid {st.st_uid}: {path}"
        )
    if st.st_mode & 0o022:
        raise OverlayPermissionError(
            f"overlay path must not be group- or world-writable (mode {stat.S_IMODE(st.st_mode):04o}): {path}"
        )


def verify_overlay_permissions(overlay_dir: str | Path) -> Path:
    """Verify *overlay_dir* and every descendant directory/file are root-owned and not group/world-writable."""
    p = Path(overlay_dir)
    if not p.exists():
        raise OverlayPermissionError(f"overlay directory does not exist: {p}")
    _check_entry(p)
    if not p.is_dir():
        raise OverlayPermissionError(f"overlay path is not a directory: {p}")
    for root, dirs, files in os.walk(p, followlinks=False):
        root_path = Path(root)
        for name in dirs:
            _check_entry(root_path / name)
        for name in files:
            _check_entry(root_path / name)
    return p


def resolve_overlay_dir(overlay_dir: str | Path | None = None) -> Path | None:
    """Return a permission-verified overlay ``Path`` when configured, or ``None`` when unset."""
    raw = overlay_dir if overlay_dir is not None else os.environ.get(OVERLAY_ENV_VAR, "")
    if raw is None:
        return None
    text = str(raw).strip()
    if not text:
        return None
    return verify_overlay_permissions(Path(text))
